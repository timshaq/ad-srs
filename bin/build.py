#!/usr/bin/env python3
"""Build a single AdGuard DNS rule-set with the official sing-box CLI."""
import logging
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / ".tools/sing-box"
VERSION = (ROOT / "config/sing-box.version").read_text().strip()
MAX_BYTES = 64 * 1024 * 1024
ADS = ("a.rutube.ru", "ssp.rutube.ru")
PLAYER = ("rutube.ru", "www.rutube.ru", "api.rutube.ru", "player.rutube.ru",
          "pic.rutube.ru", "rutubelist.ru", "video.rutube.ru", "bl.rutube.ru",
          "river.rutube.ru", "salam-1.rutube.ru", "rutubecdn.ru")
PATTERN = re.compile(r"(@@)?(\|{0,2})([a-zA-Z0-9_.*-]+)(\^?\|?)")
MODIFIERS = {"important", "dnsrewrite=0.0.0.0", "dnsrewrite=::"}
# In browser lists a bare string or regex can match any part of a URL.
# Import only complete host suffixes with an explicit separator.
BROWSER_DOMAIN = re.compile(
    r"(?:@@)?\|\|(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z][a-zA-Z0-9-]*\^"
    r"(?:\$(?:important|badfilter)(?:,(?:important|badfilter))*)?"
)


class ConfigLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise ValueError(f"Duplicate YAML key near line {node.start_mark.line + 1}")
        return mapping


def sources(root):
    data = yaml.load((root / "config/sources.yaml").read_text(encoding="utf-8"), Loader=ConfigLoader)
    if not isinstance(data, dict) or set(data) != {"sources"} or not isinstance(data["sources"], list):
        raise ValueError("Expected sources: [...]")
    names = set()
    enabled = []
    for item in data["sources"]:
        keys = {"name", "path", "url", "enabled", "min_rules", "format"}
        if not isinstance(item, dict) or item.keys() - keys or len(item.keys() & {"url", "path"}) != 1:
            raise ValueError(f"Expected one url or path and known fields: {item}")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip() or name in names:
            raise ValueError(f"Invalid or duplicate name: {name}")
        names.add(name)
        if item.get("format", "dns") not in ("dns", "browser"):
            raise ValueError(f"{name}: unknown filter format")
        minimum = item.get("min_rules", 1 if "url" in item else 0)
        if type(minimum) is not int or minimum < 0 or type(item.get("enabled", True)) is not bool:
            raise ValueError(f"{name}: invalid min_rules or enabled")
        location = item.get("url", item.get("path"))
        if not isinstance(location, str) or not location.strip():
            raise ValueError(f"{name}: invalid location")
        if "url" in item:
            url = urlsplit(location)
            if url.scheme != "https" or not url.hostname or re.search(r"\s", location):
                raise ValueError(f"{name}: invalid HTTPS URL")
        else:
            path = (root / location).resolve()
            if not path.is_relative_to(root) or (item.get("enabled", True) and not path.is_file()):
                raise ValueError(f"{name}: invalid local path")
        if item.get("enabled", True):
            enabled.append(item)
    if not enabled:
        raise ValueError("No enabled sources")
    return enabled


def read_source(root, item):
    if "url" in item:
        with urlopen(item["url"], timeout=60) as response:
            if (response.status != 200 or not response.url.startswith("https://")
                    or response.headers.get_content_type() == "text/html"):
                raise ValueError("Unexpected HTTP response")
            raw = response.read(MAX_BYTES + 1)
            if int(response.headers.get("Content-Length", len(raw))) != len(raw):
                raise ValueError("Incomplete HTTP response")
    else:
        raw = (root / item["path"]).read_bytes()
    if len(raw) > MAX_BYTES or b"\0" in raw or raw.lstrip().startswith(b"<"):
        raise ValueError("Invalid or oversized list")
    return raw.decode("utf-8-sig")


def normalize(line):
    """Return a rule, an empty string for metadata or None for unsupported syntax."""
    line = line.strip()
    if not line or line.startswith(("!", "#", "[Adblock", "[AdGuard")):
        return ""
    if len(line) > 4096 or any(c.isspace() for c in line):
        hosts = re.fullmatch(r"(?:0\.0\.0\.0|::)\s+([A-Za-z0-9._-]+)", line)
        if hosts:
            return normalize(f"|{hosts[1]}^")
        return None
    if line.startswith(("/", "@@/")) and line.endswith("/"):
        # The converter drops IP regexps and parses $ inside @@/.../ as a modifier.
        expr = line.removeprefix("@@")[1:-1]
        if (not expr or re.match(r"^\^?\d{1,3}\\?\.", expr)
                or ":" in expr or (line.startswith("@@") and "$" in expr)):
            return None
        return line
    body, sep, options = line.partition("$")
    if sep and not set(options.split(",")) <= MODIFIERS:
        return None
    match = PATTERN.fullmatch(body)
    if not match:
        return None
    exception, anchor, domain, end = match.groups()
    if (not re.search("[a-zA-Z_]", domain) or "." not in domain
            or ".." in domain or len(domain) > 253
            or any(len(label) > 63 for label in domain.split("."))):
        return None
    # sing-box strips a final | even when it is the only end anchor.
    if end == "|":
        end = "^"
    return (exception or "") + anchor + domain.lower() + end + sep + options


def browser_lines(content):
    """Skip both branches of browser-specific preprocessor conditions."""
    depth = 0
    for line in content.splitlines():
        line = line.strip()
        if re.match(r"^!#if\b", line):
            depth += 1
        elif re.match(r"^!#endif\b", line):
            depth -= 1
            if depth < 0:
                raise ValueError("Unexpected !#endif in browser filter")
        elif not line or line.startswith(("!", "[Adblock", "[AdGuard")):
            continue
        else:
            yield line, depth == 0 and bool(BROWSER_DOMAIN.fullmatch(line))
    if depth:
        raise ValueError("Unclosed !#if in browser filter")


def merge(root, items):
    unique = set()
    disabled = set()
    total = skipped = duplicates = 0
    for item in items:
        name = item["name"]
        try:
            content = read_source(root, item)
        except Exception as error:
            raise RuntimeError(f"{name}: {error}") from error
        count = rejected = 0
        examples = []
        if item.get("format") == "browser":
            lines = browser_lines(content)
        else:
            lines = ((line, True) for line in content.splitlines())
        for line, eligible in lines:
            if eligible and "badfilter" in line:
                body, sep, options = line.strip().partition("$")
                if sep and "badfilter" in options.split(",") and not body.startswith(("/", "@@/")):
                    rest = [opt for opt in options.split(",") if opt != "badfilter"]
                    target = normalize(body + ("$" + ",".join(rest) if rest else ""))
                    if target:
                        disabled.add(target)
                        count += 1
                        continue
            rule = normalize(line) if eligible else None
            if rule == "":
                continue
            count += 1
            if rule is None:
                rejected += 1
                if len(examples) < 3:
                    examples.append(line[:100])
            elif rule in unique:
                duplicates += 1
            else:
                unique.add(rule)
        logging.info("%s: rules=%d, supported=%d, skipped=%d", name, count, count - rejected, rejected)
        if rejected:
            logging.warning("%s: unsupported rules, examples: %r", name, examples)
        minimum = item.get("min_rules", 0)
        if "url" in item or count:
            minimum = max(1, minimum)
        if count - rejected < minimum:
            raise ValueError(f"{name}: too few supported rules")
        total += count
        skipped += rejected
    removed = len(unique.intersection(disabled))
    unique.difference_update(disabled)
    logging.info("sources=%d total=%d duplicates=%d skipped=%d badfilter_removed=%d unique=%d",
                 len(items), total, duplicates, skipped, removed, len(unique))
    if not unique:
        raise ValueError("Empty filter")
    return sorted(unique)


def run(*args):
    result = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=180)
    output = result.stdout + result.stderr
    if result.returncode:
        raise RuntimeError(f"sing-box {args}: {output[:1000]}")
    return output


def compile_rules(directory, rules):
    source = directory / "adblock.txt"
    source.write_text("\n".join(rules) + "\n", encoding="utf-8", newline="\n")
    binary = directory / "adblock.srs"
    output = run("rule-set", "convert", "--type", "adguard", "--output", binary, source)
    if "parsed rules:" in output:
        raise ValueError(f"Compiler dropped rules: {output}")
    logging.info("SRS: %d bytes", binary.stat().st_size)
    return binary


def matches(binary, domain):
    output = run("rule-set", "match", "--format", "binary", binary, domain)
    if output and not output.startswith("match rules.["):
        raise ValueError(f"Unexpected match output: {output[:300]}")
    return bool(output)


def validate(binary):
    for domain in ADS + PLAYER:
        expected = domain in ADS
        if matches(binary, domain) != expected:
            raise ValueError(f"{domain}: expected blocked={expected}")
    if matches(binary, "yandex.ru"):
        raise ValueError("Unexpected block of yandex.ru")
    logging.info("Domain checks passed: %d blocked, %d allowed", len(ADS), len(PLAYER) + 1)


def publish(stage, dest):
    """Keep unrelated dist files and roll back a failed second replacement."""
    dest.mkdir(exist_ok=True)
    text = dest / "adblock.txt"
    backup = stage.parent / "previous.txt"
    if text.exists():
        shutil.copy2(text, backup)
    (stage / text.name).replace(text)
    try:
        (stage / "adblock.srs").replace(dest / "adblock.srs")
    except OSError:
        if backup.exists():
            backup.replace(text)
        else:
            text.unlink()
        raise


def build(root=ROOT):
    items = sources(root)
    version = run("version").splitlines()[0]
    logging.info(version)
    if version != f"sing-box version {VERSION}":
        raise ValueError(f"Expected sing-box {VERSION}")
    rules = merge(root, items)
    with tempfile.TemporaryDirectory(dir=root, prefix=".build-") as tmp:
        stage = Path(tmp) / "dist"
        stage.mkdir()
        validate(compile_rules(stage, rules))
        publish(stage, root / "dist")
    logging.info("Build successful")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        build()
    except Exception as exc:
        logging.error("Build failed: %s", exc)
        sys.exit(1)
