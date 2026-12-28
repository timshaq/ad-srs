import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import build


class BuildTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config").mkdir()
        self.first = self.root / "a"
        self.second = self.root / "b"
        self.first.write_bytes(b"\xef\xbb\xbf[Adblock Plus]\r\n! note\r\n ||Site.test^  \r\n")
        self.second.write_text("# note\n\n@@||ok.site.test^\n||site.test^\n")
        self.items = [{"name": i, "path": i} for i in ("a", "b")]
        self.config(self.items)

    def config(self, items):
        (self.root / "config/sources.yaml").write_text(yaml.safe_dump({"sources": items}))

    def test_config(self):
        self.assertTrue(build.sources(build.ROOT))
        for items in (None, [], self.items * 2, [{"path": "a"}],
                      [{"name": "a", "url": "http://foo"}],
                      [{"name": "a", "path": "missing"}],
                      [{"name": "a", "path": "a", "format": "unknown"}],
                      [{"name": "a", "path": "a", "enabled": "false"}],
                      [{"name": "a", "path": "a", "url": "https://foo"}]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                self.config(items)
                build.sources(self.root)

    def test_disabled(self):
        self.config(self.items + [{"name": "x", "enabled": False, "path": "missing"}])
        self.assertEqual(build.sources(self.root), self.items)

    def test_duplicate_key(self):
        (self.root / "config/sources.yaml").write_text(
            "sources: [{name: a, path: a, enabled: false, enabled: true}]")
        with self.assertRaises(ValueError):
            build.sources(self.root)

    def test_http_errors(self):
        item = {"name": "remote", "url": "https://example.org"}
        for status, content, length in [(404, b"||site.test^", 12), (200, b"", 0),
                                        (200, b"<html>", 6), (200, b"||site.test^", 100)]:
            response = MagicMock(status=status, url=item["url"])
            response.read.return_value = content
            response.headers.get.return_value = length
            with patch.object(build, "urlopen") as request, self.assertRaises(RuntimeError if content else ValueError):
                request.return_value.__enter__.return_value = response
                build.merge(self.root, [item])

    def test_exact_host(self):
        rule = build.normalize("0.0.0.0 exact.test")
        binary = build.compile_rules(self.root, [rule, "||other.test^"])
        self.assertTrue(build.matches(binary, "exact.test"))
        self.assertFalse(build.matches(binary, "sub.exact.test"))

    def test_merge_and_global_exception(self):
        rules = build.merge(self.root, self.items)
        self.assertEqual(rules, ["@@||ok.site.test^", "||site.test^"])
        self.assertEqual(rules, build.merge(self.root, self.items[::-1]))
        srs = build.compile_rules(self.root, rules)
        self.assertTrue(build.matches(srs, "site.test"))
        self.assertTrue(build.matches(srs, "ads.site.test"))
        self.assertFalse(build.matches(srs, "ok.site.test"))
        self.assertFalse(build.matches(srs, "other.test"))

    def test_modifiers(self):
        for suffix in ("$dnstype=A", "$app=foo", "$network=wifi", "$dnsrewrite=1.2.3.4",
                       "$important,client=pc", "$third-party", "/path", "?query"):
            self.assertIsNone(build.normalize("||restricted.test^" + suffix))
        self.second.write_text("@@||site.test^\n||force.site.test^$important\n"
                               "@@||allow.force.site.test^$important\n"
                               "||restricted.test^$dnstype=A\n||ads.test^$dnsrewrite=0.0.0.0\n")
        rules = build.merge(self.root, self.items)
        self.assertIn("||force.site.test^$important", rules)
        binary = build.compile_rules(self.root, rules)
        self.assertTrue(build.matches(binary, "force.site.test"))
        self.assertTrue(build.matches(binary, "ads.test"))
        self.assertFalse(build.matches(binary, "allow.force.site.test"))
        self.assertFalse(build.matches(binary, "restricted.test"))

    def test_badfilter(self):
        self.second.write_text("||site.test^$badfilter\n||ads.test^\n")
        self.assertEqual(build.merge(self.root, self.items[::-1]), ["||ads.test^"])

    def test_browser_filter(self):
        self.second.write_text(
            "[Adblock Plus 2.0]\n||ads.example.org^\n@@||ok.site.test^\n"
            "||ac.rutube.ru/api/*/banner_rules?\n||yandex.*/adfox/\n"
            "||rutube.ru^$domain=example.org\n||cdn.test^$third-party\n"
            "||site.test^$script,badfilter\n/banner/\n.example.org\n"
            "!#if ext_abp\n||conditional.test^\n!#else\n||other.test^\n!#endif\n"
            "||disabled.test^\n||disabled.test^$badfilter\n")
        rules = build.merge(self.root, [self.items[0], dict(self.items[1], format="browser")])
        self.assertEqual(rules, ["@@||ok.site.test^", "||ads.example.org^", "||site.test^"])
        binary = build.compile_rules(self.root, rules)
        self.assertTrue(build.matches(binary, "ads.example.org"))
        for domain in ("ok.site.test", "ac.rutube.ru", "rutube.ru", "yandex.ru"):
            self.assertFalse(build.matches(binary, domain))

    def test_browser_minimum_counts_only_compatible_rules(self):
        self.first.write_text("||ads.test^\n||some.test/path\n")
        with self.assertRaises(ValueError):
            build.merge(self.root, [dict(self.items[0], format="browser", min_rules=2)])

    def test_invalid_binary(self):
        with self.assertRaises(RuntimeError):
            build.validate(self.first)

    def test_previous_build(self):
        self.first.write_text("||a.rutube.ru^\n||ssp.rutube.ru^\n")
        build.build(self.root)
        def snapshot():
            return {p.name: p.read_bytes() for p in (self.root / "dist").iterdir()}
        previous = snapshot()
        self.assertEqual(set(previous), {"adblock.txt", "adblock.srs"})
        with patch.object(build, "compile_rules", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                build.build(self.root)
        self.assertEqual(snapshot(), previous)
        self.second.write_text("||player.rutube.ru^\n")
        with self.assertRaises(ValueError):
            build.build(self.root)
        self.assertEqual(snapshot(), previous)
        self.config(self.items + [{"name": "x", "url": "https://example.org"}])
        with patch.object(build, "urlopen", side_effect=TimeoutError):
            with self.assertRaises(RuntimeError):
                build.build(self.root)
        self.assertEqual(snapshot(), previous)

    def test_reject_short_list(self):
        with self.assertRaises(ValueError):
            build.merge(self.root, [dict(self.items[0], min_rules=2)])

    def test_failed_replace(self):
        stage = self.root / "stage"
        stage.mkdir()
        (stage / "adblock.txt").write_text("new")
        (self.root / "adblock.txt").write_text("old")
        with self.assertRaises(OSError):
            build.publish(stage, self.root)
        self.assertEqual((self.root / "adblock.txt").read_text(), "old")


if __name__ == "__main__":
    unittest.main()
