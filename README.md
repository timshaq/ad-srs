# adblock-srs

Доменный фильтр для DNS и маршрутизации в sing-box. Сборщик объединяет списки AdGuard DNS, применяет исключения ко всему набору и вызывает официальный компилятор sing-box.

**[Скачать adblock.srs](https://raw.githubusercontent.com/timshaq/ad-srs/main/dist/adblock.srs)** · [Текст правил](https://raw.githubusercontent.com/timshaq/ad-srs/main/dist/adblock.txt) · [Журнал сборок](https://github.com/timshaq/ad-srs/actions/workflows/build.yml)

## Подключение

В `adblock.srs` входят доменные правила, маски, регулярные выражения и исключения. Списков IP-адресов и подсетей CIDR в нём нет. Объявите набор один раз в `route.rule_set` и используйте тег `adblock` на одном или обоих этапах.

- **В `dns.rules`** sing-box отклоняет DNS-запрос к заблокированному домену до установления соединения. Это работает для запросов, которые обрабатывает DNS-модуль sing-box.
- **В `route.rules` после `sniff`** sing-box отклоняет соединение, если знает домен назначения или распознал его в HTTP Host либо TLS SNI. Это полезно, когда приложение использует адрес из кеша или свой DNS-сервер.

Если sing-box видит только IP-адрес и не может определить домен, фильтр не сработает. Например, ECH может скрыть нужное имя в TLS.

### Пример для TUN с перехватом DNS

Это фрагмент для уже настроенного TUN. Сохраните свои входящие подключения, DNS-серверы и маршруты. В `dns.rules` поставьте `reject` перед общими правилами DNS. В `route.rules` соблюдайте следующий порядок до выбора прямого соединения или прокси.

1. `sniff` определяет протокол и по возможности домен назначения.
2. `hijack-dns` передаёт распознанные DNS-запросы встроенному DNS-модулю sing-box. Там срабатывают `dns.rules`, даже если приложение отправило обычный DNS-запрос на свой сервер, например `8.8.8.8:53`.
3. `reject` проверяет остальные соединения по тому же набору `adblock` и отклоняет совпавшие.

Если `sniff` и `hijack-dns` уже настроены, не дублируйте их. Перехват работает только для обычного DNS по UDP или TCP, который проходит через sing-box. Запросы внутри DoH, DoT и DoQ остаются зашифрованными. В этом случае фильтрация последующего соединения в `route.rules` возможна, если sing-box видит домен.

```json
{
  "dns": {
    "rules": [
      {"rule_set": ["adblock"], "action": "reject"}
    ]
  },
  "route": {
    "rules": [
      {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"},
      {"rule_set": ["adblock"], "action": "reject"}
    ],
    "rule_set": [
      {
        "tag": "adblock",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/timshaq/ad-srs/main/dist/adblock.srs",
        "update_interval": "24h"
      }
    ]
  }
}
```

Проверьте конфигурацию командой `sing-box check -c config.json`. Для локальной копии замените объект удалённого набора на `{"tag":"adblock","type":"local","format":"binary","path":"/path/to/adblock.srs"}`.

Сборка проверяет через `sing-box rule-set match`, что блокируются `a.rutube.ru` и `ssp.rutube.ru`, а основной домен RUTUBE, API и выбранные адреса плеера остаются доступными для DNS. Полный список проверок находится в [bin/build.py](bin/build.py). Это не проверка воспроизведения видео. DNS-фильтрация не гарантирует удаление всей рекламы, особенно при её доставке с тех же доменов, что и видео.

### RUTUBE и Яндекс AdFox

В RU AdList правило для `ac.rutube.ru` ограничено путём `/api/*/banner_rules?`, а в русском фильтре AdGuard правило AdFox относится к пути `/adfox/`. DNS и TLS SNI не раскрывают путь HTTPS-запроса. Сборщик пропускает такие правила, чтобы сохранить доступ к остальным страницам и API.

Для точечной блокировки в браузере добавьте [этот список](https://raw.githubusercontent.com/timshaq/ad-srs/main/config/browser.txt) по URL в пользовательские фильтры AdGuard или uBlock Origin. Он содержит два правила для `https://yandex.ru/adfox/277740` и `https://ac.rutube.ru/api/v1/`. Список подключается отдельно и не входит в SRS.

## Источники и права

Код, дополнительные правила и объединённая производная сборка распространяются по [GNU GPL v3](LICENSE), без гарантий. Авторство исходных списков сохраняется за их составителями. В репозитории рядом с бинарным файлом доступны исходный текст правил и сценарии сборки. Изменения включают объединение, нормализацию, исключение несовместимых строк, дедупликацию, сортировку и компиляцию. Даты изменений указаны в [истории сборок](https://github.com/timshaq/ad-srs/commits/main/dist/).

| Проект и авторы | Условия | В сборке |
| --- | --- | --- |
| [HaGeZi Normal](https://github.com/hagezi/dns-blocklists) · HaGeZi | [GPLv3](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) | Да |
| [oisd big](https://oisd.nl/) · Stephan van Ruth | [GPLv3](https://github.com/sjhgvr/oisd/blob/main/LICENSE) | Да |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) · AdGuard и авторы исходных фильтров | [GPLv3](https://github.com/AdguardTeam/AdGuardSDNSFilter/blob/master/LICENSE) | Да |
| [RU AdList](https://easylist-downloads.adblockplus.org/ruadlist.txt) · Akuma (DemonSat), denis-ovs, Radik245, Lain_13 и dimisa | [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/) | Да, доменные правила |
| [AdGuard Russian filter](https://filters.adtidy.org/extension/chromium/filters/1.txt) · AdGuard и участники AdGuardFilters | [GPLv3](https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE) | Да, доменные правила |
| [Собственные правила](config/custom.txt) · участники проекта | [GPLv3](LICENSE) | Да |
| [1Hosts Lite](https://github.com/badmojr/1Hosts) · badmojr и [участники](https://badmojr.github.io/1Hosts/-data/lists/assets.txt) | [MPL 2.0](https://github.com/badmojr/1Hosts/blob/master/LICENSE) | Нет |

Из [RU AdList](https://forums.lanik.us/viewforum.php?f=102) взяты и нормализованы доменные правила и исключения. Исходный список распространяется по CC BY 3.0. Авторы также отмечают вклад MORPEH, Fanboy, UA-IX Banlist и [Reek’s Anti-Adblock Killer](https://github.com/reek/anti-adblock-killer).

Для 1Hosts Lite условия MPL 2.0 при слиянии исходных строк в один общий файл требуют отдельной проверки. Источник отключён. Перед публикацией новых списков проверьте лицензии, авторство и возможность распространения производных файлов под GPLv3. При распространении SRS сохраняйте уведомления, лицензию и доступ к соответствующим исходникам той же версии.

## Локальная сборка

Linux x86-64, Python 3.10+, bash, curl, tar и sha256sum. Из корня проекта выполните

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
bash bin/install.sh
python -m unittest discover -s tests -v
python bin/build.py
```

Установщик сверяет SHA-256 архива [sing-box 1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) с закреплённым значением до распаковки. Для другой платформы поместите официальный исполняемый файл той же версии в `.tools/sing-box`. При смене версии обновите [версию](config/sing-box.version) и SHA-256 в [установщике](bin/install.sh).

Файлы `dist/adblock.txt` и `dist/adblock.srs` заменяются после проверки во временном каталоге. При одинаковом содержимом источников порядок их перечисления не влияет на результат. Удалённые списки меняются со временем.

## Изменение правил

Добавляйте строки в [config/custom.txt](config/custom.txt). Пример блокирует домен и его поддомены с одним исключением.

```text
||ads.example.org^
@@||allowed.ads.example.org^
```

Чтобы подключить список, добавьте запись в массив `sources` в [config/sources.yaml](config/sources.yaml). Укажите уникальное имя и ровно одно поле расположения, `url` для HTTPS или `path` для файла относительно корня репозитория.

```yaml
  - name: extra
    path: config/extra.txt
    enabled: false
    min_rules: 1
```

Установите `enabled: true` для включения. Порог `min_rules` помогает выявить неполные ответы. Удалённый список должен содержать хотя бы одно поддерживаемое правило. Локальный файл может состоять только из комментариев.

Для браузерных списков укажите `format: browser`. В этом режиме сборщик принимает только полные доменные правила вида `||ads.example.org^` и исключения `@@||allowed.example.org^`, в том числе с `$important` и `$badfilter`. Правила с URL-путями, ограничениями по сайту или типу запроса, косметические фильтры и условные блоки расширений пропускаются. Порог `min_rules` учитывает только совместимые строки.

Для DNS-списков (`format: dns` по умолчанию) поддерживаются доменные шаблоны, исключения `@@`, совместимые регулярные выражения, `$important` и перенаправления на нулевой адрес. Сборщик применяет `$badfilter` к совпадающему правилу до компиляции. Ограничения по клиенту, типу DNS-запроса, приложению и URL-пути не отбрасываются по отдельности — вся неподдерживаемая строка пропускается с предупреждением. Если сам компилятор сообщает о потере правил, сборка завершается ошибкой.

## Автоматизация

[GitHub Actions](.github/workflows/build.yml) запускает сборку ежедневно в 03:17 UTC, при изменениях входных файлов в main и вручную через **Actions → Build adblock → Run workflow** на ветке main. Для публикации нужны включённые Actions и право записи в main для GITHUB_TOKEN. Одновременно выполняется одна сборка. Оба файла публикуются одним коммитом только при изменениях. Ошибка источника, компилятора или тестов останавливает публикацию.
