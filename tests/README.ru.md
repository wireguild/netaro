# Тесты Netaro

[English](README.md) · **Русский**

Запускайте команды из корня репозитория. Команда `make check` проверяет сборку без панели, даже если каталог `frontend/dist/` существует. Для запуска Go-тестов с панелью выполните `make frontend`, затем `go test ./...`.

- `make check` запускает Go vet, все тесты Go с детектором гонок, проверки чистой установки и конфигурации Compose.
- `make test-ui` проверяет встроенную панель и скачивание профилей.
- `make docker && bash tests/control.sh netaro:ci` проверяет регистрацию, резервное копирование и изоляцию ролей в Docker.
- `make integration` собирает образ мастера, запускает контрольные проверки и тестирует IPv4 и IPv6, движки VPN, прокси, сеть Linux и перезагрузку гостевой системы.

В этот же прогон входят три обязательных теста. Для них нужны cgroup v2 с поддержкой ограничения swap и свободная подсеть `198.18.5.0/24`.

- `TestLiveCatalogGateway` применяет списки отдельно и вместе. По умолчанию используются три небольших встроенных списка. Чтобы проверить полный каталог, задайте `NETARO_CATALOG_FILES` с путём к каталогу нормализованных файлов `*.entries` (см. ниже).
- `TestLiveMemoryBudget` проверяет лимиты 256, 512 и 1024 МиБ без подкачки. Событие OOM завершает прогон с ошибкой.
- `TestLivePanel` проверяет DNS по UDP, DoT и DoH напрямую и через выход WireGuard.

Для доверенных локальных сборок Xray, PKI и egress запускайте `NETARO_TEST_LOCAL_BUILDS=yes make integration`. Команда выбирает ID локальных тестовых образов только на время прогона. Для сверки с релизным списком используйте обычный `make integration`. Для проверенной локальной сборки AWG укажите обе переменные в команде `NETARO_TEST_LOCAL_BUILDS=yes NETARO_TEST_AWG_TAG=netaro-local:awg make integration`. Тесты сверяют ID образа с указанным тегом.

Перед интеграционными тестами подготовьте локальные образы Docker и стенды QEMU по [руководству](../docs/operations.ru.md). Используйте изолированный хост с нужными сетевыми правами.

## Задержки на томе Docker

На изолированном хосте запустите `tests/docker-latency.sh --require-async-discard`. Каждый прогон проверяет восстановление и 5 000 подтверждённых транзакций, затем за пять минут выполняет 16 000 GET и 2 000 POST. Для фоновой нагрузки во время `BenchmarkAPIMixed` трижды выполните команду во втором терминале. При сравнении меняйте только квоту CPU писателя.

```sh
NETARO_PRESSURE_MIB=256 NETARO_BACKGROUND_CPUS=0.03 docker compose -f tests/volume-pressure/compose.yml run --rm writer
```

Замеры на ревизии `44e4006` в OrbStack 2.3.2, Linux arm64, с локальными томами Btrfs, WAL и FULL. На хосте было свободно 80–88 ГиБ. По одному прогону в следующем порядке.

- Писатель с квотой 6 CPU, между сериями около 30 с. Максимум HTTP POST составил 755 мс. С учётом очереди три операции превысили секунду (максимум 1 178 мс), поэтому проверка задержек не прошла.
- Без синтетического писателя. Максимум HTTP POST составил 371 мс, с очередью — 373 мс.
- Писатель с квотой 0,03 CPU, между сериями около 6 с. Максимум HTTP POST составил 57 мс, с очередью — 59 мс. Одна серия заняла 13–16 с против 1–1,5 с при 6 CPU.

Оператор ждёт подтверждения предыдущей ревизии. При сравнении учитывайте оба счётчика задержек. Фоновая нагрузка хоста и интервалы между сериями различались. Эти замеры не устанавливают минимальный объём свободного места и не гарантируют верхнюю границу задержки.

## Проверка в браузере

Для `bash tests/console.sh netaro:ci` нужны собранный образ мастера, локальный образ шлюза `netaro-phase0`, Node.js, OpenSSL и Chrome. Путь к браузеру можно задать в `CHROME`. Тест создаёт временную сеть, базу и профиль браузера, регистрирует шлюз, проверяет десктопный и мобильный интерфейсы, создаёт пользователя, устройство, политику, сервер WireGuard и профиль, затем проверяет доступность скачивания. При выходе тест удаляет контейнеры и профиль браузера.

На заполненном стенде тест проходит страницы при ширине 1440 и 390 CSS-пикселей. Он меняет доступ и квоты, перевыпускает и отзывает профиль, удаляет ресурсы на временном мастере. При проверке редакторов протоколов тест подменяет отчёты о возможностях в Chrome, проверяет обязательные поля и закрывает диалоги без сохранения. Запуск движков проверяют отдельные тесты Linux. Посещение страницы или отмена диалога не подтверждают успех всех операций.

### Загрузка справочника и быстрый поиск

Используйте отдельный профиль Chrome с локальным портом отладки. Тест подставляет синтетический ответ мастера в новую вкладку. JS, CSS и шрифты отдаёт встроенный обработчик Go на loopback. Укажите путь к Chrome в переменной `CHROME`.

```sh
pnpm --dir frontend run build
out=$(mktemp -d)
go build -o "$out/server" tests/testdata/console_perf.go
"$CHROME" --headless --disable-background-networking --no-first-run --no-default-browser-check --user-data-dir="$out/profile" --remote-debugging-port=0 --no-proxy-server about:blank >"$out/chrome.log" 2>&1 &
pid=$!
while [ ! -s "$out/profile/DevToolsActivePort" ]; do kill -0 "$pid" || break; sleep 0.1; done
export NETARO_TEST_BROWSER=$(head -1 "$out/profile/DevToolsActivePort")
node tests/console_perf.mjs "$out/server" 500 > "$out/normal.jsonl"
SLOW=1 node tests/console_perf.mjs "$out/server" 500 > "$out/slow.jsonl"
node tests/console_perf.mjs "$out/server" 500 "$out/profiled" > "$out/diagnostic.jsonl"
kill "$pid"
```

Каждый запуск измеряет первый и повторный вход. Поле `load.ready` содержит время до двух кадров после появления первой строки, `times` — время открытия поиска, фильтрации и закрытия в миллисекундах. `SLOW=1` задаёт замедление CPU в 4 раза, задержку 60 мс и загрузку 5 Мбит/с. Третий аргумент включает профилирование и циклы проверки памяти. Сравнивайте время без профилирования, чередуя сборки с одинаковым размером справочника.

## Интеграционные проверки

- `NETARO_LIVE_RELEASE=yes bash tests/console.sh netaro:ci` требует доступа мастера к публичному API выпусков GitHub. Проверяет ответ и отображаемую ссылку.
- `go test -tags nofrontend,live_dns -count=1 -run '^TestPublicResolvers$' ./internal/agent` отправляет запросы A для example.org в Cloudflare и Google по DoH и DoT с проверкой сертификатов агентом.
- `NETARO_TEST_LOCAL_BUILDS=yes bash tests/dual-stack.sh` выбирает локальные тестовые образы Docker. По умолчанию только тесты Xray, PKI и egress заменяют разрешённые ID после сверки с локальными тегами. Без `NETARO_TEST_AWG_TAG` для AWG нужен образ с разрешённым ID под тегом `netaro-local:awg`. Рабочий список не меняется.
- `bash tests/awg-kernel.sh` проверяет переключение движка в гостевой системе. Для доверенной локальной сборки AWG выполните `NETARO_TEST_LOCAL_BUILDS=yes NETARO_TEST_AWG_TAG=netaro-local:awg bash tests/awg-kernel.sh`. `bash tests/awg-dkms.sh` проверяет установку в отдельной системе. `bash tests/acme-nginx.sh` локально проверяет публикацию и очистку HTTP-01.
- Сначала выполните `make frontend`. Команда `go test -tags live_telegram -v -count=1 -run '^TestTelegramLiveBundle$' ./internal/agent` запускает временный мастер и ждёт отправки до восьми минут. Настройте в панели тестового бота и чат. Тест создаёт временный ключ для копий. Отправьте один зашифрованный комплект в разрешённый чат. Тест проверит ответ о доставке. Отдельно убедитесь, что документ пришёл в чат.

## Списки маршрутизации и WireGuard

Для [теста импорта](../internal/master/catalog_files_internal_test.go) поместите в отдельный каталог файлы поставщиков `geoip.dat`, `geosite.dat`, `loyal.dat`, `iran.dat`, `cloud.json`, `blackbook.txt` и `phishing.txt`. Тест создаёт или перезаписывает нормализованные файлы `*.entries` в этом же каталоге.

```sh
export NETARO_CATALOG_FILES=/path/to/catalog
go test ./internal/master -run '^TestCatalogFiles$' -count=1
go test ./tests/testdata/routing -run '^TestCatalogSize$' -count=1 -v
```

Для сетевых проверок нужен одноразовый стенд Docker с поддержкой WireGuard и nftables в ядре Linux. Укажите в `NETARO_TEST_IMAGE` локальный образ с `sh`, `ip`, `wg`, `nft` и базовыми утилитами. Контейнеры получают `NET_ADMIN`. Для теста VPN нужна свободная подсеть `198.18.5.0/24`.

```sh
sh tests/routing-memory.sh "$NETARO_CATALOG_FILES"
sh tests/routing-vpn.sh "$NETARO_CATALOG_FILES" 512m 30
```

[Проверка памяти](routing-memory.sh) запускает три подписки и весь каталог при лимитах 256, 512 и 1024 МиБ без swap. Требуется cgroup v2. В отдельных контейнерах проверяются пороги давления памяти, продление DNS-привязок, приём новых адресов после восстановления и отсутствие событий OOM. [Проверка VPN](routing-vpn.sh) принимает каталог, лимит памяти и длительность передачи в секундах. Она проверяет блокировку после DNS-ответа и сверяет данные TCP через WireGuard. Для сокращённого прогона передайте отдельный каталог с `ads.entries`, `telemetry.entries` и `russia.entries`.
