# Состав выпуска Netaro

[English](distribution.md) · **Русский**

[Сборка выпуска](../.github/workflows/release.yml) публикует установщик `install.sh`, исполняемые файлы для Linux amd64 и arm64, архив `netaro.tar.gz` и контрольные суммы. Архив содержит исходный код Netaro, документацию, тесты, рецепты сборки и оба исполняемых файла в `netaro/build/release-bin/`.

Для установки с systemd подходит как полный архив, так и `netaro-install-linux-ARCH.tar.gz` для архитектуры сервера (`amd64` или `arm64`). Для обновления из файла командой `netaro update` нужны полный архив и его контрольная сумма. Только в полном архиве есть `scripts/apply-update.sh`.

Установщик копирует `update.sh`, `engines.sh` и `uninstall.sh` из `netaro/scripts/` в `/opt/netaro/scripts/`. CLI запускает эти файлы через Bash. Сам бинарник скриптов не содержит.

Для проверки скачайте файлы и соответствующие суммы из одного выпуска. В каталоге загрузки выполните команду для архива или для пары исполняемых файлов.

```bash
sha256sum -c netaro.tar.gz.sha256
sha256sum -c netaro-binaries.sha256
```

В каталог `netaro/build/release-bin/` входят архивы четырёх движков, их контрольные суммы и списки ID для каждой архитектуры. [Скрипт сборки](../build/engines.sh) извлекает ID из архивов. При сборке агента в него встраиваются ID для целевой архитектуры.

Код Netaro распространяется по [лицензии MIT](../LICENSE). Для сторонних компонентов действуют собственные лицензии. При распространении образов сверяйте версии, исходники и уведомления с рецептами сборки [AmneziaWG](../build/awg.Dockerfile), [Xray](../tests/phase0/Dockerfile), [OpenVPN и strongSwan](../tests/pki.Dockerfile), [sing-box](../tests/egress.Dockerfile).
