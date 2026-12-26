export const coreMessages = {
  "Разрыв линии ответа мастера означает, что за этот интервал нет замера задержки.":
    [
      "A gap in the master response line means no latency sample was recorded for that interval.",
      "主服务器响应曲线中的空白表示该时段没有延迟测量值。",
    ],
  "Источник трафика": ["Traffic source", "流量来源"],
  "Средняя скорость по всем профилям. Приём и передача со стороны шлюза.": [
    "Average combined rate across profiles, received and sent by the gateway.",
    "所有配置的平均总速率，按网关接收和发送方向统计。",
  ],
  "Что проверить на шлюзе": ["What to check on the gateway", "网关检查项"],
  "Дождитесь подключения шлюза.": [
    "Wait for the gateway to reconnect.",
    "请等待网关重新连接。",
  ],
  "Дождитесь применения конфигурации.": [
    "Wait for the configuration to apply.",
    "请等待配置生效。",
  ],
  "Сборка готова к установке": ["Build ready to install", "构建已准备好安装"],
  "Установлена выбранная версия": [
    "Selected version installed",
    "已安装所选版本",
  ],
  "Шлюз не сообщил версию": ["Gateway version unavailable", "网关未报告版本"],
  "Проверьте версию и канал обновлений.": [
    "Check the version and update channel.",
    "请检查版本和更新渠道。",
  ],
  "Повторить обновление": ["Retry update", "重试更新"],
  "Обновить шлюз": ["Update gateway", "更新网关"],
  "Обновить выбранные": ["Update selected", "更新所选网关"],
  "Обновление не выполнено": ["Update failed", "更新失败"],
  "Новая сборка не запущена. На шлюзе проверьте контрольную сумму, версию, схему данных и совместимость движков.":
    [
      "The new build did not start. Check the checksum, version, data schema and engine compatibility on the gateway.",
      "新版本未启动。请在网关上检查校验和、版本、数据架构和引擎兼容性。",
    ],
  "Целевая версия": ["Target version", "目标版本"],
  "Выберите шлюзы в порядке обновления.": [
    "Select gateways in update order.",
    "按更新顺序选择网关。",
  ],
  "На сервере мастера выполните": [
    "Run on the master server",
    "在主服务器上运行",
  ],
  "Правило сохранено. Обновляем список…": [
    "Rule saved. Refreshing the list…",
    "规则已保存。正在刷新列表…",
  ],
  "Изменено повторно": ["Changed again", "已再次更改"],
  "Будут включены": ["Will be enabled", "将启用"],
  "По последнему отчёту — {0}": ["Last report — {0}", "上次报告 — {0}"],
  "Нужна служба systemd с поддержкой отката": [
    "Requires a systemd service with rollback support",
    "需要支持回滚的 systemd 服务",
  ],
  "Выбрать все шлюзы": ["Select all gateways", "选择所有网关"],
  "Пауза после первого шлюза": [
    "Pause after the first gateway",
    "首个网关更新后暂停",
  ],
  "Выберите GitHub Releases и проверьте наличие обновлений ниже.": [
    "Select GitHub Releases and check for updates below.",
    "请选择 GitHub Releases 并在下方检查更新。",
  ],
  "Сборка из исходников": ["Build from source", "从源码构建"],
  "По умолчанию Unstable включает пре-релизы GitHub. Для сборки на сервере выберите ветку и запустите netaro update.":
    [
      "Unstable includes GitHub prereleases by default. To build on the server, choose a branch and run netaro update.",
      "Unstable 默认包含 GitHub 预发布版本。如需在服务器上构建，请选择分支并运行 netaro update。",
    ],
  "Сборка из ветки {0} запускается на сервере командой netaro update.": [
    "Run netaro update on the server to build from branch {0}.",
    "在服务器上运行 netaro update 从 {0} 分支构建。",
  ],
  "Загрузка сборок агентами": ["Agent build downloads", "代理下载构建"],
  "Остановить очередь": ["Stop queue", "停止队列"],
  "Продолжить обновление": ["Resume update", "继续更新"],
  "Шлюзы скачают сборку из GitHub Releases и перезапустятся по очереди. При ошибке очередь остановится.":
    [
      "Gateways will download the build from GitHub Releases and restart one at a time. Any failure stops the queue.",
      "网关将从 GitHub Releases 下载构建并依次重启。发生错误时将停止队列。",
    ],
  "Оставшиеся шлюзы не будут обновлены.": [
    "Remaining gateways will not be updated.",
    "其余网关将不会更新。",
  ],
  "Нет подтверждения в срок. Проверьте шлюз.": [
    "Confirmation timed out. Check the gateway.",
    "确认超时。请检查网关。",
  ],
  "Обновление остановлено": ["Update stopped", "更新已停止"],
  "Первый шлюз обновлён. Ожидается подтверждение.": [
    "First gateway updated. Waiting for confirmation.",
    "第一个网关已更新。等待确认。",
  ],
  "Шлюз не поддерживает загрузку сборок": [
    "This gateway cannot download builds",
    "此网关不支持下载构建",
  ],
  "На шлюзе уже подготовлена другая сборка": [
    "Another build is already staged on the gateway",
    "网关上已有其他待安装的构建",
  ],
  "Восстановлена предыдущая сборка": [
    "Previous build restored",
    "已恢复上一版本",
  ],
  "Сборка не прошла проверку перед запуском": [
    "Build failed preflight checks",
    "构建未通过启动前检查",
  ],
  "Не удалось скачать или проверить сборку": [
    "Could not download or verify the build",
    "无法下载或验证构建",
  ],
  "Все выбранные шлюзы обновлены": [
    "All selected gateways updated",
    "已更新所有选定的网关",
  ],
  "Подтверждение установки": ["Confirming installation", "正在确认安装"],
  "Перезапуск и проверка шлюза": [
    "Restarting and checking the gateway",
    "正在重启并检查网关",
  ],
  "Загрузка и проверка сборки": [
    "Downloading and verifying the build",
    "正在下载并验证构建",
  ],
  "Ожидание готовности шлюза": [
    "Waiting for gateway readiness",
    "等待网关就绪",
  ],
  "Отключение с сохранением IP и ключей": [
    "Suspend access and keep IP addresses and keys",
    "暂停访问并保留 IP 和密钥",
  ],
  "Замена выхода с автоматическим откатом": [
    "Exit replacement with automatic rollback",
    "替换出口并自动回滚",
  ],
  "Переключение движка AmneziaWG с откатом": [
    "AmneziaWG engine switching with rollback",
    "切换 AmneziaWG 引擎并支持回滚",
  ],
  "Именованные правила и списки маршрутизации": [
    "Named routing rules and lists",
    "命名路由规则和列表",
  ],
  "Строгая маршрутизация и ограничения доступа": [
    "Strict routing and access restrictions",
    "严格路由和访问限制",
  ],
  "Пробная блокировка источников и откат": [
    "Trial source blocking and rollback",
    "试用来源封锁并支持回滚",
  ],
  "Совместная работа IPv4 и IPv6": [
    "Dual-stack IPv4 and IPv6",
    "IPv4 和 IPv6 双栈",
  ],
  "Версии и параметры обфускации AmneziaWG": [
    "AmneziaWG versions and obfuscation settings",
    "AmneziaWG 版本和混淆设置",
  ],
  "DoH, DoT, резервный DNS, перехват и история": [
    "DoH, DoT, fallback DNS, interception and history",
    "DoH、DoT、备用 DNS、拦截和历史记录",
  ],
  "Балансировка и резервные выходы": [
    "Load balancing and fallback exits",
    "负载均衡和备用出口",
  ],
  "Лимиты скорости и месячные квоты правил": [
    "Speed limits and monthly rule quotas",
    "速率限制和规则月度配额",
  ],
  "MTU, Keepalive и входные адреса клиентов": [
    "Client MTU, keepalive and inbound addresses",
    "客户端 MTU、保活和入站地址",
  ],
  "Удалённое обновление агента": ["Remote agent update", "远程更新代理"],
  "Для функции «{0}» обновите агент. Подробности в разделе «Совместимость».": [
    "Update the agent to use “{0}”. See Compatibility for details.",
    "请更新代理以使用“{0}”。详情请查看兼容性。",
  ],
  "Отправка настроек приостановлена": [
    "Configuration delivery paused",
    "已暂停发送配置",
  ],
  "Ожидаем свежий отчёт": ["Waiting for a fresh report", "正在等待最新报告"],
  "Часть функций недоступна": [
    "Some features are unavailable",
    "部分功能不可用",
  ],
  "Все функции поддерживаются": ["All features supported", "支持所有功能"],
  "Агент шлюза": ["Gateway agent", "网关代理"],
  "На шлюзе могут действовать прежние правила. Обновите агент на самом шлюзе и дождитесь подтверждения ревизии.":
    [
      "Previous rules may still apply. Update the agent on the gateway and wait for revision confirmation.",
      "原有规则可能仍然有效。请在网关上更新代理并等待版本确认。",
    ],
  "Агент не подтвердил удалённое обновление. Установите новую версию на самом шлюзе.":
    [
      "The agent has not confirmed remote update support. Install the new version on the gateway.",
      "代理尚未确认支持远程更新。请在网关上安装新版本。",
    ],
  "Показаны данные последней синхронизации.": [
    "Showing data from the last sync.",
    "显示上次同步的数据。",
  ],
  "На шлюзе нет подготовленной сборки для установки.": [
    "No build is staged for installation on this gateway.",
    "网关上没有可安装的构建版本。",
  ],
  "На шлюзе подготовлена сборка для установки.": [
    "A build is ready to install on this gateway.",
    "网关上已有待安装的构建版本。",
  ],
  "Возможности агента": ["Agent features", "代理功能"],
  "Текущая настройка сохранена. Для её изменения обновите агент.": [
    "The existing setting is preserved. Update the agent to change it.",
    "保留了原有设置。如需更改，请更新代理。",
  ],
  Поддерживается: ["Supported", "支持"],
  "Прежняя настройка": ["Existing setting", "原有设置"],
  "Блокирует синхронизацию": ["Blocking sync", "阻止同步"],
  "Поддержка функций зависит от версии агента. Доступность движков и модулей ядра проверяется отдельно в настройках сервера.":
    [
      "Feature support depends on the agent version. Engine and kernel module availability are checked separately in server settings.",
      "功能支持取决于代理版本。引擎和内核模块的可用性在服务器设置中单独检查。",
    ],
  "Обновите агент на самом шлюзе": [
    "Update the agent on the gateway",
    "请在网关上更新代理",
  ],

  "ID профиля": ["Profile ID", "配置 ID"],
  "Оставьте поле пустым для автоматического выбора или укажите свободный адрес из подсети сервера.":
    [
      "Leave blank for automatic assignment or enter a free address in the server subnet.",
      "留空以自动分配，或输入服务器子网中的可用地址。",
    ],
  "Имя профиля": ["Profile name", "配置名称"],
  "Имя пользователя": ["User name", "用户名"],
  "Имя устройства": ["Device name", "设备名称"],
  "Как у профиля": ["Same as profile name", "与配置同名"],
  "Новый пользователь": ["New user", "新用户"],
  "Новое устройство": ["New device", "新设备"],
  "Пользователь и устройство": ["User and device", "用户和设备"],
  "Выберите существующие записи или создайте новые. Если оставить имена пустыми, они совпадут с именем профиля.":
    [
      "Choose an existing user and device or create new ones. Blank names default to the profile name.",
      "选择已有用户和设备或创建新的用户和设备。名称留空时默认使用配置名称。",
    ],
  "Введите IP-адрес или доменное имя без протокола и пути.": [
    "Enter an IP address or domain without a protocol or path.",
    "请输入 IP 地址或不含协议和路径的域名。",
  ],
  "Нет актуального отчёта шлюза. Дождитесь синхронизации.": [
    "No current gateway report. Wait for synchronization.",
    "暂无最新网关报告。请等待同步。",
  ],
  "Политика отключена или изменилась. Обновите страницу.": [
    "The policy is disabled or has changed. Refresh the page.",
    "策略已禁用或已更改。请刷新页面。",
  ],
  "Клиент больше не связан с этой политикой.": [
    "The client is no longer assigned to this policy.",
    "客户端不再使用此策略。",
  ],
  "Шлюз уже проверяет другой домен. Повторите через несколько секунд.": [
    "The gateway is checking another domain. Try again in a few seconds.",
    "网关正在检查其他域名。请稍后重试。",
  ],
  "Обновите агент шлюза для проверки доменов через DNS.": [
    "Update the gateway agent to check domains via DNS.",
    "请更新网关代理以通过 DNS 检查域名。",
  ],
  "Шлюз не ответил на запрос проверки за 10 секунд.": [
    "The gateway did not respond within 10 seconds.",
    "网关在 10 秒内未响应。",
  ],
  "DNS шлюза не нашёл домен или его IP-адреса.": [
    "Gateway DNS found no domain or IP records.",
    "网关 DNS 未找到域名或 IP 记录。",
  ],
  "DNS-сервер не ответил шлюзу вовремя.": [
    "The DNS server did not respond to the gateway in time.",
    "DNS 服务器未及时响应网关。",
  ],
  "В ответе DNS нет адресов IPv4 или IPv6.": [
    "The DNS response contains no IPv4 or IPv6 addresses.",
    "DNS 响应中没有 IPv4 或 IPv6 地址。",
  ],
  "Шлюзу не удалось получить корректный ответ от DNS-сервера.": [
    "The gateway could not get a valid DNS response.",
    "网关未能获得有效的 DNS 响应。",
  ],
  "В строгом режиме правила для одного IP указывают разные выходы.": [
    "Strict routing detected different exits for the same IP.",
    "严格路由检测到同一 IP 使用不同出口。",
  ],
  "В отчёте шлюза нет действительных DNS-ответов для всех активных правил.": [
    "The gateway report lacks valid DNS responses for one or more active rules.",
    "网关报告缺少部分生效规则的有效 DNS 响应。",
  ],
  "Панель не смогла загрузить данные шлюза.": [
    "The panel could not load gateway data.",
    "面板无法加载网关数据。",
  ],
  "Ошибка проверки маршрута (HTTP {0}).": [
    "Route check failed (HTTP {0}).",
    "路由检查失败 (HTTP {0})。",
  ],
  "Не удалось получить ответ панели. Проверьте соединение.": [
    "Could not get a response from the panel. Check your connection.",
    "无法获取面板响应。请检查连接。",
  ],
  "Ожидание ответа шлюза…": ["Waiting for the gateway…", "正在等待网关响应…"],
  "Сгенерировать клиентские параметры": [
    "Generate client parameters",
    "生成客户端参数",
  ],
  "Генерация сохранит S, H, ключ и сигнатуры I1–I5.": [
    "Generation keeps S, H, the key and I1–I5 signatures unchanged.",
    "生成时保留 S、H、密钥和 I1–I5 特征。",
  ],
  "При запуске шлюз создаст новый HeaderProtectionKey.": [
    "The gateway will generate a new HeaderProtectionKey at startup.",
    "启动时网关将创建新的 HeaderProtectionKey。",
  ],
  "Проверьте значения перед созданием сервера.": [
    "Review the values before creating the server.",
    "创建服务器前请检查参数。",
  ],
  "После применения шлюз заменит HeaderProtectionKey.": [
    "The gateway will rotate HeaderProtectionKey when it applies the changes.",
    "应用更改后网关将更换 HeaderProtectionKey。",
  ],

  "Динамические ответы DNS": ["Dynamic DNS answers", "动态 DNS 应答"],
  "{0} из {1} на шлюзе, до {2} на политику. Отказов с запуска {3}": [
    "{0} of {1} on gateway, up to {2} per policy. Rejected since start {3}",
    "网关已用 {0}/{1}，每个策略上限 {2}，启动后拒绝 {3} 次",
  ],
  "Сколько предыдущих версий списка хранить": [
    "Previous list versions to keep",
    "保留的列表历史版本数",
  ],
  "Клиентский профиль": ["Client profile", "客户端配置"],
  "{0} байт": ["{0} bytes", "{0} 字节"],
  "Проверьте теги и размер пакета до 1400 байт.": [
    "Check tags and keep the packet within 1400 bytes.",
    "请检查标签，数据包不能超过 1400 字节。",
  ],
  "Для обфускации J, S, H и I нужен AmneziaWG.": [
    "J, S, H and I obfuscation requires AmneziaWG.",
    "J、S、H 和 I 混淆需要 AmneziaWG。",
  ],
  "Параметры обфускации": ["Obfuscation settings", "混淆参数"],
  "Хранится на шлюзе": ["Stored on gateway", "保存在网关上"],
  "Изменить параметры": ["Edit parameters", "编辑参数"],
  "Ожидаем параметры профиля от шлюза.": [
    "Waiting for profile parameters from the gateway.",
    "正在等待网关提供配置参数。",
  ],
  "Для изменения параметров остановите сервер.": [
    "Stop the server to change these settings.",
    "请先停止服务器再修改参数。",
  ],
  "Дождитесь синхронизации со шлюзом.": [
    "Wait for the gateway to sync.",
    "请等待网关同步。",
  ],
  "Вкл.": ["On", "开"],
  "Выкл.": ["Off", "关"],
  "Пакеты перед рукопожатием": ["Pre-handshake packets", "握手前的数据包"],
  "Количество пакетов": ["Packet count", "数据包数量"],
  "Минимум, байт": ["Minimum bytes", "最小字节数"],
  "Максимум, байт": ["Maximum bytes", "最大字节数"],
  Инициатор: ["Initiator", "发起方"],
  Ответ: ["Response", "响应"],
  Данные: ["Data", "数据"],
  "Добавочные байты сообщений": ["Message padding", "消息填充字节"],
  "Заголовки сообщений": ["Message headers", "消息标头"],
  "Защита заголовков и тайминги": [
    "Header protection and timing",
    "标头保护和计时",
  ],
  "Заменить HeaderProtectionKey": [
    "Rotate HeaderProtectionKey",
    "更换 HeaderProtectionKey",
  ],
  "Шлюз создаст новый ключ. S1–S4 должны быть не меньше 12.": [
    "The gateway will generate a new key. S1–S4 must each be at least 12.",
    "网关将生成新密钥。S1–S4 均不得小于 12。",
  ],
  "Для смены ключа замените конфигурацию выхода.": [
    "Replace the exit configuration to change the key.",
    "更换出口配置以更换密钥。",
  ],
  "Дополнение данных, байт": ["Data padding, bytes", "数据填充（字节）"],
  "Новое рукопожатие, с": ["New handshake, s", "重新握手（秒）"],
  "Повтор рукопожатия, с": ["Handshake retry, s", "握手重试（秒）"],
  "Срок сессии, с": ["Session lifetime, s", "会话有效期（秒）"],
  "Ожидание активности, с": ["Idle timeout, s", "空闲超时（秒）"],
  "Попытки рукопожатия": ["Handshake attempts", "握手尝试次数"],
  "Случайные окончания пакетов": ["Random packet trailers", "随机包尾"],
  "Отключить cookie-ответы": ["Disable cookie replies", "禁用 Cookie 响应"],
  "Сигнатурные пакеты": ["Signature packets", "特征数据包"],
  "Свои значения": ["Custom values", "自定义值"],
  "Без сигнатуры": ["No signature", "无特征"],
  "DNS-запрос": ["DNS query", "DNS 查询"],
  "Выбор шаблона заменит I1–I5.": [
    "Selecting a template replaces I1–I5.",
    "选择模板会替换 I1–I5。",
  ],
  сервер: ["server", "服务器"],
  клиент: ["client", "客户端"],
  "Серверные параметры должны совпадать у сервера и всех клиентов. Клиентские попадут в новые профили.":
    [
      "Server parameters must match on the server and all clients. Client parameters apply to newly issued profiles.",
      "服务器参数必须与所有客户端一致。客户端参数将用于新配置。",
    ],
  "Для выхода используйте серверные параметры удалённого узла. Клиентские действуют на этом выходе. Изменение перезапустит туннель.":
    [
      "Match server parameters to the remote peer. Client parameters apply to this exit. Changes restart the tunnel.",
      "服务器参数必须与远端一致。客户端参数适用于此出口。更改会重启隧道。",
    ],
  "1280–1500 байт. Пустое поле оставляет MTU на усмотрение клиента.": [
    "1280–1500 bytes. Leave blank for the client to choose the MTU.",
    "1280–1500 字节。留空由客户端选择 MTU。",
  ],
  "Секунды или диапазон, например 25-35. Пустое поле исключает параметр из профиля.":
    [
      "Seconds or a range such as 25-35. Leave blank to omit the setting from the profile.",
      "秒数或范围，例如 25-35。留空时不写入配置。",
    ],
  "Jmax должен быть больше Jmin.": [
    "Jmax must exceed Jmin.",
    "Jmax 必须大于 Jmin。",
  ],
  "Jmax должен быть не меньше Jmin.": [
    "Jmax must be at least Jmin.",
    "Jmax 不能小于 Jmin。",
  ],
  "Для защиты заголовков нужны S1–S4 от 12 байт.": [
    "Header protection requires at least 12 bytes for S1–S4.",
    "标头保护要求 S1–S4 至少为 12 字节。",
  ],
  "Применена · v{0}": ["Applied · v{0}", "已应用 · v{0}"],
  "Адрес сервера": ["Server address", "服务器地址"],
  "Порт выхода": ["Exit port", "出口端口"],
  "IPv4 туннеля": ["Tunnel IPv4", "隧道 IPv4"],
  "IPv6 туннеля": ["Tunnel IPv6", "隧道 IPv6"],
  "Проверить IP": ["Check IP", "检查 IP"],
  "Внешний IP": ["External IP", "外部 IP"],
  "Время HTTPS": ["HTTPS time", "HTTPS 耗时"],
  "Для проверки внешнего IP запустите выход.": [
    "Start the exit to check its external IP.",
    "启动出口以检查外部 IP。",
  ],
  "Внешний IP ещё не проверяли.": [
    "External IP has not been checked yet.",
    "尚未检查外部 IP。",
  ],
  "Не удалось определить внешний IP.": [
    "Could not determine external IP.",
    "无法确定外部 IP。",
  ],
  "Истекло время загрузки. Проверьте соединение с источником.": [
    "Download timed out. Check the connection to the source.",
    "下载超时。请检查与来源的连接。",
  ],
  "Панель не смогла определить IP-адрес источника. Проверьте DNS.": [
    "The panel could not resolve the source host. Check DNS.",
    "面板无法解析来源主机。请检查 DNS。",
  ],
  "Панель не смогла скачать файл. Проверьте доступ к источнику с сервера панели.":
    [
      "Download failed. Check source access from the panel server.",
      "下载失败。请检查面板服务器能否访问来源。",
    ],
  "Источник вернул HTTP {0}.": [
    "The source returned HTTP {0}.",
    "来源返回了 HTTP {0}。",
  ],
  "Не удалось прочитать данные. Проверьте формат файла и название категории.": [
    "Cannot decode the data. Check the file format and category name.",
    "无法读取数据。请检查文件格式和类别名称。",
  ],
  "Проверьте адрес HTTPS, формат и параметры источника.": [
    "Check the HTTPS URL, format and source parameters.",
    "请检查 HTTPS 地址、格式和来源参数。",
  ],
  "Список пуст или содержит недопустимые записи.": [
    "The list is empty or contains invalid entries.",
    "列表为空或包含无效条目。",
  ],
  "Добавьте хотя бы один удалённый источник.": [
    "Add at least one remote source.",
    "请添加至少一个远程来源。",
  ],
  "Список изменён или удалён. Обновите страницу.": [
    "The list was changed or removed. Reload the page.",
    "列表已更改或删除。请刷新页面。",
  ],
  "Не удалось записать список в базу данных панели.": [
    "Could not write the list to the panel database.",
    "无法将列表写入面板数据库。",
  ],
  "Строка {0}. {1}": ["Line {0}. {1}", "第 {0} 行。{1}"],
  "Панель отклонила запрос списка (HTTP {0}).": [
    "The panel rejected the list request (HTTP {0}).",
    "面板拒绝了列表请求 (HTTP {0})。",
  ],
  "Не удалось загрузить часть интерфейса.": [
    "Part of the interface could not be loaded.",
    "无法加载部分界面。",
  ],
  "Обновить страницу": ["Reload page", "刷新页面"],
  "{0} Мбит/с": ["{0} Mbps", "{0} Mbps"],
  "{0} ГБ в месяц": ["{0} GB per month", "每月 {0} GB"],
  "Списки и IP-адреса": ["Lists and IP addresses", "列表和 IP 地址"],
  Лимиты: ["Limits", "限制"],
  "Версия в репозитории": ["Repository version", "仓库版本"],
  "Версия недоступна": ["Version unavailable", "版本不可用"],
  "Проверка контейнеров": ["Container check", "检查容器"],
  "Обновление контейнеров": ["Container update", "更新容器"],
  "Откат контейнеров": ["Container rollback", "回滚容器"],
  "Проверить контейнеры": ["Check containers", "检查容器"],
  "Обновить все контейнеры": ["Update all containers", "更新所有容器"],
  "Откатить все контейнеры": ["Roll back all containers", "回滚所有容器"],
  "Модуль AmneziaWG": ["AmneziaWG kernel module", "AmneziaWG 内核模块"],
  "Серверы AmneziaWG": ["AmneziaWG servers", "AmneziaWG 服务器"],
  "ID образа": ["Image ID", "镜像 ID"],
  "Версии различаются": ["Versions differ", "版本不同"],
  Утилиты: ["Tools", "工具"],
  Совместимость: ["Compatibility", "兼容性"],
  Обновить: ["Update", "更新"],
  "Откатить движок": ["Roll back engine", "回滚引擎"],
  "Обновить движок": ["Update engine", "更新引擎"],
  "Все установленные": ["All installed", "所有已安装"],
  "Агент перезапустится. Возможен краткий перерыв связи.": [
    "The agent will restart. Connections may be briefly interrupted.",
    "代理将重启，连接可能短暂中断。",
  ],
  "Введите имя от 1 до 64 символов без управляющих знаков.": [
    "Enter a name of 1 to 64 characters without control characters.",
    "请输入 1 到 64 个字符的名称，不含控制字符。",
  ],
  "Последняя проверка": ["Last checked", "上次检查"],
  "Не удалось проверить версию на GitHub.": [
    "Could not check the version on GitHub.",
    "无法在 GitHub 上检查版本。",
  ],
  "Сначала добавьте или включите пользователя.": [
    "Add or enable a user first.",
    "请先添加或启用用户。",
  ],
  "Чтобы выдать первый профиль, добавьте VPN-сервер.": [
    "Add a VPN server to issue your first profile.",
    "请先添加 VPN 服务器。",
  ],
  "По умолчанию трафик идёт напрямую.": [
    "Traffic goes directly by default.",
    "默认情况下，流量直接连接。",
  ],
  "Изменить срок доступа пользователя": ["Edit user expiry", "修改用户有效期"],
  "Изменить срок доступа устройства": ["Edit device expiry", "修改设备有效期"],
  "Не удалось запустить проверку задержки.": [
    "Could not start the latency check.",
    "无法启动延迟检查。",
  ],
  "Не удалось запустить резервное копирование.": [
    "Could not start the backup.",
    "无法启动备份。",
  ],

  "Отправить тестовое сообщение": ["Send test message", "发送测试消息"],
  "Удалить ключ доступа": ["Remove passkey", "删除通行密钥"],

  "Диагностический отчёт": ["Diagnostic report", "诊断报告"],
  "Перезапустить сервер": ["Restart server", "重启服务器"],
  "Перевыпустить профиль": ["Reissue profile", "重新签发配置"],
  "Отозвать профиль": ["Revoke profile", "撤销配置"],
  "Удалить профиль": ["Delete profile", "删除配置"],
  "Требуется обновление агента": ["Agent update required", "需要更新代理"],
  "Чтобы временно отключить доступ с сохранением IP и ключей, обновите агенты на следующих шлюзах и дождитесь синхронизации. Доступ не изменён.":
    [
      "To suspend access while preserving IP addresses and keys, update the agents on the following gateways and wait for them to sync. Access is unchanged.",
      "如需在保留 IP 和密钥的情况下暂停访问，请更新以下网关上的代理并等待同步。访问权限未更改。",
    ],
  "Обновите агент на шлюзе «{0}». Мастер не отправляет настройки, пока агент не подтвердит поддержку временного отключения. На шлюзе могут действовать прежние правила доступа.":
    [
      "Update the agent on “{0}”. The master is holding configuration updates until the agent confirms suspension support. Previous access rules may still apply.",
      "请更新网关“{0}”上的代理。在代理确认支持暂停访问之前，主控端不会发送新配置。旧访问规则可能仍然有效。",
    ],
  "Для временного отключения с сохранением IP и ключей обновите агент на шлюзе «{0}» и дождитесь синхронизации.":
    [
      "To suspend access while preserving IP addresses and keys, update the agent on “{0}” and wait for it to sync.",
      "如需在保留 IP 和密钥的情况下暂停访问，请更新网关“{0}”上的代理并等待同步。",
    ],
  "Отключить профиль": ["Disable profile", "停用配置"],
  "Включить профиль": ["Enable profile", "启用配置"],
  "Ожидает отзыва": ["Revocation pending", "等待撤销"],
  Архив: ["Archive", "归档"],
  "Архив пуст": ["Archive is empty", "暂无归档"],
  "Здесь появятся профили после подтверждения отзыва шлюзом.": [
    "Profiles appear here once the gateway confirms revocation.",
    "网关确认撤销后，配置将显示在此处。",
  ],
  "Сначала отзовите профили этого сервера и дождитесь их переноса в архив.": [
    "Revoke this server’s profiles and wait for them to move to the archive first.",
    "请先撤销此服务器的配置，等待归档完成。",
  ],
  "Доступ к «{0}» будет приостановлен. IP и ключи сохранятся. После включения можно использовать прежнюю конфигурацию.":
    [
      "Access to “{0}” will pause. IP addresses and keys will be preserved. You can use the same configuration after enabling the profile.",
      "将暂停“{0}”的访问权限并保留 IP 地址和密钥。重新启用后可继续使用原配置。",
    ],
  "Доступ для «{0}» будет приостановлен. IP и ключи профилей сохранятся.": [
    "Access for “{0}” will be suspended. Their IP addresses and keys will be preserved.",
    "将暂停“{0}”所有配置的访问权限，并保留其 IP 地址和密钥。",
  ],
  "Для «{0}» будут выпущены новые ключи. Скачайте конфигурацию заново.": [
    "New keys will be issued for “{0}”. Download the configuration again.",
    "将为“{0}”签发新密钥。请重新下载配置。",
  ],
  "Пауза профиля «{0}» будет снята. Другие ограничения останутся в силе.": [
    "Profile “{0}” will be unpaused. Other restrictions still apply.",
    "将解除配置“{0}”的暂停。其他限制仍然有效。",
  ],
  "Восстановить «{0}» будет нельзя. После подтверждения шлюзом профиль перейдёт в архив, а его адреса освободятся.":
    [
      "You cannot restore “{0}”. Once the gateway confirms revocation, the profile moves to the archive and its addresses become available.",
      "“{0}”将无法恢复。网关确认撤销后，配置将归档并释放地址。",
    ],
  "Удалить «{0}» из архива? Отменить удаление нельзя.": [
    "Delete “{0}” from the archive? This cannot be undone.",
    "从归档中删除“{0}”？此操作无法撤销。",
  ],
  "Удалить сервер": ["Delete server", "删除服务器"],
  "Удалить выход": ["Delete exit", "删除出口"],
  "Изменить общий лимит": ["Edit global limit", "修改总限额"],
  "Изменить лимит на шлюзе": ["Edit gateway limit", "修改网关限额"],

  "Выдайте профиль в разделе «Профили».": [
    "Issue a profile under Profiles.",
    "在配置页面签发配置。",
  ],
  "Состав списка": ["View entries", "查看条目"],
  "Изменить список": ["Edit list", "编辑列表"],
  "Изменить подписку": ["Edit subscription", "编辑订阅"],
  "Обновление…": ["Refreshing…", "正在刷新…"],
  "Список обновлён": ["List refreshed", "列表已刷新"],
  "Удалить шаблон": ["Delete template", "删除模板"],

  "Активные приглашения": ["Active invitations", "有效邀请"],
  "Не удалось получить отчёт шлюза.": [
    "Could not retrieve the gateway report.",
    "无法获取网关报告。",
  ],
  "Проверить сеть": ["Check network", "检查网络"],
  "Настроить обновления": ["Configure updates", "配置更新"],
  "Настроить хранение": ["Configure retention", "设置保留期限"],
  "Изменить DNS мастера": ["Edit master DNS", "修改主节点 DNS"],
  "Подтвердить показания счётчиков": [
    "Confirm counter readings",
    "确认计数器读数",
  ],
  "Настроить остановку": ["Configure shutdown", "配置停止行为"],
  "Скачать архив": ["Download archive", "下载归档"],
  "Ввести показания": ["Enter readings", "输入读数"],
  "Версии мастера и шлюзов": [
    "Master and gateway versions",
    "主节点和网关版本",
  ],
  "Копирование и восстановление": ["Backup and restore", "备份与恢复"],
  "Управлять списками сетей": ["Manage network lists", "管理网络列表"],

  Переименовать: ["Rename", "重命名"],
  "Переименовать шлюз": ["Rename gateway", "重命名网关"],
  "Сбросить имя": ["Reset name", "重置名称"],
  "До 64 символов. Очистите поле, чтобы вернуть стандартное имя.": [
    "Up to 64 characters. Clear the field to restore the default name.",
    "最多 64 个字符。清空即可恢复默认名称。",
  ],
  "Имя шлюза не может быть длиннее 64 символов.": [
    "Gateway names cannot exceed 64 characters.",
    "网关名称不能超过 64 个字符。",
  ],
  "Не удалось сохранить имя шлюза. Повторите попытку.": [
    "Could not save the gateway name. Try again.",
    "无法保存网关名称。请重试。",
  ],

  "Добавьте первый VPN-сервер": [
    "Add your first VPN server",
    "添加第一台 VPN 服务器",
  ],
  "Выберите протокол и укажите публичный IP. После запуска сервера можно выдать клиентам профили.":
    [
      "Select a protocol and enter a public IP. Once the server is running, you can issue client profiles.",
      "选择协议并填写公网 IP。启动服务器后即可分发客户端配置。",
    ],
  "Шлюз ещё не сообщил о доступных протоколах.": [
    "The gateway has not reported any available protocols yet.",
    "网关尚未报告可用协议。",
  ],
  "Укажите IP, доступный клиентам. Проверьте, что порт открыт на шлюзе.": [
    "Enter an IP reachable by clients. Check that the port is open on the gateway.",
    "输入客户端可访问的 IP，并检查网关端口是否开放。",
  ],

  "Шлюзы и резервные копии": ["Gateways and backups", "网关和备份"],
  "Вход и защита панели": ["Panel sign-in and security", "面板登录和安全"],
  "О входах и изменениях защиты бот сообщает сразу, о сбое и восстановлении — по одному разу. При блокировке доступа или 5 отказах во входе за 5 минут приходит предупреждение. Остальные события — в сводке раз в 15 минут. Пользователи получают изменения профилей и предупреждение при расходе 90% лимита.":
    [
      "The bot reports sign-ins and security changes immediately, and each incident and recovery once. An access block or 5 rejected sign-ins within 5 minutes triggers a warning. Other events are summarized every 15 minutes. Users receive profile changes and a warning at 90% of their quota.",
      "登录和安全变更立即通知，每次故障和恢复各通知一次。访问被封锁或 5 分钟内有 5 次登录被拒时发送警报。其他事件每 15 分钟汇总一次。用户会收到配置变更和配额使用达 90% 的提醒。",
    ],
  "Нет связи с мастером. Повторяем подключение каждые 5 s.": [
    "Master unreachable. Retrying every 5 s.",
    "无法连接主节点。每 5 s 重试一次。",
  ],

  "Транспорт DNS": ["DNS transport", "DNS 传输协议"],
  "Имя резервного сервера TLS": [
    "Fallback TLS server name",
    "备用 TLS 服务器名称",
  ],

  "Обслуживание агента": ["Agent maintenance", "代理维护"],

  "DNS мастера": ["Master DNS", "主控 DNS"],
  "Обновления Netaro": ["Netaro updates", "Netaro 更新"],
  "Обновление подписок": ["Subscription updates", "订阅更新"],
  "Хранение истории": ["History retention", "历史记录保留"],

  "Адрес HTTPS, код страны или номер ASN": [
    "HTTPS URL, country code or ASN",
    "HTTPS 地址、国家代码或 ASN",
  ],

  "Для доменных правил укажите основной DNS политики.": [
    "Set the policy’s primary DNS for domain rules.",
    "请为域名规则设置策略的主 DNS。",
  ],
  "Укажите публичный IP-адрес основного DNS.": [
    "Enter a public IP address for the primary DNS server.",
    "请输入主 DNS 服务器的公网 IP 地址。",
  ],
  "Будет использоваться для всей политики.": [
    "Applies to the entire policy.",
    "将应用于整个策略。",
  ],
  "Не удалось сохранить политику. Проверьте настройки и обновите данные (HTTP {0}).":
    [
      "Could not save the policy. Check the settings and refresh the data (HTTP {0}).",
      "无法保存策略。请检查设置并刷新数据 (HTTP {0})。",
    ],
  "Основной DNS": ["Primary DNS", "主 DNS"],
  "После сохранения трафик по умолчанию пойдёт напрямую.": [
    "Traffic will go directly by default after saving.",
    "保存后，流量默认直连。",
  ],
  "Правила 0.0.0.0/0 и ::/0 будут заменены выбранным действием. Остальные правила сохранятся.":
    [
      "The selected action replaces 0.0.0.0/0 and ::/0 rules. Other rules are preserved.",
      "所选操作将替换 0.0.0.0/0 和 ::/0 规则，其他规则保持不变。",
    ],
  "Только для трафика без совпадений. Выберите минимум два выхода.": [
    "Only for unmatched traffic. Select at least two exits.",
    "仅用于未匹配的流量。请至少选择两个出口。",
  ],
  "Если все выходы недоступны": [
    "If all exits are unavailable",
    "如果所有出口均不可用",
  ],
  "Резервный выход не должен участвовать в балансировке.": [
    "The fallback exit must not be a member of the pool.",
    "备用出口不能参与负载均衡。",
  ],
  "Если резервный выход тоже недоступен, трафик блокируется.": [
    "If the fallback exit is also unavailable, traffic is blocked.",
    "如果备用出口也不可用，将阻止流量。",
  ],
  "Дождитесь обновления списка.": [
    "Wait for the list to refresh.",
    "请等待列表更新。",
  ],
  "Новое правило": ["New rule", "新建规则"],
  "Имя правила": ["Rule name", "规则名称"],
  Необязательно: ["Optional", "可选"],
  "Убрать список": ["Remove list", "移除列表"],
  "Указать адрес вручную": ["Enter an address manually", "手动输入地址"],
  "Лимит трафика, ГБ в месяц": [
    "Monthly traffic limit, GB",
    "每月流量上限，GB",
  ],
  "Когда лимит исчерпан": ["When the limit is reached", "达到上限时"],
  "Только уведомить": ["Notify only", "仅通知"],
  "Сумма загрузки и отдачи всех клиентов правила. Сброс 1-го числа в 00:00 UTC.":
    [
      "Combined downloads and uploads for all clients. Resets on the first of each month at 00:00 UTC.",
      "统计所有客户端的下载和上传。每月 1 日 UTC 00:00 重置。",
    ],
  "Использовано {0} ГБ": ["{0} GB used", "已用 {0} GB"],
  "Загрузка по правилу, Мбит/с": ["Rule download, Mbps", "规则下载，Mbps"],
  "Отдача по правилу, Мбит/с": ["Rule upload, Mbps", "规则上传，Mbps"],
  "Все клиенты правила делят эту скорость между собой.": [
    "All clients of this rule share this speed.",
    "该规则下所有客户端共享此速率。",
  ],
  "Правило включено": ["Rule enabled", "启用规则"],
  "Выберите список или укажите адрес вручную.": [
    "Choose a list or enter an address manually.",
    "请选择列表或手动输入地址。",
  ],
  "Месячный лимит исчерпан": ["Monthly limit reached", "已达到每月上限"],

  "Для маршрута по умолчанию выберите выход в строке «По умолчанию».": [
    "Choose the default exit in the Default row.",
    "请在默认行中选择默认出口。",
  ],
  "Для выбора движка добавьте сервер AmneziaWG.": [
    "Add an AmneziaWG server to select its engine.",
    "添加 AmneziaWG 服务器以选择引擎。",
  ],
  "Использовать существующий профиль": [
    "Use an existing profile",
    "使用现有配置",
  ],

  "Конфигурация пока не создана": ["No configuration yet", "尚未创建配置"],
  "Применить с автооткатом": [
    "Apply with automatic rollback",
    "应用并自动回滚",
  ],
  "Копии в Telegram": ["Telegram backups", "Telegram 备份"],
  Конфигурация: ["Configuration", "配置"],

  "Динамические шаблоны DNS": ["Dynamic DNS patterns", "动态 DNS 模式"],
  "Адреса назначения": ["Destination addresses", "目的地址"],
  "До 256 адресов на версию IP и направление. Запись исчезает через две минуты без трафика. Имена из истории DNS могут относиться к разным сайтам на одном IP.":
    [
      "Up to 256 addresses per IP version and direction. Entries expire after two idle minutes. DNS history may list different sites sharing an IP.",
      "每个 IP 版本和方向最多记录 256 个地址。两分钟无流量后记录过期。DNS 历史中的多个网站可能共用同一 IP。",
    ],
  "Ошибка применения": ["Apply failed", "应用失败"],
  Причина: ["Reason", "原因"],
  Начало: ["Started", "开始时间"],
  Открыт: ["Open", "未关闭"],
  "Принимаю условия Let’s Encrypt": [
    "I accept the Let’s Encrypt terms",
    "我接受 Let’s Encrypt 条款",
  ],
  "При остановке агента": ["When the agent stops", "代理停止时"],
  "Остановить VPN и выходы": ["Stop VPN and exits", "停止 VPN 和出口"],
  "Сохранить работающие подключения": [
    "Keep active connections",
    "保留活动连接",
  ],
  "Разрешить прямой доступ к контейнерам Docker": [
    "Allow direct access to Docker containers",
    "允许直接访问 Docker 容器",
  ],
  "Если выключено, через прямой маршрут доступны только опубликованные порты, разрешённые файрволом. Если включено, доступ к внутренним адресам контейнеров также зависит от сетевой политики Docker.":
    [
      "When off, direct routes can reach only published ports allowed by the firewall. When on, access to internal container addresses also depends on Docker’s network policy.",
      "关闭时，直连路由仅可访问防火墙允许的已发布端口。开启后，能否访问容器内部地址还取决于 Docker 的网络策略。",
    ],
  Профили: ["Profiles", "配置"],
  "Исходящий IP прямого маршрута": ["Direct route source IP", "直连源 IP"],
  "Адрес подключения клиентов": ["Client connection address", "客户端连接地址"],
  "Исходящий IP шлюза": ["Gateway source IP", "网关出站 IP"],
  "Клиенты подключаются к шлюзу по IP или домену из своего профиля.": [
    "Clients connect to the gateway using the IP or domain in their profile.",
    "客户端使用配置中的 IP 或域名连接到网关。",
  ],
  "Для прямых маршрутов и туннельных выходов можно выбрать, с какого IP шлюз отправляет трафик.":
    [
      "Choose the gateway source IP for direct routes and tunnel exits.",
      "可为直连路由和隧道出口选择网关发送流量时使用的源 IP。",
    ],
  "Активные профили со своим адресом — {0} из {1}": [
    "Custom address on {0} of {1} active profiles",
    "{1} 个活动配置中有 {0} 个使用自定义地址",
  ],
  "Маршруты и выходы со своим IP — {0} из {1}": [
    "Custom IP on {0} of {1} routes and exits",
    "{1} 个路由和出口中有 {0} 个使用自定义 IP",
  ],
  "Изменить адрес подключения": ["Change connection address", "更改连接地址"],
  "Изменить исходящий IP": ["Change source IP", "更改源 IP"],
  "Нет активных профилей. Выдайте профиль клиенту.": [
    "No active profiles. Issue a profile to a client.",
    "没有活动配置。请向客户端下发配置。",
  ],
  "Нет прямых маршрутов или туннельных выходов. Добавьте туннельный выход.": [
    "No direct routes or tunnel exits. Add a tunnel exit.",
    "没有直连路由或隧道出口。请添加隧道出口。",
  ],
  "Открыть профили": ["Open profiles", "打开配置"],
  "Открыть выходы": ["Open exits", "打开出口"],
  "Выберите профили, для которых изменится адрес подключения. После сохранения обновите профили на устройствах клиентов.":
    [
      "Select the profiles to change. After saving, update the profiles on client devices.",
      "选择要更改连接地址的配置。保存后，请更新客户端设备上的配置。",
    ],
  "Выберите маршруты и выходы, которые будут использовать один IP сетевого интерфейса шлюза.":
    [
      "Select the routes and exits that will share an IP from a gateway network interface.",
      "选择共用同一个网关网络接口 IP 的路由和出口。",
    ],
  "Использовать адрес по умолчанию": [
    "Use the default address",
    "使用默认地址",
  ],
  "IP сетевого интерфейса шлюза": [
    "Gateway network interface IP",
    "网关网络接口 IP",
  ],
  "Выберите хотя бы один профиль.": [
    "Select at least one profile.",
    "请至少选择一个配置。",
  ],
  "Выберите маршрут или выход.": [
    "Select a route or exit.",
    "请选择路由或出口。",
  ],
  "Введите адрес или выберите адрес по умолчанию.": [
    "Enter an address or select the default address.",
    "请输入地址或选择默认地址。",
  ],
  "Прямые маршруты и туннельные выходы": [
    "Direct routes and tunnel exits",
    "直连路由和隧道出口",
  ],
  "Переключить на модуль ядра": ["Switch to kernel module", "切换至内核模块"],
  "Движки шлюза": ["Gateway engines", "网关引擎"],
  "Шлюз применяет изменения.": [
    "The gateway is applying changes.",
    "网关正在应用更改。",
  ],
  "Шлюз не подтвердил поддержку AWG 3.1 в модуле ядра. Проверьте версии модуля, утилиты awg и агента.":
    [
      "The gateway has not confirmed AWG 3.1 kernel support. Check the module, awg tool and agent versions.",
      "网关尚未确认内核模块支持 AWG 3.1。请检查模块、awg 工具和代理的版本。",
    ],
  "{0} недоступен для {1}.": [
    "{0} is unavailable for {1}.",
    "{1} 无法使用 {0}。",
  ],
  "После переключения сервер останется остановленным.": [
    "The server will stay stopped after switching.",
    "切换后服务器将保持停止状态。",
  ],
  "Не удалось запустить ни один движок. Проверьте состояние шлюза.": [
    "Neither engine could start. Check the gateway status.",
    "两个引擎均无法启动。请检查网关状态。",
  ],
  "Не удалось запустить {0}. Автоматически восстановлен {1}.": [
    "Could not start {0}. Automatically restored {1}.",
    "无法启动 {0}。已自动恢复 {1}。",
  ],
  "Переключение движка…": ["Switching engine…", "正在切换引擎…"],
  "Не удалось сменить движок. Проверьте состояние сервера и шлюза.": [
    "Could not switch engines. Check the server and gateway status.",
    "无法切换引擎。请检查服务器和网关状态。",
  ],
  "Проверка пакетов APT": ["APT package check", "检查 APT 软件包"],
  "Подготовка исходников": ["Source preparation", "准备源代码"],
  "Загрузка модуля": ["Module loading", "加载模块"],
  "Шлюз установит пакеты из APT или соберёт AmneziaWG через DKMS из исходников с проверкой SHA-256. Для обновления загруженного модуля может потребоваться перезагрузка.":
    [
      "The gateway will install APT packages or build AmneziaWG using DKMS from SHA-256 verified sources. Updating a loaded module may require a reboot.",
      "网关将通过 APT 安装软件包或使用 DKMS 从已验证 SHA-256 的源代码构建 AmneziaWG。更新已加载的模块可能需要重启。",
    ],
  "Активных серверов": ["Active servers", "运行中的服务器"],
  "Серверов в работе · {0}": ["Running servers · {0}", "运行中的服务器 · {0}"],
  "Активный режим · {0}": ["Active mode · {0}", "当前模式 · {0}"],
  "Выбран режим · {0}": ["Configured mode · {0}", "已选模式 · {0}"],
  "Загруженная версия": ["Loaded version", "已加载版本"],
  "Режим WireGuard": ["WireGuard mode", "WireGuard 模式"],
  "Ядро Linux": ["Linux kernel", "Linux 内核"],
  "WireGuard работает в ядре Linux. Утилита wg управляет настройками туннелей.":
    [
      "WireGuard runs in the Linux kernel. The wg tool configures tunnels.",
      "WireGuard 在 Linux 内核中运行。wg 工具管理隧道设置。",
    ],
  "Шлюз не подтвердил поддержку WireGuard в ядре или наличие утилиты wg.": [
    "The gateway could not confirm kernel support for WireGuard or the presence of wg.",
    "网关未确认内核支持 WireGuard 或已安装 wg 工具。",
  ],
  "Установка…": ["Installing…", "正在安装…"],
  "Проверка совместимости": ["Checking compatibility", "正在检查兼容性"],
  "Этапы установки": ["Installation steps", "安装步骤"],
  "Установка пакетов AmneziaWG": [
    "Installing AmneziaWG packages",
    "正在安装 AmneziaWG 软件包",
  ],
  "Установка зависимостей": ["Installing dependencies", "正在安装依赖项"],
  "Загрузка исходников": ["Downloading sources", "正在下载源代码"],
  "Проверка и сборка исходников": [
    "Verifying and building sources",
    "正在验证和编译源代码",
  ],
  "Проверка модуля и утилиты awg": [
    "Verifying the module and awg tool",
    "正在检查模块和 awg 工具",
  ],
  "Версии модуля на диске и в памяти различаются": [
    "The installed and loaded module versions differ",
    "已安装和已加载的模块版本不同",
  ],
  "Для загрузки новой версии запланируйте перезагрузку шлюза.": [
    "Schedule a gateway reboot to load the new version.",
    "请安排网关重启以加载新版本。",
  ],
  "Движок можно переключить для каждого сервера ниже.": [
    "Switch engines for individual servers below.",
    "可在下方为每台服务器切换引擎。",
  ],
  "Нет новых этапов более 15 минут. Завершение не подтверждено.": [
    "No progress reported for over 15 minutes. Completion is unconfirmed.",
    "超过 15 分钟没有新进度。尚未确认完成。",
  ],
  "Шлюз принял команду. Ожидаем первый этап.": [
    "Command accepted. Waiting for the first step.",
    "网关已接受命令。正在等待第一步。",
  ],
  "Шлюз не подтвердил запуск. Проверьте службу и повторите попытку.": [
    "Launch not confirmed. Check the service and retry.",
    "网关未确认启动。请检查服务后重试。",
  ],
  "Шлюз не сообщил о ходе операции. Обновите состояние перед повторным запуском.":
    [
      "No progress reported. Refresh the status before retrying.",
      "网关未报告进度。请在重试前刷新状态。",
    ],
  "Проверьте доступность пакетов AmneziaWG в APT.": [
    "Check that APT provides the AmneziaWG packages.",
    "请检查 APT 中是否有 AmneziaWG 软件包。",
  ],
  "Проверьте доступность зависимостей и заголовков текущего ядра в APT.": [
    "Check APT for dependencies and headers for the running kernel.",
    "请检查 APT 中的依赖项和当前内核头文件。",
  ],
  "Проверьте доступ шлюза к codeload.github.com.": [
    "Check gateway access to codeload.github.com.",
    "请检查网关能否访问 codeload.github.com。",
  ],
  "Проверьте контрольные суммы исходников, DKMS и заголовки ядра.": [
    "Check source checksums, DKMS and kernel headers.",
    "请检查源代码校验和、DKMS 和内核头文件。",
  ],
  "Проверьте совместимость модуля с ядром и подпись для Secure Boot.": [
    "Check module compatibility with the kernel and the Secure Boot signature.",
    "请检查模块与内核的兼容性及安全启动签名。",
  ],
  "Проверьте, что modinfo находит amneziawg и команда awg show interfaces выполняется.":
    [
      "Check that modinfo finds amneziawg and awg show interfaces succeeds.",
      "请确认 modinfo 能找到 amneziawg 且 awg show interfaces 可成功执行。",
    ],
  "Ошибка. Сохранены прежние настройки.": [
    "Failed. Previous settings retained.",
    "失败。已保留原设置。",
  ],
  "Не удалось восстановить прежние настройки.": [
    "Could not restore previous settings.",
    "无法恢复原设置。",
  ],
  "Установка из панели доступна на шлюзах с сервисом netaro-awg и APT.": [
    "Installation from the panel requires a gateway with the netaro-awg service and APT.",
    "通过面板安装需要网关具备 netaro-awg 服务和 APT。",
  ],
  "Проверить версию Netaro": ["Check Netaro version", "检查 Netaro 版本"],
  "Системный DNS": ["System DNS", "系统 DNS"],
  "Укажите основной DNS.": [
    "Enter the primary DNS server.",
    "请输入主 DNS 服务器。",
  ],
  "Пустое поле оставляет системный DNS. Используется для подписок, обновлений, WARP и прямой связи с Telegram.":
    [
      "Leave blank for system DNS. Used for subscriptions, updates, WARP and direct Telegram connections.",
      "留空使用系统 DNS。用于订阅、更新、WARP 和直连 Telegram。",
    ],
  "Имя сервера TLS": ["TLS server name", "TLS 服务器名称"],
  "Ветка GitHub": ["GitHub branch", "GitHub 分支"],
  "Канал версий Netaro": ["Netaro update channel", "Netaro 更新渠道"],
  "Проверять версии каждые N часов · 0 отключает проверку": [
    "Check every N hours · 0 disables checks",
    "每 N 小时检查一次 · 0 表示关闭",
  ],
  "Выход Telegram": ["Telegram exit", "Telegram 出口"],
  "WireGuard, AmneziaWG, WARP и SOCKS5 с паролем используют выбранный шлюз. К SOCKS5 без пароля мастер подключается напрямую.":
    [
      "WireGuard, AmneziaWG, WARP and authenticated SOCKS5 use the selected gateway. The master connects directly to SOCKS5 without authentication.",
      "WireGuard、AmneziaWG、WARP 和需要身份验证的 SOCKS5 使用所选网关。主节点直接连接无需身份验证的 SOCKS5。",
    ],
  "Разрешить прямое подключение при недоступности выхода": [
    "Allow direct connection when the exit is unavailable",
    "出口不可用时允许直连",
  ],
  "Копировать настройки маршрутизации между шлюзами": [
    "Copy routing settings between gateways",
    "在网关之间复制路由设置",
  ],
  "Заменить выход": ["Replace exit", "替换出口"],
  "Исходный шлюз": ["Source gateway", "源网关"],
  "Проверьте выбор шлюзов и списков.": [
    "Check the selected gateways and lists.",
    "请检查选中的网关和列表。",
  ],
  "Исходная политика": ["Source policy", "源策略"],
  "Проверить изменение маршрута для IP": [
    "Preview route change for IP",
    "预览 IP 路由变化",
  ],
  "Для каждого активного профиля. Нужен свежий отчёт с ответами DNS.": [
    "For each active profile. Requires a recent report with DNS answers.",
    "针对每个活动配置，需要包含 DNS 响应的最新报告。",
  ],
  "Выберите другой шлюз": ["Choose a different gateway", "请选择其他网关"],
  "Трафик по правилам и популярные назначения": [
    "Rule traffic and top destinations",
    "规则流量和热门目的地",
  ],
  "Объём с последней загрузки правил шлюза, включая блокировки. Период графика на эти счётчики не влияет. До 1024 строк на шлюз.":
    [
      "Volume since gateway rules were last loaded, including drops. The chart period does not affect these counters. Up to 1024 rows per gateway.",
      "自上次加载网关规则以来的流量，包括被阻止的流量。图表时间范围不影响这些计数器。每个网关最多 1024 行。",
    ],
  Продолжить: ["Continue", "继续"],
  "Только проверить архив и удалить временные файлы": [
    "Verify only and remove temporary files",
    "仅验证并删除临时文件",
  ],
  "Проверка пройдена. Копия установки не сохранена.": [
    "Verification passed. No installation copy retained.",
    "验证成功，未保留安装副本。",
  ],
  "Отдача клиента, KiB/s": ["Client upload, KiB/s", "客户端上传，KiB/s"],
  "Приём клиента, KiB/s": ["Client download, KiB/s", "客户端下载，KiB/s"],
  "Введите токен и ID для разового теста без сохранения. С пустым токеном доступна только проверка включённого бота и сохранённого чата.":
    [
      "Enter a token and chat ID for a one-time test without saving. Leave the token blank to test the enabled bot with its saved chat only.",
      "输入令牌和聊天 ID 可在不保存的情况下测试。留空令牌只能测试已启用的机器人和已保存的聊天。",
    ],
  "Пригласить клиента": ["Invite client", "邀请客户端"],
  "Ссылка действует пять минут и заменяет предыдущее приглашение. После запуска бота сверьте ID клиента и подтвердите привязку.":
    [
      "The link expires in five minutes and replaces the previous invitation. After the client starts the bot, verify their ID and confirm the binding.",
      "链接有效期为五分钟，并取代上一次邀请。客户启动机器人后，请核对其 ID 并确认绑定。",
    ],
  "Имя бота в Telegram": ["Telegram bot username", "Telegram 机器人用户名"],
  "Проверьте имя бота в Telegram": [
    "Check the Telegram bot username",
    "请检查 Telegram 机器人用户名",
  ],
  "Проверьте регистрацию в Cloudflare перед повтором.": [
    "Check the Cloudflare registration before retrying.",
    "重试前请检查 Cloudflare 注册。",
  ],
  "Мастер зарегистрирует устройство в Cloudflare и передаст ключ выбранному шлюзу. Проверьте импорт в журнале заданий.":
    [
      "The master will register a device with Cloudflare and send the key to the selected gateway. Verify the import in the job log.",
      "主节点将在 Cloudflare 注册设备并将密钥发送到所选网关。请在任务日志中确认导入。",
    ],
  "Загрузите файл .conf, вставьте его содержимое или ключ vpn:// из AmneziaVPN.":
    [
      "Upload a .conf file or paste a configuration or vpn:// key from AmneziaVPN.",
      "上传 .conf 文件，或粘贴配置或 AmneziaVPN 的 vpn:// 密钥。",
    ],
  "Или вставьте ключ vpn:// или текст конфигурации": [
    "Or paste a vpn:// key or configuration text",
    "或粘贴 vpn:// 密钥或配置文本",
  ],
  "Проверьте ключ vpn://. Нужен экспорт AmneziaVPN с клиентским профилем AWG.":
    [
      "Check the vpn:// key. Use an AmneziaVPN export containing an AWG client profile.",
      "请检查 vpn:// 密钥。请使用包含 AWG 客户端配置的 AmneziaVPN 导出文件。",
    ],
  "Проверка при запуске": ["Check on startup", "启动时检查"],
  "Ожидаем конфигурацию от мастера": [
    "Waiting for the configuration from the master",
    "正在等待主节点发送配置",
  ],
  "Проверяем новый конфиг": ["Checking new configuration", "正在检查新配置"],
  "Новый конфиг не прошёл проверку. Возвращён прежний.": [
    "The new configuration failed verification. The previous configuration was restored.",
    "新配置未通过检查。已恢复之前的配置。",
  ],
  "Адрес проверки при замене": [
    "Check URL for replacements",
    "替换配置时的检查网址",
  ],
  "Проверьте адрес проверки выхода.": [
    "Check the exit verification URL.",
    "请检查出口验证网址。",
  ],
  "Укажите HTTP или HTTPS без логина и параметров. Успех — ответ 2xx. Оставьте пустым для автоматической проверки.":
    [
      "Enter an HTTP or HTTPS URL without credentials or query parameters. A 2xx response passes. Leave blank for automatic checks.",
      "请输入不含凭据和查询参数的 HTTP 或 HTTPS 网址。返回 2xx 即为成功。留空以自动检查。",
    ],
  "Заменить конфигурацию": ["Replace configuration", "替换配置"],
  "Загрузите файл или вставьте текст. Если при запуске проверка связи не пройдёт, шлюз вернёт прежний конфиг. Правила сохранятся.":
    [
      "Upload a file or paste its contents. If the connection check fails at startup, the gateway restores the previous configuration. Rules are preserved.",
      "上传文件或粘贴配置。如果启动时连接检查失败，网关将恢复之前的配置。规则将保留。",
    ],
  "Файл {0}": ["{0} file", "{0} 文件"],
  "Загрузите файл .txt или вставьте адрес SOCKS5.": [
    "Upload a .txt file or paste a SOCKS5 address.",
    "上传 .txt 文件或粘贴 SOCKS5 地址。",
  ],
  "Загрузите клиентский файл .conf или вставьте его содержимое.": [
    "Upload a client .conf file or paste its contents.",
    "上传客户端 .conf 文件或粘贴其内容。",
  ],
  "Поддерживаются хост:порт и socks5://логин:пароль@хост:порт.": [
    "Use host:port or socks5://user:password@host:port.",
    "支持 host:port 和 socks5://user:password@host:port。",
  ],
  "Проверьте адрес SOCKS5, порт и данные для входа.": [
    "Check the SOCKS5 address, port and credentials.",
    "请检查 SOCKS5 地址、端口和凭据。",
  ],
  "Или вставьте текст конфигурации": [
    "Or paste the configuration",
    "或粘贴配置",
  ],
  "Для IPv6 нужен адрес в поле Address. Одного ::/0 в AllowedIPs недостаточно.":
    [
      "IPv6 needs an address in Address. Adding ::/0 to AllowedIPs alone is insufficient.",
      "请在 Address 中填写 IPv6 地址。仅在 AllowedIPs 中添加 ::/0 不够。",
    ],
  "Выберите файл или оставьте текст. Используйте один источник.": [
    "Use either the file or the text.",
    "请仅使用文件或文本。",
  ],
  "Максимальный размер конфигурации — 64 КиБ.": [
    "Maximum configuration size is 64 KiB.",
    "配置最大为 64 KiB。",
  ],
  "Проверьте строку {0} конфигурации {1}.": [
    "Check line {0} of the {1} configuration.",
    "请检查 {1} 配置的第 {0} 行。",
  ],
  "Проверьте Address, PrivateKey и секцию [Peer] с PublicKey, Endpoint и AllowedIPs.":
    [
      "Check Address, PrivateKey and the [Peer] section with PublicKey, Endpoint and AllowedIPs.",
      "请检查 Address、PrivateKey 和 [Peer] 中的 PublicKey、Endpoint、AllowedIPs。",
    ],
  "Не удалось определить IP сервера. Проверьте Endpoint.": [
    "Could not resolve the server IP. Check Endpoint.",
    "无法解析服务器 IP。请检查 Endpoint。",
  ],
  "Проверьте связь со шлюзом, доступность движка и конфликты адресов или портов.":
    [
      "Check gateway connectivity, engine availability and address or port conflicts.",
      "请检查网关连接、引擎可用性及地址或端口冲突。",
    ],
  "Не удалось импортировать конфигурацию. Проверьте состояние шлюза.": [
    "Configuration import failed. Check the gateway status.",
    "配置导入失败。请检查网关状态。",
  ],
  "Зарегистрировать WARP": ["Register WARP", "注册 WARP"],
  "Порог неудачных проверок": ["Failed check threshold", "检查失败阈值"],
  "Интервал проверки в группе, s": [
    "Group check interval, seconds",
    "组检查间隔（秒）",
  ],
  "После изменения параметров обновите клиентские профили.": [
    "Refresh client profiles after changing parameters.",
    "修改参数后请更新客户端配置。",
  ],
  Вручную: ["Manual", "手动"],
  "Не все шлюзы сообщили версию": [
    "Some gateway versions are unknown",
    "部分网关未报告版本",
  ],
  "Версии шлюзов различаются": ["Gateway versions differ", "网关版本不一致"],
  "Сохранять историю трафика выходов": [
    "Record exit traffic history",
    "记录出口流量历史",
  ],
  "Минутная детализация трафика, h": [
    "Hours of minute-by-minute traffic history",
    "分钟级流量记录保留时间（小时）",
  ],
  "Число записей DNS на шлюз": [
    "DNS records per gateway",
    "每个网关的 DNS 记录数",
  ],
  "Период обновления подписок, h": [
    "Subscription refresh interval, hours",
    "订阅更新间隔（小时）",
  ],
  "Настройки действуют на весь кластер. Ноль отключает обновление подписок.": [
    "These settings apply across the cluster. Zero disables subscription refresh.",
    "设置适用于整个集群。零表示关闭订阅更新。",
  ],
  "Для восстановления потребуется пароль копии.": [
    "You will need the backup password to restore.",
    "恢复时需要备份密码。",
  ],
  "Оставьте пароль пустым, чтобы использовать ключ мастера.": [
    "Leave the password blank to use the master key.",
    "留空以使用主节点密钥。",
  ],
  "Используйте отдельный пароль длиной от 12 символов до 1024 байт в UTF-8. Сохраните его для восстановления.":
    [
      "Use a separate password of at least 12 characters and at most 1024 UTF-8 bytes. Keep it for recovery.",
      "请使用至少 12 个字符且不超过 1024 个 UTF-8 字节的独立密码，并将其保存以便恢复。",
    ],
  "Заменить выход в политиках": [
    "Replace exit in policies",
    "替换策略中的出口",
  ],
  "Удалить секрет вебхука": ["Remove webhook secret", "删除 Webhook 密钥"],
  "Для /start нужны публичный адрес и вебхук. Вход в админку требует обычной авторизации.":
    [
      "/start requires a public address and a webhook. Standard admin authentication still applies.",
      "/start 需要公共地址和 Webhook。管理面板仍需正常登录。",
    ],
  "Отправьте команду боту в нужном чате в течение пяти минут. Затем выберите найденный ID и подтвердите сохранение.":
    [
      "Send the command to the bot in the desired chat within five minutes. Then select the detected ID and confirm it.",
      "请在五分钟内将命令发送到目标聊天，然后选择检测到的 ID 并确认保存。",
    ],
  "Скачать комплект": ["Download bundle", "下载备份包"],
  "Нет полного комплекта копий. Проверьте ревизии и NETARO_SHARE_BACKUP на шлюзах.":
    [
      "Incomplete backup. Check gateway revisions and NETARO_SHARE_BACKUP.",
      "备份不完整。请检查网关版本和 NETARO_SHARE_BACKUP。",
    ],
  "Ограничение действует на вход в панель всего кластера. Правила SSH задаются отдельно на шлюзе.":
    [
      "This restriction applies to panel sign-in across the cluster. SSH rules are configured separately on the gateway.",
      "此限制适用于整个集群的面板登录。SSH 规则在网关上单独配置。",
    ],
  "Следующая отправка в чат {0} — {1}": [
    "Next delivery to chat {0} — {1}",
    "下次发送到聊天 {0} 的时间为 {1}",
  ],
  "Чат изменился. Настройте расписание заново.": [
    "Chat changed. Configure the schedule again.",
    "聊天已更改。请重新配置计划。",
  ],
  "Доставка не подтверждена. Проверьте чат перед повторной отправкой.": [
    "Delivery is unconfirmed. Check the chat before resending.",
    "发送尚未确认，请先查看聊天再重试。",
  ],
  "Ключи для чтения статуса и трафика или управления выбранным шлюзом.": [
    "Keys for reading status and traffic or managing a selected gateway.",
    "用于读取状态和流量或管理所选网关的密钥。",
  ],
  "Включить WebAuthn": ["Enable WebAuthn", "启用 WebAuthn"],

  "Последние запросы клиентов и шлюза за сутки. Перезапуск очищает историю.": [
    "Recent client and gateway queries in 24 hours. Restarting clears the history.",
    "过去 24 小时内客户端和网关最近的查询。重启后清空历史记录。",
  ],
  "Сервер перезапустится. Связь кратковременно прервётся.": [
    "The server will restart. Connections will briefly drop.",
    "服务器将重启，连接将短暂中断。",
  ],
  "Зашифрованные копии мастера и шлюзов будут отправлены в чат {0} без ключа восстановления.":
    [
      "Encrypted master and gateway backups will be sent to chat {0} without the recovery key.",
      "加密的主控和网关备份将发送到聊天 {0}，不包含恢复密钥。",
    ],

  "Требовать TOTP при входе с паролем": [
    "Require TOTP for password login",
    "密码登录必须使用 TOTP",
  ],
  "Сначала подключите TOTP в настройках аккаунта.": [
    "Set up TOTP in account settings first.",
    "请先在账户设置中启用 TOTP。",
  ],
  "Размер настроек маршрутизации превышает 4 MiB. Уточните поиск.": [
    "Routing settings exceed 4 MiB. Narrow your search.",
    "路由设置超过 4 MiB。请缩小搜索范围。",
  ],
  Поиск: ["Search", "搜索"],
  "Показаны первые 1000 записей. Кнопка добавит все найденные записи.": [
    "Showing the first 1000 entries. The button adds all matching entries.",
    "显示前 1000 条。点击按钮将添加所有匹配项。",
  ],
  "Шаблоны domain:, subdomain:, regexp:, keyword: и suffix: могут действовать динамически.":
    [
      "Patterns domain:, subdomain:, regexp:, keyword: and suffix: can be applied dynamically.",
      "动态匹配 domain:、subdomain:、regexp:、keyword: 和 suffix: 模式。",
    ],
  "Отключить Telegram": ["Disconnect Telegram", "断开 Telegram"],
  "Токен, секрет вебхука, ID чата и расписание будут удалены.": [
    "The token, webhook secret, chat ID and schedule will be removed.",
    "将删除令牌、Webhook 密钥、聊天 ID 和计划。",
  ],
  "Для копий укажите ID чата. При смене бота, чата или пароля копий расписание отключится.":
    [
      "Enter a chat ID for backups. Changing the bot, chat or backup password disables scheduled delivery.",
      "请输入接收备份的聊天 ID。更改机器人、聊天或备份密码将停用定时发送。",
    ],
  "Для входящих команд /telegram. Оставьте пустым, чтобы сохранить секрет текущего бота.":
    [
      "For incoming /telegram commands. Leave blank to keep the current bot’s secret.",
      "用于接收 /telegram 命令。留空可保留当前机器人的密钥。",
    ],
  "Укажите ID чата в настройках Telegram.": [
    "Enter a chat ID in Telegram settings.",
    "请在 Telegram 设置中输入聊天 ID。",
  ],
  "Укажите пароль резервных копий в настройках Telegram.": [
    "Enter a backup password in Telegram settings.",
    "请在 Telegram 设置中输入备份密码。",
  ],

  "Для изменения адреса остановите нужный сервер.": [
    "Stop the server before changing its address.",
    "更改地址前请停止服务器。",
  ],
  "Сохраните копию мастера и отдельные архивы шлюзов.": [
    "Save the master backup and individual gateway archives.",
    "保存主节点备份和各网关归档。",
  ],
  "Восстановленный комплект сохраняется в отдельный каталог.": [
    "The recovered set is saved in a separate directory.",
    "恢复的数据保存在单独目录中。",
  ],
  "Все события": ["All events", "全部事件"],
  "Способ проверки": ["Validation method", "验证方式"],
  "Выпустить сертификат": ["Issue certificate", "签发证书"],
  "Отключить автопродление": ["Disable automatic renewal", "禁用自动续期"],
  "Архив системного журнала": ["System journal archive", "系统日志归档"],
  "Архив может содержать секреты других служб. Требуется NETARO_EXPORT_JOURNAL=yes на шлюзе. Лимит журнала до сжатия — 24 MiB.":
    [
      "The archive may contain secrets from other services. Requires NETARO_EXPORT_JOURNAL=yes on the gateway. Maximum uncompressed size is 24 MiB.",
      "归档可能包含其他服务的机密信息。网关需要设置 NETARO_EXPORT_JOURNAL=yes。未压缩日志最大为 24 MiB。",
    ],
  "Выберите списки и одну политику на каждом шлюзе.": [
    "Select lists and one policy per gateway.",
    "请选择列表并为每个网关选择一个策略。",
  ],
  "Ключи API": ["API keys", "API 密钥"],

  "Завершить ожидание": ["Stop waiting", "停止等待"],
  "Проверьте шлюз вручную. Завершение ожидания не отменяет замену файла.": [
    "Check the gateway manually. Stopping the wait does not revert a file replacement.",
    "请手动检查网关。停止等待不会撤销文件替换。",
  ],

  "Раскрыть шаблоны": ["Expand patterns", "展开模式"],
  "Динамические шаблоны применяются к ответам DNS для клиентов VPN. Для разовой проверки по списку имён выключите этот режим.":
    [
      "Dynamic patterns match VPN client DNS responses. Turn this off for a one-time expansion against a list of names.",
      "动态模式匹配 VPN 客户端的 DNS 响应。关闭此模式可按域名列表一次性展开。",
    ],
  "Установить сборку": ["Install build", "安装版本"],
  "Сверьте SHA-256 и подтвердите перезапуск. Сначала обновите один шлюз и проверьте его состояние.":
    [
      "Verify SHA-256 and confirm the restart. Update one gateway first and check its status.",
      "核对 SHA-256 并确认重启。先更新一个网关，然后检查其状态。",
    ],
  "Проверьте новый вход по SSH до подтверждения. Без подтверждения правила откатятся через 120 секунд.":
    [
      "Test a new SSH login before confirming. Unconfirmed rules revert after 120 seconds.",
      "请在确认前测试新的 SSH 登录。未确认的规则将在 120 秒后回滚。",
    ],
  "Нет актуальных данных о защите шлюза.": [
    "No current gateway protection data is available.",
    "暂无最新的网关防护数据。",
  ],
  "Срок подтверждения истёк. Проверьте состояние шлюза.": [
    "The confirmation window expired. Check the gateway status.",
    "确认已超时。请检查网关状态。",
  ],
  "Результат операции неизвестен. Проверьте состояние шлюза.": [
    "The operation outcome is unknown. Check the gateway status.",
    "操作结果未知。请检查网关状态。",
  ],
  "Мастер отклонил правила защиты. Проверьте порты, адреса, интервалы и порядок правил.":
    [
      "The master rejected the protection rules. Check ports, addresses, time intervals and rule order.",
      "主控端拒绝了防护规则。请检查端口、地址、时间间隔和规则顺序。",
    ],
  "Шлюз недоступен или его настройки изменились. Обновите данные и повторите попытку.":
    [
      "The gateway is unavailable or its settings changed. Refresh and try again.",
      "网关不可用或设置已更改。请刷新后重试。",
    ],
  "Мастер не смог поставить задание в очередь.": [
    "The master could not queue the job.",
    "主控端无法将任务加入队列。",
  ],
  "Ошибка применения защиты. Проверьте nftables и журнал SSH на шлюзе.": [
    "Protection failed. Check nftables and the gateway SSH journal.",
    "保护应用失败。请检查网关的 nftables 和 SSH 日志。",
  ],
  "Последняя операция": ["Last operation", "上次操作"],
  "Импорт ключа WARP": ["Import WARP key", "导入 WARP 密钥"],
  "Сверить счётчики агента": ["Reconcile agent counters", "核对代理计数器"],
  "Ключ передаётся только выбранному шлюзу. Существующий ключ заменить нельзя.":
    [
      "The key is sent only to the selected gateway. An existing key cannot be replaced.",
      "密钥只发送到所选网关，已有密钥无法替换。",
    ],
  "Подтверждайте только проверенные показания. Пропущенный трафик не будет восстановлен.":
    [
      "Confirm only verified counters. Missing traffic will not be recovered.",
      "仅确认已核实的计数，缺失的流量不会恢复。",
    ],
  "Сверка трафика": ["Traffic reconciliation", "流量核对"],
  "Показание агента {0} B. Мастер сохранит накопленный максимум {1} B.": [
    "Agent reading {0} B. The master will retain the cumulative maximum of {1} B.",
    "代理读数为 {0} 字节。主控将保留累计最大值 {1} 字节。",
  ],

  ms: ["ms", "ms"],
  "Внешний IP и время HTTPS": [
    "Public IP and HTTPS time",
    "公网 IP 和 HTTPS 耗时",
  ],
  "Проверить внешний IP": ["Check public IP", "检查公网 IP"],
  "Измерить задержку": ["Measure latency", "测量延迟"],
  "Шлюз выполнит HTTPS-запрос через выход к 1.1.1.1 (Cloudflare). Результат появится в карточке и журнале операций.":
    [
      "The gateway sends an HTTPS request via this exit to 1.1.1.1 (Cloudflare). The result appears in details and operations.",
      "网关将通过此出口向 1.1.1.1 (Cloudflare) 发送 HTTPS 请求。结果显示在详情和操作日志中。",
    ],
  "Шлюз отправит ICMP-запрос клиенту. Результат появится в карточке и журнале операций.":
    [
      "The gateway sends an ICMP request to the client. The result appears in details and operations.",
      "网关将向客户端发送 ICMP 请求。结果显示在详情和操作日志中。",
    ],
  "Дополнительная блокировка на 120 секунд. Без подтверждения шлюз автоматически снимет её.":
    [
      "Additional block for 120 seconds. Without confirmation the gateway will automatically remove it.",
      "额外阻止 120 秒。如未确认，网关将自动解除。",
    ],
  До: ["Until", "截至"],
  "Ключ читает весь кластер. Можно разрешить запуск, остановку и перезапуск серверов одного шлюза. Скопируйте ключ после создания.":
    [
      "This key reads the entire cluster. You can also allow starting, stopping and restarting servers on one gateway. Copy the key after creation.",
      "密钥可读取整个集群，也可允许在一个网关上启动、停止和重启服务器。请在创建后复制密钥。",
    ],
  "Управление серверами": ["Server controls", "服务器管理"],
  "Только чтение": ["Read only", "只读"],
  Формат: ["Format", "格式"],
  "Категория GeoIP или GeoSite": [
    "GeoIP or GeoSite category",
    "GeoIP 或 GeoSite 类别",
  ],

  "Укажите категорию.": ["Enter a category.", "请输入类别。"],
  "Восстановить из копий": ["Restore from backups", "从备份恢复"],
  "Выберите ZIP в поле «Мастер» или укажите отдельные архивы мастера и шлюзов. До 64 MiB на файл. Новый комплект будет создан отдельно. Для переключения потребуется остановить службы и заменить каталоги.":
    [
      "Select the ZIP under Master or select individual master and gateway archives. Maximum 64 MiB per file. A separate set will be created. Switching requires stopping services and replacing directories.",
      "请在主控字段中选择 ZIP 或分别选择主控和所有网关备份，每个文件最多 64 MiB。恢复到独立目录，切换需停止服务并替换目录。",
    ],
  "Проверьте ключ, полноту комплекта и состояние резервного копирования.": [
    "Check the key, archive set and backup status.",
    "请检查密钥、备份完整性和备份状态。",
  ],
  "Восстановлено в отдельный каталог. Активная установка не изменена.": [
    "Restored to a separate directory. The active installation is unchanged.",
    "已恢复到单独目录，当前安装未改变。",
  ],
  "Кэш DNS, s": ["DNS cache, s", "DNS 缓存，s"],
  "Таймаут DNS, ms": ["DNS timeout, ms", "DNS 超时，ms"],
  "Перейти к разделу": ["Go to section", "转到分区"],
  "Поиск по разделам Netaro": ["Search Netaro sections", "搜索 Netaro 分区"],
  "Поиск по разделам и действиям": [
    "Search sections and actions",
    "搜索分区和操作",
  ],
  "Раздел, действие или шлюз": [
    "Section, action or gateway",
    "分区、操作或网关",
  ],
  "Быстрые действия": ["Quick actions", "快捷操作"],
  "Открыть шлюз": ["Open gateway", "打开网关"],
  Выбран: ["Selected", "已选择"],
  "Снять блокировку": ["Remove block", "取消封禁"],
  "Заменяет список заблокированных сетей выбранных VPN-серверов. Каждый шлюз применяет изменения отдельно.":
    [
      "Replaces blocked networks for the selected VPN servers. Each gateway applies its changes separately.",
      "替换所选 VPN 服务器的封禁网段。各网关单独应用更改。",
    ],
  Серверы: ["Servers", "服务器"],
  "Выберите сервер.": ["Select a server.", "请选择服务器。"],
  "Создайте список сетей CIDR. Фильтр блокирует входящие подключения к портам VPN.":
    [
      "Create a list of CIDR networks. This filter blocks inbound connections to VPN ports.",
      "创建包含 CIDR 网段的列表。过滤器将阻止到 VPN 端口的入站连接。",
    ],
  "Применить шаблон": ["Apply template", "应用模板"],
  "Домены и сети по одному в строке": [
    "One domain or network per line",
    "每行一个域名或网段",
  ],
  "Добавить правила": ["Add rules", "添加规则"],
  "Новые правила будут первыми. Изменения списка не меняют опубликованные правила.":
    [
      "New rules take precedence. Changes to the list do not modify published rules.",
      "新规则优先。列表更改不会影响已发布的规则。",
    ],
  "Укажите DNS для клиентов.": ["Set DNS for clients.", "请设置客户端 DNS。"],
  "Для назначения уже задан другой выход.": [
    "A different exit is already assigned to this destination.",
    "此目标已分配其他出口。",
  ],
  "Скачайте зашифрованную копию мастера. Для восстановления нужен пароль.": [
    "Download an encrypted master backup. You need the password to restore it.",
    "下载加密的主节点备份。恢复时需要密码。",
  ],
  "Не удалось обновить список. Сохранена предыдущая версия.": [
    "List refresh failed. The previous version is retained.",
    "列表更新失败，已保留上一版本。",
  ],

  "Войти с ключом доступа": ["Sign in with a passkey", "使用通行密钥登录"],
  "Для входа нужен домен регистрации ключа доступа.": [
    "Sign in from the domain where you registered your passkey.",
    "请在注册通行密钥的域名下登录。",
  ],
  "Сводка по всем шлюзам сети.": [
    "Summary of all network gateways.",
    "网络中所有网关的概览。",
  ],
  "Скорость и объём по выходам.": [
    "Speed and volume by exit.",
    "各出口的速度与流量。",
  ],
  "События сети и результаты операций.": [
    "Network events and operation results.",
    "网络事件和操作结果。",
  ],
  "Публичный адрес, API и токены мониторинга.": [
    "Public address, API and monitoring tokens.",
    "公共地址、API 和监控令牌。",
  ],
  "Параметры шлюза, копии и обслуживание.": [
    "Gateway settings, backups and maintenance.",
    "网关设置、备份与维护。",
  ],
  "Предпочтения, безопасность и сессии.": [
    "Preferences, security and sessions.",
    "偏好设置、安全性及会话。",
  ],
  "Обзор сети": ["Network overview", "网络概览"],
  "Ответ мастера": ["Master round trip", "主控往返时间"],
  "Загрузка процессора": ["CPU usage", "CPU 使用率"],
  "Занято ОЗУ": ["RAM used", "已用内存"],
  "Замер · {0} UTC": ["Last sample at {0} UTC", "最近采样于 {0} UTC"],
  "{0} из {1}": ["{0} of {1}", "{0}，共 {1}"],
  "С {0} UTC": ["Since {0} UTC", "自 {0} UTC 起"],
  "Время запроса к мастеру и получения ответа": [
    "Time to send a request to the master and receive its reply",
    "向主控发送请求并收到响应的耗时",
  ],
  "Без перезагрузки": ["Uptime", "运行时间"],
  "Ресурсы шлюза": ["Gateway resources", "网关资源"],
  "Загрузите цепочку PEM и закрытый ключ ECDSA P-384. Подпись сертификата должна быть ECDSA SHA-384. Сертификат шлюзов сохранится.":
    [
      "Upload the PEM chain and ECDSA P-384 private key. The certificate signature must be ECDSA SHA-384. The gateway certificate stays unchanged.",
      "上传 PEM 证书链和 ECDSA P-384 私钥。证书签名须为 ECDSA SHA-384。网关证书保持不变。",
    ],
  "После удаления используйте netaro.internal для входа в панель.": [
    "Use netaro.internal to sign in after removal.",
    "删除后请使用 netaro.internal 登录。",
  ],
  "Этот HTTPS-адрес используется для ссылок Telegram. Оставьте поле пустым для отключения.":
    [
      "This HTTPS address is used for Telegram links. Leave blank to disable.",
      "该 HTTPS 地址用于 Telegram 链接。留空可禁用。",
    ],
  "Цепочка сертификатов": ["Certificate chain", "证书链"],
  "Закрытый ключ": ["Private key", "私钥"],
  "Публичный адрес": ["Public address", "公共地址"],
  "Проверьте файлы PEM. Общий размер до 64 KiB.": [
    "Check the PEM files. Maximum combined size is 64 KiB.",
    "检查 PEM 文件。总大小不能超过 64 KiB。",
  ],

  "Загрузить сертификат": ["Upload certificate", "上传证书"],
  "Удалить сертификат": ["Remove certificate", "删除证书"],
  "Скачать отчёт": ["Download report", "下载报告"],
  "Сменить пароль": ["Change password", "更改密码"],
  "Сохраните новый пароль и повторите его в течение пяти минут. После подтверждения прежний пароль перестанет действовать. Все сеансы завершатся.":
    [
      "Save the new password and repeat it within five minutes. After confirmation the previous password will stop working. All sessions will end.",
      "保存新密码并在五分钟内再次输入。确认后，旧密码将失效，所有会话将结束。",
    ],
  "Срок в секундах Unix. Оставьте поле пустым, чтобы снять ограничение.": [
    "Expiration in Unix seconds. Leave blank to remove the expiration date.",
    "以 Unix 秒表示的到期时间。留空可取消到期时间。",
  ],
  "Проверьте срок доступа.": ["Check the expiration date.", "请检查到期时间。"],
  "Время UTC. Оставьте поле пустым, чтобы снять ограничение.": [
    "UTC time. Leave blank to remove the expiration date.",
    "UTC 时间。留空可取消到期时间。",
  ],

  "Имя, устройство или IP": ["Name, device or IP", "名称、设备或 IP"],
  "Устройств {0} · Профилей {1}": [
    "Devices {0} · Profiles {1}",
    "设备 {0} · 配置 {1}",
  ],
  "Нет профилей": ["No profiles", "暂无配置"],
  "Нет устройств": ["No devices", "暂无设备"],
  "Доступно профилей": ["Available profiles", "可用配置"],
  "Сначала включите пользователя.": [
    "Enable the user first.",
    "请先启用用户。",
  ],
  "Чтобы вернуть доступ, включите устройство. IP и ключи сохранены.": [
    "Enable the device to restore access. IP addresses and keys are preserved.",
    "启用设备即可恢复访问。IP 地址和密钥已保留。",
  ],
  "Отключён пользователь": ["User disabled", "用户已禁用"],
  "Отключено устройство": ["Device disabled", "设备已禁用"],
  "Истёк срок пользователя": ["User access expired", "用户权限已到期"],
  "Истёк срок устройства": ["Device access expired", "设备权限已到期"],
  "Истёк срок доступа на шлюзе": ["Gateway access expired", "网关权限已到期"],
  "Профиль на паузе": ["Profile paused", "配置已暂停"],
  "Причина отключения неизвестна": [
    "Reason for suspension unknown",
    "停用原因未知",
  ],
  "Сервер остановлен": ["Server stopped", "服务器已停止"],
  "Исчерпан лимит пользователя на шлюзе «{0}» за календарный месяц (UTC)": [
    "User limit reached on gateway “{0}” for the calendar month (UTC)",
    "用户在网关“{0}”上的自然月限额已用尽（UTC）",
  ],
  "0 снимает лимит трафика. Дата окончания доступа сохраняется. Между замерами возможен перерасход.":
    [
      "0 removes the traffic limit. The access expiry date still applies. Usage may exceed the limit between measurements.",
      "0 表示取消流量限制。访问到期日仍然有效。两次计量之间的用量可能超过限额。",
    ],
  "Создать «{0}»": ["Create “{0}”", "新建“{0}”"],
  "До подтверждения недоступным шлюзом прежний доступ может сохраняться.": [
    "Previous access may continue until the unreachable gateway confirms the change.",
    "在离线网关确认更改之前，原有访问权限可能仍然有效。",
  ],
  "Запись не найдена. Возможно, она удалена или перенесена в архив.": [
    "Record not found. It may have been deleted or archived.",
    "未找到记录。它可能已被删除或归档。",
  ],
  "Скрыто фильтрами, но будет изменено: {0}": [
    "Hidden by filters but included in this change: {0}",
    "被筛选条件隐藏但仍将更改的数量：{0}",
  ],
  "Применение изменений": ["Applying changes", "正在应用更改"],
  "Ожидается подтверждение общего лимита": [
    "Waiting for global limit confirmation",
    "正在等待全局限额确认",
  ],
  "Нет точных данных о расходе": ["Usage data uncertain", "用量数据不确定"],
  "Требуется сверка времени": ["Clock confirmation required", "需要校对时间"],
  "Ожидается замер трафика": [
    "Waiting for traffic measurement",
    "正在等待流量测量",
  ],
  "Срок доступа истёк": ["Access expired", "访问已到期"],
  "Истекло разрешение шлюза": ["Gateway permission expired", "网关授权已过期"],
  "Для этого устройства уже есть профиль на выбранном сервере.": [
    "This device already has a profile on the selected server.",
    "此设备在所选服务器上已有配置。",
  ],
  "Открыть профиль": ["Open profile", "打开配置"],
  "Будут отключены": ["Will be disabled", "将停用"],
  "Связанные профили": ["Related profiles", "关联配置"],
  "Изменения вступят в силу после подтверждения шлюзами. Отдельные паузы сохранятся.":
    [
      "Changes take effect once gateways confirm. Individual pauses remain in effect.",
      "更改将在网关确认后生效。单独暂停的配置将保持暂停。",
    ],
  "Единица измерения": ["Unit", "单位"],
  "Общий лимит в месяц": ["Global monthly limit", "每月全局限额"],
  "0 — без лимита. Между замерами возможен перерасход.": [
    "0 for unlimited. Usage may exceed the limit between measurements.",
    "0 表示无限制。两次计量之间的用量可能超过限额。",
  ],
  "Лимит на шлюзе в месяц": ["Monthly gateway limit", "网关每月限额"],
  "Доступ на этом шлюзе до": [
    "Access on this gateway until",
    "此网关访问截止时间",
  ],
  "Укажите целое число байтов в допустимом диапазоне.": [
    "Enter a whole number of bytes within the supported range.",
    "请输入有效范围内的整数字节数。",
  ],
  "Состав или настройки шлюзов изменились. Откройте подтверждение заново.": [
    "Gateways or settings changed. Reopen the confirmation.",
    "网关或设置已更改。请重新打开确认窗口。",
  ],
  "Пользователь с таким именем уже существует. Выберите его в списке.": [
    "A user with this name exists. Select them from the list.",
    "已存在同名用户。请从列表中选择。",
  ],
  "Создать ключ API": ["Create API key", "创建 API 密钥"],

  "Привязать Telegram": ["Link Telegram", "绑定 Telegram"],
  "Владелец этого Telegram ID сможет скачать и отозвать профили пользователя.":
    [
      "This Telegram ID will be able to download and revoke this user's profiles.",
      "此 Telegram ID 将可以下载和撤销该用户的配置。",
    ],
  "Отвязать Telegram": ["Unlink Telegram", "解绑 Telegram"],
  "Отозвать ключ API": ["Revoke API key", "撤销 API 密钥"],

  Группа: ["Group", "组"],

  "Проверьте адрес и состояние шлюза.": [
    "Check the address and gateway status.",
    "请检查地址和网关状态。",
  ],

  "Одноразовая ссылка": ["One-time link", "一次性链接"],
  "Слишком много попыток. Повторите позже.": [
    "Too many attempts. Try again later.",
    "尝试次数过多。请稍后重试。",
  ],
  "Проверьте пароль и код входа.": [
    "Check your password and sign-in code.",
    "请检查密码和登录验证码。",
  ],
  "Вход в Netaro": ["Sign in to Netaro", "登录 Netaro"],
  "Скрыть пароль": ["Hide password", "隐藏密码"],
  "Показать пароль": ["Show password", "显示密码"],
  Войти: ["Sign in", "登录"],
  "Ссылка на профиль {0} действует пять минут. Передавайте её только владельцу.":
    [
      "The link to profile {0} is valid for five minutes. Share it only with its owner.",
      "配置 {0} 的链接有效期为五分钟。请仅与所有者分享。",
    ],
  Создать: ["Create", "创建"],
  "Включить TOTP": ["Enable TOTP", "启用 TOTP"],
  "После изменения все сеансы завершатся. Для следующего входа дождитесь нового кода.":
    [
      "All sessions will end. Wait for a new code before signing in again.",
      "所有会话将结束。请等待新验证码后再次登录。",
    ],

  "Имя шлюза": ["Gateway name", "网关名称"],
  "Подключить шлюз": ["Connect a gateway", "连接网关"],
  "Передайте файл агенту через netaro join. Приглашение действует 10 минут и используется один раз.":
    [
      "Pass the file to the agent with netaro join. The single-use invitation expires in 10 minutes.",
      "通过 netaro join 将文件传给代理。一次性邀请在 10 分钟后过期。",
    ],
  "Скачать копию мастера": ["Download master backup", "下载主控备份"],
  "Скачать приглашение": ["Download invitation", "下载邀请"],
  "Отозвать приглашение": ["Revoke invitation", "撤销邀请"],
  Скорость: ["Speed", "速率"],
  "Средняя скорость между измерениями шлюза": [
    "Average speed between gateway measurements",
    "网关测量之间的平均速率",
  ],
  "Для графика нужны два последовательных измерения.": [
    "The chart needs two consecutive measurements.",
    "图表需要两次连续测量。",
  ],
  "Изменения кластера": ["Cluster changes", "集群更改"],

  "Включить пользователя": ["Enable user", "启用用户"],
  "Включить устройство": ["Enable device", "启用设备"],
  "Сменить политику": ["Change policy", "更改策略"],

  "Расширенные параметры": ["Advanced options", "高级设置"],
  "Назначение / CIDR": ["Destination / CIDR", "目标 / CIDR"],

  "Протоколы, адреса и порты шлюза.": [
    "Protocols, addresses and ports on this gateway.",
    "网关协议、地址和端口。",
  ],

  "Мастер принял изменение": [
    "Change accepted by the master",
    "主节点已接受更改",
  ],

  "Подключите первый шлюз": ["Connect your first gateway", "连接第一个网关"],
  "На мастере создайте приглашение командой netaro invite и передайте его агенту через netaro join.":
    [
      "Run netaro invite on the master and pass the invitation to netaro join on the agent.",
      "在主节点运行 netaro invite，再通过代理的 netaro join 传入邀请。",
    ],

  "Ничего не найдено": ["Nothing found", "未找到结果"],

  "Последний отчёт": ["Latest report", "最近报告"],

  "Принято клиентом": ["Received by client", "客户端接收"],
  "Передано клиентом": ["Sent by client", "客户端发送"],
  Принято: ["Received", "已接收"],

  "Добавить сервер": ["Add server", "添加服务器"],
  "Сначала добавьте объект для поля «{0}».": [
    "First add an entry for “{0}”.",
    "请先添加“{0}”所需的条目。",
  ],
  "Общий лимит": ["Global limit", "全局限额"],
  "Срок пользователя": ["User expiry", "用户到期时间"],
  "Отключить пользователя": ["Disable user", "禁用用户"],
  "Срок устройства": ["Device expiry", "设备到期时间"],
  "Отключить устройство": ["Disable device", "禁用设备"],
  Запустить: ["Start", "启动"],
  Остановить: ["Stop", "停止"],
  "Изменить порт": ["Change port", "更改端口"],
  "Настроить подключения": ["Configure listeners", "配置监听"],
  "Настроить IPv6": ["Configure IPv6", "配置 IPv6"],

  "Повторить применение": ["Retry deployment", "重新应用"],

  "Отчёт устарел или шлюз ещё применяет изменения.": [
    "The report is stale or the gateway is still applying changes.",
    "报告已过期或网关仍在应用更改。",
  ],
  "Нет шлюзов": ["No gateways", "暂无网关"],

  Применено: ["Applied", "已应用"],

  Сервер: ["Server", "服务器"],

  "На шлюзе": ["On gateway", "网关上"],
  "IP интерфейса": ["Interface IP", "接口 IP"],
  "Нет измерений": ["No measurements", "暂无测量数据"],
  Ресурс: ["Resource", "资源"],
  "Граница учёта": ["Accounting boundary", "计量边界"],
  "Причина ограничения": ["Restriction reason", "限制原因"],
  Блокировка: ["Block reason", "阻止原因"],
  "Нет заданий": ["No tasks", "暂无任务"],
  "Создать копию шлюза": ["Back up gateway", "备份网关"],

  "Журнал заданий": ["Task log", "任务日志"],
  "Исключить шлюз без подтверждения остановки": [
    "Exclude gateway without confirming shutdown",
    "未确认停止即移除网关",
  ],
  "Исключить шлюз": ["Exclude gateway", "移除网关"],
  "Не удалось получить данные мастера. HTTP": [
    "Failed to load master data. HTTP",
    "无法加载主节点数据。HTTP",
  ],
  "IPv6 туннеля /64": ["Tunnel IPv6 /64", "隧道 IPv6 /64"],

  "Только адреса из доменов": [
    "Only addresses from domains",
    "仅限域名解析地址",
  ],

  "Публичный IP": ["Public IP", "公网 IP"],
  "Подобрать порт автоматически": ["Pick a port automatically", "自动选择端口"],
  "Локальный IP": ["Local IP", "本地 IP"],
  "Все адреса": ["All addresses", "所有地址"],
  "Внутренний порт UDP": ["Internal UDP port", "内部 UDP 端口"],
  "Резервные назначения · JSON": ["Fallback targets · JSON", "备用目标 · JSON"],
  "IPv4 клиента": ["Client IPv4", "客户端 IPv4"],
  "IPv6 клиента": ["Client IPv6", "客户端 IPv6"],
  "IPv4 интерфейса / CIDR": ["Interface IPv4 / CIDR", "接口 IPv4 / CIDR"],
  "IP и порт выхода": ["Exit IP and port", "出口 IP 和端口"],
  "Публичный ключ": ["Public key", "公钥"],
  "Reserved · массив из трёх байтов": [
    "Reserved · three-byte array",
    "Reserved · 三字节数组",
  ],
  "Адрес Reality · IP:443": [
    "Reality address · IP:443",
    "Reality 地址 · IP:443",
  ],
  "Не удалось выполнить операцию": ["Operation failed", "操作失败"],
  "Переместить выше": ["Move up", "上移"],
  "Переместить ниже": ["Move down", "下移"],
  "Меняйте порядок кнопками со стрелками.": [
    "Use the arrows to reorder.",
    "使用箭头调整顺序。",
  ],
  Ещё: ["More", "更多"],

  Порядок: ["Order", "顺序"],
  "Интервал обновления подписки, h": [
    "Subscription refresh interval, hours",
    "订阅刷新间隔（小时）",
  ],
  "Общий интервал автообновления": [
    "Shared refresh interval",
    "使用通用自动更新间隔",
  ],
  "Время между проверками обновлений. Пустое поле — общий интервал для списков. 24 часа — раз в сутки.":
    [
      "Time between update checks. Leave blank to use the shared list interval. 24 hours means once a day.",
      "检查更新的间隔。留空使用列表的通用间隔。24 小时表示每天一次。",
    ],
  "Интернет шлюза": ["Gateway internet", "网关互联网"],
  "Этот выбор определяет путь загрузки файлов подписки. «Интернет шлюза» не использует настроенные выходы.":
    [
      "This selects how subscription files are downloaded. Gateway internet does not use configured exits.",
      "此选项决定订阅文件的下载路径。“网关互联网”不使用已配置的 VPN 出口。",
    ],
  "Для балансировки добавьте и включите минимум два выхода.": [
    "Add and enable at least two exits to balance clients.",
    "请添加并启用至少两个出口以进行负载均衡。",
  ],
  "Клиенты распределяются между выбранными выходами.": [
    "Clients are distributed across the selected exits.",
    "客户端在所选出口之间分配。",
  ],
  "Выберите минимум два включённых выхода для балансировки.": [
    "Select at least two enabled exits for balancing.",
    "请至少选择两个已启用的出口进行负载均衡。",
  ],
  "Отпустите, чтобы переместить на позицию {0}": [
    "Drop to move to position {0}",
    "松开以移至第 {0} 位",
  ],
  "Сохраняем порядок…": ["Saving order…", "正在保存顺序…"],
  "Правило перемещено на позицию {0}.": [
    "Rule moved to position {0}.",
    "规则已移至第 {0} 位。",
  ],
  "Список без названия": ["Unnamed list", "未命名列表"],
  "Список недоступен": ["List unavailable", "列表不可用"],
  "Переместить строку «{0}»": ["Move row “{0}”", "移动“{0}”行"],
  "Перетащите строку. Клавиши ↑ и ↓ меняют порядок.": [
    "Drag the row, or use the ↑ and ↓ keys to change its position.",
    "拖动此行，或使用 ↑ 和 ↓ 键调整顺序。",
  ],
  "До пяти клиентов с наибольшим объёмом трафика по правилу за текущий месяц.":
    [
      "Up to five clients with the most traffic through this rule this month.",
      "本月使用此规则流量最多的五个客户端。",
    ],
  "Трафик ещё не зарегистрирован": ["No traffic recorded yet", "尚未记录流量"],
  "Здесь появятся клиенты и объём данных, когда их соединения пройдут через это правило.":
    [
      "Clients and their traffic will appear here once their connections use this rule.",
      "当客户端连接使用此规则时，此处会显示客户端及其流量。",
    ],
  Закрыто: ["Closed", "已关闭"],
  "Инцидент закрыт": ["Incident closed", "事件已关闭"],
  "Восстановление ещё не подтверждено": [
    "Recovery has not been confirmed yet",
    "恢复尚未得到确认",
  ],
  "Восстановление подтверждено {0}.": [
    "Recovery confirmed at {0}.",
    "恢复已于 {0} 得到确认。",
  ],
  "Последнее событие не содержит подтверждения восстановления.": [
    "The latest event does not confirm recovery.",
    "最新事件未确认恢复。",
  ],
  "Шлюз требует внимания": ["Gateway needs attention", "网关需要处理"],
  "Проверьте состояние сервера и применение маршрутизации.": [
    "Check the server status and routing configuration.",
    "请检查服务器状态和路由配置。",
  ],
  "Обновление карты приостановлено": ["Map updates paused", "地图更新已暂停"],
  "Не удалось обновить события": ["Could not refresh events", "无法刷新事件"],
  "Не удалось обновить клиентов": [
    "Could not refresh clients",
    "无法刷新客户端",
  ],
  "Последние данные: {0}. Подключаемся снова…": [
    "Last update: {0}. Reconnecting…",
    "上次更新：{0}。正在重新连接…",
  ],
  "Подключаемся к панели. Данные ещё не получены.": [
    "Connecting to the panel. No data received yet.",
    "正在连接面板。尚未收到数据。",
  ],
  "Последние события": ["Recent events", "最近事件"],
  "Журнал событий": ["Event log", "事件日志"],
  Восстановлено: ["Recovered", "已恢复"],
  "Событие журнала": ["Past event", "历史事件"],
  "AmneziaWG стал недоступен.": [
    "AmneziaWG became unavailable.",
    "AmneziaWG 已不可用。",
  ],
  "Доступность AmneziaWG восстановлена.": [
    "AmneziaWG is available again.",
    "AmneziaWG 已恢复可用。",
  ],
  "Введите шестизначный код.": [
    "Enter the six-digit code.",
    "请输入六位数验证码。",
  ],
  "Шаг значения — {0}.": ["Use increments of {0}.", "步长为 {0}。"],
  "Максимальное значение — {0}.": [
    "The maximum value is {0}.",
    "最大值为 {0}。",
  ],
  "Минимальное значение — {0}.": [
    "The minimum value is {0}.",
    "最小值为 {0}。",
  ],
  "Установите флажок для продолжения.": [
    "Check this box to continue.",
    "请勾选此项后继续。",
  ],
  "Заполните это поле.": ["Fill in this field.", "请填写此字段。"],
  "Выберите файл.": ["Choose a file.", "请选择文件。"],
  "Введите число.": ["Enter a number.", "请输入数字。"],
  "Введите дату полностью.": ["Enter a complete date.", "请输入完整的日期。"],
  "Шлюз не поддерживает поэтапное обновление.": [
    "The gateway does not support staged updates.",
    "网关不支持分阶段更新。",
  ],
  "Тест завершён на всех шлюзах. Версии не изменились.": [
    "Test completed on all gateways. Versions are unchanged.",
    "所有网关测试完成，版本未变。",
  ],

  "Поэтапное обновление": ["Staged update", "分阶段更新"],
  "Шлюз не готов или режимы работы шлюзов различаются.": [
    "The gateway is not ready or the gateway modes differ.",
    "网关未就绪或运行模式不同。",
  ],
  "Установка ещё выполняется. Проверьте результат позже.": [
    "Installation in progress. Check again later.",
    "正在安装，请稍后检查。",
  ],
  "Успешная установка не подтверждена. Проверьте журнал операций.": [
    "Installation success is unconfirmed. Check the operation log.",
    "尚未确认安装成功，请检查操作日志。",
  ],
  "Версия или номер установки не совпадает с планом. Обновление остановлено.": [
    "The version or installation ID differs from the plan. Rollout stopped.",
    "版本或安装编号与计划不符，已停止后续更新。",
  ],
  "План устарел. Завершите его и начните заново.": [
    "This plan is out of date. End it and start again.",
    "计划已过期，请结束后重新开始。",
  ],
  "Все шлюзы проверены. Установлена версия {0}.": [
    "All gateways verified on version {0}.",
    "所有网关均已验证，版本为 {0}。",
  ],
  "Для шлюза «{0}» нет подходящего релиза. Проверьте источник и версию.": [
    "No matching release for {0}. Check the source and version.",
    "网关“{0}”没有匹配的发行版，请检查来源和版本。",
  ],
  "Шаг {0} из {1} · {2}": [
    "Step {0} of {1} · {2}",
    "第 {0} 步，共 {1} 步 · {2}",
  ],
  "Демонстрация. Шлюз выполнит тестовую установку без замены версии.": [
    "Demo. The gateway simulates installation without changing the version.",
    "演示模式。网关将模拟安装，版本保持不变。",
  ],
  "Обновится только выбранный шлюз. Возможен краткий перерыв связи.": [
    "Only this gateway will update. Connections may drop briefly.",
    "只更新选定网关，连接可能短暂中断。",
  ],
  Проверены: ["Verified", "已验证"],
  "Останутся без изменений": ["Unchanged in this step", "本步不更新"],
  "Запустить тест на шлюзе": ["Run gateway test", "运行网关测试"],
  "Запрос отправлен на шлюз «{0}». Проверьте результат перед продолжением.": [
    "Request sent to {0}. Check the result before continuing.",
    "请求已发送至网关“{0}”。请先检查结果再继续。",
  ],
  "Проверить результат": ["Check result", "检查结果"],
  "Начать поэтапно": ["Start staged update", "开始分阶段更新"],
  "Завершить план?": ["End the plan?", "结束计划？"],
  "Текущая установка продолжится. Новые установки не запустятся.": [
    "The current installation will continue. No further installations will start.",
    "当前安装将继续，不会启动后续安装。",
  ],
  "Завершить план": ["End plan", "结束计划"],
  "Разделы: {0}": ["Sections: {0}", "{0}分区"],
  Навигация: ["Navigation", "导航"],

  Обзор: ["Overview", "概览"],

  Клиенты: ["Clients", "客户端"],
  "Устройства и VPN-профили.": [
    "Devices and VPN profiles.",
    "设备和 VPN 配置文件。",
  ],
  Пользователи: ["Users", "用户"],
  "Пользователи и доступ их устройств.": [
    "Users and their device access.",
    "用户及其设备的访问权限。",
  ],
  Шлюзы: ["Gateways", "网关"],
  "Состояние и управление шлюзами.": [
    "Monitor and manage gateways.",
    "查看和管理网关。",
  ],
  "VPN-сервер": ["VPN server", "VPN 服务器"],

  Выходы: ["Exits", "出口"],
  "Туннели и прокси для исходящего трафика.": [
    "Tunnels and proxies for outbound traffic.",
    "用于出站流量的隧道和代理。",
  ],
  Маршрутизация: ["Routing", "路由"],
  "Правила передачи трафика и списки назначений.": [
    "Traffic rules and destination lists.",
    "流量规则和目标列表。",
  ],
  Трафик: ["Traffic", "流量"],

  Журнал: ["Activity log", "活动日志"],

  Настройки: ["Settings", "设置"],

  "Настройки кластера": ["Cluster settings", "集群设置"],
  "API и интеграции": ["API and integrations", "API 和集成"],

  "Настройки пользователя": ["User settings", "用户设置"],

  Сеть: ["Network", "网络"],
  Шлюз: ["Gateway", "网关"],
  Мониторинг: ["Monitoring", "监控"],
  Управление: ["Management", "管理"],
  "Загрузка процессора, занятая память и время ответа мастера.": [
    "CPU usage, memory usage and master response time.",
    "CPU 使用率、内存占用和主控响应时间。",
  ],

  "Резервные копии": ["Backups", "备份"],
  Обслуживание: ["Maintenance", "维护"],
  Безопасность: ["Security", "安全"],
  "Язык интерфейса": ["Interface language", "界面语言"],
  Сессии: ["Sessions", "会话"],
  "Правила клиентов": ["Client rules", "客户端规则"],
  Операции: ["Operations", "操作"],
  Списки: ["Lists", "列表"],
  "Проверка маршрута": ["Route check", "路由检查"],
  Адреса: ["Addresses", "地址"],

  "Код TOTP": ["TOTP code", "TOTP 验证码"],
  "Проверяем…": ["Checking…", "正在验证…"],

  "Ничего не найдено. Измените запрос.": [
    "No matches. Try another search.",
    "未找到匹配项。请更改搜索条件。",
  ],

  Разделы: ["Sections", "页面"],

  Деморежим: ["Demo mode", "演示模式"],
  "Добавить выход": ["Add exit", "添加出口"],
  "Пригласить шлюз": ["Invite gateway", "邀请网关"],
  "Добавить пользователя": ["Add user", "添加用户"],
  "К содержимому": ["Skip to content", "跳至内容"],
  "Netaro, обзор": ["Netaro overview", "Netaro 概览"],
  "Разделы панели": ["Console navigation", "控制台导航"],
  "Администратор, меню": ["Administrator menu", "管理员菜单"],
  Администратор: ["Administrator", "管理员"],
  Выйти: ["Sign out", "退出登录"],
  "Переключить боковую панель": ["Toggle sidebar", "切换侧边栏"],
  "Светлая тема": ["Light mode", "浅色模式"],
  "Тёмная тема": ["Dark mode", "深色模式"],
  "Обновить данные": ["Refresh data", "刷新数据"],
  "Поиск и действия": ["Search and actions", "搜索和操作"],

  Добавить: ["Add", "添加"],
  "Сессия истекла. Войдите снова.": [
    "Your session expired. Sign in again.",
    "会话已过期。请重新登录。",
  ],

  "Конфликт конфигураций": ["Configuration conflict", "配置冲突"],
  "В сети": ["Online", "在线"],
  Доступен: ["Available", "可用"],
  "В норме": ["Healthy", "正常"],
  Работает: ["Running", "运行中"],
  Включён: ["Enabled", "已启用"],
  Успешно: ["Succeeded", "成功"],
  "Не в сети": ["Offline", "离线"],
  Отключён: ["Disabled", "已停用"],
  Остановлен: ["Stopped", "已停止"],
  Подключается: ["Connecting", "连接中"],
  Запускается: ["Starting", "启动中"],
  "В очереди": ["Queued", "排队中"],
  "Результат не подтверждён": ["Result unconfirmed", "结果未确认"],
  Ограничен: ["Degraded", "性能受限"],
  Устарел: ["Out of date", "已过期"],
  Внимание: ["Warning", "警告"],
  Ошибка: ["Error", "错误"],
  Недоступен: ["Unavailable", "不可用"],
  Информация: ["Information", "信息"],
  "Нет данных": ["No data", "暂无数据"],
  "Здесь пока пусто": ["Nothing here yet", "暂无内容"],
  Повторить: ["Retry", "重试"],
  "Загрузка данных": ["Loading data", "正在加载数据"],
  "Поиск…": ["Search…", "搜索…"],
  "Очистить поиск": ["Clear search", "清除搜索"],
  Действия: ["Actions", "操作"],
  "Действия: {0}": ["Actions for {0}", "{0} 的操作"],
  "Всего: {0}": ["Total: {0}", "共 {0} 条"],
  Страницы: ["Pages", "分页"],
  Назад: ["Previous", "上一页"],
  Далее: ["Next", "下一页"],
  "Проверьте JSON в поле «{0}».": [
    "Check the JSON in “{0}”.",
    "请检查“{0}”中的 JSON。",
  ],
  "Пароли не совпадают. Повторите новый пароль.": [
    "Passwords do not match. Enter the new password again.",
    "两次输入的密码不一致。请再次输入新密码。",
  ],
  "Нет доступных вариантов": ["No options available", "暂无可选项"],
  "Закрыть без сохранения изменений?": [
    "Discard unsaved changes?",
    "要放弃未保存的更改吗？",
  ],
  "Продолжить редактирование": ["Keep editing", "继续编辑"],
  "Закрыть без сохранения": ["Discard changes", "放弃更改"],
  Отмена: ["Cancel", "取消"],
  Закрыть: ["Close", "关闭"],
  "Выполняется…": ["Working…", "正在处理…"],
  Сохранить: ["Save", "保存"],
  "Список изменился. Откройте первую страницу.": [
    "The list has changed. Go back to the first page.",
    "列表已更改。请返回第一页。",
  ],
  "Настройки изменились на сервере. Закройте форму и откройте её заново, чтобы увидеть актуальные значения.":
    [
      "Settings changed on the server. Close and reopen the form to see the latest values.",
      "服务器上的设置已更改。请关闭并重新打开表单以查看最新值。",
    ],
  "Выберите доступный выход для этого маршрута.": [
    "Select an available exit for this route.",
    "请为此路由选择可用出口。",
  ],
  "Для ключей доступа откройте панель по имени хоста. На локальном стенде используйте localhost.":
    [
      "Open the console using its hostname to use passkeys. Use localhost for local testing.",
      "请通过主机名打开控制台以使用通行密钥。本地测试请使用 localhost。",
    ],
  "Сервер не смог выполнить запрос.": [
    "The server could not process the request.",
    "服务器无法处理请求。",
  ],
  "Проверьте значение указанного поля.": [
    "Check the highlighted field.",
    "请检查标记的字段。",
  ],
  "Объект не найден.": ["Item not found.", "未找到该项。"],
  "VPN-сервер недоступен.": ["VPN server unavailable.", "VPN 服务器不可用。"],
  "Telegram отклонил токен бота. Проверьте его в настройках.": [
    "Telegram rejected the bot token. Check it in settings.",
    "Telegram 拒绝了机器人令牌。请在设置中检查。",
  ],
  "Telegram отклонил сообщение. Проверьте Chat ID и доступ бота к чату.": [
    "Telegram rejected the message. Check the chat ID and the bot’s access to the chat.",
    "Telegram 拒绝了消息。请检查聊天 ID 和机器人权限。",
  ],
  "Telegram ограничил частоту отправки. Повторите позже.": [
    "Telegram rate limit reached. Try again later.",
    "已达到 Telegram 发送频率限制。请稍后重试。",
  ],
  "Telegram отклонил тестовое сообщение.": [
    "Telegram rejected the test message.",
    "Telegram 拒绝了测试消息。",
  ],
  "Шлюз не получил подтверждение. Проверьте чат и выбранный выход перед повторной отправкой.":
    [
      "No confirmation from the gateway. Check the chat and selected exit before resending.",
      "网关未收到确认。请检查聊天和所选出口后再发送。",
    ],
  "Автоматический выпуск HTTPS-сертификата недоступен при текущей конфигурации.":
    [
      "Automatic HTTPS certificate issuance is unavailable with these settings.",
      "当前设置不支持自动签发 HTTPS 证书。",
    ],
  "ACME не подтвердил выпуск сертификата. Подробности указаны в состоянии HTTPS.":
    [
      "ACME did not confirm issuance. Check HTTPS status for details.",
      "ACME 未确认签发证书。请查看 HTTPS 状态。",
    ],
  "Выход сейчас недоступен.": [
    "This exit is currently unavailable.",
    "此出口当前不可用。",
  ],
  "Шлюз не смог подтвердить доступность выхода.": [
    "The gateway could not confirm exit availability.",
    "网关无法确认出口是否可用。",
  ],
  "Эта операция уже выполняется.": [
    "This operation is already in progress.",
    "此操作正在进行中。",
  ],
  "Ключ операции относится к предыдущему подключению. Проверьте журнал операций.":
    [
      "The operation key belongs to a previous connection. Check the operations log.",
      "操作密钥属于之前的连接。请查看操作日志。",
    ],
  "Подтверждение от узла потеряно. Проверьте состояние в списке операций.": [
    "Node confirmation was lost. Check the operation status in the log.",
    "未收到节点确认。请在日志中查看操作状态。",
  ],
  "Ошибка сервера ({0})": ["Server error ({0})", "服务器错误（{0}）"],
  "Запрос завершился ошибкой HTTP {0}": [
    "Request failed with HTTP {0}",
    "请求失败，HTTP {0}",
  ],
  "Не удалось завершить действие.": [
    "Could not complete the action.",
    "无法完成操作。",
  ],
  "Сервер вернул ответ в неожиданном формате.": [
    "The server returned an unexpected response format.",
    "服务器返回了意外的响应格式。",
  ],
  "Обновите данные и проверьте, выполнилось ли действие.": [
    "Refresh and check whether the action completed.",
    "请刷新并检查操作是否已完成。",
  ],
  "Повторите запрос.": ["Try again.", "请重试。"],
  "Сервер не ответил вовремя. {0}": [
    "The server timed out. {0}",
    "服务器响应超时。{0}",
  ],
  "Не удалось связаться с сервером. {0}": [
    "Could not reach the server. {0}",
    "无法连接服务器。{0}",
  ],
  "Не удалось загрузить защищённое соединение с Netaro.": [
    "Could not establish a secure connection to Netaro.",
    "无法与 Netaro 建立安全连接。",
  ],
  "Проверьте пароль и код подтверждения.": [
    "Check the password and verification code.",
    "请检查密码和验证码。",
  ],
  "Сервер вернул недопустимый адрес операции.": [
    "The server returned an invalid operation URL.",
    "服务器返回的操作地址无效。",
  ],
  "Узел ещё выполняет операцию. Проверьте её в журнале операций.": [
    "The node is still processing the operation. Check the operations log.",
    "节点仍在处理此操作。请查看操作日志。",
  ],
  "Браузер не поддерживает вход с ключом доступа.": [
    "This browser does not support passkeys.",
    "此浏览器不支持通行密钥。",
  ],
  "Вход с ключом доступа отменён.": [
    "Passkey sign-in canceled.",
    "已取消通行密钥登录。",
  ],
  "0 B": ["0 B", "0 B"],
  B: ["B", "B"],
  KiB: ["KiB", "KiB"],
  MiB: ["MiB", "MiB"],
  GiB: ["GiB", "GiB"],
  TiB: ["TiB", "TiB"],
  PiB: ["PiB", "PiB"],

  "Прямой выход": ["Direct exit", "直连出口"],
  Выход: ["Exit", "出口"],
  "Масштаб карты": ["Map zoom", "地图缩放"],
  "Уменьшить карту": ["Zoom out on the map", "缩小地图"],
  Уменьшить: ["Zoom out", "缩小"],
  "Сбросить масштаб": ["Reset zoom", "重置缩放"],
  "Увеличить карту": ["Zoom in on the map", "放大地图"],
  Увеличить: ["Zoom in", "放大"],
  "Прямое интернет-соединение": [
    "Direct internet connection",
    "直接连接互联网",
  ],
  "Измерения выбранного выхода": [
    "Measurements for the selected exit",
    "所选出口的测量数据",
  ],
  " · Демотрафик": [" · Demo traffic", " · 演示流量"],
  "Период трафика": ["Traffic period", "流量统计时段"],
  "3 часа": ["3 hours", "3 小时"],
  "6 часов": ["6 hours", "6 小时"],
  "{0} д {1} ч": ["{0} d {1} h", "{0} 天 {1} 小时"],
  "{0} ч {1} мин": ["{0} h {1} min", "{0} 小时 {1} 分钟"],
  "{0} мин": ["{0} min", "{0} 分钟"],
  "{0} мс": ["{0} ms", "{0} 毫秒"],
  "15 минут": ["15 minutes", "15 分钟"],
  "1 час": ["1 hour", "1 小时"],
  "24 часа": ["24 hours", "24 小时"],
  "7 дней": ["7 days", "7 天"],
  "Точки графика": ["Data points", "数据点"],
  "Шаг · {0}": ["Step · {0}", "间隔 · {0}"],
  "{0} s": ["{0} s", "{0} s"],
  "{0} min": ["{0} min", "{0} min"],
  "30 дней": ["30 days", "30 天"],
  "Час для детализации": ["Hour to inspect", "查看小时详情"],
  "Весь период": ["Entire period", "整个时段"],
  "Выберите шлюз": ["Select a gateway", "选择网关"],
  "История трафика выключена": ["Traffic history is off", "流量历史记录已关闭"],
  "За этот период нет измерений": [
    "No measurements for this period",
    "此时段暂无测量数据",
  ],
  "Сводка по шлюзам": ["Gateway summary", "网关概况"],
  "На связи": ["Connected", "已连接"],
  из: ["of", "/"],
  "За месяц": ["This month", "本月"],
  "Нет полных данных": ["Incomplete data", "数据不完整"],
  "Клиентов в сети": ["Online clients", "在线客户端"],
  Приём: ["Received", "接收"],
  "/s": ["/s", "/s"],
  Передача: ["Sent", "发送"],
  Интернет: ["Internet", "互联网"],
  "Топология сети": ["Network topology", "网络拓扑"],
  "Устаревшие данные": ["Outdated data", "数据已过期"],
  "Нет связи": ["Disconnected", "连接中断"],
  "Карта шлюза": ["Gateway map", "网关地图"],
  "Клиент или IP": ["Client or IP", "客户端或 IP"],

  "На первую страницу": ["First page", "第一页"],
  "Детали объекта": ["Item details", "对象详情"],
  "VPN-шлюз": ["VPN gateway", "VPN 网关"],
  "VPN-клиент": ["VPN client", "VPN 客户端"],
  "Выход в Интернет": ["Internet exit", "互联网出口"],
  Интерфейс: ["Interface", "接口"],
  Адрес: ["Address", "地址"],
  "Клиенты в сети": ["Online clients", "在线客户端"],
  "Нагрузка CPU": ["CPU usage", "CPU 使用率"],
  "Использование ОЗУ": ["RAM usage", "内存使用率"],
  "VPN-адрес": ["VPN address", "VPN 地址"],
  Протокол: ["Protocol", "协议"],
  Напрямую: ["Direct", "直连"],
  Задержка: ["Latency", "延迟"],
  "{0} ms": ["{0} ms", "{0} ms"],
  Входящий: ["Inbound", "入站"],
  Исходящий: ["Outbound", "出站"],
  "Настройки сервера": ["Server settings", "服务器设置"],
  "На шлюзе нет ресурсов для измерения трафика": [
    "This gateway has no resources to monitor for traffic",
    "此网关没有可监测流量的资源",
  ],
  "История трафика": ["Traffic history", "流量历史记录"],
  "Карточка выхода": ["Exit details", "出口详情"],
  "Шлюзы ещё не подключены": ["No gateways connected yet", "尚未连接网关"],
  "Добавьте узел, чтобы увидеть его подключения на карте.": [
    "Add a node to see its connections on the map.",
    "添加节点以在地图上查看其连接。",
  ],
  "Все выходы": ["All exits", "所有出口"],

  "Клиенты не найдены": ["No clients found", "未找到客户端"],
  "Клиентов на карте: {0} из {1}": [
    "Clients on map: {0} of {1}",
    "地图上的客户端：{0}/{1}",
  ],
  Название: ["Name", "名称"],
  "Изменения сохранены": ["Changes saved", "更改已保存"],
  "Выберите значение.": ["Select a value.", "请选择一个值。"],
  "Удалить запись?": ["Delete entry?", "要删除此记录吗？"],
  Удалить: ["Delete", "删除"],
  "Запись удалена": ["Entry deleted", "记录已删除"],
  "Копировать ссылку": ["Copy link", "复制链接"],
  "Не удалось скопировать ссылку": ["Could not copy the link", "无法复制链接"],
  Копировать: ["Copy", "复制"],
  Скопировано: ["Copied", "已复制"],
  "Открыть операцию в журнале": ["Open operation in log", "在日志中查看操作"],
  "Шлюз не ответил. Показаны последние сохранённые данные.": [
    "The gateway did not respond. Showing the last saved data.",
    "网关未响应。正在显示上次保存的数据。",
  ],
  "Не удалось загрузить ": ["Could not load ", "无法加载 "],
  "QR-код профиля подключения": [
    "Connection profile QR code",
    "连接配置文件二维码",
  ],
  "Профиль не помещается в QR-код. Используйте файл.": [
    "This profile is too large for a QR code. Use the file instead.",
    "此配置文件过大，无法生成二维码。请使用文件。",
  ],
  "Подготовка QR-кода…": ["Preparing QR code…", "正在生成二维码…"],
  "Открыть выход": ["Open exit", "打开出口"],
  "Не удалось сохранить язык. Разрешите браузеру сохранять данные сайта.": [
    "Could not save your language. Allow this site to store data in your browser.",
    "无法保存语言。请允许此站点在浏览器中存储数据。",
  ],
  Подключение: ["Connection", "连接"],
  "Действует до": ["Valid until", "有效期至"],
  "Приём, Mbps": ["Receive (Mbps)", "接收 (Mbps)"],
  "Передача, Mbps": ["Transmit (Mbps)", "发送 (Mbps)"],

  Отозвать: ["Revoke", "吊销"],

  Клиент: ["Client", "客户端"],
  "Все шлюзы": ["All gateways", "所有网关"],
  "Все профили": ["All profiles", "所有配置"],
  "Карточка профиля": ["Profile details", "配置详情"],
  "Сортировка профилей": ["Sort profiles", "配置排序"],
  "Профили не найдены": ["No profiles found", "未找到配置"],
  "{0} · Профили шлюза {1}": [
    "{0} · Profiles on gateway {1}",
    "{0} · 网关 {1} 的配置",
  ],
  "Выберите пользователя и устройство или создайте их при выдаче профиля.": [
    "Select a user and device or create them when issuing the profile.",
    "选择用户和设备，或在签发配置时创建。",
  ],
  "Выдать профиль": ["Issue profile", "签发配置文件"],
  Настроить: ["Configure", "配置"],
  "Проверить маршрут": ["Check route", "检查路由"],
  "На шлюзе пока нет клиентов": [
    "No clients on this gateway yet",
    "此网关暂无客户端",
  ],
  Состояние: ["Status", "状态"],
  "Системный маршрут": ["System route", "系统路由"],
  "Канал приёма, Mbps": ["Receive bandwidth (Mbps)", "接收带宽 (Mbps)"],
  "Канал передачи, Mbps": ["Transmit bandwidth (Mbps)", "发送带宽 (Mbps)"],
  "Выход по умолчанию": ["Default exit", "默认出口"],
  "Без ограничения": ["Unlimited", "无限制"],
  "Обновление списка": ["List update", "更新列表"],
  "Настройки VPN-сервера": ["VPN server settings", "VPN 服务器设置"],
  "Перезапуск VPN-сервера": ["VPN server restart", "重启 VPN 服务器"],
  "Восстановление резервной копии": ["Backup restore", "恢复备份"],
  "Открыть трафик": ["View traffic", "查看流量"],
  Источник: ["Source", "来源"],
  "Без названия": ["Untitled", "未命名"],
  "Политика шлюза": ["Gateway policy", "网关策略"],
  Домен: ["Domain", "域名"],
  Применить: ["Apply", "应用"],
  "ID чата": ["Chat ID", "聊天 ID"],
  Выключено: ["Disabled", "已停用"],
  Ежедневно: ["Daily", "每天"],
  Еженедельно: ["Weekly", "每周"],
  "Пустое поле снимает ограничение.": [
    "Leave blank to remove the limit.",
    "留空即可取消限制。",
  ],
  "Добавить правило": ["Add rule", "添加规则"],
  Назначения: ["Destinations", "目标"],
  Включено: ["Enabled", "已启用"],
  Правила: ["Rules", "规则"],
  "Без правил": ["No rules", "无规则"],
  Правило: ["Rule", "规则"],
  Изменить: ["Edit", "编辑"],

  "Трафик по правилу": ["Rule traffic", "规则流量"],
  Записей: ["Entries", "条目数"],
  Страна: ["Country", "国家"],
} satisfies Record<string, [string, string]>
