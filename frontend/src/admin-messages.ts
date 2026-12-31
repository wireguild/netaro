export const adminMessages = {
  "Порт панели в черновике изменён с {0} на {1}. Проверьте правила перед применением.":
    [
      "The draft changes the panel port from {0} to {1}. Review the rules before applying.",
      "草稿中的面板端口已从 {0} 改为 {1}。请在应用前检查规则。",
    ],
  "Предпросмотр. Защита включится после применения настроек.": [
    "Preview. Protection will start when you apply the settings.",
    "预览。应用设置后防护将启用。",
  ],
  "Правил VPN: {0}": ["VPN rules · {0}", "VPN 规则 · {0}"],
  "Netaro разрешает порты VPN до пользовательских правил. При запуске сервера или смене порта список обновляется автоматически. При остановке или удалении сервера разрешение снимается.":
    [
      "When protection is enabled, Netaro allows VPN ports before custom rules. Starting a server or changing its port updates the list. Stopping or deleting a server removes its exception.",
      "启用防护后，Netaro 会在自定义规则之前自动放行 VPN 端口。启动服务器或更改端口时会更新列表，停止或删除服务器时会移除对应的放行规则。",
    ],
  "Нет включённых VPN-серверов с внешними портами.": [
    "No enabled VPN servers with external ports.",
    "没有已启用且具有外部端口的 VPN 服务器。",
  ],
  "Источник → IP назначения": ["Source → Destination IP", "来源 → 目标 IP"],
  Неактивно: ["Inactive", "未生效"],
  "Пока сервер включён": ["While enabled", "服务器启用期间"],
  "Для совпадающего VPN-трафика автоматическое правило сработает раньше.": [
    "The automatic rule takes precedence for matching VPN traffic.",
    "匹配的 VPN 流量会优先应用自动规则。",
  ],
  "Пробный режим · подтвердите в новом сеансе": [
    "Trial · confirm in a new session",
    "试用中 · 请在新会话中确认",
  ],

  Да: ["Yes", "是"],
  Нет: ["No", "否"],
  "Измените правила шаблона, затем сравните их с настройками шлюзов и выберите, где применить изменения.":
    [
      "Edit the rules, compare them with each gateway and choose where to apply the changes.",
      "编辑规则，与每个网关的设置进行比较，然后选择应用更改的网关。",
    ],
  "Выберите исходные настройки. Перед сохранением их можно изменить.": [
    "Choose a starting configuration. You can edit it before saving.",
    "选择初始设置。保存前可以修改。",
  ],
  "Список шаблонов изменился. Откройте шаблон заново.": [
    "Templates have changed. Reopen this template.",
    "模板已更改。请重新打开此模板。",
  ],
  "Что применится на шлюзе": ["Settings to apply", "将应用的设置"],
  "Этот шаблон отключает защиту сервера.": [
    "This template turns off server protection.",
    "此模板将关闭服务器防护。",
  ],
  "Применить изменения": ["Apply changes", "应用更改"],
  "Очередь выполняется на сервере. Вкладку можно закрыть. На каждом шлюзе подтвердите доступ в разделе «Защита сервера» в другом сеансе за 120 секунд. При откате очередь остановится. Уже подтверждённые изменения сохранятся.":
    [
      "The queue runs on the server. You can close this tab. For each gateway, confirm access in Server protection from another session within 120 seconds. A rollback stops the queue. Confirmed changes stay in place.",
      "队列在服务器上运行，可关闭此标签页。每个网关需在 120 秒内从另一会话的服务器防护页面确认访问。回滚会停止队列，已确认的更改将保留。",
    ],
  "Все выбранные шлюзы подтвердили изменения.": [
    "Changes verified on all selected gateways.",
    "已验证所有选定网关的更改。",
  ],
  "Возвращены прежние правила. Очередь остановлена.": [
    "Previous rules restored. Queue stopped.",
    "已恢复之前的规则，队列已停止。",
  ],
  "Шаблон или настройки шлюза изменились. Проверьте различия заново.": [
    "The template or gateway changed. Review the differences again.",
    "模板或网关设置已更改。请重新检查差异。",
  ],
  "Не удалось подтвердить результат. Очередь остановлена.": [
    "Could not verify the result. Queue stopped.",
    "无法验证结果，队列已停止。",
  ],
  "Очередь остановлена. Неподтверждённые правила отменятся автоматически.": [
    "Queue stopped. Unconfirmed rules will roll back automatically.",
    "队列已停止。未确认的规则将自动回滚。",
  ],
  Пропущено: ["Skipped", "已跳过"],
  Остановлено: ["Stopped", "已停止"],
  Было: ["Before", "更改前"],
  "По шаблону": ["Template", "模板"],
  "Остановить очередь": ["Stop queue", "停止队列"],
  "Начать применение · {0}": ["Start rollout · {0}", "开始应用 · {0}"],
  "Не назначен": ["Not assigned", "未分配"],
  "Изменить шаблон": ["Edit template", "编辑模板"],
  "Создать шаблон": ["Create template", "创建模板"],
  "Сохранение не меняет шлюзы. Права клиентов и ограничения доступа по IP остаются локальными.":
    [
      "Saving does not change gateways. Client permissions and IP restrictions stay local.",
      "保存不会更改网关。客户端权限和 IP 限制保留在各网关上。",
    ],
  "Скопировать правила со шлюза": ["Copy rules from gateway", "从网关复制规则"],
  "Пользовательских правил — {0}": ["Custom rules · {0}", "自定义规则 · {0}"],
  "Назначено шлюзов — {0}": ["Assigned gateways · {0}", "已分配网关 · {0}"],
  "Ожидаем подключения": ["Waiting for connection", "等待连接"],
  "Идёт обновление шлюза": ["Installing", "正在安装"],
  "Ожидает проверки": ["Awaiting verification", "等待验证"],
  Проверено: ["Verified", "已验证"],
  "Следующий шлюз": ["Next gateway", "下一网关"],
  "Начать с него": ["Move to first", "移至首位"],
  "Шлюзы обновляются по одному. Перед каждым следующим шагом панель проверит предыдущий шлюз и запросит подтверждение.":
    [
      "Gateways update one at a time. The panel verifies each update and asks for confirmation before starting the next one.",
      "网关将逐个更新。面板将验证每次更新，并在开始下一步前请求确认。",
    ],
  "Порядок обновления": ["Update order", "更新顺序"],
  "Первый шлюз · {0}": ["First gateway · {0}", "首个网关 · {0}"],
  "Проверить и продолжить": ["Verify and continue", "验证并继续"],
  "Шаблоны защиты": ["Protection templates", "防护模板"],
  "Основные параметры шлюза": ["General gateway settings", "网关基本设置"],
  "Основные параметры": ["General settings", "基本设置"],
  "Для доступа через VPN нужен администратор VPN. Проверьте новое подключение к SSH или панели через туннель.":
    [
      "VPN access requires a VPN administrator. Test a new SSH or console connection through the tunnel.",
      "通过 VPN 访问需要 VPN 管理员。请通过隧道测试新的 SSH 或面板连接。",
    ],
  "Проверьте SSH и панель. Отметьте «Доступ проверен» и подтвердите изменения до конца отсчёта.":
    [
      "Check SSH and console access. Mark access as verified and confirm before the countdown ends.",
      "检查 SSH 和面板访问。请在倒计时结束前标记已验证并确认更改。",
    ],
  "Пустой источник означает любой адрес. Для доверенных адресов введите trusted. Проверьте порты SSH и панели.":
    [
      "Leave the source blank for any address. Enter trusted for trusted addresses. Check the SSH and console ports.",
      "来源留空表示任意地址。可信地址请输入 trusted。请检查 SSH 和面板端口。",
    ],
  "Для поэтапного обновления нужны хотя бы два шлюза.": [
    "Staged updates require at least two gateways.",
    "分阶段更新至少需要两个网关。",
  ],
  "Первый шлюз": ["First gateway", "首个网关"],
  "Удалить шаблон?": ["Delete template?", "删除模板？"],
  "Укажите уникальное имя шаблона.": [
    "Enter a unique template name.",
    "请输入唯一的模板名称。",
  ],
  "Шаблон сохраняет правила защиты без прав клиентов.": [
    "Templates save protection rules without client permissions.",
    "模板保存防护规则，不包含客户端权限。",
  ],
  "Шаблонов пока нет": ["No templates yet", "暂无模板"],
  "Загрузить шаблон": ["Load template", "加载模板"],
  "Локальные шаблоны": ["Local templates", "本地模板"],
  "Управление шаблонами": ["Manage templates", "管理模板"],
  "Туннель работает только по IPv4. Для IPv6 укажите выданный адрес в Address и добавьте ::/0 в AllowedIPs.":
    [
      "This tunnel is IPv4 only. For IPv6, add the assigned address to Address and ::/0 to AllowedIPs.",
      "此隧道仅支持 IPv4。要启用 IPv6，请将分配的地址添加到 Address，并将 ::/0 添加到 AllowedIPs。",
    ],
  "С ограничениями по IP": ["Restricted by IP", "按 IP 限制"],
  "Доступ по IP": ["Access by IP", "按 IP 管理访问"],
  "Отключите ненужные входы. Остальные правила защиты остаются в силе. Применение включит защиту на 120 секунд. Подтвердите изменения из другой сессии.":
    [
      "Turn off access on selected addresses. Other firewall rules still apply. This starts a 120-second protection trial. Confirm from another session.",
      "关闭所选地址上的访问。其他防火墙规则仍然有效。应用后将试用保护 120 秒，请从另一会话确认。",
    ],
  "Основной IPv4": ["Primary IPv4", "主 IPv4"],
  "Основной IPv6": ["Primary IPv6", "主 IPv6"],
  "Как для основного маршрута": ["Follow the primary route", "跟随主路由"],
  "Адреса для профилей": ["Profile addresses", "配置文件地址"],
  "Другие исходящие адреса": ["Other outbound addresses", "其他出站地址"],
  "Добавьте {0} в исходящие адреса или смените основной адрес.": [
    "Add {0} to outbound addresses or change the primary address.",
    "将 {0} 添加到出站地址或更改主地址。",
  ],
  "IP-адреса": ["IP addresses", "IP 地址"],
  "Правило {0}. Семейства адресов не совпадают.": [
    "Rule {0}. The address families do not match.",
    "规则 {0} 的地址族不匹配。",
  ],
  "VPN закрыт на {0}": ["VPN blocked on {0}", "已在 {0} 上阻止 VPN"],
  "Панель закрыта на {0}": ["Panel blocked on {0}", "已在 {0} 上阻止面板访问"],
  "IP назначения": ["Destination IP", "目标 IP"],
  "Семейство IP": ["IP family", "IP 地址族"],
  Оба: ["Both", "两者"],

  "Модуль готов. Выберите «Переключить», чтобы использовать его на шлюзе.": [
    "The module is ready. Select Switch to use it on this gateway.",
    "模块已就绪。选择切换以在此网关上使用该模块。",
  ],
  "Правило {0}. Укажите целый порт от 1 до 65535.": [
    "Rule {0}. Enter a whole port number from 1 to 65535.",
    "规则 {0}。请输入 1 至 65535 之间的整数端口号。",
  ],
  "Правило {0} не сработает. Трафик уже обрабатывают правила выше ({1}).": [
    "Rule {0} cannot match. Earlier rules ({1}) already handle this traffic.",
    "规则 {0} 不会生效。前面的规则（{1}）已处理这些流量。",
  ],
  "Правило {0} полностью перекрыто предыдущими правилами. Проверьте источник и порядок.":
    [
      "Earlier rules cover all traffic for rule {0}. Check its source and position.",
      "前面的规则完全覆盖了规则 {0}。请检查来源和顺序。",
    ],
  "Netaro установит зависимости и соберёт модуль AmneziaWG для текущего ядра Linux через DKMS.":
    [
      "Netaro will install dependencies and build the AmneziaWG module for the running Linux kernel using DKMS.",
      "Netaro 将安装依赖项并使用 DKMS 为当前 Linux 内核构建 AmneziaWG 模块。",
    ],
  "После установки выберите «Переключить». При смене движка соединения ненадолго прервутся.":
    [
      "After installation, select Switch. Changing engines briefly interrupts connections.",
      "安装后选择切换。切换引擎会短暂中断连接。",
    ],
  "Если потребуется перезагрузка шлюза, вы увидите уведомление. Автоматической перезагрузки при установке нет.":
    [
      "Netaro will tell you if the gateway needs a reboot. The installer will not reboot it automatically.",
      "如果需要重启网关，Netaro 会通知您。安装程序不会自动重启网关。",
    ],
  "Проверка доступности выходов": ["Exit health checks", "出口可用性检查"],
  "Интервал проверок, s": ["Check interval, s", "检查间隔（秒）"],
  "Ошибок подряд до переключения": [
    "Consecutive failures before failover",
    "切换前的连续失败次数",
  ],
  "3 для туннелей, 2 для SOCKS5": [
    "3 for tunnels, 2 for SOCKS5",
    "隧道 3 次，SOCKS5 2 次",
  ],
  "Настройки действуют на выбранном шлюзе. Пустое поле возвращает значение из конфигурации шлюза.":
    [
      "Settings apply to the selected gateway. Clear a field to use the gateway configuration.",
      "设置仅应用于选定的网关。清空字段以使用网关配置。",
    ],
  "Настроить проверки": ["Configure checks", "配置检查"],
  "По умолчанию": ["Default", "默认"],
  "Если ни одно правило не подошло": [
    "When no rule matches",
    "没有匹配的规则时",
  ],
  Балансировка: ["Load balancing", "负载均衡"],
  "Активность правила «{0}»": ["Enable rule “{0}”", "启用规则“{0}”"],
  Предпочтения: ["Preferences", "偏好设置"],
  "Настройки интерфейса": ["Appearance and language", "外观和语言"],
  Тема: ["Theme", "主题"],
  "Как в системе": ["System", "跟随系统"],
  "Формат времени": ["Time format", "时间格式"],
  "По языку интерфейса": ["Language default", "跟随界面语言"],
  "24 часа · 14:30": ["24-hour · 14:30", "24 小时制 · 14:30"],
  "12 часов · 2:30 PM": ["12-hour · 2:30 PM", "12 小时制 · 2:30 PM"],
  "Не удалось сохранить формат времени.": [
    "Could not save the time format.",
    "无法保存时间格式。",
  ],
  Телефон: ["Phone", "手机"],
  Планшет: ["Tablet", "平板电脑"],
  Компьютер: ["Computer", "电脑"],
  "Способы входа": ["Sign-in methods", "登录方式"],
  "Двухфакторная аутентификация": ["Two-factor authentication", "双重身份验证"],
  "Одноразовые коды из приложения (TOTP).": [
    "One-time codes from an authenticator app (TOTP).",
    "验证器应用提供的一次性验证码 (TOTP)。",
  ],
  "Источник блокировки firewall": ["Firewall block source", "防火墙封禁来源"],
  "Доступ к панели временно заблокирован": [
    "Panel access temporarily blocked",
    "面板访问已暂时封禁",
  ],
  "Изменены правила входа": ["Sign-in policy changed", "登录策略已更改"],
  "Изменены шаблоны защиты": ["Protection templates updated", "防护模板已更新"],
  "Внешний порт панели": ["External panel port", "面板外部端口"],
  "Защита включена": ["Protection enabled", "防护已启用"],
  "Защита выключена": ["Protection disabled", "防护已停用"],
  "Доступно обновление Netaro": [
    "Netaro update available",
    "Netaro 有可用更新",
  ],
  "Нет свежей копии Telegram": [
    "No recent Telegram backup",
    "无最近的 Telegram 备份",
  ],
  "Нужен активный администратор VPN. Откройте новое подключение к SSH или панели через туннель. Общий порт master также будет закрыт для внешних шлюзов.":
    [
      "An active VPN administrator is required. Open a new SSH or panel connection through the tunnel. External gateways will also lose access to the shared master port.",
      "需要活跃的 VPN 管理员。请通过隧道新建 SSH 或面板连接。外部网关也将无法访问共享主节点端口。",
    ],
  "Назначьте права SSH и панели одному клиенту.": [
    "Grant one client both SSH and panel access.",
    "请为一个客户端同时授予 SSH 和面板权限。",
  ],
  "Увеличивать срок повторных блокировок SSH": [
    "Extend repeat SSH bans",
    "延长重复 SSH 封禁",
  ],
  "Записывать IP и номер правила firewall": [
    "Log firewall IP and rule number",
    "记录防火墙 IP 和规则编号",
  ],
  "Управление SSH и панелью только через VPN": [
    "Manage SSH and panel only via VPN",
    "仅通过 VPN 管理 SSH 和面板",
  ],
  "Обнаруженные порты": ["Detected ports", "已发现端口"],
  "В черновик": ["Add to draft", "加入草稿"],
  "Базовый срок блокировки — {0}": [
    "Base ban duration — {0}",
    "基础封禁时长 — {0}",
  ],
  "Журнал блокировок SSH": ["SSH ban log", "SSH 封禁日志"],
  "Список портов неполный": ["Port list incomplete", "端口列表不完整"],
  "Без разрешающего правила — {0}": [
    "No allow rule — {0}",
    "没有允许规则 — {0}",
  ],
  "Свои разрешения": ["Custom permissions", "自定义权限"],
  "Другие клиенты VPN": ["Other VPN clients", "其他 VPN 客户端"],
  "Для доступа к Docker включите разрешение на вкладке интерфейса.": [
    "Enable Docker access in the interface tab first.",
    "请先在接口选项卡启用 Docker 访问。",
  ],
  "Дополнительные CIDR через запятую": [
    "Additional CIDRs, comma separated",
    "其他 CIDR，用逗号分隔",
  ],
  "Изменены уведомления Telegram": [
    "Telegram notifications changed",
    "Telegram 通知已更改",
  ],
  "Вход и сессии": ["Sign-in and sessions", "登录与会话"],
  "Пароль и ключи доступа": ["Password and passkeys", "密码和通行密钥"],
  "SSH и журнал": ["SSH and journal", "SSH 与日志"],
  "Фильтрация и правила": ["Firewall and rules", "防火墙与规则"],
  "Выбрать все": ["Select all", "全选"],
  "Сохранить уведомления": ["Save notifications", "保存通知"],
  "Изменятся только уведомления Telegram. Повторный вход не нужен.": [
    "Only Telegram notifications will change. No second sign-in is needed.",
    "仅更改 Telegram 通知，无需再次登录。",
  ],
  "События Telegram на шлюзе": [
    "Gateway Telegram events",
    "网关 Telegram 事件",
  ],
  "Правила входа в панель и API": ["Panel and API access", "面板和 API 访问"],
  "Сервер видит ваш IP как {0}. Новый список должен разрешать этот адрес. Учитывайте NAT и прокси.":
    [
      "The server sees your IP as {0}. The new list must allow this address. Account for NAT and proxies.",
      "服务器识别的 IP 为 {0}。新列表必须允许此地址。请考虑 NAT 和代理。",
    ],
  "Разрешённые IP и CIDR (пусто — все)": [
    "Allowed IPs and CIDRs (empty allows all)",
    "允许的 IP 和 CIDR（留空允许所有）",
  ],
  "Адреса VPN, видимые панели": [
    "VPN addresses seen by the panel",
    "面板可见的 VPN 地址",
  ],
  "Принимать вход только из указанных сетей VPN": [
    "Only accept sign-ins from listed VPN networks",
    "仅允许从指定 VPN 网络登录",
  ],

  "Время сессии действует для новых входов. Нулевой порог отключает дополнительную блокировку. Базовые лимиты остаются.":
    [
      "Session length applies to new sign-ins. Zero disables the extra ban. Basic limits still apply.",
      "会话时长适用于新登录。阈值为零会停用额外封禁。基本限制仍然有效。",
    ],
  "Срок сессии, min": ["Session length, minutes", "会话时长（分钟）"],
  "Порог ошибок входа": ["Sign-in failure threshold", "登录失败阈值"],
  "Порог ошибок авторизации API": [
    "API authorization failure threshold",
    "API 授权错误阈值",
  ],
  "Сохранить правила входа": ["Save access policy", "保存访问策略"],
  "Выбор и сохранение шаблона": ["Select or save a template", "选择或保存模板"],
  "Шаблон сохраняет правила и выбранные шлюзы. Права клиентов остаются на каждом шлюзе. Синхронизация запускает проверку на 120 секунд.":
    [
      "Templates save rules and selected gateways. Client permissions stay local. Synchronization starts a 120-second trial.",
      "模板保存规则和所选网关。客户端权限保留在本地。同步将启动 120 秒试用。",
    ],
  "Имя шаблона": ["Template name", "模板名称"],
  "Заменить шаблон": ["Replace template", "替换模板"],
  "Сохранить шаблон": ["Save template", "保存模板"],
  "Загрузить для синхронизации": ["Load for synchronization", "加载以同步"],
  "Совпадает с шаблоном": ["Matches template", "与模板相符"],
  "Есть отличия": ["Differences found", "存在差异"],
  "SSH · порт {0} · пароль {1} · ключи {2} · root {3}": [
    "SSH · port {0} · password {1} · keys {2} · root {3}",
    "SSH · 端口 {0} · 密码 {1} · 密钥 {2} · root {3}",
  ],
  "Настройки SSH недоступны": ["SSH settings unavailable", "SSH 设置不可用"],
  "Укажите хотя бы один доверенный адрес": [
    "Enter at least one trusted address",
    "请至少输入一个可信地址",
  ],
  "Проверьте состояние шлюза": ["Check gateway status", "检查网关状态"],
  Готово: ["Done", "完成"],
  "Порт SSH": ["SSH port", "SSH 端口"],
  "Порог ошибок SSH": ["SSH failure threshold", "SSH 失败次数阈值"],
  "Интервал, s": ["Window, seconds", "时间窗口（秒）"],
  "Срок блокировки, s": ["Ban duration, seconds", "封禁时长（秒）"],
  "TCP-порт, на котором SSH принимает подключения. Укажите фактический порт службы SSH.":
    [
      "Enter the TCP port on which the SSH service listens.",
      "请输入 SSH 服务实际监听的 TCP 端口。",
    ],
  "TCP-порт, по которому к панели подключаются извне. Это значение используется в правилах управления и не меняет порт прослушивания панели.":
    [
      "The external TCP port for panel access. Protection rules use this value. The panel’s listening port is configured separately.",
      "用于从外部访问面板的 TCP 端口。防护规则使用此值，面板监听端口需单独配置。",
    ],
  "Сколько неудачных попыток с одного IP за указанный интервал приводит к блокировке.":
    [
      "Number of failed SSH sign-in attempts from one IP within the window that triggers a ban.",
      "在指定时间窗口内，同一 IP 的 SSH 登录失败达到此次数后将被封禁。",
    ],
  "За сколько последних секунд учитываются ошибки входа в SSH с одного IP.": [
    "Number of recent seconds counted when checking SSH failures from the same IP.",
    "统计同一 IP 最近多少秒内的 SSH 登录失败。",
  ],
  "На сколько секунд блокируется IP после достижения порога ошибок SSH.": [
    "Number of seconds to ban an IP after it reaches the SSH failure threshold.",
    "达到 SSH 登录失败阈值后封禁该 IP 的秒数。",
  ],
  "Применяет правила входящих подключений и включённые ограничения этого шлюза.":
    [
      "Applies inbound connection rules and enabled restrictions on this gateway.",
      "应用此网关的入站连接规则和已启用的限制。",
    ],
  "Ограничивает доступ VPN-клиентов к шлюзу, Docker и другим клиентам. Исключения задаются в разделе «Права VPN-клиентов».":
    [
      "Restricts VPN client access to the gateway, Docker and other clients. Set exceptions under VPN client access.",
      "限制 VPN 客户端访问网关、Docker 和其他客户端。请在“VPN 客户端权限”中设置例外。",
    ],
  "Ядро записывает IP источника и метку правила при блокировке входящих пакетов. Частота записей ограничена.":
    [
      "The kernel logs the source IP and rule label for dropped inbound packets. The log rate is limited.",
      "内核会记录被丢弃的入站数据包的来源 IP 和规则标签。日志记录频率受限。",
    ],
  "Закрывает внешний доступ к SSH и панели. Для управления через VPN нужен клиент с правами на SSH и панель.":
    [
      "Closes external access to SSH and the panel. Management over the VPN requires a client with SSH and panel permissions.",
      "关闭外部对 SSH 和面板的访问。通过 VPN 管理时，客户端需要具备 SSH 和面板权限。",
    ],
  "Временно блокирует на порту SSH адреса, с которых слишком часто не удаётся войти.":
    [
      "Temporarily blocks IP addresses on the SSH port after too many failed sign-in attempts.",
      "当某个 IP 登录失败次数过多时，临时阻止其访问 SSH 端口。",
    ],
  "Продлевает блокировку, если тот же IP снова достигает порога ошибок входа.":
    [
      "Extends the ban when the same IP reaches the sign-in failure threshold again.",
      "同一 IP 再次达到登录失败阈值时延长封禁时间。",
    ],
  "Адреса из этого списка не блокируются автоматически за ошибки SSH и используются в правилах с источником trusted.":
    [
      "These addresses are exempt from automatic SSH bans and match rules with the source set to trusted.",
      "这些地址免于 SSH 自动封禁，并匹配来源为 trusted 的规则。",
    ],
  "Выбор порта заполняет порт и протокол в новом правиле.": [
    "Selecting a port fills in the port and protocol in a new rule.",
    "选择一个端口将在新规则中填入端口和协议。",
  ],
  "Добавить правило для {0}": ["Add a rule for {0}", "为 {0} 添加规则"],
  "Параметры защиты": ["Protection settings", "防护设置"],
  "Уровни защиты": ["Protection levels", "防护等级"],
  "Сетевой доступ": ["Network access", "网络访问"],
  "SSH и порты": ["SSH and ports", "SSH 与端口"],

  "Уведомления и синхронизация": [
    "Notifications and synchronization",
    "通知与同步",
  ],
  "Нет пользовательских правил": ["No custom rules", "暂无自定义规则"],
  "SSH и панель": ["SSH and console", "SSH 和控制台"],
  "Только через VPN": ["VPN only", "仅通过 VPN"],
  "IP из списка блокировок": ["Blocked IPs", "已封禁的 IP"],
  "Правило {0}": ["Rule {0}", "规则 {0}"],
  "Любой IP-адрес": ["Any IP address", "任意 IP 地址"],
  "На шлюзе пока нет VPN-клиентов": [
    "No VPN clients on this gateway yet",
    "此网关暂无 VPN 客户端",
  ],
  "Защита сервера": ["Server protection", "服务器防护"],
  "Демо без изменения сети": [
    "Demo without network changes",
    "演示模式不会更改网络",
  ],
  "Правила проверяются сверху вниз до первого совпадения. Порты Docker учитываются до перенаправления.":
    [
      "First matching rule wins. Use published Docker ports before forwarding.",
      "规则按顺序首次匹配生效。请使用 Docker 转发前的发布端口。",
    ],
  "Разрешён автоматически": ["Allowed automatically", "自动允许"],
  "Коды из приложения (TOTP)": [
    "Authenticator app codes (TOTP)",
    "验证器应用验证码（TOTP）",
  ],
  Настроены: ["Set up", "已设置"],
  "Не настроены": ["Not set up", "未设置"],
  "Ошибки пароля и кода": [
    "Incorrect passwords and codes",
    "密码和验证码错误次数",
  ],

  "Заблокированные IP и подсети": [
    "Blocked IPs and subnets",
    "已封禁的 IP 和子网",
  ],
  "Учитываются ошибки входа и проверки учётных данных в панели. IP-адрес или подсеть временно блокируется при достижении лимита ошибок.":
    [
      "The count includes failed sign-ins and credential checks in the console. IP addresses or subnets are temporarily blocked when their failure limit is reached.",
      "统计控制台登录和凭据验证失败的次数。达到错误次数上限后，相关 IP 地址或子网会被暂时封禁。",
    ],
  "Автооткат через {0} s": ["Automatic rollback in {0} s", "{0} 秒后自动回滚"],
  "Автооткат через": ["Automatic rollback in", "自动回滚倒计时"],
  "Заранее войдите в панель в приватном окне. После применения у вас будет 120 секунд на подтверждение в другой сессии.":
    [
      "Sign in to the panel in a private window first. After applying the rules, you have 120 seconds to confirm them in another session.",
      "请先在隐私窗口中登录面板。应用规则后，您有 120 秒的时间在另一会话中确认。",
    ],
  "Подтверждение недоступно в этой сессии. Войдите в приватном окне и откройте «Защита сервера» для этого шлюза.":
    [
      "You can’t confirm in this session. Open a private window, sign in and go to Server protection for this gateway.",
      "当前会话无法确认。请在隐私窗口中登录，然后打开此网关的服务器防护。",
    ],
  "Откройте новое подключение к SSH или панели через VPN.": [
    "Open a new SSH or panel connection over the VPN.",
    "请通过 VPN 新建 SSH 或面板连接。",
  ],
  "Проверьте SSH и связь шлюзов. На каждом шлюзе отметьте «Доступ проверен» и нажмите «Подтвердить» до конца отсчёта.":
    [
      "Check SSH and gateway connectivity. For each gateway, select Access verified and click Confirm before the countdown ends.",
      "检查 SSH 和网关连接。在倒计时结束前，为每个网关勾选“已检查访问”并点击“确认”。",
    ],
  "В деморежиме нельзя подтвердить доступ только через VPN. Правила вернутся к прежним.":
    [
      "VPN-only access cannot be confirmed in demo mode. The previous rules will be restored.",
      "演示模式下无法确认仅限 VPN 的访问。系统将恢复之前的规则。",
    ],
  "Доступ проверен": ["Access verified", "已检查访问"],
  Откатить: ["Roll back", "回滚"],
  Базовая: ["Basic", "基本"],
  Рекомендуемая: ["Recommended", "推荐"],
  Строгая: ["Strict", "严格"],
  "Включить защиту": ["Enable protection", "启用防护"],
  "Изолировать VPN-клиентов": ["Isolate VPN clients", "隔离 VPN 客户端"],
  "Автоблокировка SSH": ["Automatic SSH bans", "自动封禁 SSH"],
  "Доверенные IP и CIDR через запятую": [
    "Trusted IPs and CIDRs, comma separated",
    "可信 IP 和 CIDR，以逗号分隔",
  ],
  "Журнал SSH недоступен": ["SSH journal unavailable", "SSH 日志不可用"],
  "Входящие подключения": ["Inbound connections", "入站连接"],
  "В черновике защита выключена. Включите её, чтобы применить правила ниже.": [
    "Protection is off in this draft. Turn it on to apply the rules below.",
    "草稿中的防护已关闭。请启用防护以应用下列规则。",
  ],
  "Автоматические правила перед списком": [
    "Automatic rules before the list",
    "在列表前生效的自动规则",
  ],
  "До проверки этого списка Netaro пропускает уже установленные и связанные соединения, ICMP и трафик loopback.":
    [
      "Netaro passes established and related connections, ICMP and loopback traffic before evaluating this list.",
      "Netaro 在检查此列表之前会放行已建立及相关的连接、ICMP 和回环流量。",
    ],
  "Пользовательские правила": ["Custom rules", "自定义规则"],
  "Остальные входящие подключения": [
    "Other inbound connections",
    "其他入站连接",
  ],
  "Срабатывает в конце списка. Если выбрано «Пропустить», Netaro передаёт пакет дальше, где его всё ещё может блокировать системный файрвол.":
    [
      "Runs at the end of the list. Pass lets the packet continue, where the system firewall can still block it.",
      "在列表末尾生效。选择“放行”时，数据包将继续处理，系统防火墙仍可阻止它。",
    ],
  Пропустить: ["Pass", "放行"],
  "Пустой источник означает любой адрес. Для доверенных адресов введите trusted. Проверьте порты SSH, панели и связи с master.":
    [
      "A blank source matches all addresses. Enter trusted for trusted addresses. Check SSH, panel and master connection ports.",
      "来源留空表示所有地址。输入 trusted 表示可信地址。请检查 SSH、面板和主节点端口。",
    ],
  Действие: ["Action", "操作"],
  Разрешить: ["Allow", "允许"],
  Срок: ["Duration", "时长"],
  "Права VPN-клиентов": ["VPN client access", "VPN 客户端权限"],
  "Только интернет": ["Internet only", "仅互联网"],
  "Также применить на других шлюзах": [
    "Also apply to other gateways",
    "同时应用于其他网关",
  ],
  "Права клиентов останутся локальными. Каждый шлюз нужно подтвердить отдельно.":
    [
      "Client permissions stay local. Confirm each gateway separately.",
      "客户端权限保持本地设置。请分别确认每个网关。",
    ],
  "Применить на 120 секунд": ["Apply for 120 seconds", "试用 120 秒"],
  Разблокировать: ["Unban", "解除封禁"],
  "SSH заблокирован": ["SSH access blocked", "SSH 访问已封禁"],
  "Блокировка SSH продлена": ["SSH ban extended", "SSH 封禁已延长"],
  "SSH разблокирован вручную": [
    "SSH access manually restored",
    "SSH 已手动解封",
  ],
  "Блокировка SSH истекла": ["SSH ban expired", "SSH 封禁已到期"],
  "Блокировка SSH снята политикой": [
    "SSH ban removed by policy",
    "策略已解除 SSH 封禁",
  ],
  "Пакеты отброшены на сервере": [
    "Packets dropped on server",
    "服务器丢弃数据包",
  ],
  "Пакеты отброшены изоляцией VPN": [
    "Packets dropped by VPN isolation",
    "VPN 隔离丢弃数据包",
  ],
  "Ошибка проверки пароля": ["Password check failed", "密码验证失败"],
  "Ошибка аутентификации": ["Authentication failed", "身份验证失败"],
  "Неверный код подтверждения": ["Invalid verification code", "验证码错误"],
  "Достигнут лимит попыток входа": [
    "Sign-in attempt limit reached",
    "已达到登录尝试上限",
  ],
  "Выход из панели": ["Signed out of panel", "已退出面板"],
  "Пароль изменён": ["Password changed", "密码已更改"],
  "TOTP включён": ["TOTP enabled", "已启用 TOTP"],
  "TOTP отключён": ["TOTP disabled", "已停用 TOTP"],
  "Вход по ключу доступа": ["Signed in with passkey", "使用通行密钥登录"],
  "Добавлен ключ доступа": ["Passkey added", "已添加通行密钥"],
  "Изменены ключи доступа": ["Passkeys changed", "通行密钥已更改"],
  "Сессии отозваны": ["Sessions revoked", "会话已撤销"],
  "Начата проверка правил": ["Rule trial started", "开始试用规则"],
  "Правила подтверждены": ["Rules confirmed", "规则已确认"],
  "Правила отменены вручную": ["Rules rolled back manually", "规则已手动回滚"],
  "Автооткат правил": ["Rules rolled back automatically", "规则已自动回滚"],
  "Сброс защиты из консоли": [
    "Protection reset from console",
    "从控制台重置防护",
  ],
  "Журнал SSH снова доступен": [
    "SSH journal available again",
    "SSH 日志已恢复",
  ],
  "Все события защиты": ["All security events", "所有安全事件"],
  "Блокировки SSH": ["SSH bans", "SSH 封禁"],
  "Межсетевой экран": ["Firewall", "防火墙"],
  "Доступ к панели": ["Panel access", "面板访问"],
  "Изменения защиты": ["Protection changes", "防护变更"],
  "Порог — {0} ошибок за {1} с": [
    "Threshold — {0} failures in {1} s",
    "阈值为 {1} 秒内失败 {0} 次",
  ],
  "Пакетов — {0}": ["Packets — {0}", "数据包数量为 {0}"],
  "Срок до {0}": ["Deadline {0}", "截止时间 {0}"],
  "Через общую панель": ["Via shared panel", "通过共享面板"],
  "Общая панель": ["Shared panel", "共享面板"],
  "Журнал безопасности": ["Security log", "安全日志"],
  "До {0} последних событий защиты шлюза.": [
    "Up to {0} recent gateway security events.",
    "最多显示最近 {0} 条网关安全事件。",
  ],
  "Поиск по IP или событию": ["Search by IP or event", "按 IP 或事件搜索"],
  "Подходящих событий нет": ["No matching events", "没有匹配的事件"],
  "Показать ещё": ["Show more", "显示更多"],
  "Адреса загрузки": ["Download URLs", "下载地址"],
  "Источники списков": ["List sources", "列表来源"],
  Страны: ["Countries", "国家"],
  "Пользовательские списки": ["Custom lists", "自定义列表"],
  "Вернуть исходный адрес": ["Restore default URL", "恢复默认地址"],
  "После сохранения обновятся списки на этом шлюзе": [
    "Saving will refresh these lists on this gateway",
    "保存后将更新此网关上的以下列表",
  ],
  "Адрес будет использоваться при создании списков.": [
    "New lists will use this URL.",
    "新列表将使用此地址。",
  ],
  "Адрес загрузки": ["Download URL", "下载地址"],
  "Сохраните в HTTPS-адресе подстановку {0}": [
    "Keep the {0} placeholder in the HTTPS URL",
    "请在 HTTPS 地址中保留占位符 {0}",
  ],
  "Укажите прямую HTTPS-ссылку на файл в том же формате.": [
    "Enter a direct HTTPS link to a file in the same format.",
    "请输入相同格式文件的 HTTPS 直链。",
  ],
  "Поиск по адресу или названию": ["Search by URL or name", "搜索地址或名称"],
  Изменён: ["Modified", "已修改"],

  "Обновить подписку и на других узлах": [
    "Also update this subscription on other nodes",
    "同时更新其他节点的订阅",
  ],
  "Создать вручную": ["Create manually", "手动创建"],
  "Обновление списков": ["List updates", "列表更新"],
  "Проверяйте загрузку списков и возвращайтесь к предыдущим версиям.": [
    "Check download status and restore earlier versions.",
    "检查下载状态并恢复先前的版本。",
  ],
  "Нет списков с автообновлением": [
    "No automatically updated lists",
    "暂无自动更新的列表",
  ],
  "Выберите список из каталога или добавьте подписку по ссылке.": [
    "Choose a list from the catalog or add a subscription by URL.",
    "从目录中选择列表或通过链接添加订阅。",
  ],
  Каталог: ["Catalog", "目录"],
  Источники: ["Sources", "来源"],
  "Из каталога": ["From catalog", "从目录添加"],
  Подписка: ["Subscription", "订阅"],
  Россия: ["Russia", "俄罗斯"],
  "Заблокированные ресурсы": ["Blocked resources", "被封锁的资源"],
  "Российские сети и домены": [
    "Russian networks and domains",
    "俄罗斯网络和域名",
  ],
  "Белый список мобильных сетей": [
    "Mobile network allowlist",
    "移动网络白名单",
  ],
  "Сервисы внутри России": ["Domestic Russian services", "俄罗斯境内服务"],
  "Заблокированные домены": ["Blocked domains", "被封锁的域名"],
  "Заблокированные IP": ["Blocked IP addresses", "被封锁的 IP"],
  Сервисы: ["Services", "服务"],
  Фильтрация: ["Filtering", "过滤"],
  Реклама: ["Ads", "广告"],
  "Контент для взрослых": ["Adult content", "成人内容"],
  "Реклама и телеметрия": ["Ads and telemetry", "广告和遥测"],
  "Вредоносные сайты": ["Malicious sites", "恶意网站"],
  Фишинг: ["Phishing", "钓鱼网站"],
  Инфраструктура: ["Infrastructure", "基础设施"],
  "Частные сети": ["Private networks", "专用网络"],
  "Источники и исключения": ["Sources and exclusions", "来源和例外"],
  "Каждая строка — формат и HTTPS-ссылка. Форматы geosite:тег, geoip:тег, srs, clash, domains, cidr. Дополнения и исключения пишите отдельно, например example.org или exclude:ads.example.org.":
    [
      "Enter a format and HTTPS URL per line. Formats include geosite:tag, geoip:tag, srs, clash, domains and cidr. Put additions and exclusions on separate lines, e.g. example.org or exclude:ads.example.org.",
      "每行填写一种格式和 HTTPS 链接。支持 geosite:标签、geoip:标签、srs、clash、domains 和 cidr。单独添加或排除条目，例如 example.org 或 exclude:ads.example.org。",
    ],

  "Загружать через": ["Download via", "下载出口"],
  Автоматически: ["Automatic", "自动"],
  "Также добавить на узлы": ["Also add to nodes", "同时添加到节点"],
  "Для нескольких узлов выберите автоматическую или прямую загрузку.": [
    "Choose automatic or direct downloads for multiple nodes.",
    "添加到多个节点时请选择自动或直接下载。",
  ],
  "Список уже существует": ["List already exists", "列表已存在"],
  "Поиск сервиса": ["Search services", "搜索服务"],
  "Своя подписка": ["Custom subscription", "自定义订阅"],
  Выбрать: ["Select", "选择"],
  "Только заблокированные ресурсы": [
    "Blocked resources only",
    "仅被封锁的资源",
  ],
  "Через выход, кроме России": [
    "Route everything except Russia through an exit",
    "除俄罗斯外均通过出口",
  ],
  "По сервисам": ["By service", "按服务"],
  "Остальной трафик": ["Other traffic", "其他流量"],
  "Проверьте состояние источников": ["Check source status", "检查来源状态"],
  "Источник отличается от каталога": [
    "Source differs from catalog",
    "来源与目录不同",
  ],
  "Не удалось сопоставить выход": ["Could not match exit", "无法匹配出口"],
  "Существующие правила": ["Existing rules", "现有规则"],
  "Списки уже используются в правилах": [
    "Lists already used in rules",
    "规则已使用这些列表",
  ],
  "Загрузка запущена": ["Download started", "下载已开始"],
  "Новые правила займут первые позиции. Совпадения по доменам имеют приоритет над IP.":
    [
      "New rules will come first. Domain matches take priority over IP matches.",
      "新规则将排在最前。域名匹配优先于 IP 匹配。",
    ],
  "Готовые сценарии": ["Routing presets", "路由预设"],
  "Выходы сопоставляются по названию. Списки загружаются до применения правил. Узлы обновляются по очереди.":
    [
      "Exits are matched by name. Lists download before rules are applied. Nodes update one at a time.",
      "按名称匹配出口。应用规则前先下载列表。逐个更新节点。",
    ],
  "Загрузить списки": ["Download lists", "下载列表"],
  "Не все обновления запущены": [
    "Some updates could not start",
    "部分更新未能启动",
  ],
  Актуально: ["Up to date", "已是最新"],
  "Обновить все": ["Update all", "全部更新"],
  "Проверить узлы": ["Check nodes", "检查节点"],
  ч: ["h", "小时"],
  Загрузка: ["Downloading", "下载中"],
  "Требуется обновление": ["Update required", "需要更新"],
  "История версий": ["Version history", "版本历史"],

  "Записывать историю DNS": ["Record DNS history", "记录 DNS 历史"],
  "История DNS": ["DNS history", "DNS 历史"],
  "Максимум записей": ["Maximum entries", "最多记录数"],
  "При уменьшении лимита самые старые записи удаляются.": [
    "Lowering the limit deletes the oldest entries.",
    "降低上限会删除最旧的记录。",
  ],
  "Статистика DNS": ["DNS statistics", "DNS 统计"],
  "С начала работы DNS-прокси.": [
    "Since the DNS proxy started.",
    "自 DNS 代理启动以来。",
  ],
  "DNS-запросы": ["DNS queries", "DNS 查询"],
  "Из кэша": ["Cached", "来自缓存"],
  Заблокировано: ["Blocked", "已拦截"],
  "Ошибки DNS-прокси": ["DNS proxy errors", "DNS 代理错误"],
  "Хранятся последние {0} запросов к DNS-прокси на этом шлюзе.": [
    "This gateway keeps up to {0} recent DNS proxy queries.",
    "此网关最多保留最近 {0} 条 DNS 代理查询。",
  ],
  "Поиск по домену или IP клиента": [
    "Search by domain or client IP",
    "按域名或客户端 IP 搜索",
  ],
  "Запись отключена. Включите её в настройках DNS. Сохранённые запросы остаются доступны.":
    [
      "Recording is off. Enable it in DNS settings. Saved queries remain available.",
      "记录已关闭。可在 DNS 设置中启用。已保存的查询仍可查看。",
    ],
  "Запись начнётся, когда заработает DNS через Netaro.": [
    "Recording starts when DNS through Netaro is running.",
    "通过 Netaro 的 DNS 运行后将开始记录。",
  ],
  "В журнале": ["Recorded", "已记录"],
  "Среднее время ответа": ["Average response time", "平均响应时间"],
  "Запросы не найдены": ["No matching queries", "未找到匹配的查询"],
  "История запросов пока пуста": ["No queries recorded yet", "暂无查询记录"],
  "Ответ DNS": ["DNS response", "DNS 响应"],
  Пароль: ["Password", "密码"],
  "Браузер неизвестен": ["Unknown browser", "未知浏览器"],
  Браузер: ["Browser", "浏览器"],
  "Данные браузера": ["Browser details", "浏览器详情"],
  "Настроить список": ["Edit list", "编辑列表"],
  "Добавить список": ["Add list", "添加列表"],
  "Сохранённый список будет выбран в черновике правила.": [
    "The saved list will be selected in the draft rule.",
    "保存后将在规则草稿中选中此列表。",
  ],
  Тип: ["Type", "类型"],
  "IP и CIDR": ["IP and CIDR", "IP 和 CIDR"],
  Домены: ["Domains", "域名"],
  "URL списка": ["List URL", "列表网址"],
  "Автономная система (ASN)": ["Autonomous system (ASN)", "自治系统 (ASN)"],
  "Содержимое или источник": ["Contents or source", "内容或来源"],
  "Для ручного списка укажите одну запись на строку.": [
    "For a manual list, enter one item per line.",
    "手动输入列表时，每行填写一项。",
  ],
  "Список сохранён": ["List saved", "已保存列表"],
  "Список создан": ["List created", "已创建列表"],
  "Списки не найдены": ["No matching lists", "没有匹配的列表"],
  "Списки ещё не созданы": ["No lists yet", "暂无列表"],
  "Измените запрос или очистите поиск.": [
    "Change or clear your search.",
    "请更改或清除搜索条件。",
  ],
  "Объедините домены или сети в список, чтобы использовать его в правилах.": [
    "Group domains or networks into a list to use them in rules.",
    "将域名或网络加入列表，以便在规则中使用。",
  ],
  "Название списка": ["List name", "列表名称"],
  Автообновление: ["Auto-update", "自动更新"],
  Список: ["List", "列表"],
  Обновлён: ["Updated", "更新时间"],
  Содержимое: ["Contents", "内容"],
  Редактировать: ["Edit", "编辑"],
  "Клиент или VPN-адрес": ["Client or VPN address", "客户端或 VPN 地址"],
  Собственные: ["Custom", "自定义"],
  Общие: ["Shared", "共用"],
  "Адреса шлюза": ["Gateway addresses", "网关地址"],
  "Настроить адреса": ["Configure addresses", "配置地址"],
  "Системный адрес": ["System address", "系统地址"],
  "Дополнительные адреса не заданы": [
    "No additional addresses configured",
    "未设置其他地址",
  ],
  Направление: ["Direction", "方向"],
  "Правила проверяются сверху вниз.": [
    "Rules are evaluated from top to bottom.",
    "按从上到下的顺序匹配规则。",
  ],
  "Строгая маршрутизация": ["Strict routing", "严格路由"],
  "Блокирует IPv4- и IPv6-трафик, если есть доменные правила, а обработчик доменов недоступен.":
    [
      "Blocks IPv4 and IPv6 traffic when domain rules are present and domain processing is unavailable.",
      "存在域名规则且域名处理不可用时，阻止 IPv4 和 IPv6 流量。",
    ],
  "Балансировать клиентов по выходам": [
    "Balance clients across exits",
    "在各出口间均衡分配客户端",
  ],
  "Выходы в балансировке": ["Exits used for balancing", "参与负载均衡的出口"],
  Включена: ["Enabled", "已启用"],
  Выключена: ["Disabled", "已停用"],
  "Правило, список или выход": ["Rule, list or exit", "规则、列表或出口"],
  "Очистите поиск, чтобы менять порядок правил.": [
    "Clear the search to reorder rules.",
    "清除搜索条件后即可调整规则顺序。",
  ],
  "Правила страны": ["Country rules", "国家规则"],
  "Правила не найдены": ["No matching rules", "没有匹配的规则"],
  "Нет правил маршрутизации": ["No routing rules", "暂无路由规则"],
  "Добавьте правило для отдельных назначений или проверьте маршрут по умолчанию.":
    [
      "Add a rule for specific destinations or check the default route.",
      "为特定目标添加规则，或检查默认路由。",
    ],
  "Порядок правил изменился. Обновите данные.": [
    "Rule order has changed. Refresh the data.",
    "规则顺序已更改。请刷新数据。",
  ],
  "Удалить правило?": ["Delete rule?", "删除规则？"],
  "Удалить правило {0}": ["Delete rule {0}", "删除规则 {0}"],
  "Правило удалено": ["Rule deleted", "已删除规则"],
  "Адрес интерфейса (CIDR)": ["Interface address (CIDR)", "接口地址 (CIDR)"],
  "Порт UDP": ["UDP port", "UDP 端口"],
  "Публичный хост": ["Public host", "公网主机"],
  "Адрес для клиентских профилей": [
    "Address for client profiles",
    "客户端配置文件使用的地址",
  ],
  "Интервал keepalive, s": ["Keepalive interval (s)", "保活间隔（秒）"],
  "MTU клиента": ["Client MTU", "客户端 MTU"],
  "Адрес системных запросов": ["System request address", "系统请求地址"],
  "Исходящие адреса": ["Outbound addresses", "出站地址"],
  "Дополнительные входящие адреса": [
    "Additional inbound addresses",
    "其他入站地址",
  ],
  "Клиенты VPN": ["VPN clients", "VPN 客户端"],
  "Порт 53 · без шифрования": ["Port 53 · unencrypted", "端口 53 · 未加密"],
  "Публичный IP, например 1.1.1.1": [
    "Public IP, e.g. 1.1.1.1",
    "公网 IP，例如 1.1.1.1",
  ],
  "Адрес резервного DNS": ["Fallback DNS address", "备用 DNS 地址"],
  "Транспорт от шлюза до DNS-сервера": [
    "Gateway to DNS server transport",
    "网关到 DNS 服务器的传输协议",
  ],
  "DNS over TLS · порт 853": [
    "DNS over TLS · port 853",
    "DNS over TLS · 端口 853",
  ],
  "DNS over HTTPS · порт 443 · /dns-query": [
    "DNS over HTTPS · port 443 · /dns-query",
    "DNS over HTTPS · 端口 443 · /dns-query",
  ],
  "Без имени сертификат проверяется по IP.": [
    "Leave the name blank to verify the certificate by IP.",
    "留空时将按 IP 地址验证证书。",
  ],
  "Кэш, с": ["Cache, s", "缓存（秒）"],
  "Таймаут, мс": ["Timeout, ms", "超时（毫秒）"],
  "От {0} до {1}": ["From {0} to {1}", "{0} 至 {1}"],
  "Добавлять DNS в профили": [
    "Include DNS in profiles",
    "在配置文件中添加 DNS",
  ],
  "WireGuard, AmneziaWG и OpenVPN": [
    "WireGuard, AmneziaWG and OpenVPN",
    "WireGuard、AmneziaWG 和 OpenVPN",
  ],
  "Перенаправлять запросы к другим DNS на порту 53. DoH и DoT клиентов это не затронет.":
    [
      "Redirect queries to other DNS servers on port 53. Client DoH and DoT are unaffected.",
      "重定向发往其他 DNS 服务器 53 端口的请求。不影响客户端的 DoH 和 DoT。",
    ],
  "Только адреса из доменных правил": [
    "Only addresses from domain rules",
    "仅允许域名规则中的地址",
  ],
  "Отключает IP-правила и прямой выход по умолчанию.": [
    "Disables IP rules and the default direct route.",
    "禁用 IP 规则和默认直连出口。",
  ],
  "Популярные DNS": ["Popular DNS", "常用 DNS"],
  "Без фильтрации": ["Unfiltered", "无过滤"],
  "Общедоступный DNS": ["Public DNS", "公共 DNS"],
  "Блокирует вредоносные домены": ["Blocks malicious domains", "拦截恶意域名"],
  "Блокирует рекламу и трекеры": [
    "Blocks ads and trackers",
    "拦截广告和跟踪器",
  ],
  "На выходе AmneziaWG или WireGuard · UDP и TCP": [
    "On an AmneziaWG or WireGuard exit · UDP and TCP",
    "通过 AmneziaWG 或 WireGuard 出口 · UDP 和 TCP",
  ],
  "Для Amnezia DNS выберите UDP или TCP.": [
    "Select UDP or TCP for Amnezia DNS.",
    "请为 Amnezia DNS 选择 UDP 或 TCP。",
  ],
  "Выберите выход": ["Select an exit", "选择出口"],
  "Выберите выход AmneziaWG или WireGuard с установленным Amnezia DNS.": [
    "Select an AmneziaWG or WireGuard exit with Amnezia DNS installed.",
    "请选择已安装 Amnezia DNS 的 AmneziaWG 或 WireGuard 出口。",
  ],
  "Нет доступных выходов AmneziaWG или WireGuard": [
    "No AmneziaWG or WireGuard exits available",
    "没有可用的 AmneziaWG 或 WireGuard 出口",
  ],
  "Яндекс DNS": ["Yandex DNS", "Yandex DNS"],
  "Базовый · только UDP и TCP": [
    "Basic · UDP and TCP only",
    "基础版 · 仅限 UDP 和 TCP",
  ],
  "Заменить основной и резервный DNS": [
    "Replace primary and fallback DNS",
    "替换主 DNS 和备用 DNS",
  ],
  "Адреса заполнены": ["Addresses filled in", "地址已填入"],
  Отменить: ["Undo", "撤销"],
  "DNS для клиентов": ["Client DNS", "客户端 DNS"],
  "Разделяйте адреса пробелами или запятыми.": [
    "Separate addresses with spaces or commas.",
    "使用空格或逗号分隔地址。",
  ],
  "DNS через Netaro": ["DNS via Netaro", "通过 Netaro 解析 DNS"],
  "Режим DNS": ["DNS mode", "DNS 模式"],
  "Ограничить перехват по DNS": [
    "Limit interception using DNS",
    "按 DNS 限制拦截",
  ],
  "О параметре «{0}»": ["About {0}", "关于“{0}”"],
  "Включите хотя бы одно правило маршрутизации со списком доменов.": [
    "Enable at least one routing rule that uses a domain list.",
    "请启用至少一条使用域名列表的路由规则。",
  ],
  "Включите «DNS через Netaro», чтобы шлюз мог узнавать IP-адреса сайтов.": [
    "Enable DNS via Netaro so the gateway can learn site IP addresses.",
    "请启用“通过 Netaro 解析 DNS”，以便网关学习站点的 IP 地址。",
  ],
  "Включите «DNS через Netaro» и хотя бы одно правило маршрутизации со списком доменов.":
    [
      "Enable DNS via Netaro and at least one routing rule that uses a domain list.",
      "请启用“通过 Netaro 解析 DNS”以及至少一条使用域名列表的路由规则。",
    ],
  "В разделе «Маршрутизация → Правила» можно, например, назначить отдельный выход для YouTube. Если включить ограничение, после обучения шлюз проверяет имя сайта только для IPv4- и IPv6-адресов, которые узнал через DNS Netaro. Для остальных адресов действуют IP-правила и маршрут по умолчанию.":
    [
      "Under Routing → Rules, you can assign YouTube to a specific exit. With this setting on, after learning the gateway checks site names only for IPv4 and IPv6 addresses it learned through Netaro DNS. Other addresses follow IP rules and the default route.",
      "例如，你可以在“路由 → 规则”中为 YouTube 指定单独的出口。启用此设置后，网关在学习完成后仅检查通过 Netaro DNS 学到的 IPv4 和 IPv6 地址对应的站点名称。其他地址遵循 IP 规则和默认路由。",
    ],
  "Использовать резервный DNS": ["Use fallback DNS", "使用备用 DNS"],
  "Резервные DNS-серверы": ["Fallback DNS servers", "备用 DNS 服务器"],
  "Настройки DNS": ["DNS settings", "DNS 设置"],
  "Изменение подсети на этом шлюзе недоступно.": [
    "The subnet cannot be changed on this gateway.",
    "此网关不支持更改子网。",
  ],
  "Пропускная способность": ["Bandwidth", "带宽"],
  "Резервный DNS": ["Fallback DNS", "备用 DNS"],
  "Основной DNS": ["Primary DNS", "主 DNS"],
  "Нет изменений": ["No changes", "无更改"],
  "Перейдут на новый исходящий адрес": [
    "Will use the new outbound address",
    "将切换到新出站地址",
  ],
  "Потеряют текущий исходящий адрес": [
    "Will lose their current outbound address",
    "将失去当前出站地址",
  ],
  "Потребуется обновить VPN-профиль": [
    "Will need an updated VPN profile",
    "需要更新 VPN 配置文件",
  ],
  " и ещё {0}": [" and {0} more", " 及其他 {0} 项"],
  "Применить изменения адресов?": ["Apply address changes?", "应用地址更改？"],
  "Проверьте, какие подключения затронет смена адресов.": [
    "Review the connections affected by the new addresses.",
    "请检查地址更改会影响哪些连接。",
  ],
  "Настройки шлюза сохранены": ["Gateway settings saved", "已保存网关设置"],
  Выполнить: ["Run", "运行"],
  "Модуль ядра AmneziaWG недоступен. VPN автоматически запустился на AmneziaWG Go.":
    [
      "The AmneziaWG kernel module is unavailable. VPN started automatically with AmneziaWG Go.",
      "AmneziaWG 内核模块不可用。VPN 已自动使用 AmneziaWG Go 启动。",
    ],
  "VPN не запустился на модуле ядра. Шлюз автоматически переключился на AmneziaWG Go.":
    [
      "VPN failed to start with the kernel module. The gateway switched to AmneziaWG Go automatically.",
      "VPN 无法通过内核模块启动。网关已自动切换到 AmneziaWG Go。",
    ],
  "Резолверы, которые получают VPN-клиенты.": [
    "Resolvers provided to VPN clients.",
    "分配给 VPN 客户端的解析器。",
  ],
  "Расширенные настройки DNS": ["Advanced DNS settings", "高级 DNS 设置"],
  "Выход для DNS": ["DNS exit", "DNS 出口"],
  "Через входной шлюз": ["Via the ingress gateway", "通过入口网关"],
  "Выбранный выход используется для запросов клиентов и доменных правил. В автоматическом режиме клиенты следуют правилам маршрутизации, а шлюз запрашивает DNS напрямую.":
    [
      "The selected exit handles client and domain rule lookups. In automatic mode, client queries follow routing rules and the gateway queries DNS directly.",
      "所选出口用于客户端和域名规则查询。自动模式下，客户端查询遵循路由规则，网关直接查询 DNS。",
    ],
  "DNS-серверы": ["DNS servers", "DNS 服务器"],
  "Входящие и исходящие адреса": [
    "Inbound and outbound addresses",
    "入站和出站地址",
  ],
  "Адреса сервера": ["Server addresses", "服务器地址"],
  "Назначения адресов": ["Address assignments", "地址分配"],
  Ресурсы: ["Resources", "资源"],
  "Состояние выбранного шлюза": ["Selected gateway status", "所选网关状态"],
  Процессор: ["CPU", "处理器"],
  Память: ["Memory", "内存"],
  "Ограничение приёма": ["Receive limit", "接收限速"],
  "{0} Mbps": ["{0} Mbps", "{0} Mbps"],
  "Ограничение передачи": ["Transmit limit", "发送限速"],
  "Ограничение скорости": ["Speed limit", "限速"],
  "Лимиты скорости сохранены": ["Speed limits saved", "已保存限速设置"],
  "Лимиты скорости": ["Speed limits", "限速设置"],
  "Для запуска задайте подсеть и порт.": [
    "Set a subnet and port to start.",
    "请设置子网和端口以启动服务。",
  ],
  Подсеть: ["Subnet", "子网"],
  Порт: ["Port", "端口"],
  "Параметры AmneziaWG": ["AmneziaWG settings", "AmneziaWG 设置"],
  "Сгенерировать параметры": ["Generate parameters", "生成参数"],
  "Инициализировать сервер": ["Initialize server", "初始化服务器"],
  "Подсеть (CIDR)": ["Subnet (CIDR)", "子网 (CIDR)"],
  Инициализировать: ["Initialize", "初始化"],

  "Добавьте пользователя, затем укажите его устройства и выдайте им VPN-профили.":
    [
      "Add a user, register their devices and issue VPN profiles.",
      "请添加用户，登记其设备并签发 VPN 配置文件。",
    ],

  "Пользователи ещё не добавлены": ["No users yet", "暂无用户"],
  Пользователь: ["User", "用户"],

  Устройства: ["Devices", "设备"],

  "Добавить устройство": ["Add device", "添加设备"],

  "Открыть шлюзы": ["View gateways", "查看网关"],

  Устройство: ["Device", "设备"],

  "На шлюзе нет VPN-сервера. Сейчас можно добавить только пользователя.": [
    "This gateway has no VPN server. You can only add a user for now.",
    "此网关没有 VPN 服务器。目前只能添加用户。",
  ],
  "Как у пользователя": ["Same as user name", "与用户同名"],
  "Добавить устройство и выдать профиль": [
    "Add a device and issue a profile",
    "添加设备并签发配置文件",
  ],
  Имя: ["Name", "名称"],

  "Добавить ключ доступа": ["Add passkey", "添加通行密钥"],
  "Текущий пароль": ["Current password", "当前密码"],
  Зарегистрировать: ["Register", "注册"],
  "Браузер не поддерживает регистрацию ключей доступа.": [
    "This browser does not support passkey registration.",
    "此浏览器不支持注册通行密钥。",
  ],
  "Регистрация ключа отменена.": [
    "Passkey registration canceled.",
    "已取消注册通行密钥。",
  ],
  "Ключ зарегистрирован": ["Passkey registered", "已注册通行密钥"],
  "Выключить WebAuthn?": ["Disable WebAuthn?", "停用 WebAuthn？"],
  "Изменить способ входа?": ["Change sign-in method?", "更改登录方式？"],
  "Сохранённые ключи будут удалены. Активные сессии завершатся.": [
    "Saved passkeys will be deleted and active sessions will end.",
    "将删除已保存的通行密钥，并结束所有活跃会话。",
  ],
  "Активные сессии завершатся.": [
    "Active sessions will end.",
    "将结束所有活跃会话。",
  ],
  Выключить: ["Disable", "停用"],
  Подтвердить: ["Confirm", "确认"],
  "Выбор сохраняется в этом браузере.": [
    "Your selection is saved in this browser.",
    "偏好设置保存在此浏览器中。",
  ],
  "Активные сессии": ["Active sessions", "活跃会话"],
  "Завершить другие сессии?": ["End other sessions?", "结束其他会话？"],
  "Сессий для завершения: {0}. Текущий браузер останется авторизованным.": [
    "Sessions to end: {0}. You will stay signed in on this browser.",
    "将结束 {0} 个会话。此浏览器将保持登录状态。",
  ],
  Завершить: ["End", "结束"],
  "Другие сессии завершены": ["Other sessions ended", "已结束其他会话"],
  "Завершить другие сессии": ["End other sessions", "结束其他会话"],
  "Нет активных сессий": ["No active sessions", "暂无活跃会话"],
  Текущая: ["Current", "当前"],
  "IP-адрес": ["IP address", "IP 地址"],
  Вход: ["Sign-in", "登录"],
  Истекает: ["Expires", "到期时间"],
  "Завершить сессию": ["End session", "结束会话"],
  "Выйти из панели в этом браузере?": [
    "Sign out of the console in this browser?",
    "在此浏览器中退出控制台？",
  ],
  "Завершить сессию?": ["End session?", "结束会话？"],
  "{0} · вход {1}": ["{0} · signed in {1}", "{0} · 登录时间 {1}"],
  "Сессия завершена": ["Session ended", "会话已结束"],
  "Изменить пароль": ["Change password", "更改密码"],
  "Новый пароль": ["New password", "新密码"],
  "От 10 до 128 символов. Выберите пароль, отличный от текущего.": [
    "Use 10–128 characters. Choose a password different from your current one.",
    "请输入 10 至 128 个字符。新密码不能与当前密码相同。",
  ],
  "Повторите новый пароль": ["Confirm new password", "确认新密码"],
  "После смены пароля другие сессии завершатся.": [
    "Changing your password will end other sessions.",
    "更改密码后，其他会话将结束。",
  ],
  "Отключить TOTP": ["Disable TOTP", "停用 TOTP"],
  "Код из приложения": ["Code from app", "应用验证码"],
  "Подключить TOTP": ["Set up TOTP", "设置 TOTP"],
  "Добавьте секрет в приложение-аутентификатор и введите текущий код.": [
    "Add the secret to your authenticator app and enter the current code.",
    "将密钥添加到身份验证器应用，然后输入当前验证码。",
  ],
  "Ключи доступа": ["Passkeys", "通行密钥"],
  "Вход с поддержкой WebAuthn": ["Sign in with WebAuthn", "使用 WebAuthn 登录"],
  "Добавить ключ": ["Add passkey", "添加通行密钥"],
  "Для регистрации ключа нужен браузер с поддержкой WebAuthn.": [
    "Registering a passkey requires a browser that supports WebAuthn.",
    "注册通行密钥需要支持 WebAuthn 的浏览器。",
  ],
  "Пароль или ключ доступа": ["Password or passkey", "密码或通行密钥"],
  "Только ключ доступа": ["Passkey only", "仅限通行密钥"],
  Добавлен: ["Added", "添加时间"],
  "Ещё не использован": ["Never used", "从未使用"],
  "Вход ": ["Signed in ", "登录时间 "],
  "Удалить ключ доступа?": ["Delete passkey?", "删除通行密钥？"],
  "Разрешить вход по паролю": ["Allow password sign-in", "允许密码登录"],
  "Требовать ключ при входе": [
    "Require a passkey to sign in",
    "登录时要求通行密钥",
  ],
  "Выключить WebAuthn": ["Disable WebAuthn", "停用 WebAuthn"],
  "Войдите с ключом, чтобы включить обязательный вход с ключом.": [
    "Sign in with a passkey before making it mandatory.",
    "请先使用通行密钥登录，再启用强制通行密钥登录。",
  ],
  "Настройки шлюза": ["Gateway settings", "网关设置"],
  Основное: ["General", "常规"],
  "Экспорт конфигурации": ["Export configuration", "导出配置"],
  "Скачайте настройки шлюза и VPN-профили. Копию можно зашифровать паролем.": [
    "Download gateway settings and VPN profiles. You can encrypt the backup with a password.",
    "下载网关设置和 VPN 配置文件。可以使用密码加密备份。",
  ],
  "Скачать копию": ["Download backup", "下载备份"],
  "Восстановление конфигурации": ["Restore configuration", "恢复配置"],
  "Выберите файл и проверьте его содержимое перед применением на этом шлюзе.": [
    "Select a file and review its contents before applying it to this gateway.",
    "请选择文件并检查内容，然后将其应用到此网关。",
  ],
  "Оповещения, управление и резервное копирование": [
    "Alerts, management and backups",
    "提醒、管理和备份",
  ],
  Оповещения: ["Alerts", "提醒"],
  Включены: ["Enabled", "已启用"],
  Выключены: ["Disabled", "已停用"],
  "Панель в Telegram": ["Admin panel in Telegram", "Telegram 管理面板"],
  "Расписание копий": ["Backup schedule", "备份计划"],
  "Настроить Telegram": ["Configure Telegram", "配置 Telegram"],
  "Найти чат": ["Find chat", "查找聊天"],
  "Активный сертификат": ["Active certificate", "当前证书"],
  "Сертификат панели": ["Console certificate", "控制台证书"],
  "Выберите источник сертификата и способ проверки.": [
    "Choose the certificate source and validation method.",
    "选择证书来源及验证方式。",
  ],
  "Сертификат HTTPS": ["HTTPS certificate", "HTTPS 证书"],
  "Выпуск сертификата ACME": ["ACME certificate issuance", "ACME 证书签发"],
  "Запросите сертификат для текущего адреса панели.": [
    "Request a certificate for the current console address.",
    "为当前控制台地址申请证书。",
  ],
  "Для выпуска выберите Let’s Encrypt в настройках сертификата.": [
    "Select Let’s Encrypt in the certificate settings to request a certificate.",
    "请在证书设置中选择 Let’s Encrypt 以申请证书。",
  ],
  "Автоматический выпуск сертификата выключен.": [
    "Automatic certificate issuance is disabled.",
    "已停用自动签发证书。",
  ],
  "HTTP-проверка Let’s Encrypt": [
    "Let’s Encrypt HTTP validation",
    "Let’s Encrypt HTTP 验证",
  ],
  "Веб-сервер должен отдавать проверочный файл на пути /.well-known/acme-challenge/.":
    [
      "The web server must serve the validation file at /.well-known/acme-challenge/.",
      "Web 服务器必须在 /.well-known/acme-challenge/ 路径提供验证文件。",
    ],
  "Настроить HTTP-проверку": ["Configure HTTP validation", "配置 HTTP 验证"],
  "Убрать настройки HTTP-проверки?": [
    "Remove HTTP validation settings?",
    "移除 HTTP 验证设置？",
  ],
  "Убрать настройки": ["Remove settings", "移除设置"],
  "Настройки HTTP-проверки удалены": [
    "HTTP validation settings removed",
    "已移除 HTTP 验证设置",
  ],
  "Убрать HTTP-проверку": ["Remove HTTP validation", "移除 HTTP 验证"],
  "Обслуживание шлюза": ["Gateway maintenance", "网关维护"],
  "Состояние служб": ["Service status", "服务状态"],
  "Проверьте маршрутизацию, сетевые интерфейсы и системные ошибки.": [
    "Check routing, network interfaces and system errors.",
    "检查路由、网络接口及系统错误。",
  ],
  Диагностика: ["Diagnostics", "诊断"],
  "Применение маршрутных правил": ["Apply routing rules", "应用路由规则"],
  "Синхронизируйте действующие правила на шлюзе с сохранённой конфигурацией.": [
    "Sync active gateway rules with the saved configuration.",
    "将网关当前规则与已保存的配置同步。",
  ],
  "Применить правила заново?": ["Reapply rules?", "重新应用规则？"],
  "Netaro повторно применит текущие правила маршрутизации.": [
    "Netaro will reapply the current routing rules.",
    "Netaro 将重新应用当前路由规则。",
  ],
  "Применить правила": ["Apply rules", "应用规则"],
  "Запрошено повторное применение правил": [
    "Requested to reapply rules",
    "已请求重新应用规则",
  ],
  "Обновления Netaro": ["Netaro updates", "Netaro 更新"],
  "Установленная версия — {0}.": [
    "Installed version: {0}.",
    "已安装版本为 {0}。",
  ],

  "Имя панели": ["Console name", "控制台名称"],
  "При остановке Netaro": ["When Netaro stops", "Netaro 停止时"],
  "Сохранять правила": ["Keep rules", "保留规则"],
  "Восстанавливать системные правила": ["Restore system rules", "恢复系统规则"],
  "Собирать историю выходов": ["Record exit history", "记录出口历史"],
  "Хранение подробной истории, h": [
    "Detailed history retention (hours)",
    "详细历史记录保留时长（小时）",
  ],
  "От 1 до 720 часов.": ["1–720 hours.", "1 至 720 小时。"],
  "История выходов": ["Exit history", "出口历史"],
  "Подробная история": ["Detailed history", "详细历史记录"],
  "Не собирается": ["Not recorded", "未记录"],
  "{0} h": ["{0} h", "{0} h"],
  "Восстановить системные правила": ["Restore system rules", "恢复系统规则"],
  "Сохранить правила": ["Keep rules", "保留规则"],
  Версия: ["Version", "版本"],
  "Журнал операций": ["Activity log", "操作日志"],
  "Нет выбранного шлюза": ["No gateway selected", "未选择网关"],
  "Подключите шлюз, чтобы управлять его настройками.": [
    "Connect a gateway to manage its settings.",
    "请连接网关以管理其设置。",
  ],
  "Скачать резервную копию": ["Download backup", "下载备份"],
  Скачать: ["Download", "下载"],
  "Файл содержит параметры подключения и ключи. Для зашифрованной копии задайте пароль от 8 символов.":
    [
      "The file contains connection settings and keys. To encrypt it, enter a password of at least 8 characters.",
      "文件包含连接设置和密钥。若要加密，请输入至少 8 个字符的密码。",
    ],
  "Пароль для шифрования": ["Encryption password", "加密密码"],
  "Без пароля ключи и настройки сохранятся в открытом виде.": [
    "Without a password, keys and settings are saved in plain text.",
    "未设置密码时，密钥和设置将以明文保存。",
  ],
  "Повторите пароль": ["Confirm password", "确认密码"],
  "Введённые пароли различаются.": [
    "Passwords do not match.",
    "两次输入的密码不一致。",
  ],
  "Пароль должен содержать минимум 8 символов.": [
    "Password must be at least 8 characters long.",
    "密码至少需要 8 个字符。",
  ],
  "Сервер не вернул зашифрованный файл.": [
    "The server did not return an encrypted file.",
    "服务器未返回加密文件。",
  ],
  "Скачивание резервной копии началось": [
    "Backup download started",
    "已开始下载备份",
  ],
  "Открыть резервную копию": ["Open backup", "打开备份"],
  "Проверить файл": ["Check file", "检查文件"],
  "Файл резервной копии": ["Backup file", "备份文件"],
  "Пароль зашифрованной копии": ["Backup password", "备份密码"],
  "Выберите файл резервной копии.": [
    "Select a backup file.",
    "请选择备份文件。",
  ],
  "Файл резервной копии слишком большой.": [
    "The backup file is too large.",
    "备份文件过大。",
  ],
  "Введите пароль от этой резервной копии.": [
    "Enter the password for this backup.",
    "请输入此备份的密码。",
  ],
  "Файл не содержит резервную копию Netaro.": [
    "This file does not contain a Netaro backup.",
    "此文件不包含 Netaro 备份。",
  ],
  Файл: ["File", "文件"],
  Дата: ["Date", "日期"],
  "Восстановить VPN-интерфейс и клиентов": [
    "Restore VPN interface and clients",
    "恢复 VPN 接口及客户端",
  ],
  Восстановить: ["Restore", "恢复"],
  "Свой сертификат": ["Custom certificate", "自定义证书"],
  Самоподписанный: ["Self-signed", "自签名"],
  "HTTPS выключен": ["HTTPS disabled", "HTTPS 已停用"],
  "Журнал выполнения": ["Execution log", "执行日志"],
  "Адрес сертификата": ["Certificate address", "证书地址"],
  "Активный источник": ["Active source", "当前来源"],
  "Выполняется проверка ACME": [
    "ACME validation in progress",
    "正在进行 ACME 验证",
  ],
  "Сертификат действует": ["Certificate is valid", "证书有效"],
  "Сертификат ещё недоступен": [
    "Certificate not available yet",
    "证书暂不可用",
  ],
  "Обновить сертификат": ["Renew certificate", "续订证书"],
  "Запросить сертификат": ["Request certificate", "申请证书"],
  "Netaro проверит указанный адрес через ACME и покажет итог выпуска.": [
    "Netaro will validate the address via ACME and show the result.",
    "Netaro 将通过 ACME 验证指定地址并显示签发结果。",
  ],
  "Настройте сертификат для адреса административной панели.": [
    "Configure the certificate for the admin console address.",
    "为管理控制台地址配置证书。",
  ],
  Сертификат: ["Certificate", "证书"],
  "Домен или IP": ["Domain or IP", "域名或 IP"],
  "Публичный адрес Netaro": ["Netaro public URL", "Netaro 公共地址"],
  "Изменить адрес": ["Edit URL", "修改地址"],
  "Публичный адрес сохранён": ["Public URL saved", "公共地址已保存"],
  "Адрес для ссылок на профили и приглашений шлюзов. Сертификат должен покрывать этот домен или IP.":
    [
      "Used for profile links and gateway invitations. The certificate must cover this domain or IP.",
      "用于配置链接和网关邀请。证书必须包含该域名或 IP 地址。",
    ],
  "Укажите HTTPS-адрес без пути, например https://[2001:db8::1]:8443. Очистите поле, чтобы вернуть автоматический выбор.":
    [
      "Enter an HTTPS URL without a path, e.g. https://[2001:db8::1]:8443. Clear the field to restore automatic selection.",
      "请输入不含路径的 HTTPS 地址，例如 https://[2001:db8::1]:8443。清空以恢复自动选择。",
    ],
  "Для HTTP-01 нужен входящий TCP-порт 80, для TLS-ALPN-01 — публичный HTTPS-порт 443.":
    [
      "HTTP-01 requires inbound TCP port 80. TLS-ALPN-01 requires public HTTPS port 443.",
      "HTTP-01 需要开放 TCP 入站端口 80，TLS-ALPN-01 需要公开 HTTPS 端口 443。",
    ],
  "TLS-ALPN-01 (443, для IP)": [
    "TLS-ALPN-01 (443, for IP addresses)",
    "TLS-ALPN-01（443，用于 IP 地址）",
  ],
  "Источник сертификата": ["Certificate source", "证书来源"],
  "Способ проверки Let’s Encrypt": [
    "Let’s Encrypt validation method",
    "Let’s Encrypt 验证方式",
  ],
  "DNS через Cloudflare": ["DNS via Cloudflare", "通过 Cloudflare 验证 DNS"],
  "Токен Cloudflare": ["Cloudflare token", "Cloudflare 令牌"],
  "Токен уже настроен.": ["A token is already configured.", "已配置令牌。"],
  "Сертификат PEM или путь на сервере": [
    "PEM certificate or server path",
    "PEM 证书或服务器路径",
  ],
  "Закрытый ключ PEM или путь на сервере": [
    "PEM private key or server path",
    "PEM 私钥或服务器路径",
  ],
  "Состояние HTTPS-сертификата": ["HTTPS certificate status", "HTTPS 证书状态"],
  "Настройки HTTPS сохранены": ["HTTPS settings saved", "已保存 HTTPS 设置"],
  "Сохранить настройки HTTPS?": ["Save HTTPS settings?", "保存 HTTPS 设置？"],
  "Установленная версия": ["Installed version", "已安装版本"],
  "Целевая версия": ["Target version", "目标版本"],
  "Установка может потребовать перезапуска шлюза.": [
    "Installation may require a gateway restart.",
    "安装后可能需要重启网关。",
  ],
  "Состояние обновлений шлюза.": ["Gateway update status.", "网关更新状态。"],
  Установлено: ["Installed", "已安装"],
  "Доступная версия": ["Available version", "可用版本"],
  "Последняя установка": ["Last installation", "上次安装"],
  "Укажите репозиторий GitHub в AWGR_REPO на шлюзе, чтобы проверять обновления.":
    [
      "Set AWGR_REPO to the GitHub repository on the gateway to check for updates.",
      "在网关上将 AWGR_REPO 设为 GitHub 仓库以检查更新。",
    ],
  "Установить обновление": ["Install update", "安装更新"],
  "Для загрузки установленного модуля требуется перезагрузить шлюз.": [
    "Restart the gateway to load the installed module.",
    "重启网关以加载已安装的模块。",
  ],
  "Показать содержимое": ["Show contents", "显示内容"],
  "Выпуск HTTPS-сертификата": ["HTTPS certificate issuance", "HTTPS 证书签发"],
  "Установка обновления Netaro": [
    "Netaro update installation",
    "安装 Netaro 更新",
  ],
  "Установка модуля ядра": ["Kernel module installation", "安装内核模块"],
  "Шлюз может временно отключиться при перезапуске. Состояние обновится после подключения.":
    [
      "The gateway may disconnect briefly during restart. Its status will refresh when it reconnects.",
      "重启期间网关可能会短暂断开连接。重新连接后将刷新状态。",
    ],
  "Подтверждение запуска не получено. Проверьте состояние операции.": [
    "Start not confirmed. Check the operation status.",
    "尚未确认操作是否已启动。请检查操作状态。",
  ],
  "Для повторной отправки выберите ту же копию и тот же объём восстановления.":
    [
      "To retry, select the same backup and restore options.",
      "若要重试，请选择相同的备份和恢复选项。",
    ],
  "Не удалось подтвердить подключение к панели.": [
    "Could not confirm the connection to the console.",
    "无法确认是否已连接到控制台。",
  ],
  "Интервал автопроверки, h": [
    "Automatic check interval, hours",
    "自动检查间隔（小时）",
  ],
  "Минимум 24 часа. Ручная проверка — раз в минуту на шлюз.": [
    "Minimum 24 hours. Manual checks are limited to once per minute per gateway.",
    "至少 24 小时。每个网关每分钟可手动检查一次。",
  ],
  "Повторная проверка через {0} с.": [
    "Check again in {0} s.",
    "{0} 秒后可再次检查。",
  ],
  "Проверка каждые {0} h": ["Check every {0} h", "每 {0} 小时检查一次"],

  "На шлюзе «{0}» уже установлена версия {1}.": [
    "Gateway “{0}” already runs version {1}.",
    "网关“{0}”已安装版本 {1}。",
  ],
  "Канал обновлений": ["Update channel", "更新渠道"],
  "Stable · готовые бинарники из релизов GitHub": [
    "Stable · prebuilt binaries from GitHub releases",
    "Stable · GitHub 正式发布的预编译程序",
  ],
  "Unstable · релизы, включая пре-релизы, или сборка из исходников": [
    "Unstable · releases including previews, or build from source",
    "Unstable · 包含预发布版本或从源码构建",
  ],
  "После смены канала нажмите «Проверить обновления». Установку нужно подтвердить отдельно.":
    [
      "After switching channels, select Check for updates. Installation requires separate confirmation.",
      "切换渠道后，请点击「检查更新」。安装需要单独确认。",
    ],
  "При сохранении подключится репозиторий wireguild/netaro.": [
    "Saving connects this gateway to wireguild/netaro.",
    "保存后将连接到 wireguild/netaro 仓库。",
  ],
  "Выберите и сохраните канал обновлений в настройках шлюза.": [
    "Select and save an update channel in gateway settings.",
    "请在网关设置中选择并保存更新渠道。",
  ],
  "Проверить обновления": ["Check for updates", "检查更新"],
  "Восстановить из файла": ["Restore from file", "从文件恢复"],
  Перезапустить: ["Restart", "重启"],
  "Модуль ядра": ["Kernel module", "内核模块"],
  "Обновить список": ["Refresh list", "刷新列表"],
  "Подписка добавлена": ["Subscription added", "已添加订阅"],
  "Обновляется…": ["Refreshing…", "正在刷新…"],
  "Перезапустить VPN-сервер?": ["Restart VPN server?", "重启 VPN 服务器？"],
  "Подключения к этому шлюзу могут кратковременно прерваться.": [
    "Connections to this gateway may be interrupted briefly.",
    "此网关上的连接可能会短暂中断。",
  ],
  "Состояние операции": ["Operation status", "操作状态"],
  "Показано последнее известное состояние.": [
    "Showing the last known status.",
    "显示最近一次已知状态。",
  ],
  "Запуск пока не подтверждён. Выберите ту же копию для повтора.": [
    "Start not yet confirmed. Select the same backup to retry.",
    "尚未确认操作是否已启动。请选择相同的备份以重试。",
  ],
  "Запуск пока не подтверждён.": [
    "Start not yet confirmed.",
    "尚未确认操作是否已启动。",
  ],
  "Проверяем подтверждение запуска…": [
    "Checking start confirmation…",
    "正在确认操作是否已启动…",
  ],
  "Повторить отправку": ["Resend", "重新发送"],
  "Движок AmneziaWG": ["AmneziaWG engine", "AmneziaWG 引擎"],
  "Установка в очереди": ["Installation queued", "安装已排队"],
  "Идёт установка": ["Installing kernel module", "正在安装内核模块"],
  "Установка завершена": ["Installation complete", "安装完成"],
  "Установка не удалась": ["Installation failed", "安装失败"],
  "Требуется перезагрузка": ["Restart required", "需要重启"],
  "Повторить установку": ["Retry installation", "重试安装"],
  "Обновить модуль": ["Update module", "更新模块"],
  Используется: ["In use", "使用中"],
  "Работает в пользовательском пространстве.": [
    "Runs in user space.",
    "在用户空间运行。",
  ],
  "Версия {0}": ["Version {0}", "版本 {0}"],
  "Модуль загружен": ["Module loaded", "模块已加载"],
  "Модуль не загружен": ["Module not loaded", "模块未加载"],
  "Автоматическая установка недоступна на этом шлюзе.": [
    "Automatic installation is unavailable on this gateway.",
    "此网关不支持自动安装。",
  ],
  Переключить: ["Switch", "切换"],
  "Переключить на {0}": ["Switch to {0}", "切换至 {0}"],
  "Переключаем движок…": ["Switching engines…", "正在切换引擎…"],
  "Начало установки · {0}": ["Started · {0}", "开始时间 · {0}"],
  Установить: ["Install", "安装"],
  "Тестовое сообщение в Telegram": [
    "Telegram test message",
    "Telegram 测试消息",
  ],
  "Отправить сообщение": ["Send message", "发送消息"],
  "Telegram не подтвердил отправку сообщения.": [
    "Telegram did not confirm delivery.",
    "Telegram 未确认消息是否已发送。",
  ],
  "Тестовое сообщение отправлено": ["Test message sent", "已发送测试消息"],
  "Номер сообщения": ["Message number", "消息编号"],
  "Тестовое сообщение": ["Test message", "测试消息"],
  "Отправить резервную копию в Telegram?": [
    "Send backup to Telegram?",
    "将备份发送至 Telegram？",
  ],
  "Netaro зашифрует резервную копию сохранённым паролем и отправит её в настроенный чат.":
    [
      "Netaro will encrypt the backup with the saved password and send it to the configured chat.",
      "Netaro 将使用已保存的密码加密备份并发送至指定聊天。",
    ],
  "Отправить копию": ["Send backup", "发送备份"],
  "Копия отправлена": ["Backup sent", "已发送备份"],
} satisfies Record<string, [string, string]>
