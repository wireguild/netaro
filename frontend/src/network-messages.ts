export const networkMessages = {
  "Доступ к админке": ["Admin panel access", "管理面板访问权限"],
  "Разрешить доступ через все текущие и будущие VPN-профили пользователя на всех шлюзах. Для входа нужна авторизация.":
    [
      "Allow all current and future VPN profiles of this user on every gateway to reach the panel. Signing in is still required.",
      "允许此用户在所有网关上的所有当前和未来 VPN 配置访问管理面板。仍需登录。",
    ],
  "Изменить параметры обфускации": [
    "Edit obfuscation settings",
    "修改混淆参数",
  ],
  Интерфейсы: ["Interfaces", "接口"],
  "Поиск сервера": ["Search servers", "搜索服务器"],
  "В группе и на резервном маршруте нет выхода с IPv6.": [
    "Neither the group nor its fallback has an IPv6 exit.",
    "此组及备用路由均没有可用的 IPv6 出口。",
  ],
  "У выхода «{0}» нет IPv6-адреса.": [
    "Exit “{0}” has no IPv6 address.",
    "出口“{0}”没有 IPv6 地址。",
  ],
  "Выход «{0}» отключён.": ["Exit “{0}” is disabled.", "出口“{0}”已停用。"],
  "Выход «{0}» недоступен.": [
    "Exit “{0}” is unavailable.",
    "出口“{0}”不可用。",
  ],
  "Для этого адреса нет доступного выхода в группе или резервного маршрута.": [
    "No group member or fallback route is available for this address.",
    "此地址没有可用的组内出口或备用路由。",
  ],
  "Трафик запрещён правилом.": [
    "The matched rule blocks this traffic.",
    "匹配的规则禁止此流量。",
  ],
  "Шлюз запрещает доступ к этой подсети.": [
    "The gateway blocks access to this subnet.",
    "网关禁止访问此子网。",
  ],
  "Нет подходящего правила. Трафик запрещён по умолчанию.": [
    "No rule matched. Traffic is blocked by default.",
    "没有匹配的规则，默认阻止流量。",
  ],
  "У этого выхода нет IPv6-адреса. Для маршрута по умолчанию IPv6 будет заблокирован.":
    [
      "This exit has no IPv6 address. The default route will block IPv6 traffic.",
      "此出口没有 IPv6 地址。默认路由将阻止 IPv6 流量。",
    ],
  "Загрузите профиль провайдера с адресами IPv4 и IPv6 в поле Address. Новый профиль заменит текущий для всех клиентов этого выхода. Правила сохранятся.":
    [
      "Upload a provider profile with both IPv4 and IPv6 in the Address field. This replaces the profile for all clients using this exit and preserves their rules.",
      "请上传 Address 字段包含 IPv4 和 IPv6 地址的服务商配置。此出口的所有客户端都将使用新配置，规则将保留。",
    ],
  "В профиле нет IPv6-адреса. Запросите у провайдера профиль с IPv4 и IPv6.": [
    "The profile has no IPv6 address. Ask your provider for a profile with both IPv4 and IPv6.",
    "配置中没有 IPv6 地址。请向服务商索取包含 IPv4 和 IPv6 的配置。",
  ],
  "Принимаю условия использования Cloudflare WARP": [
    "I accept the Cloudflare WARP terms of service",
    "我接受 Cloudflare WARP 服务条款",
  ],
  "При сохранении шлюз зарегистрирует устройство в Cloudflare и создаст выход WireGuard.":
    [
      "When you save, the gateway will register a device with Cloudflare and create a WireGuard exit.",
      "保存时，网关将在 Cloudflare 注册设备并创建 WireGuard 出口。",
    ],
  "Условия использования": ["Terms of service", "服务条款"],

  "Подробности результата доступны в технических данных.": [
    "See the technical details for the result.",
    "请查看技术详情以了解结果。",
  ],
  "Проверка выполнена в деморежиме.": [
    "This check ran in demo mode.",
    "此检查在演示模式下运行。",
  ],
  "Правила шлюза": ["Gateway rules", "网关规则"],

  "Копия слишком большая для отправки на шлюз. Запрос должен занимать не более 64 MiB.":
    [
      "The backup is too large to upload. The request must fit within 64 MiB.",
      "备份过大，无法上传。请求不得超过 64 MiB。",
    ],
  "Выберите файл Netaro .json или .enc. Для зашифрованной копии ограничение файла составляет около 48 MiB.":
    [
      "Choose a Netaro .json or .enc file. Encrypted files are limited to about 48 MiB.",
      "请选择 Netaro .json 或 .enc 文件。加密文件上限约为 48 MiB。",
    ],
  "Зашифрованная копия слишком большая для отправки на шлюз.": [
    "The encrypted backup is too large to upload.",
    "加密备份过大，无法上传到网关。",
  ],
  "Выберите данные для восстановления": [
    "Choose what to restore",
    "选择要恢复的数据",
  ],
  "До применения шлюз проверит копию и покажет, какие данные заменит. Имя панели, адреса шлюза и настройки HTTPS сохранятся.":
    [
      "The gateway checks the backup and shows what will be replaced. The panel name, gateway addresses, and HTTPS settings are kept.",
      "网关将检查备份并显示将替换的数据。面板名称、网关地址和 HTTPS 设置将保留。",
    ],
  "Шлюз проверил формат и совместимость копии. Ниже показано количество записей до и после восстановления.":
    [
      "The gateway checked the backup format and compatibility. Review the record counts before and after the restore.",
      "网关已检查备份格式和兼容性。请查看恢复前后的记录数。",
    ],

  "Доступ до {0}": ["Access until {0}", "访问有效期至 {0}"],

  "Изменены настройки доступа клиента.": [
    "Client access settings changed.",
    "客户端访问设置已更改。",
  ],
  "{0} — выполнение началось.": ["{0} started.", "{0}已开始。"],
  "{0} — завершено.": ["{0} completed.", "{0}已完成。"],
  "{0} — {1}": ["{0} · {1}", "{0} · {1}"],
  "{0} — операция завершилась ошибкой.": ["{0} failed.", "{0}失败。"],
  "{0} — шлюз не подтвердил результат.": [
    "{0} · the gateway did not confirm the result.",
    "{0} · 网关未确认结果。",
  ],
  "Команда создана": ["Command created", "已创建命令"],
  "Подтверждение шлюза": ["Gateway acknowledgement", "网关确认"],
  "Шлюз принял команду.": [
    "The gateway accepted the command.",
    "网关已接受命令。",
  ],
  "Мастер ждёт ответа шлюза.": [
    "The master is waiting for the gateway to respond.",
    "主节点正在等待网关响应。",
  ],
  "Выход ответил · {0}": ["Exit responded · {0}", "出口已响应 · {0}"],
  "Выход не прошёл проверку · {0}": [
    "Exit check failed · {0}",
    "出口检查失败 · {0}",
  ],
  "Задержка при проверке выхода": ["Exit check latency", "出口检查延迟"],
  "{0} ms · {1}": ["{0} ms · {1}", "{0} ms · {1}"],
  "Настройки различаются": ["Settings differ", "设置不同"],
  Политика: ["Policy", "策略"],
  Изменено: ["Changed", "已更改"],

  "Что изменится при обновлении": ["Preview update changes", "预览更新变化"],
  "Предпросмотр обновления списка": ["Preview list update", "预览列表更新"],
  "Проверка использует правила шлюза. Домен проверяется без DNS.": [
    "Uses gateway rules. Domain matching skips DNS resolution.",
    "使用网关规则。域名匹配不执行 DNS 解析。",
  ],
  "Изменения списка маршрутизации": ["Routing list changes", "路由列表变化"],
  Добавлено: ["Added", "新增"],
  Удалено: ["Removed", "已移除"],
  "Где используется": ["Used by", "使用位置"],
  "Маршрут до и после": ["Route before and after", "更新前后的路由"],
  "Нет замера": ["No measurement", "暂无测量"],

  "Проверить на шлюзе": ["Validate on gateway", "在网关上验证"],
  "Проверка резервной копии": ["Backup validation", "备份验证"],
  "VPN-клиенты": ["VPN clients", "VPN 客户端"],
  Доступ: ["Access", "访问"],

  "Без лимита": ["Unlimited", "不限"],
  Период: ["Period", "周期"],

  Мастер: ["Master", "主节点"],
  Панель: ["Panel", "控制面板"],
  Предпросмотр: ["Preview", "预览"],
  Включить: ["Enable", "启用"],

  "Без изменений": ["No changes", "无变化"],

  "Снять выбор": ["Clear selection", "取消选择"],

  "Выбрать {0}": ["Select {0}", "选择 {0}"],
  "Только чтение статуса и месячного трафика всех шлюзов.": [
    "Read-only access to status and monthly traffic for all gateways.",
    "只读访问所有网关的状态和月度流量。",
  ],
  "Отозвать токен мониторинга?": ["Revoke monitoring token?", "撤销监控令牌？"],
  "Выпустить токен мониторинга": ["Issue monitoring token", "签发监控令牌"],
  Выпустить: ["Issue", "签发"],
  "Срок в днях": ["Validity in days", "有效天数"],
  "Токен мониторинга выпущен": ["Monitoring token issued", "已签发监控令牌"],
  "Скопируйте токен сейчас. Он показывается один раз.": [
    "Copy the token now. It is shown only once.",
    "请立即复制令牌。令牌只显示一次。",
  ],
  "Копировать токен": ["Copy token", "复制令牌"],
  "Выпустить токен": ["Issue token", "签发令牌"],
  "Сравнить шаблон шлюза": ["Compare gateway template", "比较网关模板"],
  "Предпросмотр использует последние конфигурации, полученные мастером.": [
    "The preview uses the latest configurations received by the master.",
    "预览使用主节点收到的最新配置。",
  ],
  Сравнить: ["Compare", "比较"],
  "Шлюз-источник": ["Source gateway", "源网关"],
  "Целевой шлюз": ["Target gateway", "目标网关"],
  "Выберите два разных шлюза.": [
    "Choose two different gateways.",
    "请选择两个不同的网关。",
  ],
  "Предпросмотр шаблона шлюза": ["Gateway template preview", "网关模板预览"],
  "Списки на источнике и цели": [
    "Lists on source and target",
    "源与目标的列表数",
  ],
  "Правила на источнике и цели": [
    "Rules on source and target",
    "源与目标的规则数",
  ],
  "Выходы, требующие настройки на цели": [
    "Exits to configure on the target",
    "目标网关需要配置的出口",
  ],
  "Токенов пока нет": ["No tokens yet", "暂无令牌"],
  "Токены мониторинга": ["Monitoring tokens", "监控令牌"],
  "История операции": ["Operation history", "操作历史"],
  "На тот момент шлюз ещё не подтвердил результат.": [
    "At this point, the gateway had not yet confirmed the result.",
    "当时网关尚未确认结果。",
  ],
  "Последняя проверка выхода": ["Last exit check", "上次出口检查"],
  "Показатель графика": ["Chart metric", "图表指标"],
  "Среднее по измерениям": [
    "Average of recorded samples",
    "已记录样本的平均值",
  ],
  "Пик · {0}": ["Peak · {0}", "峰值 · {0}"],

  "Настройки профиля": ["Profile settings", "配置设置"],

  "За 3 месяца": ["Last 3 months", "近三个月"],
  "За всё время": ["All time", "累计"],

  "Увеличить QR-код": ["Enlarge QR code", "放大二维码"],
  "Уменьшить QR-код": ["Reduce QR code", "缩小二维码"],

  "Отсканируйте QR-код в VPN-приложении.": [
    "Scan the QR code in your VPN app.",
    "使用 VPN 应用扫描二维码。",
  ],

  "Ссылка на VPN-профиль": ["VPN profile link", "VPN 配置链接"],
  Получено: ["Received", "接收"],
  Передано: ["Sent", "发送"],
  "Сбросить фильтры": ["Reset filters", "重置筛选"],
  "Без срока": ["No expiry", "永不过期"],
  Все: ["All", "全部"],

  "Текущий выход": ["Current exit", "当前出口"],

  "Профили шлюза": ["Gateway profiles", "网关配置"],
  "Имя или VPN-адрес": ["Name or VPN address", "名称或 VPN 地址"],

  "Измените запрос или сбросьте фильтры.": [
    "Change your search or reset the filters.",
    "请修改搜索条件或重置筛选。",
  ],

  Фильтры: ["Filters", "筛选"],

  "Все состояния": ["All statuses", "所有状态"],

  "По IP": ["By IP", "按 IP"],
  "По имени": ["By name", "按名称"],
  "По трафику": ["By traffic", "按流量"],

  Демотрафик: ["Demo traffic", "演示流量"],

  "Трафик за месяц": ["Monthly traffic", "本月流量"],
  Профиль: ["Profile", "配置"],
  Блокировать: ["Block", "阻止"],
  "Настроить выход": ["Configure exit", "设置出口"],
  "Сохранённый выход будет выбран в черновике правила.": [
    "The saved exit will be selected in the draft rule.",
    "保存后将在规则草稿中选中此出口。",
  ],
  "Шлюз «{0}» · AmneziaWG, WireGuard, Cloudflare WARP или SOCKS5": [
    "Gateway “{0}” · AmneziaWG, WireGuard, Cloudflare WARP or SOCKS5",
    "网关“{0}” · AmneziaWG、WireGuard、Cloudflare WARP 或 SOCKS5",
  ],
  "Новая конфигурация": ["New configuration", "新配置"],
  Конфигурация: ["Configuration", "配置"],
  "Вставьте содержимое .conf или адрес socks5://хост:порт. Пустое поле сохраняет текущую конфигурацию.":
    [
      "Paste the .conf contents or a socks5://host:port address. Leave blank to keep the current configuration.",
      "粘贴 .conf 文件内容或 socks5://主机:端口 地址。留空可保留当前配置。",
    ],
  "Вставьте содержимое .conf или адрес socks5://хост:порт.": [
    "Paste the .conf contents or a socks5://host:port address.",
    "粘贴 .conf 文件内容或 socks5://主机:端口 地址。",
  ],
  "Или загрузить конфигурацию": ["Or upload a configuration", "或上传配置"],
  "Сетевой путь": ["Network path", "网络路径"],
  "Резервный выход": ["Fallback exit", "备用出口"],
  "Исходящий адрес": ["Outbound address", "出站地址"],
  "По настройкам шлюза": ["Use gateway settings", "使用网关设置"],
  "Квота за месяц, GiB": ["Monthly quota, GiB", "每月配额（GiB）"],
  "Квоты и скорость": ["Quotas and speed", "配额与速率"],
  "Действие при исчерпании квоты": ["When the quota runs out", "配额耗尽时"],
  Уведомить: ["Notify", "通知"],
  "Разрешить QUIC через SOCKS5": [
    "Allow QUIC over SOCKS5",
    "允许通过 SOCKS5 使用 QUIC",
  ],
  "Домены выхода": ["Exit domains", "出口域名"],
  "Доменные списки": ["Domain lists", "域名列表"],
  "Списки IP и сетей": ["IP and network lists", "IP 和网段列表"],
  "Файл конфигурации слишком большой.": [
    "The configuration file is too large.",
    "配置文件过大。",
  ],
  "Вставьте или загрузите конфигурацию.": [
    "Paste or upload a configuration.",
    "请粘贴或上传配置。",
  ],
  "Выход сохранён": ["Exit saved", "出口已保存"],
  "Выход создан": ["Exit created", "出口已创建"],
  "Удалить выход?": ["Delete exit?", "删除出口？"],
  "Заменить и удалить выход": ["Replace and delete exit", "替换并删除出口"],
  "Замена будет применена к этим настройкам.": [
    "The replacement will apply to these settings.",
    "以下设置将使用新出口。",
  ],
  "Новый выход": ["New exit", "新出口"],
  "Выберите замену": ["Select replacement", "选择替代项"],
  "Заменить и удалить": ["Replace and delete", "替换并删除"],
  "Выход заменён и удалён": ["Exit replaced and deleted", "出口已替换并删除"],
  "Проверяется доступность выхода": [
    "Checking exit availability",
    "正在检查出口可用性",
  ],
  "Выход доступен": ["Exit is reachable", "出口可用"],
  "Внешний адрес": ["External address", "外部地址"],
  "Нет результата": ["No result", "无结果"],
  "Проверка выхода": ["Exit check", "出口检查"],
  "Выход не найден": ["Exit not found", "未找到出口"],
  "Проверьте выбранный шлюз или вернитесь к списку выходов.": [
    "Check the selected gateway or return to the exit list.",
    "请检查所选网关或返回出口列表。",
  ],
  "Проверить доступность": ["Check availability", "检查可用性"],
  "Скачать конфигурацию": ["Download configuration", "下载配置"],
  "Конфигурация выхода отсутствует.": [
    "No configuration is available for this exit.",
    "此出口没有可用配置。",
  ],
  "Конечная точка": ["Endpoint", "端点"],
  "К трафику": ["View traffic", "查看流量"],
  Лимит: ["Limit", "限制"],
  "История выхода": ["Exit history", "出口历史"],
  "Добавьте WireGuard, Cloudflare WARP, AmneziaWG или SOCKS5.": [
    "Add WireGuard, Cloudflare WARP, AmneziaWG or SOCKS5.",
    "添加 WireGuard、Cloudflare WARP、AmneziaWG 或 SOCKS5。",
  ],
  "Выходы не найдены": ["No exits found", "未找到出口"],
  "Нет настроенных выходов": ["No exits configured", "尚未配置出口"],
  "Поиск выхода": ["Search exits", "搜索出口"],
  "Состояние выхода": ["Exit status", "出口状态"],
  "Найдено: {0} из {1}": ["Found {0} of {1}", "找到 {0} 项，共 {1} 项"],
  Открыть: ["Open", "打开"],
  "Создайте одноразовую ссылку для установки Netaro на новом сервере.": [
    "Create a single-use link to install Netaro on the new server.",
    "创建一次性链接，用于在新服务器上安装 Netaro。",
  ],
  "При установке потребуется доступный шлюзу HTTPS-адрес панели. Ссылку можно создать сейчас.":
    [
      "You can create the link now. The installer will ask for an HTTPS address the gateway can reach.",
      "现在即可创建链接。安装时需要提供网关可访问的面板 HTTPS 地址。",
    ],
  "Этот адрес ведёт на сам шлюз. Для подключения нужен доступ к панели через локальный туннель.":
    [
      "This address points to the gateway itself. A local tunnel to the panel is required.",
      "此地址指向网关自身。需要通过本地隧道连接面板。",
    ],
  "Внутренний адрес. Убедитесь, что новый шлюз видит панель по этому адресу.": [
    "Private address. Make sure the new gateway can reach the panel at this address.",
    "这是内网地址。请确保新网关可以通过该地址访问面板。",
  ],
  "Создать приглашение": ["Create invitation", "创建邀请"],
  "Ссылка для установки": ["Installation link", "安装链接"],
  "На новом сервере запустите sudo bash install.sh и вставьте ссылку при первом запросе. Ссылка действует {0} мин. и только один раз.":
    [
      "Run sudo bash install.sh on the new server and paste the link at the first prompt. The link is valid once for {0} min.",
      "在新服务器上运行 sudo bash install.sh，在首次提示时粘贴链接。链接在 {0} 分钟内有效，仅可使用一次。",
    ],
  "Скопировать ссылку": ["Copy link", "复制链接"],
  "Поиск шлюза": ["Search gateways", "搜索网关"],
  "Шлюзы не найдены": ["No gateways found", "未找到网关"],
  "Шлюзов пока нет": ["No gateways yet", "暂无网关"],
  "Проверьте имя, адрес или интерфейс.": [
    "Check the name, address or interface.",
    "请检查名称、地址或接口。",
  ],
  "Пригласите шлюз, чтобы подключить его к кластеру.": [
    "Invite a gateway to join the cluster.",
    "邀请网关加入集群。",
  ],
  "Ошибка операции": ["Operation failed", "操作失败"],
  "Ожидает применения": ["Pending changes", "待应用"],
  "{0} в сети из {1}": ["{0} of {1} online", "{0} 个在线，共 {1} 个"],

  "Открыть сервер": ["Open server", "打开服务器"],
  "Диагностика шлюза": ["Gateway diagnostics", "网关诊断"],
  "Сверить конфигурацию": ["Reconcile configuration", "核对配置"],
  "Источник конфигурации": ["Configuration source", "配置来源"],
  "Применить конфигурацию мастера": [
    "Apply controller configuration",
    "应用控制器配置",
  ],
  "Принять конфигурацию узла": ["Accept node configuration", "采用节点配置"],
  "Отозвать доступ": ["Revoke access", "撤销访问权限"],
  "Отозвать доступ шлюза?": ["Revoke gateway access?", "撤销网关访问权限？"],
  "Доступ отозван": ["Access revoked", "访问权限已撤销"],
  "Выход недоступен": ["Exit unavailable", "出口不可用"],
  "К выходу": ["View exit", "查看出口"],
  "Прямое соединение": ["Direct connection", "直接连接"],
  "Этот выход отсутствует на шлюзе. Выберите другой выход для просмотра трафика.":
    [
      "This exit is missing from the gateway. Select another exit to view traffic.",
      "此网关上没有该出口。请选择其他出口以查看流量。",
    ],
  "Применение маршрутизации": ["Apply routing", "应用路由"],
  "Выдача профиля": ["Issue profile", "签发配置文件"],
  "Отзыв VPN-профиля": ["Revoke VPN profile", "撤销 VPN 配置"],
  "Создание выхода": ["Create exit", "创建出口"],
  "Настройки выхода": ["Exit settings", "出口设置"],
  "Замена выхода": ["Replace exit", "替换出口"],
  "Создание списка": ["Create list", "创建列表"],
  "Настройки списка": ["List settings", "列表设置"],
  "Установка движка": ["Install engine", "安装引擎"],
  "Повторное применение правил": ["Reapply rules", "重新应用规则"],
  "Обновление Netaro": ["Update Netaro", "更新 Netaro"],
  "Обновление сертификата": ["Renew certificate", "续订证书"],
  "Отправка копии в Telegram": [
    "Send backup to Telegram",
    "发送备份至 Telegram",
  ],
  Операция: ["Operation", "操作"],
  "Открыть резервные копии": ["Open backups", "打开备份"],
  "Открыть правила": ["Open rules", "打开规则"],
  Завершение: ["Finished", "结束时间"],
  Результат: ["Result", "结果"],
  Идентификатор: ["ID", "标识符"],
  "Технические детали": ["Technical details", "技术详情"],
  "События не найдены": ["No events found", "未找到事件"],
  "Событий пока нет": ["No events yet", "暂无事件"],
  "Операций пока нет": ["No operations yet", "暂无操作"],
  "Поиск по сообщению": ["Search messages", "搜索消息"],
  "Уровень события": ["Event severity", "事件级别"],
  "Все уровни": ["All levels", "所有级别"],
  Ошибки: ["Errors", "错误"],
  "Период журнала": ["Log period", "日志时间范围"],
  "За сутки": ["Last 24 hours", "过去 24 小时"],
  "За неделю": ["Last 7 days", "过去 7 天"],
  Время: ["Time", "时间"],
  Событие: ["Event", "事件"],
  Сообщение: ["Message", "消息"],
  Категория: ["Category", "类别"],
  Объект: ["Object", "对象"],
  Уровень: ["Level", "级别"],
  "← Все операции": ["← All operations", "← 所有操作"],
  "← Все события": ["← All events", "← 所有事件"],
  "История инцидента": ["Incident history", "事件历史"],
  События: ["Events", "事件"],
  "По правилам шлюза": ["Use gateway rules", "使用网关规则"],
  "Туннель №{0}": ["Tunnel #{0}", "隧道 #{0}"],
  "Правило «{0}». Введите IP или домен из списка назначений.": [
    "Rule “{0}”. Enter an IP address or domain from the destination list.",
    "规则“{0}”。请输入目标列表中的 IP 地址或域名。",
  ],
  "Проверьте, какое правило и выход выберет шлюз для IP-адреса или домена.": [
    "Check which rule and exit the gateway selects for an IP address or domain.",
    "检查网关为某个 IP 地址或域名选择的规则和出口。",
  ],
  "Проверьте, какой выход шлюз выберет для IP-адреса или домена.": [
    "Check which exit the gateway selects for an IP address or domain.",
    "检查网关为某个 IP 地址或域名选择的出口。",
  ],
  "Правило клиента": ["Client rule", "客户端规则"],
  "IP или домен": ["IP or domain", "IP 或域名"],
  "Имя или VPN-адрес клиента для проверки": [
    "Client name or VPN address to test",
    "待测试的客户端名称或 VPN 地址",
  ],
  "Имя или VPN-адрес клиента": [
    "Client name or VPN address",
    "客户端名称或 VPN 地址",
  ],
  "Клиенты не найдены.": ["No clients found.", "未找到客户端。"],
  "Проверяется…": ["Checking…", "正在检查…"],
  Проверить: ["Check", "检查"],
  "Для этого назначения выбранное правило не сработало. Ниже показан результат проверки.":
    [
      "The selected rule did not match this destination. See the test result below.",
      "所选规则未匹配该目标。请查看下方的测试结果。",
    ],
  "Сохранённое назначение ещё не действует. Показан текущий маршрут шлюза.": [
    "The saved assignment is not active yet. Showing the current gateway route.",
    "已保存的分配尚未生效。当前显示网关路由。",
  ],
  "По правилам": ["By rule", "按规则"],
  "Сработало правило": ["Matched rule", "匹配的规则"],
  "Списки правила": ["Rule lists", "规则列表"],
  Назначение: ["Destination", "目标"],
  "Как выбран маршрут": ["How the route was selected", "路由选择依据"],
  "Веб-сервер для TLS": ["TLS web server", "TLS Web 服务器"],
  "Веб-сервер": ["Web server", "Web 服务器"],
  "Netaro не обнаружил другой веб-сервер для HTTP-проверки домена.": [
    "Netaro found no other web server for HTTP domain validation.",
    "Netaro 未找到可用于 HTTP 域名验证的其他 Web 服务器。",
  ],
  "Настройте обработку HTTP-проверки сертификата.": [
    "Configure HTTP certificate validation.",
    "请配置证书的 HTTP 验证方式。",
  ],
  "Правила nftables": ["nftables rules", "nftables 规则"],
  "Правила IP": ["IP rules", "IP 规则"],
  "Таблицы маршрутизации": ["Routing tables", "路由表"],
  "Показано начало вывода. Копирование и скачивание сохраняют полный текст.": [
    "Showing the start of the output. Copy and download include the full text.",
    "仅显示输出开头。复制和下载包含完整文本。",
  ],
  "Подписка появится в разделе «Маршрутизация → Списки». Её новые адреса появятся в группе «Пользовательские списки» среди источников.":
    [
      "Find the subscription under Routing → Lists. Any new source addresses appear under Custom lists in List sources.",
      "可在“路由 → 列表”中找到订阅。新的来源地址会显示在“列表来源”的“自定义列表”分组中。",
    ],
  "Диагностика маршрутизации": ["Routing diagnostics", "路由诊断"],
  "Шлюз не вернул данные для этого раздела.": [
    "The gateway returned no data for this section.",
    "网关未返回此部分的数据。",
  ],
  "Состояние выходов": ["Exit status", "出口状态"],
  Система: ["System", "系统"],
  "Вход в панель": ["Console sign-in", "控制台登录"],
  Сертификаты: ["Certificates", "证书"],
  Обновления: ["Updates", "更新"],
  "Отчёт за месяц": ["Monthly report", "月报"],
  "Настройки Telegram": ["Telegram settings", "Telegram 设置"],
  "Подключение бота": ["Bot connection", "机器人连接"],
  "Токен бота": ["Bot token", "机器人令牌"],
  "Пустое поле сохраняет текущий токен.": [
    "Leave blank to keep the current token.",
    "留空可保留当前令牌。",
  ],
  Уведомления: ["Notifications", "通知"],
  "Язык сообщений": ["Message language", "消息语言"],
  Русский: ["Русский", "Русский"],
  "Выход Telegram": ["Telegram exit", "Telegram 出口"],
  "Разрешить прямое соединение при сбое выхода": [
    "Allow a direct connection if the exit fails",
    "出口故障时允许直连",
  ],
  "Telegram WebApp": ["Telegram WebApp", "Telegram WebApp"],
  "Включить Telegram": ["Enable Telegram", "启用 Telegram"],
  "Открыть бота в Telegram": [
    "Open bot in Telegram",
    "在 Telegram 中打开机器人",
  ],
  "Включает подключение бота для уведомлений и Telegram WebApp.": [
    "Connects the bot for notifications and Telegram WebApp access.",
    "连接机器人以发送通知并提供 Telegram WebApp 访问。",
  ],
  "Открывать панель администратора в Telegram": [
    "Open the admin panel in Telegram",
    "在 Telegram 中打开管理面板",
  ],
  "ID личного чата администратора": ["Admin private chat ID", "管理员私聊 ID"],
  "Укажите публичный адрес Netaro во вкладке HTTPS. Затем отправьте /start боту в личном чате и нажмите «Открыть Netaro».":
    [
      "Set the public Netaro address on the HTTPS tab. Then send /start to the bot in a private chat and select Open Netaro.",
      "在 HTTPS 选项卡中设置 Netaro 的公开地址。然后在私聊中向机器人发送 /start 并选择「打开 Netaro」。",
    ],
  "Укажите ID личного чата с ботом. Если уведомления уже приходят в этот личный чат, оставьте поле пустым.":
    [
      "Enter the ID of your private chat with the bot. Leave it blank if notifications already go to that chat.",
      "输入与机器人的私聊 ID。如果通知已发送到该私聊，请留空。",
    ],
  "Клиентский кабинет в Telegram": [
    "Client portal in Telegram",
    "Telegram 客户端门户",
  ],
  "Клиент открывает персональную ссылку-приглашение бота.": [
    "Clients open their personal bot invitation link.",
    "客户端通过个人机器人邀请链接进入。",
  ],
  "Категории уведомлений": ["Notification categories", "通知类别"],
  "Расписание резервных копий": ["Backup schedule", "备份计划"],
  "Пароль резервных копий": ["Backup password", "备份密码"],
  "Пустое поле сохраняет текущий пароль.": [
    "Leave blank to keep the current password.",
    "留空可保留当前密码。",
  ],
  "Удалить сохранённый пароль копий": [
    "Remove saved backup password",
    "删除已保存的备份密码",
  ],
  "Настройки Telegram сохранены": [
    "Telegram settings saved",
    "Telegram 设置已保存",
  ],
  "Найти чат Telegram": ["Find Telegram chat", "查找 Telegram 聊天"],
  "Получить команду": ["Get command", "获取命令"],
  "Сервер не выдал команду для поиска чата.": [
    "The server did not provide a chat lookup command.",
    "服务器未提供查找聊天的命令。",
  ],
  "Подтвердите чат Telegram": ["Confirm Telegram chat", "确认 Telegram 聊天"],
  "Отправьте команду боту в нужном чате, затем нажмите «Проверить».": [
    "Send the command to the bot in the intended chat, then select “Check”.",
    "在目标聊天中向机器人发送命令，然后选择“检查”。",
  ],
  "Бот ещё не получил команду.": [
    "The bot has not received the command yet.",
    "机器人尚未收到命令。",
  ],
  "Команда истекла. Начните поиск заново.": [
    "The command expired. Start a new search.",
    "命令已过期。请重新查找。",
  ],
  "Сервер не вернул ID чата.": [
    "The server did not return a chat ID.",
    "服务器未返回聊天 ID。",
  ],
  Бот: ["Bot", "机器人"],
  "Последняя резервная копия": ["Latest backup", "最近一次备份"],
  "Маскировка AmneziaWG": ["AmneziaWG obfuscation", "AmneziaWG 混淆"],
  "Новые параметры будут применены после сохранения. Клиентам понадобятся обновлённые профили.":
    [
      "New settings take effect when saved. Clients will need updated profiles.",
      "保存后新设置将生效。客户端需要更新配置。",
    ],
  "Параметры обфускации интерфейса и клиентских профилей.": [
    "Obfuscation settings for the interface and client profiles.",
    "接口和客户端配置的混淆参数。",
  ],

  "Правило было удалено. Обновите список.": [
    "The rule was deleted. Refresh the list.",
    "规则已删除。请刷新列表。",
  ],
  "Нужен список назначений": ["A destination list is required", "需要目标列表"],
  "Открыть списки": ["Open lists", "打开列表"],
  "Создать список": ["Create list", "创建列表"],
  "Создать выход": ["Create exit", "创建出口"],
  "Изменить правило": ["Edit rule", "编辑规则"],
  "Название правила": ["Rule name", "规则名称"],
  "Списки назначений": ["Destination lists", "目标列表"],
  "Домены и IP-сети используются в отдельных правилах.": [
    "Use separate rules for domain lists and IP networks.",
    "域名列表与 IP 网络需使用不同规则。",
  ],
  "Создайте список, чтобы указать назначения для правила.": [
    "Create a list to specify destinations for the rule.",
    "创建列表来指定规则的目标。",
  ],
  "Выходы для балансировки": ["Load balancing exits", "负载均衡出口"],
  "При выбранных выходах шлюз распределяет клиентов между ними.": [
    "The gateway distributes clients across the selected exits.",
    "网关将客户端分配到所选出口。",
  ],
  "Резерв при балансировке": ["Load balancing fallback", "负载均衡备用出口"],
  "DNS для правила доменов": ["DNS for domain rules", "域名规则的 DNS"],
  "Адреса через запятую. Работает для доменных списков.": [
    "Separate addresses with commas. Applies to domain lists.",
    "地址之间用逗号分隔。适用于域名列表。",
  ],
  "Выберите список назначений.": [
    "Select a destination list.",
    "请选择目标列表。",
  ],
  "Правило сохранено": ["Rule saved", "规则已保存"],
  "Правило создано": ["Rule created", "规则已创建"],
  "Удалить правило клиента?": ["Delete client rule?", "删除客户端规则？"],
  "Маршрутизация клиента": ["Client routing", "客户端路由"],
  "При первом переходе на собственные правила Netaro скопирует текущие правила шлюза.":
    [
      "The first time you switch to custom rules, Netaro copies the current gateway rules.",
      "首次切换到自定义规则时，Netaro 将复制当前网关规则。",
    ],
  "Новый набор правил вступит в силу после сохранения.": [
    "The new rules take effect when saved.",
    "保存后新规则将生效。",
  ],
  "Общие правила шлюза": ["Shared gateway rules", "网关通用规则"],
  "Собственные правила": ["Custom rules", "自定义规则"],
  "Добавить правило клиента": ["Add client rule", "添加客户端规则"],
  "Правил нет": ["No rules", "暂无规则"],
  Отключено: ["Disabled", "已停用"],

  Подключения: ["Synapse connectors", "连接"],
  "В сети из показанных на карте": [
    "Online among displayed endpoints",
    "图中在线的端点",
  ],
  "Удалить список?": ["Delete list?", "要删除此列表吗？"],
  "Содержимое списка": ["List contents", "列表内容"],
  "Поиск по записям": ["Search entries", "搜索条目"],
  "Копировать страницу": ["Copy page", "复制本页"],
  "{0}–{1} из {2}": ["{0}–{1} of {2}", "第 {0}–{1} 项，共 {2} 项"],
  Страница: ["Page", "页码"],
  "Список пуст": ["This list is empty", "列表为空"],
  "Автообновление списков": ["Automatic list updates", "自动更新列表"],
  "Интервал, часов": ["Interval, hours", "间隔（小时）"],
  "Укажите интервал в часах.": [
    "Enter the interval in hours.",
    "请设置间隔小时数。",
  ],
  "Применить правила страны": ["Apply country rules", "应用国家或地区规则"],
  "Netaro добавит или обновит списки и правила и включит резервный DNS по выбранному пресету.":
    [
      "Netaro will add or update lists and rules and enable fallback DNS for the selected preset.",
      "Netaro 将根据所选预设添加或更新列表和规则，并启用备用 DNS。",
    ],
  "Двухбуквенный код страны": ["Two-letter country code", "两位国家或地区代码"],
  "Входящий адрес клиентов": ["Inbound client address", "客户端入站地址"],
  "Назначение исходящего адреса": ["Outbound address usage", "出站地址用途"],
  "Прямые маршруты": ["Direct routes", "直连路由"],
  "Подключения выходов": ["Exit connections", "出口连接"],

  Шаблон: ["Preset", "预设"],

  "Напрямую через {0}": ["Direct via {0}", "通过 {0} 直连"],
} satisfies Record<string, [string, string]>
