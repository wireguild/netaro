export const serverMessages = {
  "routing.preview_timeout": [
    "The gateway timed out downloading the list for preview. Try again later.",
    "网关下载预览列表超时。请稍后重试。",
  ],
  "routing.preview_download_failed": [
    "The updated list could not be retrieved. Check that the gateway can reach its sources.",
    "无法获取新版列表。请检查网关能否访问列表来源。",
  ],
  "cluster.preview_no_reply": [
    "The gateway did not return a preview. Check its status and try again.",
    "网关未返回预览。请检查网关状态后重试。",
  ],
  "cluster.template_gateways": [
    "Choose two different gateways in this cluster.",
    "请选择此集群中的两个不同网关。",
  ],
  "cluster.template_unavailable": [
    "The master is missing a gateway configuration. Wait for synchronization and compare again.",
    "主节点尚未收到某个网关的配置。请等待同步后重试。",
  ],
  "cluster.monitoring_token_fields": [
    "Enter a token name and an expiry of 1 to 90 days.",
    "请输入令牌名称及 1 至 90 天的有效期。",
  ],
  "cluster.monitoring_token_limit": [
    "There are already 20 active tokens. Revoke one before issuing another.",
    "已有 20 个有效令牌。请撤销一个后再签发新令牌。",
  ],
  "err.backup_no_server": [
    "The backup has no VPN or client configuration. Restore settings without the VPN interface.",
    "备份中没有 VPN 或客户端配置。请选择仅恢复设置。",
  ],

  "auth.required": ["Sign in to continue.", "请先登录。"],
  "sessions.use_logout": [
    "Sign out of the console to end your current session.",
    "请退出控制台以结束当前会话。",
  ],
  "status.offline": ["Cannot reach the console.", "无法连接控制台。"],
  "login.code_hint": [
    "Enter the six digits from your authenticator app.",
    "请输入身份验证器应用中的六位验证码。",
  ],
  "passkeys.required": [
    "Use a passkey to sign in or confirm this action.",
    "请使用通行密钥登录或确认此操作。",
  ],
  "passkeys.invalid": [
    "This confirmation is invalid or has expired.",
    "确认无效或已过期。",
  ],
  "passkeys.origin": [
    "Open the console at the address where you registered your passkey.",
    "请通过注册通行密钥时使用的地址打开控制台。",
  ],
  "passkeys.policy": [
    "Check the passkey settings and the selected sign-in method.",
    "请检查通行密钥设置和所选登录方式。",
  ],
  "operation.apply_failed": ["Could not apply the changes.", "无法应用更改。"],
  "operation.busy": [
    "This operation is already in progress.",
    "此操作正在进行中。",
  ],
  "operation.failed": ["The operation failed.", "操作失败。"],
  "operation.idempotency_conflict": [
    "This request ID was already used for a different operation.",
    "此请求 ID 已用于其他操作。",
  ],
  "operation.interrupted": [
    "The operation was interrupted. Check its status before trying again.",
    "操作已中断。请先检查状态再重试。",
  ],
  "operation.probe_external_ip": [
    "Could not verify the public IP address.",
    "无法验证公网 IP 地址。",
  ],
  "operation.probe_failed": [
    "The gateway could not confirm that the exit is reachable.",
    "网关无法确认出口是否可用。",
  ],
  "operation.probe_unavailable": [
    "The exit is currently unavailable.",
    "出口暂时不可用。",
  ],
  "operation.scope_changed": [
    "The operation may have completed. Check its status before trying again.",
    "操作可能已完成。请先检查状态再重试。",
  ],
  "operation.superseded": [
    "A newer operation replaced this one.",
    "此操作已被新操作取代。",
  ],
  "operation.tracking_lost": [
    "Lost contact with the node. Check the operation log for the result.",
    "与节点的连接已中断。请查看操作日志确认结果。",
  ],
  "err.panel_name_long": [
    "The name cannot exceed {max} characters.",
    "名称不能超过 {max} 个字符。",
  ],
  "err.too_many_upstreams": [
    "You can add up to {max} exit servers.",
    "最多可添加 {max} 台出口服务器。",
  ],
  "err.too_large": ["The request is too large.", "请求过大。"],
  "err.bad_json": ["Invalid JSON request.", "JSON 请求无效。"],
  "err.method": ["This method is not supported.", "不支持此方法。"],
  "err.not_found": ["Not found.", "未找到。"],
  "err.internal": ["Internal error: {detail}", "内部错误：{detail}"],
  "err.disk_full": [
    "The server disk is full. Nothing was saved. Free up space and try again.",
    "服务器磁盘已满，未保存任何更改。请释放空间后重试。",
  ],
  "err.timeout": [
    "The server did not receive the full request. Check your connection and try again.",
    "服务器未收到完整请求。请检查网络连接后重试。",
  ],
  "err.http": [
    "Unexpected console response ({code}). Try again in a minute.",
    "控制台响应异常（{code}）。请稍后重试。",
  ],
  "err.json_required": [
    "This request requires JSON.",
    "请求必须使用 JSON 格式。",
  ],
  "err.cross_site": [
    "Open the console at its own address and try again.",
    "请通过控制台自身的地址打开控制台并重试。",
  ],
  "err.nft_wmem": [
    "The rule table exceeds the kernel limit. Docker is running in a restricted LXC container. On the LXC host, run {cmd} and use {keep} to keep the change after a reboot. The console will apply the rules automatically.",
    "规则表超过内核限制。Docker 正在权限受限的 LXC 容器中运行。请在 LXC 宿主机上执行 {cmd}，并用 {keep} 使更改在重启后仍然生效。控制台会自动应用规则。",
  ],
  "err.bad_outbound": ["Choose an available exit.", "请选择可用的出口。"],
  "err.unknown_outbound": ["Unknown exit: {value}", "未知出口：{value}"],
  "err.bad_rules": ["Invalid routing rules.", "路由规则无效。"],
  "err.rule_no_lists": [
    "Select at least one list for the rule.",
    "请为此规则至少选择一个列表。",
  ],
  "err.unknown_list": ["Unknown list: {id}", "未知列表：{id}"],
  "err.name_required": ["Enter a name.", "请输入名称。"],
  "err.too_many_attempts": [
    "Too many attempts. Try again in 10 minutes.",
    "尝试次数过多，请在 10 分钟后重试。",
  ],
  "err.wrong_password": ["Incorrect password.", "密码错误。"],
  "err.code_locked": [
    "Too many incorrect codes. Sign-in by code is locked for 10 minutes. If this was not you, someone else knows your password. Change it.",
    "验证码错误次数过多，验证码登录已锁定 10 分钟。若非本人操作，说明他人已知晓您的密码，请更改密码。",
  ],
  "err.fallback_self": [
    "An exit cannot be its own fallback.",
    "出口不能作为自己的备用出口。",
  ],
  "err.fallback_loop": [
    "The fallback exits form a loop. Clients would lose connectivity if all of them went offline.",
    "备用出口形成了循环。如果全部离线，客户端将失去连接。",
  ],
  "err.upstream_in_use": [
    "This server is in use: {refs}",
    "此服务器正在使用中：{refs}",
  ],
  "err.client_gone": [
    "This client has already been deleted. Close the window.",
    "此客户端已删除。请关闭窗口。",
  ],
  "err.bad_client_key": ["Invalid client key.", "客户端密钥无效。"],
  "err.ip_or_domain": [
    "Enter an IP address or a domain name.",
    "请输入 IP 地址或域名。",
  ],
  "err.list_kind": ["Unknown list type.", "未知列表类型。"],
  "err.country_code": [
    "Use a two-letter country code such as ru, cn or ir.",
    "请使用两个拉丁字母组成的国家代码，例如 ru、cn 或 ir。",
  ],
  "err.asn_format": [
    "Enter AS numbers such as AS13238 or 13238.",
    "请输入 AS 编号，例如 AS13238 或 13238。",
  ],
  "err.urls": [
    "Enter one or more HTTP or HTTPS URLs, one per line.",
    "请输入一个或多个 HTTP 或 HTTPS 链接，每行一个。",
  ],
  "err.list_too_big": ["The list is too large.", "列表过大。"],
  "err.no_cidr": ["No IPv4 CIDR blocks found.", "未找到 IPv4 CIDR 地址块。"],
  "err.country_exists": [
    "This country is already on the list.",
    "已添加此国家。",
  ],
  "err.list_in_use": [
    "This list is in use: {refs}",
    "此列表正在使用中：{refs}",
  ],
  "err.hours": [
    "Enter a whole number of hours from 1 to 720.",
    "更新间隔应为 1 至 720 之间的整数小时。",
  ],
  "err.bad_value": ["Check the value of this field.", "请检查此字段的值。"],
  "err.node_conditional_write_unsupported": [
    "Update the node to use If-None-Match when changing its configuration.",
    "请更新节点，以便在更改配置时使用 If-None-Match。",
  ],
  "err.dns_name": ["Could not resolve {name}.", "无法解析 {name}。"],
  "err.wrong_code": ["Incorrect verification code.", "验证码错误。"],
  "err.totp_already": [
    "Sign-in by code is already enabled.",
    "已启用验证码登录。",
  ],
  "err.totp_expired": [
    "Setup expired. Start again.",
    "设置已过期。请重新开始。",
  ],
  "err.tg_token": [
    "Check the bot token. Copy the full token from @BotFather.",
    "请检查机器人令牌，并从 @BotFather 复制完整令牌。",
  ],
  "err.tg_chat": [
    "Enter a numeric chat ID (e.g. 123456789) or @channel_name.",
    "请输入数字聊天 ID（例如 123456789）或 @频道名称。",
  ],
  "err.tg_control_id": [
    "Bot control requires a numeric chat ID. Send any command to the bot to get your chat ID.",
    "管理机器人需要数字聊天 ID。请向机器人发送任意命令以获取聊天 ID。",
  ],
  "err.tg_conflict": [
    "Another application is also receiving this bot’s messages. Some commands may be lost. Create a separate bot for this console in @BotFather.",
    "另一个应用也在接收此机器人的消息，部分命令可能丢失。请通过 @BotFather 为此控制台单独创建机器人。",
  ],
  "err.tg_incomplete": [
    "Enter the bot token and chat ID.",
    "请输入机器人令牌和聊天 ID。",
  ],
  "err.tg_failed": ["Telegram error: {error}", "Telegram 错误：{error}"],
  "err.tg_find_busy": [
    "Too many chat searches. Try again later.",
    "查找聊天的请求过多，请稍后重试。",
  ],
  "err.tg_find_backlog": [
    "The bot has 100 pending messages. Try again after it processes the queue.",
    "机器人有 100 条待处理消息，请在队列处理完毕后重试。",
  ],
  "err.pw_length": [
    "Use a password of 10 to 128 characters.",
    "密码长度应为 10 至 128 个字符。",
  ],
  "err.pw_same": [
    "The new password must differ from the current password.",
    "新密码不能与当前密码相同。",
  ],
  "err.backup_format": [
    "This is not a Netaro backup file.",
    "此文件不是 Netaro 备份。",
  ],
  "err.backup_kind": [
    "This backup uses a different server mode. Restore it without the server.",
    "备份使用了不同的服务器模式。请仅恢复设置，不恢复服务器。",
  ],
  "err.backup_field": [
    "The backup is damaged. Invalid field: {field}",
    "备份已损坏，字段无效：{field}",
  ],
  "err.quota": [
    "Enter a traffic limit greater than zero in GB.",
    "请输入大于零的流量限额，单位为 GB。",
  ],
  "err.share_gone": ["This link is no longer valid.", "此链接已失效。"],
  "err.quota_self": [
    "Choose a different exit for when the limit is reached.",
    "请为达到限额后的流量选择其他出口。",
  ],
  "err.update_running": ["An update is already in progress.", "正在更新。"],
  "err.update_none": ["No update is available.", "暂无新版本。"],
  "err.update_dir": [
    "Could not find the installation directory. Run sudo bash install.sh --update on the server.",
    "找不到安装目录。请在服务器上运行 sudo bash install.sh --update。",
  ],
  "err.update_no_systemd": [
    "This server has no systemd. Run sudo bash install.sh --update from the installation directory.",
    "此服务器没有 systemd。请在安装目录中运行 sudo bash install.sh --update。",
  ],
  "err.update_start": [
    "Could not start the update: {error}",
    "无法启动更新：{error}",
  ],
  "err.backup_pw": [
    "Use a backup password of 8 to 128 characters.",
    "备份密码长度应为 8 至 128 个字符。",
  ],
  "err.backup_password": [
    "Incorrect password or damaged backup file.",
    "密码错误或备份文件已损坏。",
  ],
  "err.no_domains": ["No domains or links found.", "未找到域名或链接。"],
  "err.rule_dns_bad": [
    "Use an IPv4 address or a URL starting with https://, h3:// or tls:// for the rule DNS. Invalid value: {value}",
    "规则 DNS 应为 IPv4 地址或以 https://、h3:// 或 tls:// 开头的链接。无效值：{value}",
  ],
  "err.h3_unsupported": [
    "The console’s OpenSSL lacks QUIC support. Use https:// or tls:// instead of h3://.",
    "控制台的 OpenSSL 不支持 QUIC。请将 h3:// 改为 https:// 或 tls://。",
  ],
  "err.rule_dns_many": [
    "Use up to {n} DNS addresses per rule.",
    "每条规则最多可设置 {n} 个 DNS 地址。",
  ],
  "err.rule_dns_self": [
    "{value} is the server’s own DNS address. Leave this field blank or enter a different DNS address.",
    "{value} 是服务器自身的 DNS 地址。请留空或输入其他 DNS 地址。",
  ],
  "err.rule_mixed_domains": [
    "Use separate rules for domain lists and address lists.",
    "请为域名列表和地址列表分别创建规则。",
  ],
  "err.exit_kind_change": [
    "To change the exit type, delete the exit and add a new one.",
    "如需更改出口类型，请删除此出口并添加新出口。",
  ],
  "err.list_kind_change": [
    "Create a new list to use a different list type.",
    "如需更改列表类型，请创建新列表。",
  ],
  "err.channel_speed": [
    "Enter a speed from 0 to {max} Mbps.",
    "请输入 0 至 {max} Mbps 之间的速率。",
  ],
  "err.rate": [
    "Enter a speed from {min} to {max} Mbps.",
    "请输入 {min} 至 {max} Mbps 之间的速率。",
  ],
  "err.unknown_address": [
    "This server has no outgoing address {value}.",
    "此服务器没有出口地址 {value}。",
  ],
  "err.bad_asn": ["Invalid autonomous system number.", "自治系统编号无效。"],
  "err.bad_cidrs": ["Check the CIDR blocks.", "请检查 CIDR 地址块。"],
  "err.bad_country": ["Invalid country code.", "国家代码无效。"],
  "err.bad_domains": ["Check the domain names.", "请检查域名。"],
  "err.bad_key": ["Invalid key.", "密钥无效。"],
  "err.bad_list_kind": ["Invalid list type.", "列表类型无效。"],
  "err.bad_quota": ["Invalid traffic limit.", "流量限额无效。"],
  "err.bad_rule_order": [
    "Check the order of the routing rules.",
    "请检查路由规则的顺序。",
  ],
  "err.bad_url": ["Invalid URL.", "链接无效。"],
  "err.cursor_expired": [
    "The list has changed. Return to the first page.",
    "列表已更改。请返回第一页。",
  ],
  "err.exit_in_use": [
    "This exit is in use. Choose a replacement first.",
    "此出口正在使用中。请先选择替代出口。",
  ],
  "err.login_locked": [
    "Sign-in is temporarily locked. Try again later.",
    "登录暂时锁定。请稍后重试。",
  ],
  "err.method_not_allowed": [
    "This request method is not allowed.",
    "不允许使用此请求方法。",
  ],
  "err.revision_conflict": [
    "Settings have changed on the server. Reopen the form to load the latest values.",
    "服务器上的设置已更改。请重新打开表单以加载最新值。",
  ],
  "err.revision_required": [
    "Reload the current settings before saving.",
    "保存前请重新加载当前设置。",
  ],
  "err.too_many_exits": [
    "The maximum number of exits has been reached.",
    "出口数量已达上限。",
  ],
  "err.warp_rollback": [
    "The exit could not be saved. Cloudflare did not confirm device removal.",
    "出口保存失败，Cloudflare 未确认设备已删除。",
  ],
  "err.warp_registration": [
    "Could not register WARP. Check the gateway’s connection to Cloudflare.",
    "无法注册 WARP。请检查网关与 Cloudflare 的连接。",
  ],
  "err.warp_terms": [
    "Accept the Cloudflare WARP terms of service.",
    "请接受 Cloudflare WARP 服务条款。",
  ],
  "err.up_config": ["Check the exit configuration.", "请检查出口配置。"],
  "err.vpn_unavailable": [
    "The VPN server is unavailable.",
    "VPN 服务器不可用。",
  ],
  "ev.list_failed": ["List “{list}”: {error}", "列表“{list}”：{error}"],
  "ev.tunnel_up": [
    "Tunnel {iface} “{name}” is up: {endpoint}",
    "隧道 {iface} “{name}”已连接：{endpoint}",
  ],
  "ev.endpoint_changed": [
    "Exit “{name}” stopped responding. {host} now resolves to {new} (previously {old}). Peer address updated.",
    "出口“{name}”无响应。{host} 已从 {old} 解析到 {new}，对端地址已更新。",
  ],
  "ev.tunnel_down": [
    "Tunnel {iface} “{name}” is down. Restarting…",
    "隧道 {iface} “{name}”已断开，正在重启…",
  ],
  "ev.upstream_error": ["“{name}”: {error}", "“{name}”：{error}"],
  "ev.upstream_ok": ["“{name}” is available again.", "“{name}”已恢复正常。"],
  "ev.upstream_failed": [
    "“{name}” is unreachable. Switched to the fallback.",
    "“{name}”无响应，已切换至备用出口。",
  ],
  "ev.target_lost": [
    "AmneziaWG server unavailable: {error}",
    "AmneziaWG 服务器不可用：{error}",
  ],
  "ev.container_recovered": [
    "An interrupted port change or update left container {name} stopped. The console restored and started it.",
    "端口更改或更新中断导致容器 {name} 停止。控制台已恢复并启动该容器。",
  ],
  "ev.target_restarted": [
    "AmneziaWG restarted. Recreating tunnels and rules…",
    "AmneziaWG 已重启，正在重建隧道和规则…",
  ],
  "ev.clients_failed": [
    "Could not read clients: {error}",
    "无法读取客户端：{error}",
  ],
  "ev.rules_applied": ["Routing rules updated.", "路由规则已更新。"],
  "ev.user_added": [
    "Created client “{name}” ({ip}).",
    "已创建客户端“{name}”（{ip}）。",
  ],
  "ev.user_deleted": ["Deleted client “{name}”.", "已删除客户端“{name}”。"],
  "ev.user_enabled": ["Enabled client “{name}”.", "已启用客户端“{name}”。"],
  "ev.user_disabled": ["Disabled client “{name}”.", "已停用客户端“{name}”。"],
  "ev.cps_upgraded": [
    "Server I1: replaced the shared AmneziaVPN packet with “DNS response: icloud.com”. Distribute new configurations to clients.",
    "服务器 I1 已将通用 AmneziaVPN 数据包替换为“DNS 响应：icloud.com”。请向客户端分发新配置。",
  ],
  "ev.server_updated": ["Server settings updated.", "服务器设置已更新。"],
  "ev.server_restarted": [
    "Server settings changed. Server restarted.",
    "服务器设置已更改，服务器已重启。",
  ],
  "ev.server_created": [
    "Created AmneziaWG server on port {port}.",
    "已创建 AmneziaWG 服务器，端口为 {port}。",
  ],
  "ev.server_start_failed": [
    "Could not start AmneziaWG: {error}",
    "无法启动 AmneziaWG：{error}",
  ],
  "ev.runtime_failed": [
    "Could not update AmneziaWG on the host: {error}",
    "无法更新宿主机上的 AmneziaWG：{error}",
  ],
  "ev.kernel_old": [
    "Loaded kernel module {version} predates {min}.x and does not support AWG 3.1 parameters. The server may fail to start.",
    "当前内核模块 {version} 低于 {min}.x，不支持 AWG 3.1 参数。服务器可能无法启动。",
  ],
  "ev.kernel_fallback": [
    "The kernel module could not create tunnel {iface} ({error}). Exits will use amneziawg-go until the AWG server restarts.",
    "内核模块无法创建隧道 {iface}（{error}）。AWG 服务器重启前，出口将使用 amneziawg-go。",
  ],
  "ev.kernel_conf_i": [
    "The kernel module rejected the configuration for {iface}: {cause}. Exits will use amneziawg-go until AWG restarts. Check I1–I5 in the exit configuration.",
    "内核模块拒绝了 {iface} 的配置：{cause}。AWG 重启前，出口将使用 amneziawg-go。请检查出口配置中的 I1–I5。",
  ],
  "ev.kernel_conf": [
    "The kernel module rejected the configuration for {iface} ({error}). Exits will use amneziawg-go until AWG restarts.",
    "内核模块拒绝了 {iface} 的配置（{error}）。AWG 重启前，出口将使用 amneziawg-go。",
  ],
  "ev.server_iface_gone": [
    "Server interface {iface} disappeared. Restarting the server…",
    "服务器接口 {iface} 已消失，正在重启服务器…",
  ],
  "ev.mem_high": [
    "Server memory usage has been at {pct}% for {min} min.",
    "服务器内存使用率已达 {pct}%，持续了 {min} 分钟。",
  ],
  "ev.mem_ok": [
    "Server memory usage is back to normal at {pct}%.",
    "服务器内存使用率已恢复正常，当前为 {pct}%。",
  ],
  "ev.cpu_high": [
    "Server CPU usage has been at {pct}% for {min} min.",
    "服务器 CPU 使用率已达 {pct}%，持续了 {min} 分钟。",
  ],
  "ev.cpu_ok": [
    "Server CPU usage is back to normal at {pct}%.",
    "服务器 CPU 使用率已恢复正常，当前为 {pct}%。",
  ],
  "ev.client_expired": [
    "Disabled client “{name}” because access expired.",
    "客户端“{name}”的访问权限已到期，已停用。",
  ],
  "ev.client_quota": [
    "Disabled client “{name}” after reaching the {gb} GB limit.",
    "客户端“{name}”已达到 {gb} GB 限额，已停用。",
  ],
  "ev.client_quota_reset": [
    "Re-enabled client “{name}” for the new month.",
    "新月份开始，已重新启用客户端“{name}”。",
  ],
  "ev.restored": ["Restored settings from backup.", "已从备份恢复设置。"],
  "ev.restored_server": [
    "Restored settings and the AmneziaWG server from backup.",
    "已从备份恢复设置和 AmneziaWG 服务器。",
  ],
  "ev.upstream_quota": [
    "“{name}” reached its monthly limit of {gb} GB. Traffic now goes through “{to}”.",
    "“{name}”已达到每月 {gb} GB 限额。流量现经由“{to}”转发。",
  ],
  "ev.upstream_quota_direct": [
    "“{name}” reached its monthly limit of {gb} GB. Traffic now goes directly.",
    "“{name}”已达到每月 {gb} GB 限额。流量现已直连。",
  ],
  "ev.upstream_quota_block": [
    "“{name}” reached its monthly limit of {gb} GB. Traffic is blocked.",
    "“{name}”已达到每月 {gb} GB 限额，流量已阻止。",
  ],
  "ev.upstream_quota_notify": [
    "“{name}” reached its monthly limit of {gb} GB.",
    "“{name}”已达到每月 {gb} GB 限额。",
  ],
  "ev.upstream_quota_warn": [
    "“{name}” has used 90% of its monthly {gb} GB limit.",
    "“{name}”已使用每月 {gb} GB 限额的 90%。",
  ],
  "ev.upstream_quota_reset": [
    "“{name}” is in use again for the new month.",
    "新月份开始，已重新使用“{name}”。",
  ],
  "ev.acct_off": [
    "Exit traffic tracking is unavailable: {error}",
    "无法统计出口流量：{error}",
  ],
  "ev.client_expiring": [
    "Access for “{name}” expires on {date}. Days remaining: {days}.",
    "客户端“{name}”的访问权限将于 {date} 到期，还剩 {days} 天。",
  ],
  "ev.client_quota_warn": [
    "Client “{name}” has used 90% of its {gb} GB limit.",
    "客户端“{name}”已使用 {gb} GB 限额的 90%。",
  ],
  "ev.tg_client_linked": [
    "Client “{name}” opened the Telegram bot invitation.",
    "客户端“{name}”已打开 Telegram 机器人邀请。",
  ],
  "ev.client_first": [
    "Client “{name}” connected for the first time.",
    "客户端“{name}”首次连接。",
  ],
  "ev.dns_died": [
    "Server DNS stopped. Restarting…",
    "服务器 DNS 已停止，正在重启…",
  ],
  "ev.dns_failed": [
    "Server DNS failed to start: {detail}",
    "服务器 DNS 启动失败：{detail}",
  ],
  "ev.sni_died": [
    "The domain rule handler stopped. Restarting…",
    "域名规则处理程序已停止，正在重启…",
  ],
  "ev.sni_failed": [
    "The domain rule handler failed to start: {detail}",
    "域名规则处理程序启动失败：{detail}",
  ],
  "ev.panel_host": ["Console address: {host}", "控制台地址：{host}"],
  "ev.web_added": [
    "Let’s Encrypt validation via {server}: {file}",
    "通过 {server} 进行 Let’s Encrypt 验证：{file}",
  ],
  "ev.balance_move": [
    "Load balancing moved “{client}” from “{from}” to “{to}”.",
    "负载均衡已将“{client}”从“{from}”转移到“{to}”。",
  ],
  "ev.shaping_failed": ["Speed limit error: {error}", "限速错误：{error}"],
  "ev.shaping_ok": ["Speed limits are working again.", "限速已恢复正常。"],
  "ev.kernel_gone": [
    "Kernel module {version} no longer loads. The server is using amneziawg-go.",
    "内核模块 {version} 无法加载。服务器正在使用 amneziawg-go。",
  ],
  "ev.kernel_disabled": [
    "After {n} failed restarts with the kernel module, the server disabled it and switched to amneziawg-go.",
    "使用内核模块重启 {n} 次失败后，服务器已停用该模块并切换至 amneziawg-go。",
  ],
  "ev.kernel_disabled_reboot": [
    "After {n} failed restarts the server disabled the kernel module. Reboot to unload it.",
    "重启 {n} 次失败后，服务器已停用内核模块。请重启系统以卸载该模块。",
  ],
  "ev.kernel_on": [
    "The server is using kernel module {version}.",
    "服务器正在使用内核模块 {version}。",
  ],
  "ev.engine_go": [
    "Manually switched to amneziawg-go and disabled the kernel module.",
    "已手动切换至 amneziawg-go 并停用内核模块。",
  ],
  "ev.engine_go_reboot": [
    "Manually switched to amneziawg-go. The kernel module will unload on reboot.",
    "已手动切换至 amneziawg-go。内核模块将在重启后卸载。",
  ],
  "ev.dom_strict_on": [
    "Domain rules are unavailable. Affected clients’ traffic is blocked until the handler recovers.",
    "域名规则不可用。受影响客户端的流量已被阻止，直至处理程序恢复。",
  ],
  "ev.dom_strict_off": [
    "Domain rules are working again. Traffic unblocked.",
    "域名规则已恢复，流量已解除阻止。",
  ],
  "ev.racct_off": [
    "Rule traffic tracking is unavailable: {error}",
    "无法统计规则流量：{error}",
  ],
  "ev.rule_quota": [
    "Rule “{name}” reached its monthly limit of {gb} GB. Traffic now goes through “{to}”.",
    "规则“{name}”已达到每月 {gb} GB 限额。流量现经由“{to}”转发。",
  ],
  "ev.rule_quota_direct": [
    "Rule “{name}” reached its monthly limit of {gb} GB. Traffic now goes directly.",
    "规则“{name}”已达到每月 {gb} GB 限额。流量现已直连。",
  ],
  "ev.rule_quota_block": [
    "Rule “{name}” reached its monthly limit of {gb} GB. Traffic is blocked.",
    "规则“{name}”已达到每月 {gb} GB 限额，流量已阻止。",
  ],
  "ev.rule_quota_notify": [
    "Rule “{name}” reached its monthly limit of {gb} GB.",
    "规则“{name}”已达到每月 {gb} GB 限额。",
  ],
  "ev.rule_quota_warn": [
    "Rule “{name}” has used 90% of its monthly {gb} GB limit.",
    "规则“{name}”已使用每月 {gb} GB 限额的 90%。",
  ],
  "ev.rule_quota_reset": [
    "Rule “{name}” is back to normal for the new month.",
    "新月份开始，规则“{name}”已恢复正常。",
  ],
  "ev.rlim_off": [
    "Rule speed limits are disabled: {error}",
    "规则限速已停用：{error}",
  ],
  "ev.rlim_full": [
    "More than {max} rule speed limits configured. Rules without an active limit: {n}.",
    "规则限速数量超过 {max}，其中 {n} 条规则未限速。",
  ],
  "ev.rule_balance_move": [
    "Rule “{rule}” moved “{client}” from “{from}” to “{to}” for load balancing.",
    "规则“{rule}”已通过负载均衡将“{client}”从“{from}”转移到“{to}”。",
  ],
  "ev.addr_readded": [
    "Restored address {addr} after a system or network restart.",
    "系统或网络重启后已恢复地址 {addr}。",
  ],
  "ev.addr_bad": [
    "Address {addr} failed: {error}. Removed it from the server.",
    "地址 {addr} 不可用：{error}。已从服务器移除。",
  ],
  "ev.addr_down": [
    "Outgoing address {addr} stopped working: {error}. All traffic using it is blocked.",
    "出口地址 {addr} 不可用：{error}。使用该地址的流量已全部阻止。",
  ],
  "ev.addr_up": [
    "Outgoing address {addr} is working again.",
    "出口地址 {addr} 已恢复正常。",
  ],
  "ev.restored_addrs": [
    "Some addresses in the backup are unavailable on this server. These routes now use the primary outgoing address: {where}",
    "备份中的部分地址在此服务器上不可用。以下路由现使用主出口地址：{where}",
  ],
  "srv.fallback_dns_many": [
    "Enter up to {n} fallback DNS addresses.",
    "最多输入 {n} 个备用 DNS 地址。",
  ],
  "srv.fallback_dns_self": [
    "{value} is the server’s own DNS address. Choose a different fallback.",
    "{value} 是服务器自身的 DNS 地址。请选择其他备用 DNS。",
  ],
  "srv.fallback_dns_empty": [
    "Enter a fallback DNS address or clear the checkbox.",
    "请输入备用 DNS 地址或取消勾选。",
  ],
  "srv.no_server": ["AmneziaWG server not found.", "未找到 AmneziaWG 服务器。"],
  "srv.no_config": ["No configuration is available.", "暂无可用配置。"],
  "srv.no_address": [
    "The server configuration has no Address field.",
    "服务器配置缺少 Address 字段。",
  ],
  "srv.manager_unavailable": [
    "The Netaro system service is temporarily unavailable.",
    "Netaro 系统服务暂时不可用。",
  ],
  "srv.subnet_full": [
    "No free addresses remain in the subnet.",
    "子网中没有可用地址。",
  ],
  "srv.restart_failed": ["Could not restart the server.", "无法重启服务器。"],
  "srv.bad_host": ["Invalid console address.", "控制台地址无效。"],
  "srv.bad_client_host": [
    "Enter an IP address or select an additional inbound address.",
    "请输入 IP 地址或选择其他入口地址。",
  ],
  "srv.bad_dns": ["Invalid DNS address: {value}", "DNS 地址无效：{value}"],
  "srv.bad_mtu": [
    "Enter an MTU from 1100 to 1500.",
    "请输入 1100 至 1500 之间的 MTU。",
  ],
  "srv.bad_keepalive": [
    "Enter a keepalive interval or range such as 25-35.",
    "请输入保活间隔或范围，例如 25-35。",
  ],
  "srv.bad_port": [
    "Enter a port from 1 to 65535.",
    "请输入 1 至 65535 之间的端口。",
  ],
  "srv.bad_subnet": [
    "Enter an IPv4 subnet of /29 or larger, e.g. 10.8.1.0/24.",
    "请输入 /29 或更大的 IPv4 子网，例如 10.8.1.0/24。",
  ],
  "srv.subnet_locked": [
    "The subnet can only change when there are no clients.",
    "仅在没有客户端时才能更改子网。",
  ],
  "srv.cps_text": [
    "{key}: use only <…> tags, with no text outside them.",
    "{key}：只能包含 <…> 标签，标签外不能有文本。",
  ],
  "srv.cps_tag": [
    "{key}: unknown tag {tag}. Allowed tags: <b 0x…>, <r N>, <rc N>, <rd N>, <t>.",
    "{key}：未知标签 {tag}。可用标签：<b 0x…>、<r N>、<rc N>、<rd N>、<t>。",
  ],
  "srv.cps_unsupported": [
    "{key}: some AmneziaWG versions do not support {tag}. The client or server may fail to start.",
    "{key}：部分 AmneziaWG 版本不支持 {tag}。客户端或服务器可能无法启动。",
  ],
  "srv.cps_hex": [
    "{key}: <b> requires 0x followed by an even number of hexadecimal digits.",
    "{key}：<b> 需要以 0x 开头，后接偶数个十六进制数字。",
  ],
  "srv.cps_num": [
    "{key}: invalid number in {tag}. Use 1 to 1400. The <t> tag takes no number.",
    "{key}：{tag} 中的数字无效。请输入 1 至 1400 之间的数字。<t> 标签无需数字。",
  ],
  "srv.cps_size": [
    "{key}: the packet is {size} bytes, above the {max} byte limit. It will be fragmented.",
    "{key}：数据包大小为 {size} 字节，超过 {max} 字节的限制，将被分片。",
  ],
  "srv.port_dns": [
    "DNS is using port {port}. Choose a different port.",
    "DNS 正在使用端口 {port}。请选择其他端口。",
  ],
  "srv.out_in_clients": [
    "{value} belongs to client network {net}. The client with this address would lose internet access.",
    "{value} 属于客户端网络 {net}。使用此地址的客户端将无法访问互联网。",
  ],
  "srv.in_in_clients": [
    "{value} belongs to client network {net}. The client with this address would lose internet access.",
    "{value} 属于客户端网络 {net}。使用此地址的客户端将无法访问互联网。",
  ],
  "srv.bad_out_host": [
    "{value} is not a valid IPv4 or IPv6 address.",
    "{value} 不是有效的 IPv4 或 IPv6 地址。",
  ],
  "srv.bad_out_main": [
    "Choose the server’s outgoing address from the list.",
    "请从列表中选择服务器的出口地址。",
  ],
  "srv.out_main_removed": [
    "The server uses {addr} as its outgoing address. Choose another address before removing it.",
    "服务器正在使用出口地址 {addr}。请先选择其他地址再将其移除。",
  ],
  "tg.test_ok": ["Test message sent.", "测试消息已发送。"],
  "tg.test_token_rejected": [
    "Telegram rejected the bot token. Check it in settings.",
    "Telegram 拒绝了机器人令牌。请在设置中检查令牌。",
  ],
  "tg.test_chat_rejected": [
    "Telegram rejected the message. Check the chat ID and the bot’s access to the chat.",
    "Telegram 拒绝了消息。请检查聊天 ID 以及机器人的聊天访问权限。",
  ],
  "tg.test_rate_limited": [
    "Telegram has limited the sending rate. Try again later.",
    "Telegram 已限制发送频率，请稍后重试。",
  ],
  "tg.test_rejected": [
    "Telegram rejected the test message.",
    "Telegram 拒绝了测试消息。",
  ],
  "tg.test_unconfirmed": [
    "The gateway received no confirmation. Check the chat and selected exit before sending again.",
    "网关未收到确认。请先检查聊天和所选出口，再重新发送。",
  ],
  "tg.private_control_chat_required": [
    "Enter a private chat ID to manage the server from Telegram.",
    "请提供私聊 ID，以便通过 Telegram 管理服务器。",
  ],
  "tg.backup_sent": ["Backup sent to Telegram.", "备份已发送至 Telegram。"],
  "tg.backup_failed": [
    "Could not send the last backup: {error}",
    "上次备份发送失败：{error}",
  ],
  "tg.backup_settings_changed": [
    "Save the current Telegram settings before sending a backup.",
    "请先保存当前 Telegram 设置，再发送备份。",
  ],
  "tg.backup_password_required": [
    "Save an encryption password before sending backups to Telegram.",
    "请先保存加密密码，再将备份发送至 Telegram。",
  ],
  "tg.backup_expired": [
    "The request timed out before the backup could be sent.",
    "备份尚未开始发送，请求已超时。",
  ],
  "tg.backup_unknown": [
    "Telegram may have received the backup. Check the chat before sending again.",
    "Telegram 可能已收到备份。请检查聊天后再决定是否重新发送。",
  ],
  "tls.acme_failed": [
    "ACME did not confirm certificate issuance. See the HTTPS status for details.",
    "ACME 未确认签发证书。请查看 HTTPS 状态了解详情。",
  ],
  "tls.acme_not_configured": [
    "The current settings do not allow automatic HTTPS certificate issuance.",
    "当前配置无法自动签发 HTTPS 证书。",
  ],
  "tls.cf_need_domain": [
    "Cloudflare can validate domain names only. Enter a domain instead of an IP address.",
    "Cloudflare 只能验证域名。请输入域名而非 IP 地址。",
  ],
  "tls.cf_token_empty": [
    "Enter a Cloudflare API token.",
    "请输入 Cloudflare API 令牌。",
  ],
  "tls.settings_changed": [
    "TLS settings changed during validation. Reopen settings and try saving again.",
    "验证期间 TLS 设置已更改。请重新打开设置并再次保存。",
  ],
  "tls.cf_token_bad": [
    "Invalid Cloudflare API token format.",
    "Cloudflare API 令牌格式无效。",
  ],
  "tls.cf_rejected": [
    "Cloudflare rejected the token: {error}",
    "Cloudflare 拒绝了令牌：{error}",
  ],
  "tls.cf_no_zone": [
    "The token cannot access {domain} in Cloudflare. It needs Zone → Zone → Read for this domain.",
    "令牌无法访问 Cloudflare 中的 {domain}。需要此域名的 Zone → Zone → Read 权限。",
  ],
  "tls.cf_no_dns": [
    "The token cannot edit DNS for {zone}. It needs Zone → DNS → Edit.",
    "令牌无法更改 {zone} 的 DNS。需要 Zone → DNS → Edit 权限。",
  ],
  "tls.cf_unreachable": [
    "Could not reach Cloudflare: {error}",
    "无法连接 Cloudflare：{error}",
  ],
  "tls.dns_none": [
    "No DNS record found for {domain}.",
    "未找到 {domain} 的 DNS 记录。",
  ],
  "tls.dns_other": [
    "{domain} points to {ips}. This server uses {server}.",
    "{domain} 指向 {ips}，此服务器使用 {server}。",
  ],
  "tr.dns_unavailable": [
    "Could not resolve the domain. Check DNS or enter an IP address.",
    "无法解析域名。请检查 DNS 或输入 IP 地址。",
  ],
  "tr.policy_unavailable": [
    "Routing has not been applied yet. Check the server status and try again.",
    "路由尚未应用。请检查服务器状态并重试。",
  ],
  "tr.local": [
    "{ip} is a local or private address ({net}). Routing does not apply.",
    "{ip} 是本地或私有地址（{net}），不应用路由。",
  ],
  "tr.cloud_meta": [
    "{ip} is a cloud metadata address. VPN clients cannot access it under any rule.",
    "{ip} 是云元数据地址。任何规则下 VPN 客户端均无法访问此地址。",
  ],
  "tr.client_rules": [
    "Using client-specific rules.",
    "正在使用客户端专属规则。",
  ],
  "tr.global_rules": ["Using global rules.", "正在使用全局规则。"],
  "tr.match": ["Matched list “{list}” ({net}).", "匹配列表“{list}”（{net}）。"],
  "tr.default": [
    "No rule matched. Using the default exit.",
    "未匹配任何规则，使用默认出口。",
  ],
  "tr.default_client": [
    "No rule matched. Using the client’s default exit.",
    "未匹配任何规则，使用客户端的默认出口。",
  ],
  "tr.resolved": ["{host} → {ip}", "{host} → {ip}"],
  "tr.resolved_via": [
    "{host} → {ip} (DNS via “{via}”)",
    "{host} → {ip}（DNS 经由“{via}”）",
  ],
  "tr.no_dns_path": [
    "No route for the DNS query.",
    "没有可用的 DNS 查询路由。",
  ],
  "tr.match_domain": [
    "Matched {domain} in list “{list}”.",
    "匹配列表“{list}”中的域名 {domain}。",
  ],
  "tr.balance": [
    "No rule matched. Load balancing selected “{exit}”.",
    "未匹配任何规则。负载均衡选择了“{exit}”。",
  ],
  "tr.balance_new": [
    "No rule matched. Load balancing will assign “{exit}” to a new client.",
    "未匹配任何规则。负载均衡将为新客户端分配“{exit}”。",
  ],
  "tr.balance_down": [
    "No rule matched. All balanced exits are unavailable. Using the fallback.",
    "未匹配任何规则。负载均衡的出口均不可用，使用备用路径。",
  ],
  "tr.rule_balance": [
    "Rule load balancing selected “{exit}”.",
    "规则负载均衡选择了“{exit}”。",
  ],
  "tr.rule_balance_new": [
    "Rule load balancing will assign “{exit}” to a new client.",
    "规则负载均衡将为新客户端分配“{exit}”。",
  ],
  "eng.inst_running": [
    "The kernel module is already being installed.",
    "正在安装内核模块。",
  ],
  "eng.fit_os": [
    "{os} is not supported. Use Ubuntu 22.04+ or Debian 12+.",
    "不支持 {os}。需要 Ubuntu 22.04+ 或 Debian 12+。",
  ],
  "list.fetch_failed": [
    "Download failed ({detail}).",
    "下载失败（{detail}）。",
  ],
  "share.server_unavailable": [
    "The VPN server is temporarily unavailable. Try again later.",
    "VPN 服务器暂时不可用，请稍后重试。",
  ],
  "sys.no_container": [
    "No running amnezia-awg container found.",
    "未找到正在运行的 amnezia-awg 容器。",
  ],
  "sys.no_conf": [
    "No .conf file in {name}:{dir}.",
    "{name}:{dir} 中没有 .conf 文件。",
  ],
  "dns.no_addr": [
    "Interface {iface} has no IPv4 address. Server DNS is stopped.",
    "接口 {iface} 没有 IPv4 地址。服务器 DNS 未启动。",
  ],
  "dns.start_failed": [
    "Could not start server DNS: {detail}",
    "无法启动服务器 DNS：{detail}",
  ],
  "addr.path": [
    "The direct route uses a different public address ({detail}).",
    "直连路由使用了不同的公网地址（{detail}）。",
  ],
  "addr.gone": [
    "The address is no longer present on this server.",
    "服务器上已不存在此地址。",
  ],
  "addr.no_internet": [
    "No internet access ({detail}).",
    "无法访问互联网（{detail}）。",
  ],
  "tg.act_on": [
    "Telegram: enabled client “{name}”.",
    "Telegram：已启用客户端“{name}”。",
  ],
  "tg.act_off": [
    "Telegram: disabled client “{name}”.",
    "Telegram：已停用客户端“{name}”。",
  ],
  "tg.act_days": [
    "Telegram: extended access for “{name}” until {date}.",
    "Telegram：已将“{name}”的访问权限延长至 {date}。",
  ],
  "tg.act_gb": [
    "Telegram: set the traffic limit for “{name}” to {gb} GB.",
    "Telegram：已将“{name}”的流量限额设置为 {gb} GB。",
  ],
  "tg.act_config": [
    "Telegram: sent the configuration for “{name}”.",
    "Telegram：已发送“{name}”的配置。",
  ],
  "tg.act_share": [
    "Telegram: sent the private link for “{name}”.",
    "Telegram：已发送“{name}”的私有链接。",
  ],
  "tg.act_default": [
    "Telegram: primary exit set to “{name}”.",
    "Telegram：已将主出口设置为“{name}”。",
  ],
  "tg.act_default_direct": [
    "Telegram: primary exit set to direct.",
    "Telegram：已将主出口设置为直连。",
  ],
  "tg.act_backup": [
    "Telegram: sent a backup on request.",
    "Telegram：已按请求发送备份。",
  ],
  "tg.act_update": [
    "Telegram: started updating to {version}.",
    "Telegram：已开始更新至 {version}。",
  ],
  "tg.act_delete": [
    "Telegram: deleted client “{name}”.",
    "Telegram：已删除客户端“{name}”。",
  ],
  "tg.detect_expired": [
    "The code expired. Select Find to get a new one.",
    "验证码已过期。请选择“查找”获取新验证码。",
  ],
  "tg.bot_error": [
    "The bot is not receiving commands.",
    "机器人无法接收命令。",
  ],
  "list.asn_failed": [
    "No data for AS{asn} ({detail}).",
    "AS{asn} 没有数据（{detail}）。",
  ],
  "list.empty": [
    "The list is empty or contains no IPv4 CIDR blocks.",
    "列表为空或不包含 IPv4 CIDR 地址块。",
  ],
  "list.bad_kind": ["Unknown list type: {kind}", "未知列表类型：{kind}"],
  "list.no_domains": ["The list contains no domains.", "列表中没有域名。"],
  "list.too_many_domains": [
    "Too many domains (more than {n}).",
    "域名过多（超过 {n} 个）。",
  ],
  "sys.container_missing": [
    "Container {name} not found.",
    "未找到容器 {name}。",
  ],
  "sys.container_stopped": [
    "Container {name} is not running.",
    "容器 {name} 未运行。",
  ],
  "sys.not_checked": ["Not checked yet.", "尚未检查。"],
  "sys.no_awg_dir": [
    "Directory {dir} is missing in {name}. The console requires pid: host and privileged mode.",
    "{name} 中缺少目录 {dir}。控制台需要 pid: host 和特权模式。",
  ],
  "sys.awg_start_failed": [
    "Could not start amneziawg-go for {iface}. See data/logs/{iface}.log.",
    "无法为 {iface} 启动 amneziawg-go。请查看 data/logs/{iface}.log。",
  ],
  "sys.host_no_server": [
    "No AmneziaWG server has been created on the host yet.",
    "宿主机上尚未创建 AmneziaWG 服务器。",
  ],
  "sys.socks_start_failed": [
    "Could not start proxy tunnel {iface}: {detail}",
    "无法启动代理隧道 {iface}：{detail}",
  ],
  "sys.socks_no_ipv6": [
    "SOCKS5 exits need kernel IPv6 support. This server started with ipv6.disable=1.",
    "SOCKS5 出口需要内核支持 IPv6。此服务器启动时设置了 ipv6.disable=1。",
  ],
  "sys.no_v6_container": [
    "The server container has no IPv6 connectivity to {ip}. Enable IPv6 in Docker or use IPv4 or a domain with an A record.",
    "服务器容器没有 IPv6 连接，无法访问 {ip}。请在 Docker 中启用 IPv6，或使用 IPv4 地址或具有 A 记录的域名。",
  ],
  "sys.no_v6_route": [
    "The server has no IPv6 route to {ip}. Use an IPv4 address or a domain with an A record.",
    "服务器没有到 {ip} 的 IPv6 路由。请使用 IPv4 地址或具有 A 记录的域名。",
  ],
  "sni.no_addr": [
    "Interface {iface} has no IPv4 address.",
    "接口 {iface} 没有 IPv4 地址。",
  ],
  "sni.start_failed": [
    "Could not start the domain rule handler: {detail}",
    "无法启动域名规则处理程序：{detail}",
  ],
  "sni.restart_wait": [
    "Domain rule handler stopped. Retrying in {s} seconds.",
    "域名规则处理程序已停止。将在 {s} 秒后重试。",
  ],
  "tls.no_host": [
    "The server address is unknown. Enter a domain.",
    "服务器地址未知。请输入域名。",
  ],
  "tls.file_missing": ["File not found: {path}", "未找到文件：{path}"],
  "tls.cert_expired": [
    "The certificate expired on {date}.",
    "证书已于 {date} 过期。",
  ],
  "tls.bad_domain": ["Invalid domain name.", "域名无效。"],
  "tls.bad_path": [
    "Use absolute file paths on the server starting with /.",
    "请使用服务器上以 / 开头的文件绝对路径。",
  ],
  "tls.not_cert": ["Invalid certificate file: {path}", "证书文件无效：{path}"],
  "tls.cert_name": [
    "The certificate covers {names} but does not cover {host}.",
    "证书适用于 {names}，不适用于 {host}。",
  ],
  "tls.cert_key": [
    "The key at {path} does not match the certificate.",
    "{path} 中的密钥与证书不匹配。",
  ],
  "tls.port80": [
    "Port 80 is in use ({server}). Set up validation through the web server.",
    "端口 80 已被占用（{server}）。请配置通过 Web 服务器验证。",
  ],
  "web.busy": [
    "Port 80 is in use by {server}. Let’s Encrypt uses this port to verify the console address.",
    "端口 80 已被 {server} 占用。Let’s Encrypt 使用该端口验证控制台地址。",
  ],
  "web.no_dump": [
    "Could not read the configuration for {server}.",
    "无法读取 {server} 的配置。",
  ],
  "web.no_conf_dir": [
    "No conf.d or sites-enabled directory found in the configuration for {server}.",
    "在 {server} 的配置中未找到 conf.d 或 sites-enabled 目录。",
  ],
  "web.not_busy": ["Port 80 is available.", "端口 80 可用。"],
  "web.test_failed": [
    "{server} rejected the configuration. File removed: {detail}",
    "{server} 拒绝了配置，文件已移除：{detail}",
  ],
  "web.reload_failed": [
    "Could not reload {server}. File removed: {detail}",
    "无法重新加载 {server}，文件已移除：{detail}",
  ],
  "web.check_failed": [
    "Could not open the verification file for {host} via {server}: {detail}",
    "无法通过 {server} 打开 {host} 的验证文件：{detail}",
  ],
  "web.manual_only": [
    "Cannot configure {server} automatically.",
    "无法自动配置 {server}。",
  ],
  "web.in_image": [
    "Container {container} uses configuration inside its image. Directory {dir} is not mounted from the host.",
    "容器 {container} 使用镜像内的配置，目录 {dir} 未从宿主机挂载。",
  ],
  "web.read_only": [
    "Configuration directory {dir} is mounted read-only in container {container}.",
    "配置目录 {dir} 在容器 {container} 中以只读方式挂载。",
  ],
  "web.docker_manual": [
    "The web server runs in container {container}.",
    "Web 服务器运行在容器 {container} 中。",
  ],
  "eng.inst_failed": [
    "Module installation failed. The server is still using amneziawg-go. See the installation log for details.",
    "模块安装失败。服务器仍使用 amneziawg-go。请查看安装日志了解详情。",
  ],
  "eng.fallback_conf": [
    "The kernel module rejected the exit configuration for {iface} ({error}). Using amneziawg-go until the AWG server restarts.",
    "内核模块拒绝了 {iface} 的出口配置（{error}）。AWG 服务器重启前将使用 amneziawg-go。",
  ],
  "eng.fallback": [
    "The kernel module could not start the tunnel ({error}). Using amneziawg-go until the AWG server restarts.",
    "内核模块无法启动隧道（{error}）。AWG 服务器重启前将使用 amneziawg-go。",
  ],
  "cfg.outside_section": [
    "A line is outside the [Interface] or [Peer] section.",
    "有一行内容不在 [Interface] 或 [Peer] 节内。",
  ],
  "cfg.bad_line": ["Invalid line: {line}", "无效行：{line}"],
  "cfg.empty": ["Empty configuration.", "配置为空。"],
  "cfg.no_awg_in_json": [
    "No AmneziaWG configuration found in the JSON file.",
    "JSON 文件中没有 AmneziaWG 配置。",
  ],
  "cfg.unrecognized": [
    "Unrecognized format. Paste an AmneziaWG configuration (.conf) or a vpn:// link.",
    "格式无法识别。请粘贴 AmneziaWG 配置（.conf）或 vpn:// 链接。",
  ],
  "cfg.bad_vpn_link": [
    "This vpn:// link does not look like an Amnezia export.",
    "此 vpn:// 链接似乎不是由 Amnezia 导出的。",
  ],
  "cfg.vpn_no_awg": [
    "No AmneziaWG configuration in the link. It may use a different protocol.",
    "链接中没有 AmneziaWG 配置，可能使用了其他协议。",
  ],
  "cfg.one_interface": [
    "Use exactly one [Interface] section.",
    "必须有且仅有一个 [Interface] 节。",
  ],
  "cfg.no_peer": ["Missing [Peer] section.", "缺少 [Peer] 节。"],
  "cfg.many_peers": [
    "Use another server’s client configuration with a single [Peer] section.",
    "请使用其他服务器的客户端配置，且仅包含一个 [Peer] 节。",
  ],
  "cfg.bad_privkey": [
    "Missing or invalid PrivateKey.",
    "PrivateKey 缺失或无效。",
  ],
  "cfg.bad_pubkey": [
    "Missing or invalid PublicKey in [Peer].",
    "[Peer] 中的 PublicKey 缺失或无效。",
  ],
  "cfg.no_endpoint": [
    "Missing Endpoint in [Peer]. Use host:port.",
    "[Peer] 中缺少 Endpoint。请使用 host:port 格式。",
  ],
  "cfg.no_ipv4": [
    "Address contains no IPv4 address.",
    "Address 中没有 IPv4 地址。",
  ],
  "cfg.endpoint_resolve": [
    "Could not resolve endpoint {host}. Check the hostname and DNS on the console server.",
    "无法解析端点 {host}。请检查主机名及控制台服务器的 DNS。",
  ],
  "cfg.socks_bad": ["Invalid SOCKS5 proxy address.", "SOCKS5 代理地址无效。"],
  "cfg.socks_port": [
    "Enter a proxy port from 1 to 65535.",
    "请输入 1 至 65535 之间的代理端口。",
  ],
  "cfg.socks_host": ["Invalid proxy host.", "代理主机地址无效。"],
  "cfg.socks_auth": [
    "Incorrect proxy username or password.",
    "代理用户名或密码错误。",
  ],
} satisfies Record<string, [string, string]>
