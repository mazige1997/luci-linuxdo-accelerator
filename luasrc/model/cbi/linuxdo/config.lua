local sys = require "luci.sys"

m = Map("linuxdo-accelerator", translate("LinuxDo 加速器"),
	translate("通过可配置的 DoH 端点解析 linux.do 与 GitHub 系域名的真实 IP，测速择优写入 hosts。" ..
	"只处理下方列出的域名，不影响其它流量。修改配置后服务自动重启。"))

-- ---------------------------------------------------------------- 基本设置
s = m:section(TypedSection, "general", translate("基本设置"))
s.addremove = false
s.anonymous = true

en = s:option(Flag, "enabled", translate("启用"))
en.rmempty = false
en.default = "0"
en.description = translate("启用后由 procd 守护进程执行 DoH 解析、测速与巡检")

mode = s:option(ListValue, "mode", translate("工作模式"))
mode:value("both", translate("定时更新 + 故障巡检（推荐）"))
mode:value("schedule", translate("仅定时更新"))
mode:value("health", translate("仅故障巡检"))
mode.default = "both"
mode.description = translate("故障巡检只测已写入的 IP，全部可达时不改动 hosts")

interval = s:option(Value, "interval", translate("全量更新间隔（分钟）"))
interval.datatype = "uinteger"
interval.default = "120"
interval.description = translate("设为 0 则不定时全量更新，仅在巡检发现故障或手动触发时执行")

check = s:option(Value, "check_interval", translate("健康巡检间隔（分钟）"))
check.datatype = "uinteger"
check.default = "5"

delay = s:option(Value, "start_delay", translate("启动后首次更新延迟（秒）"))
delay.datatype = "uinteger"
delay.default = "10"

reload = s:option(Flag, "reload_dnsmasq", translate("更新后重载 dnsmasq"))
reload.rmempty = false
reload.default = "1"
reload.description = translate("让局域网客户端也使用新的解析结果；不改变 dnsmasq 配置")

logpath = s:option(Value, "log_path", translate("日志文件路径"))
logpath.default = "/tmp/linuxdo-accelerator.log"
logpath.rmempty = false

logdays = s:option(Value, "log_days", translate("日志保留天数"))
logdays.datatype = "range(1,30)"
logdays.default = "3"

-- ---------------------------------------------------------------- DoH 设置
d = m:section(TypedSection, "doh", translate("DoH 设置"))
d.addremove = false
d.anonymous = true

auth = d:option(DynamicList, "endpoint", translate("权威 DoH 端点"))
auth.default = {"https://aaa.ddd.oaifree.com/query-dns"}
auth.description = translate("用于 linux.do / idcflare 家族。国内公共 DoH 对这些域名实测返回污染 IP，请勿加入。支持 https://域名/路径@IP 形式做 IP 直连。")

gh = d:option(DynamicList, "github_endpoint", translate("GitHub 专用 DoH 端点"))
gh.default = {"https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"}
gh.description = translate("只对 GitHub 系域名生效，多个端点结果合并后择优")

to = d:option(Value, "timeout", translate("单次查询超时（秒）"))
to.datatype = "range(1,20)"
to.default = "4"

samples = d:option(Value, "samples", translate("每个 IP 测速采样次数"))
samples.datatype = "range(1,5)"
samples.default = "2"

maxcand = d:option(Value, "max_candidates", translate("每个域名最多测试 IP 数"))
maxcand.datatype = "range(1,32)"
maxcand.default = "8"

fb = d:option(Value, "ech_fallback", translate("ECH 备用查询域名"))
fb.default = "jsdelivr.com"
fb.description = translate("与目标域名共用 Cloudflare 公钥；仅用于状态页展示 ECH 信息")

-- ---------------------------------------------------------------- DNS 接管
n = m:section(TypedSection, "dns", translate("DNS 接管（推荐）"))
n.addremove = false
n.anonymous = true

dnsmode = n:option(ListValue, "mode", translate("工作模式"))
dnsmode:value("proxy", translate("DNS 代理接管（推荐）"))
dnsmode:value("hosts", translate("hosts 写入（传统）"))
dnsmode.default = "proxy"
dnsmode.description = translate("DNS 代理模式通过 dnsmasq 条件转发，只接管目标域名，同时返回 A/AAAA/HTTPS（含 ECH 配置），客户端自行完成 ECH 握手；需要 Chrome/Edge 等支持 HTTPS RR 的浏览器。hosts 模式只写真实 IP，兼容性取决于客户端。")

listen = n:option(Value, "listen", translate("代理监听地址"))
listen.default = "127.0.0.1"
listen.rmempty = false
listen:depends("mode", "proxy")

dport = n:option(Value, "port", translate("代理监听端口"))
dport.datatype = "port"
dport.default = "5353"
dport:depends("mode", "proxy")
dport.description = translate("不占用 dnsmasq 的 53 端口；由 dnsmasq 条件转发到此端口")

ipv6 = n:option(Flag, "prefer_ipv6", translate("优先返回 AAAA 记录"))
ipv6.rmempty = false
ipv6.default = "0"
ipv6:depends("mode", "proxy")
ipv6.description = translate("仅在有可用 IPv6 网络时开启；开启后 DNS 代理会优先返回 IPv6 地址")

workers = n:option(ListValue, "workers", translate("并发 worker 数"))
workers:value("1", "1（内存最省，查询串行）")
workers:value("2", "2")
workers:value("4", "4（推荐）")
workers:value("8", "8（并发最高，内存占用最大）")
workers.default = "4"
workers:depends("mode", "proxy")
workers.description = translate("DNS 缓存未命中时需调用 DoH，单 worker 会让并发查询排队；每增加一个 worker 约多占 28KB 内存")

managed = n:option(DynamicList, "managed_domain", translate("接管的域名"))
managed.default = {"linux.do", "*.linux.do", "idcflare.com", "*.idcflare.com"}
managed.description = translate("只接管这些域名的 DNS，支持 '*.domain' 通配；其余域名完全走系统默认 DNS")

-- ---------------------------------------------------------------- hosts 写入
h = m:section(TypedSection, "hosts", translate("Hosts 写入"))
h.addremove = false
h.anonymous = true

path = h:option(Value, "path", translate("hosts 文件路径"))
path.default = "/etc/hosts"
path.rmempty = false

backup = h:option(Flag, "backup", translate("写入前备份原始 hosts"))
backup.rmempty = false
backup.default = "1"

entries = h:option(ListValue, "entries", translate("每个域名写入条数"))
entries:value("1", "1（仅最优）")
entries:value("2", "2（最优 + 备选，推荐）")
entries:value("3", "3")
entries.default = "2"
entries.description = translate("备选优先选不同 /24 的 IP，主 IP 失效时客户端可自动切换")

domains = h:option(TextValue, "domains", translate("需要加速的域名"))
domains.rows = 8
domains.description = translate("空格分隔。hosts 是精确匹配，子域必须逐个列出。")

-- ---------------------------------------------------------------- 手动操作
-- 按钮必须绑定真实存在的 UCI section；LuCI 24.10 下 SimpleSection 保存会崩。
act = m:section(TypedSection, "general", translate("手动操作"))
act.addremove = false
act.anonymous = true

probe_btn = act:option(Button, "_probe", translate("立即解析"))
probe_btn.inputtitle = translate("立即解析并应用")
probe_btn.inputstyle = "apply"
probe_btn.write = function()
	sys.call("[ -f /var/run/linuxdo-accelerator.pid ] && kill -0 \"$(cat /var/run/linuxdo-accelerator.pid 2>/dev/null)\" 2>/dev/null && touch /tmp/linuxdo-accelerator.trigger || (/usr/sbin/linuxdo-accelerator probe force >/dev/null 2>&1 &)")
end

restore_btn = act:option(Button, "_restore", translate("清理"))
restore_btn.inputtitle = translate("移除本插件写入的 hosts 记录")
restore_btn.write = function()
	sys.call("/usr/sbin/linuxdo-accelerator restore >/dev/null 2>&1 &")
end

m.on_after_commit = function()
	sys.call("/etc/init.d/linuxdo-accelerator restart >/dev/null 2>&1 &")
end

return m
