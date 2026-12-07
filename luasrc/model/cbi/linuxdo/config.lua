local sys = require "luci.sys"

m = Map("linuxdo-accelerator", translate("LinuxDo 加速器"),
	translate("通过可配置的 DoH 端点解析 linux.do 家族域名的真实 IP，DNS 代理接管只处理下方列出的域名，不影响其它流量。修改配置后服务自动重启。"))

-- ---------------------------------------------------------------- 基本设置
s = m:section(TypedSection, "general", translate("基本设置"))
s.addremove = false
s.anonymous = true

en = s:option(Flag, "enabled", translate("启用"))
en.rmempty = false
en.default = "0"
en.description = translate("启用后由 procd 启动 DNS 代理，通过 dnsmasq 条件转发只接管目标域名")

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

to = d:option(Value, "timeout", translate("单次查询超时（秒）"))
to.datatype = "range(1,20)"
to.default = "4"

-- ---------------------------------------------------------------- DNS 接管
n = m:section(TypedSection, "dns", translate("DNS 接管"))
n.addremove = false
n.anonymous = true

listen = n:option(Value, "listen", translate("代理监听地址"))
listen.default = "127.0.0.1"
listen.rmempty = false

dport = n:option(Value, "port", translate("代理监听端口"))
dport.datatype = "port"
dport.default = "5353"
dport.description = translate("不占用 dnsmasq 的 53 端口；由 dnsmasq 条件转发到此端口")

ipv6 = n:option(Flag, "prefer_ipv6", translate("优先返回 AAAA 记录"))
ipv6.rmempty = false
ipv6.default = "0"
ipv6.description = translate("仅在有可用 IPv6 网络时开启；开启后 DNS 代理会优先返回 IPv6 地址")

workers = n:option(ListValue, "workers", translate("并发 worker 数"))
workers:value("1", "1（内存最省，查询串行）")
workers:value("2", "2")
workers:value("4", "4（推荐）")
workers:value("8", "8（并发最高，内存占用最大）")
workers.default = "4"
workers.description = translate("DNS 缓存未命中时需调用 DoH，单 worker 会让并发查询排队；每增加一个 worker 约多占 28KB 内存")

managed = n:option(DynamicList, "managed_domain", translate("接管的域名"))
managed.default = {"linux.do", "*.linux.do", "idcflare.com", "*.idcflare.com"}
managed.description = translate("只接管这些域名的 DNS，支持 '*.domain' 通配；其余域名完全走系统默认 DNS。DNS 代理会返回 A/AAAA/HTTPS（含 ECH 配置），由客户端自行完成 ECH 握手，需 Chrome/Edge 等支持 HTTPS RR 的浏览器。")

m.on_after_commit = function()
	sys.call("/etc/init.d/linuxdo-accelerator restart >/dev/null 2>&1 &")
end

return m
