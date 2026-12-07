module("luci.controller.linuxdo", package.seeall)

local sys  = require "luci.sys"
local http = require "luci.http"

local BIN = "/usr/sbin/linuxdo-accelerator"
local PID = "/var/run/linuxdo-accelerator.pid"
local TRIGGER = "/tmp/linuxdo-accelerator.trigger"

function index()
	local page = entry({"admin", "services", "linuxdo"}, firstchild(), _("LinuxDo 加速器"), 61)
	page.dependent = false

	entry({"admin", "services", "linuxdo", "config"}, cbi("linuxdo/config"), _("配置"), 1)
	entry({"admin", "services", "linuxdo", "status"}, template("linuxdo/status"), _("运行状态"), 2)
	entry({"admin", "services", "linuxdo", "log"}, template("linuxdo/log"), _("日志"), 3)

	local p = entry({"admin", "services", "linuxdo", "probe"}, call("action_probe"))
	p.leaf = true
	p = entry({"admin", "services", "linuxdo", "clearlog"}, call("action_clearlog"))
	p.leaf = true
	p = entry({"admin", "services", "linuxdo", "restore"}, call("action_restore"))
	p.leaf = true
end

-- 守护进程在跑时写触发文件（最多 5 秒响应）；没跑就直接后台执行一次，避免按钮无效
local PROBE_CMD = "[ -f " .. PID .. " ] && kill -0 \"$(cat " .. PID ..
	" 2>/dev/null)\" 2>/dev/null && touch " .. TRIGGER ..
	" || (" .. BIN .. " probe force >/dev/null 2>&1 &)"

function action_probe()
	sys.call(PROBE_CMD)
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end

function action_clearlog()
	sys.call(BIN .. " clearlog >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end

function action_restore()
	sys.call(BIN .. " restore >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end
