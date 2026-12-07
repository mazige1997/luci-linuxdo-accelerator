module("luci.controller.linuxdo", package.seeall)

local sys  = require "luci.sys"
local http = require "luci.http"

local BIN = "/usr/sbin/linuxdo-accelerator"

function index()
	local page = entry({"admin", "services", "linuxdo"}, firstchild(), _("LinuxDo 加速器"), 61)
	page.dependent = false

	entry({"admin", "services", "linuxdo", "config"}, cbi("linuxdo/config"), _("配置"), 1)
	entry({"admin", "services", "linuxdo", "status"}, template("linuxdo/status"), _("运行状态"), 2)
	entry({"admin", "services", "linuxdo", "log"}, template("linuxdo/log"), _("日志"), 3)

	local p = entry({"admin", "services", "linuxdo", "clearlog"}, call("action_clearlog"))
	p.leaf = true
end

function action_clearlog()
	sys.call(BIN .. " clearlog >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end
