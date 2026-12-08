include $(TOPDIR)/rules.mk

LUCI_TITLE:=LinuxDo 加速器（DoH 优选 / 防 DNS 污染）
LUCI_DESCRIPTION:=通过可配置的 DoH 端点解析 linux.do 家族域名的真实 IP，以 DNS 代理接管方式（含 HTTPS RR/ECH）加速访问，支持运行状态与日志查看。只处理配置的域名，不影响其它流量。
# 后端为纯 C（src/Makefile），只链接 libc；DoH 查询用外部 curl 命令，不链接 libcurl。
LUCI_DEPENDS:=+curl +ca-bundle +dnsmasq

PKG_VERSION:=0.1.1
PKG_RELEASE:=1

# 存在 src/Makefile 时 luci.mk 会按目标架构编译并安装 C 后端，
# 因此不能设置 LUCI_PKGARCH:=all。
LUCI_MK_FILE := $(firstword $(wildcard $(TOPDIR)/feeds/luci/luci.mk ../../luci.mk ../../../feeds/luci/luci.mk))
ifeq ($(LUCI_MK_FILE),)
  $(error 找不到 luci.mk：请把本目录放到 feeds/luci/applications/，或在 OpenWrt SDK 中确保 feeds/luci 已安装)
endif
include $(LUCI_MK_FILE)

# call BuildPackage - OpenWrt buildroot signature
