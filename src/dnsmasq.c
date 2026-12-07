#include "lac.h"
#include <ctype.h>
#include <sys/wait.h>

/* dnsmasq 条件转发：让只有接管域名走本地 DNS 代理，其余域名完全不碰。
   ★ 用 /tmp/dnsmasq.d/（OpenWrt dnsmasq 默认 conf-dir）独立配置文件而不是
     改 UCI dhcp 段：改动面最小、可原子回滚，不影响用户已有 dnsmasq 配置。
     注意不是 /etc/dnsmasq.d/——那个目录既可能不存在，dnsmasq 也不加载。 */

/* 有界追加：原实现 off += snprintf 累加「本可写入」的虚高返回值，
   配置超过 4096 字节时 sizeof(conf)-off 下溢成 SIZE_MAX 并越界写。
   ★ 这里截断即失败，由调用方回滚旧配置，避免生成半截 dnsmasq 规则。 */
static int conf_append(char *buf, size_t cap, size_t *off, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (!buf || !off || *off >= cap) return -1;
	va_start(ap, fmt);
	n = vsnprintf(buf + *off, cap - *off, fmt, ap);
	va_end(ap);
	if (n < 0) return -1;
	if ((size_t)n >= cap - *off) { *off = cap; return -1; }
	*off += (size_t)n;
	return 0;
}

/* 域名模式只允许字母数字、点、连字符和前导 '*.'.
   ★ UCI 值由 LuCI 用户输入，直接拼进 dnsmasq 配置会引入换行/注释注入。 */
static int valid_domain_pattern(const char *s)
{
	const unsigned char *p;

	if (!s || !*s) return 0;
	if (s[0] == '*' && s[1] == '.') s += 2;
	if (!*s) return 0;
	for (p = (const unsigned char *)s; *p; p++) {
		if (isalnum(*p) || *p == '.' || *p == '-') continue;
		return 0;
	}
	return 1;
}

/* 监听地址必须是字面 IP；IPv6 按 dnsmasq 的 [addr]#port 格式包一层。 */
static int format_server(const char *listen, char *out, size_t outsz)
{
	if (!listen || !*listen || !out || outsz == 0) return -1;
	if (valid_ipv4(listen)) { snprintf(out, outsz, "%s", listen); return 0; }
	if (valid_ipv6(listen)) { snprintf(out, outsz, "[%s]", listen); return 0; }
	return -1;
}

void config_dnsmasq(const config_t *cfg, int apply)
{
	char conf[4096];
	size_t off = 0;
	const char *listen = config_get(cfg, "dns", "listen", "127.0.0.1");
	int port = config_get_int(cfg, "dns", "port", DNS_PROXY_PORT);
	char pats[MAX_DOMAINS][256];
	char server[128];
	int n, i, added = 0;
	const char *patterns;

	if (!apply) {
		int removed = 0;
		if (file_exists(DNSMASQ_CONF)) {
			unlink(DNSMASQ_CONF);
			removed = 1;
		}
		/* ★ 升级遗留：旧版本误写到 /etc/dnsmasq.d（dnsmasq 不加载），
		   必须一并清理，否则用户升级后仍残留一份无效规则。 */
		if (file_exists(DNSMASQ_CONF_LEGACY)) {
			unlink(DNSMASQ_CONF_LEGACY);
			removed = 1;
		}
		if (removed) {
			reload_dnsmasq();
			log_msg("已移除 dnsmasq 条件转发配置");
		}
		return;
	}
	if (port < 1 || port > 65535) port = DNS_PROXY_PORT;
	/* ★ 旧配置（sysupgrade 保留）可能缺 managed_domain：此前直接移除全部
	   转发规则，导致 daemon running 但零域名接管（空转）。改为回退内置
	   默认 linux.do 家族并明确告警，保证服务启动即生效。 */
	{
		const char *raw = config_get(cfg, "dns", "managed_domain", "");
		if (!raw || !*raw)
			log_msg("警告：未配置 managed_domain，使用内置默认：%s", DEFAULT_MANAGED_DOMAINS);
	}
	patterns = config_managed_domains(cfg);
	if (format_server(listen, server, sizeof(server)) != 0) {
		log_msg("错误：dns.listen 不是合法 IP（%s），移除 dnsmasq 条件转发", listen);
		config_dnsmasq(cfg, 0);
		return;
	}
	n = split_words(patterns, pats, MAX_DOMAINS);
	if (n <= 0) {
		config_dnsmasq(cfg, 0);
		return;
	}

	if (conf_append(conf, sizeof(conf), &off,
	                "# 由 luci-app-linuxdo-accelerator 生成，请勿手工编辑\n"
	                "# 只把接管域名转发到本地 DNS 代理；其余域名走系统默认 DNS\n") != 0) {
		log_msg("错误：dnsmasq 配置缓冲不足，移除旧配置");
		config_dnsmasq(cfg, 0);
		return;
	}
	for (i = 0; i < n; i++) {
		char p[DNS_MAX_NAME + 8];
		if (!valid_domain_pattern(pats[i])) {
			log_msg("警告：忽略非法 managed_domain 项（%s）", pats[i]);
			continue;
		}
		/* dnsmasq server= 支持 '*.domain' 通配，去掉前导 '*.' 时用 /domain/ */
		snprintf(p, sizeof(p), "%s", pats[i]);
		if (p[0] == '*' && p[1] == '.') memmove(p, p + 2, strlen(p + 2) + 1);
		if (conf_append(conf, sizeof(conf), &off, "server=/%s/%s#%d\n",
		                p, server, port) != 0) {
			log_msg("错误：dnsmasq 配置超过 %zu 字节，移除旧配置", sizeof(conf));
			config_dnsmasq(cfg, 0);
			return;
		}
		added++;
	}
	if (added == 0) {
		log_msg("错误：managed_domain 没有有效项，移除 dnsmasq 条件转发");
		config_dnsmasq(cfg, 0);
		return;
	}
	/* ★ dnsmasq 默认 conf-dir=/tmp/dnsmasq.d，但该目录由 dnsmasq init 脚本
	   在启动时创建；若本服务先于 dnsmasq 启动或 dnsmasq 未运行，目录可能
	   不存在导致写失败。写入前显式创建（幂等，EEXIST 视为成功）。 */
	if (mkdir(DNSMASQ_DIR, 0755) != 0 && errno != EEXIST) {
		log_msg("错误：创建目录 %s 失败：%s", DNSMASQ_DIR, strerror(errno));
		config_dnsmasq(cfg, 0);
		return;
	}
	if (write_file_atomic(DNSMASQ_CONF, conf, off, 0644) != 0) {
		log_msg("错误：写入 %s 失败：%s", DNSMASQ_CONF, strerror(errno));
		config_dnsmasq(cfg, 0);
		return;
	}
	reload_dnsmasq();
	log_msg("dnsmasq 条件转发已配置：%d 条规则 -> %s#%d（%s）", added, server, port, DNSMASQ_CONF);
}

/* 平滑重载 dnsmasq：随 hosts.c 删除迁入本文件（配置与重载本属同一职责）。 */
void reload_dnsmasq(void)
{
	pid_t pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) { dup2(devnull, STDOUT_FILENO); dup2(devnull, STDERR_FILENO); close(devnull); }
		execl("/etc/init.d/dnsmasq", "dnsmasq", "reload", (char *)NULL);
		execl("/usr/sbin/dnsmasq", "dnsmasq", (char *)NULL);
		_exit(127);
	}
	if (pid > 0) {
		int st;
		while (waitpid(pid, &st, 0) < 0) {
			if (errno == EINTR) continue;
			break;
		}
	}
}
