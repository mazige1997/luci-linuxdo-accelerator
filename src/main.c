#include "lac.h"
#include <signal.h>
#include <sys/wait.h>

#define MAX_EPS_BUF 8192
#define RESP_BUF_SZ 16384   /* resp/ech 静态缓冲字节数，避免 sizeof(指针) 误用 */

/* 诊断命令的大缓冲放 BSS，避免 musl 默认栈溢出。 */
static uint8_t s_resolve_resp[16384];
static uint8_t s_ech_buf[16384];

static void load_cfg(config_t *cfg)
{
	if (config_load(cfg, CFG_PATH) != 0)
		log_msg("警告：无法读取 %s，全部使用内置默认值", CFG_PATH);
	log_configure(config_get(cfg, "general", "log_path", LOG_PATH),
	              config_get_int(cfg, "general", "log_days", LOG_DAYS));
}

/* 本项目只加速 linux.do 家族：所有域名统一走配置的权威 DoH 端点。 */
static void collect_endpoints(const config_t *cfg, const char *domain,
                              char *out, size_t outsz)
{
	const char *auth = config_get(cfg, "doh", "endpoint", "");
	(void)domain;
	out[0] = '\0';
	if (auth && *auth) snprintf(out, outsz, "%s", auth);
	if (!out[0]) snprintf(out, outsz, "%s", "https://aaa.ddd.oaifree.com/query-dns");
}

int cmd_status(const config_t *cfg)
{
	char line[512];
	FILE *f;
	int enabled = config_get_bool(cfg, "general", "enabled", 0);

	printf("enabled=%d\n", enabled);
	printf("running=%d\n", daemon_running() ? 1 : 0);
	printf("dns_mode=proxy\n");
	printf("dns_listen=%s\n", config_get(cfg, "dns", "listen", "127.0.0.1"));
	printf("dns_port=%d\n", config_get_int(cfg, "dns", "port", DNS_PROXY_PORT));
	printf("log_path=%s\n", config_get(cfg, "general", "log_path", LOG_PATH));
	printf("doh_endpoint=%s\n", config_get(cfg, "doh", "endpoint", ""));
	f = fopen(STATE_PATH, "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (strchr(line, '=')) printf("%s", line);
		}
		fclose(f);
	}
	return 0;
}

int cmd_clearlog(const config_t *cfg)
{
	(void)cfg;
	clear_logs();
	log_msg("日志已清空");
	return 0;
}

int cmd_resolve(const config_t *cfg, int argc, char **argv)
{
	char eps[MAX_EPS_BUF], used[1024];
	uint8_t *resp = s_resolve_resp;
	int i, rc = 0;
	if (argc == 0) {
		fprintf(stderr, "用法：linuxdo-accelerator resolve <域名> [域名...]\n");
		return 1;
	}
	for (i = 0; i < argc; i++) {
		ip_list_t ips;
		size_t q = 0;
		uint8_t query[512];
		int qrc;   /* ★ 原实现在此重声明 int rc 遮蔽外层，导致末尾 return rc
		              永远返回外层初值 0：全域名解析失败也报成功。
		              内层改名 qrc，外层 rc 仅作"是否有失败"累加。 */
		memset(&ips, 0, sizeof(ips));
		collect_endpoints(cfg, argv[i], eps, sizeof(eps));
		if (dns_build_query(argv[i], 1, query, sizeof(query), &q) != 0) continue;
		/* ★ 端点全失败返回 -1：原实现先转 size_t 再判 >0，-1 变成 SIZE_MAX
		   恒为真，把 SIZE_MAX 当报文长度交给解析器，边界检查全部失效可越界读。
		   必须先按有符号判断，再转换。 */
		qrc = doh_query_any(eps, argv[i], 1, resp, RESP_BUF_SZ,
		                    config_get_int(cfg, "doh", "timeout", 4), used, sizeof(used));
		if (qrc > 0) dns_parse_addresses(resp, (size_t)qrc, &ips);
		printf("%s:", argv[i]);
		if (ips.n == 0) printf(" <解析失败>");
		else {
			int j;
			for (j = 0; j < ips.n; j++) printf(" %s", ips.item[j].ip);
		}
		printf("  [via %s]\n", used);
		if (ips.n == 0) rc = 1;
	}
	return rc;
}

int cmd_ech(const config_t *cfg, int argc, char **argv)
{
	char eps[MAX_EPS_BUF], used[1024], desc[8192];
	uint8_t *ech = s_ech_buf;
	size_t echlen = 0;
	ip_list_t hints;
	const char *d = argc > 0 ? argv[0] : "linux.do";
	int n;

	memset(&hints, 0, sizeof(hints));
	collect_endpoints(cfg, d, eps, sizeof(eps));
	memset(ech, 0, RESP_BUF_SZ);
	if (doh_https(eps, d, &hints, ech, RESP_BUF_SZ, &echlen,
	              config_get_int(cfg, "doh", "timeout", 4), used, sizeof(used)) <= 0 || echlen == 0) {
		printf("%s：未获取到 ECH 配置（via %s）\n", d, used);
		return 1;
	}
	printf("%s：ECHConfigList %zu 字节（via %s）\n", d, echlen, used);
	n = ech_describe(ech, echlen, desc, sizeof(desc));
	if (n > 0) printf("%s", desc);
	else printf("  （无 0xFE0D 版本配置）\n");
	return 0;
}

void cmd_dnsinfo(const config_t *cfg)
{
	printf("dns_mode=proxy\n");
	printf("dns_listen=%s\n", config_get(cfg, "dns", "listen", "127.0.0.1"));
	printf("dns_port=%d\n", config_get_int(cfg, "dns", "port", DNS_PROXY_PORT));
	printf("dns_workers=%d\n", config_get_int(cfg, "dns", "workers", 4));
	/* ★ 显示实际接管值：旧配置缺 managed_domain 时 C 端会回退内置默认，
	   状态页若仍读原始配置会显示「未配置」而实际在接管，造成误判。 */
	printf("managed_domains=%s\n", config_managed_domains(cfg));
	printf("dns_cache_hits=%llu\n", (unsigned long long)dns_cache_hits());
	printf("dns_cache_misses=%llu\n", (unsigned long long)dns_cache_misses());
	printf("dns_cache_negative=%llu\n", (unsigned long long)dns_cache_negative());
	printf("dns_cache_entries=%d\n", dns_cache_used());
}

/* daemon：纯 DNS 代理接管，配置 dnsmasq 条件转发后进入 UDP 循环（长期阻塞）。 */
void cmd_daemon(const config_t *cfg)
{
	int lock = acquire_lock(DAEMON_LOCK_PATH);

	if (lock < 0) {
		log_msg("错误：已有守护进程在运行");
		return;
	}

	/* 本项目为纯 DNS 代理接管：配置 dnsmasq 条件转发后进入 UDP 循环（不返回）。
	   ★ 锁直接交给 cmd_dnsproxy，不再 release 后重新 acquire：
	     两步之间的空窗可能让另一个 daemon 同时启动并重复写配置。 */
	config_dnsmasq(cfg, 1);
	cmd_dnsproxy(cfg, lock);
}

/* ★ config_t 约 8.65MB（16 section × 256 item × 2KB val），绝不能放栈上：
   OpenWrt/musl 进程栈默认 8MB，main() 一进入就会爆栈 → 所有命令（含 daemon）
   立刻 Segmentation fault，procd 表现为 "not running"。放到 BSS 静态区。
   config_load/各 cmd_* 只在进程生命周期内调用一次，无重入要求。 */
static config_t s_cfg;

int main(int argc, char **argv)
{
	config_t *cfg = &s_cfg;
	const char *cmd;

	signal(SIGPIPE, SIG_IGN);
	load_cfg(cfg);
	if (argc < 2) {
		fprintf(stderr,
		        "用法：linuxdo-accelerator <命令>\n"
		        "  daemon              守护进程（由 procd 启动，DNS 代理接管）\n"
		        "  status              输出运行状态（key=value）\n"
		        "  clearlog            清空日志\n"
		        "  resolve <域名>...   DoH 解析诊断\n"
		        "  ech [域名]          查看 ECH 配置\n"
		        "  dnsproxy            DNS 代理模式（条件转发，供 procd 直接启动）\n"
		        "  dnsinfo             DNS 代理与缓存统计\n"
		        "  dnsmasq on|off      配置/移除 dnsmasq 条件转发\n");
		return 1;
	}
	cmd = argv[1];
	if (strcmp(cmd, "daemon") == 0) { cmd_daemon(cfg); return 0; }
	if (strcmp(cmd, "status") == 0) return cmd_status(cfg);
	if (strcmp(cmd, "clearlog") == 0) return cmd_clearlog(cfg);
	if (strcmp(cmd, "resolve") == 0) return cmd_resolve(cfg, argc - 2, argv + 2);
	if (strcmp(cmd, "ech") == 0) return cmd_ech(cfg, argc - 2, argv + 2);
	if (strcmp(cmd, "dnsproxy") == 0) { cmd_dnsproxy(cfg, -1); return 0; }
	if (strcmp(cmd, "dnsinfo") == 0) { cmd_dnsinfo(cfg); return 0; }
	if (strcmp(cmd, "dnsmasq") == 0 && argc > 2) {
		config_dnsmasq(cfg, strcmp(argv[2], "on") == 0);
		return 0;
	}

	fprintf(stderr, "未知命令：%s\n", cmd);
	return 1;
}
