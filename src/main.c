#include "lac.h"
#include <signal.h>
#include <sys/wait.h>

#define MAX_EPS_BUF 8192
#define RESP_BUF_SZ 16384   /* resp/ech 静态缓冲字节数，避免 sizeof(指针) 误用 */

/* ★ 大结构放 BSS 避免爆栈：results[64] ~280KB、block 128KB、
   wire 缓存 16KB。probe 由 LOCK_PATH 串行化，静态缓冲无重入。 */
static char s_block[MAX_HOSTS_BUF];
static char s_eps[MAX_EPS_BUF];
static char s_ech[16384];
static domain_result_t s_results[MAX_DOMAINS];
/* ★ health/resolve/ech 的大数组同样移到 BSS：
   cur[64] ≈ 300KB、resp/ech 各 16KB。上轮只改了 do_probe 的 results，
   漏掉这三个命令入口；在 musl 8~64KB 默认栈上一样会爆栈。 */
static domain_result_t s_health_cur[MAX_DOMAINS];
static uint8_t s_resolve_resp[16384];
static uint8_t s_ech_buf[16384];

static void load_cfg(config_t *cfg)
{
	if (config_load(cfg, CFG_PATH) != 0)
		log_msg("警告：无法读取 %s，全部使用内置默认值", CFG_PATH);
	log_configure(config_get(cfg, "general", "log_path", LOG_PATH),
	              config_get_int(cfg, "general", "log_days", LOG_DAYS));
}

/* GitHub 系走专用端点（国内 DoH 常给出更快的 Azure IP）；
   linux.do / idcflare 家族必须只用权威端点。
   is_github_domain() 已移到 dns.c（改为后缀精确匹配，避免 strstr 误判）。 */
static void collect_endpoints(const config_t *cfg, const char *domain,
                              char *out, size_t outsz)
{
	const char *auth = config_get(cfg, "doh", "endpoint", "");
	const char *gh = config_get(cfg, "doh", "github_endpoint", "");
	out[0] = '\0';
	if (auth && *auth) snprintf(out, outsz, "%s", auth);
	if (is_github_domain(domain) && gh && *gh) {
		if (out[0]) strncat(out, " ", outsz - strlen(out) - 1);
		strncat(out, gh, outsz - strlen(out) - 1);
	}
	if (!out[0]) snprintf(out, outsz, "%s", "https://aaa.ddd.oaifree.com/query-dns");
}

static int do_probe(const config_t *cfg, int force)
{
	char domains[32][256];
	char *eps = s_eps, *block = s_block;
	char path[512];
	const char *hosts_path;
	int nd, i, changed = 0;
	int entries, samples, timeout_sec, probe_ms, backup, reload, maxcand;
	domain_result_t *results = s_results;
	int nr = 0;
	char ts[32];
	(void)force;

	nd = split_words(config_get(cfg, "hosts", "domains", ""), domains, 32);
	if (nd == 0) {
		log_msg("错误：未配置任何需要加速的域名");
		return -1;
	}
	entries = config_get_int(cfg, "hosts", "entries", 2);
	if (entries < 1) entries = 1;
	if (entries > 4) entries = 4;
	samples = config_get_int(cfg, "doh", "samples", 2);
	if (samples < 1) samples = 1;
	if (samples > 5) samples = 5;
	timeout_sec = config_get_int(cfg, "doh", "timeout", 4);
	if (timeout_sec < 1) timeout_sec = 1;
	if (timeout_sec > 20) timeout_sec = 20;
	probe_ms = timeout_sec * 1000;
	maxcand = config_get_int(cfg, "doh", "max_candidates", 8);
	if (maxcand < 1) maxcand = 1;
	if (maxcand > MAX_IPS) maxcand = MAX_IPS;
	backup = config_get_bool(cfg, "hosts", "backup", 1);
	reload = config_get_bool(cfg, "general", "reload_dnsmasq", 1);
	hosts_path = config_get(cfg, "hosts", "path", HOSTS_DEFAULT);

	log_msg("开始解析：%d 个域名", nd);
	for (i = 0; i < nd && nr < MAX_DOMAINS; i++) {
		ip_list_t ips;
		probe_list_t probed;
		char used[1024], *ech = s_ech;
		size_t echlen = 0;
		int n, j, added = 0;

		memset(&ips, 0, sizeof(ips));
		memset(&probed, 0, sizeof(probed));
		collect_endpoints(cfg, domains[i], eps, MAX_EPS_BUF);
		snprintf(results[nr].domain, sizeof(results[nr].domain), "%s", domains[i]);
		results[nr].n = 0;

		if (doh_addresses(eps, domains[i], &ips, timeout_sec, used, sizeof(used)) <= 0) {
			log_msg("[解析] %s 失败（全部 DoH 端点不可用）", domains[i]);
			continue;
		}
		/* linux.do / idcflare 家族：顺带取 HTTPS RR 的 ECH 信息写入日志，
		   供状态页展示；真正的 ECH 握手由客户端浏览器完成。 */
		if (!is_github_domain(domains[i])) {
			ip_list_t hints;
			char use2[1024];
			memset(&hints, 0, sizeof(hints));
			if (doh_https(eps, domains[i], &hints, (uint8_t *)ech, 16384, &echlen,
			              timeout_sec, use2, sizeof(use2)) > 0 && echlen > 0) {
				char desc[4096];
				if (ech_describe((uint8_t *)ech, echlen, desc, sizeof(desc)) > 0)
					log_msg("[ech] %s ECHConfigList：%s", domains[i], trim(desc));
			}
		}

		if (ips.n > maxcand) ips.n = maxcand;   /* 候选越多越慢，按配置上限截断 */
		probe_ips(&ips, samples, probe_ms, &probed);
		probe_sort(&probed);
		n = probe_pick(&probed, results[nr].ip, entries, 1);
		for (j = 0; j < n; j++) added++;
		if (added == 0) {
			log_msg("[解析] %s 无可达 IP（%d 个候选全部超时）", domains[i], ips.n);
			continue;
		}
		for (j = 0; j < n; j++) {
			int k, lat = -1;
			for (k = 0; k < probed.n; k++) {
				if (strcmp(probed.item[k].ip, results[nr].ip[j]) == 0) {
					lat = probed.item[k].latency_ms; break;
				}
			}
			log_msg("[选取] %s -> %s  %dms  (via %s)", domains[i], results[nr].ip[j], lat, used);
		}
		nr++;

	}

	if (nr == 0) {
		log_msg("错误：没有任何域名解析成功，保留现有 hosts 不变");
		return -1;
	}
	if (hosts_generate_block(results, nr, block, MAX_HOSTS_BUF) < 0) {
		log_msg("错误：hosts 块过大");
		return -1;
	}
	snprintf(path, sizeof(path), "%s", hosts_path);
	changed = hosts_apply(path, block, backup);
	if (changed < 0) {
		log_msg("错误：写入 hosts 失败（%s），请检查文件权限", path);
		return -1;
	}
	if (changed == 1) {
		log_msg("错误：hosts 标记块残缺，拒绝写入以避免误删用户条目");
		return -1;
	}
	if (reload) reload_dnsmasq();
	timestamp_str(ts, sizeof(ts));
	save_state(cfg, "last", ts);
	{
		char buf[32];
		snprintf(buf, sizeof(buf), "%d", nr);
		save_state(cfg, "domains", buf);
	}
	save_state(cfg, "hosts_path", hosts_path);
	log_msg("完成：%d/%d 个域名已写入 %s%s", nr, nd, path,
	        changed == 0 ? "（内容未变化）" : "");
	return 0;
}

int cmd_probe(const config_t *cfg, int force)
{
	int lock = acquire_lock(LOCK_PATH);
	if (lock < 0) {
		log_msg("已有解析任务在执行，跳过本次触发");
		return 0;
	}
	log_msg("=== 全量解析%s ===", force ? "（手动触发）" : "");
	int rc = do_probe(cfg, force);
	release_lock(lock);
	return rc;
}

int cmd_health(const config_t *cfg)
{
	domain_result_t *cur = s_health_cur;
	int n, i, j, bad = 0;
	ip_list_t ips;
	probe_list_t probed;
	char path[512];

	snprintf(path, sizeof(path), "%s", config_get(cfg, "hosts", "path", HOSTS_DEFAULT));
	n = hosts_read_pairs(path, cur, MAX_DOMAINS);
	if (n <= 0) return cmd_probe(cfg, 0);

	memset(&ips, 0, sizeof(ips));
	for (i = 0; i < n; i++) {
		for (j = 0; j < cur[i].n; j++) ip_list_add(&ips, cur[i].ip[j]);
	}
	ip_list_unique(&ips);
	probe_ips(&ips, 1, 1500, &probed);
	for (i = 0; i < probed.n; i++) {
		if (probed.item[i].latency_ms < 0) {
			log_msg("[巡检] %s 不通，触发全量解析", probed.item[i].ip);
			bad = 1;
			break;
		}
	}
	if (bad) return cmd_probe(cfg, 0);
	log_msg("[巡检] %d 个已写入 IP 全部可达，hosts 未改动", probed.n);
	{
		char ts[32];
		timestamp_str(ts, sizeof(ts));
		save_state(cfg, "checked", ts);
	}
	return 0;
}

int cmd_restore(const config_t *cfg)
{
	char path[512];
	int rc;
	snprintf(path, sizeof(path), "%s", config_get(cfg, "hosts", "path", HOSTS_DEFAULT));
	rc = hosts_restore(path);
	if (rc == 0) {
		log_msg("已移除 %s 中的加速记录", path);
		if (config_get_bool(cfg, "general", "reload_dnsmasq", 1)) reload_dnsmasq();
		unlink(STATE_PATH);
	} else if (rc > 0) {
		log_msg("错误：hosts 标记块残缺，未做任何改动");
	} else {
		log_msg("错误：读取 hosts 失败");
	}
	return rc < 0 ? -1 : 0;
}

int cmd_status(const config_t *cfg)
{
	char line[512];
	FILE *f;
	int enabled = config_get_bool(cfg, "general", "enabled", 0);

	printf("enabled=%d\n", enabled);
	printf("mode=%s\n", config_get(cfg, "general", "mode", "both"));
	printf("running=%d\n", daemon_running() ? 1 : 0);
	printf("hosts_path=%s\n", config_get(cfg, "hosts", "path", HOSTS_DEFAULT));
	printf("log_path=%s\n", config_get(cfg, "general", "log_path", LOG_PATH));
	printf("interval=%d\n", config_get_int(cfg, "general", "interval", 120));
	printf("check_interval=%d\n", config_get_int(cfg, "general", "check_interval", 5));
	printf("doh_endpoint=%s\n", config_get(cfg, "doh", "endpoint", ""));
	printf("doh_github_endpoint=%s\n", config_get(cfg, "doh", "github_endpoint", ""));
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
		int rc;
		memset(&ips, 0, sizeof(ips));
		collect_endpoints(cfg, argv[i], eps, sizeof(eps));
		if (dns_build_query(argv[i], 1, query, sizeof(query), &q) != 0) continue;
		/* ★ 端点全失败返回 -1：原实现先转 size_t 再判 >0，-1 变成 SIZE_MAX
		   恒为真，把 SIZE_MAX 当报文长度交给解析器，边界检查全部失效可越界读。
		   必须先按有符号判断，再转换。 */
		rc = doh_query_any(eps, argv[i], 1, resp, RESP_BUF_SZ,
		                   config_get_int(cfg, "doh", "timeout", 4), used, sizeof(used));
		if (rc > 0) dns_parse_addresses(resp, (size_t)rc, &ips);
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
	printf("dns_mode=%s\n", config_get(cfg, "dns", "mode", "hosts"));
	printf("dns_listen=%s\n", config_get(cfg, "dns", "listen", "127.0.0.1"));
	printf("dns_port=%d\n", config_get_int(cfg, "dns", "port", DNS_PROXY_PORT));
	printf("dns_prefer_ipv6=%d\n", config_get_bool(cfg, "dns", "prefer_ipv6", 0));
	printf("dns_workers=%d\n", config_get_int(cfg, "dns", "workers", 4));
	printf("managed_domains=%s\n", config_get(cfg, "dns", "managed_domain", ""));
	printf("dns_cache_hits=%llu\n", (unsigned long long)dns_cache_hits());
	printf("dns_cache_misses=%llu\n", (unsigned long long)dns_cache_misses());
	printf("dns_cache_negative=%llu\n", (unsigned long long)dns_cache_negative());
	printf("dns_cache_entries=%d\n", dns_cache_used());
}

/* daemon：5 秒 tick，trigger 文件由 LuCI 按钮写入，最多 5 秒响应。
   ★ dns 模式为 proxy 时直接切到 DNS 代理主循环（长期阻塞）；
     host 模式保留原来的定时解析 + 巡检逻辑。 */
void cmd_daemon(const config_t *cfg)
{
	int lock = acquire_lock(DAEMON_LOCK_PATH);
	int interval, check, delay, last_probe = 0, last_check = 0;
	int do_schedule, do_health;
	const char *mode, *dns_mode;
	time_t started;
	struct timespec ts = {5, 0};

	if (lock < 0) {
		log_msg("错误：已有守护进程在运行");
		return;
	}

	/* DNS 代理模式：配置 dnsmasq 条件转发后进入 UDP 循环（不返回） */
	dns_mode = config_get(cfg, "dns", "mode", "hosts");
	if (dns_mode && strcmp(dns_mode, "proxy") == 0) {
		/* ★ 锁直接交给 cmd_dnsproxy，不再 release 后让它重新 acquire：
		   原实现在两步之间有空窗，另一个 daemon 可能同时启动并重复写配置。 */
		config_dnsmasq(cfg, 1);
		cmd_dnsproxy(cfg, lock);
		return;
	}

	write_pid();
	save_state(cfg, "running", "1");
	started = wall_sec();
	interval = config_get_int(cfg, "general", "interval", 120);
	check = config_get_int(cfg, "general", "check_interval", 5);
	delay = config_get_int(cfg, "general", "start_delay", 10);
	if (interval < 0) interval = 0;
	if (check < 0) check = 0;
	if (delay < 0) delay = 0;
	mode = config_get(cfg, "general", "mode", "both");
	do_schedule = strcmp(mode, "health") != 0;
	do_health = strcmp(mode, "schedule") != 0;
	log_msg("守护进程启动：模式=%s 全量=%d分 巡检=%d分 首次延迟=%d秒", mode, interval, check, delay);

	for (;;) {
		time_t now = wall_sec();
		if (file_exists(TRIGGER_PATH)) {
			unlink(TRIGGER_PATH);
			cmd_probe(cfg, 1);
			last_probe = (int)now;
			last_check = (int)now;
		}
		if (last_probe == 0 && do_schedule && now - started >= delay) {
			cmd_probe(cfg, 0);
			last_probe = (int)now;
			last_check = (int)now;
		}
		if (interval > 0 && do_schedule && last_probe > 0 && now - last_probe >= interval * 60) {
			cmd_probe(cfg, 0);
			last_probe = (int)now;
			last_check = (int)now;
		} else if (check > 0 && do_health && last_check > 0 && now - last_check >= check * 60) {
			cmd_health(cfg);
			last_check = (int)now;
		}
		ts.tv_sec = 5;
		ts.tv_nsec = 0;
		while (nanosleep(&ts, &ts) < 0) {
			if (errno != EINTR) break;
		}
	}
	/* 正常退出路径由 procd 负责清理 PID；此处不会走到 */
	release_lock(lock);
}

int main(int argc, char **argv)
{
	config_t cfg;
	const char *cmd;

	signal(SIGPIPE, SIG_IGN);
	load_cfg(&cfg);
	if (argc < 2) {
		fprintf(stderr,
		        "用法：linuxdo-accelerator <命令>\n"
		        "  daemon              守护进程（由 procd 启动）\n"
		        "  probe [force]       立即解析并写入 hosts\n"
		        "  health              巡检已写入 IP，失效才全量解析\n"
		        "  restore             移除本插件写入的 hosts 记录\n"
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
	if (strcmp(cmd, "daemon") == 0) { cmd_daemon(&cfg); return 0; }
	if (strcmp(cmd, "probe") == 0) return cmd_probe(&cfg, argc > 2 && strcmp(argv[2], "force") == 0);
	if (strcmp(cmd, "health") == 0) return cmd_health(&cfg);
	if (strcmp(cmd, "restore") == 0) return cmd_restore(&cfg);
	if (strcmp(cmd, "status") == 0) return cmd_status(&cfg);
	if (strcmp(cmd, "clearlog") == 0) return cmd_clearlog(&cfg);
	if (strcmp(cmd, "resolve") == 0) return cmd_resolve(&cfg, argc - 2, argv + 2);
	if (strcmp(cmd, "ech") == 0) return cmd_ech(&cfg, argc - 2, argv + 2);
	if (strcmp(cmd, "dnsproxy") == 0) { cmd_dnsproxy(&cfg, -1); return 0; }
	if (strcmp(cmd, "dnsinfo") == 0) { cmd_dnsinfo(&cfg); return 0; }
	if (strcmp(cmd, "dnsmasq") == 0 && argc > 2) {
		config_dnsmasq(&cfg, strcmp(argv[2], "on") == 0);
		return 0;
	}

	fprintf(stderr, "未知命令：%s\n", cmd);
	return 1;
}
