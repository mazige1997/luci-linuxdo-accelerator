#include "lac.h"
#include <sys/wait.h>
#include <ctype.h>

/* RFC 8484 二进制 DoH + DNS-JSON 双模：用外部 curl，不链接 libcurl。
   端点支持 `https://host/path@1.2.3.4` 形式做 IP 直连 + SNI 保留，
   用于 DoH 域名本身被污染的场景；仍校验证书，不加 -k。 */

static void split_endpoint(const char *endpoint, char *url, size_t urlsz,
                           char *resolve, size_t resolvesz)
{
	const char *at;
	size_t n;
	if (!endpoint) { url[0] = resolve[0] = '\0'; return; }
	/* 从后往前找 @，且其后必须是合法 IPv4，避免误伤 URL 里的 userinfo */
	at = strrchr(endpoint, '@');
	if (at && valid_ipv4(at + 1)) {
		n = (size_t)(at - endpoint);
		if (n >= urlsz) n = urlsz - 1;
		memcpy(url, endpoint, n);
		url[n] = '\0';
		snprintf(resolve, resolvesz, "%s", at + 1);
	} else {
		snprintf(url, urlsz, "%s", endpoint);
		resolve[0] = '\0';
	}
}

static int url_host(const char *url, char *host, size_t hostsz, char *port, size_t portsz)
{
	const char *p = strstr(url, "://");
	const char *start, *end;
	if (!p) return -1;
	start = p + 3;
	end = start;
	while (*end && *end != '/' && *end != ':' && *end != '?') end++;
	if (end == start || (size_t)(end - start) >= hostsz) return -1;
	memcpy(host, start, (size_t)(end - start));
	host[end - start] = '\0';
	if (*end == ':') {
		const char *q = end + 1, *e = q;
		while (*e && *e >= '0' && *e <= '9') e++;
		if (e > q && (size_t)(e - q) < portsz) {
			memcpy(port, q, (size_t)(e - q));
			port[e - q] = '\0';
			return 0;
		}
	}
	snprintf(port, portsz, "443");
	return 0;
}

/* 端点是否为 DNS-JSON：路径以 /resolve 结尾（对齐 Rust 版 supportsDnsMessage） */
static int endpoint_is_json(const char *url)
{
	const char *path = strstr(url, "://");
	size_t len;
	if (!path) return 0;
	path = strchr(path + 3, '/');
	if (!path) return 0;
	len = strlen(path);
	while (len > 0 && (path[len - 1] == ' ' || path[len - 1] == '/')) len--;
	return len >= 8 && strncmp(path + len - 8, "/resolve", 8) == 0;
}

/* ★ 临时文件路径加入进程内单调计数器：同一进程内并发 DoH 查询不会互相覆盖。
   ★ v3：DNS 代理改为多线程 worker，这里改用原子自增；原 ++g_tmp_seq 在
     多线程下是数据竞争（可能两个 worker 拿到同一序号导致临时文件互相踩踏）。 */
static volatile uint32_t g_tmp_seq = 0;

/* 大 wire 缓冲放 BSS，避免嵌入式栈溢出 */
static uint8_t s_wire[DNS_MAX_RESP];

static uint32_t next_seq(void)
{
	/* GCC 内建原子自增，musl / gcc-13 工具链均支持；避免引入 C11 <stdatomic.h> */
	return __sync_add_and_fetch(&g_tmp_seq, 1);
}

static void temp_paths(char *qpath, size_t qsz, char *rpath, size_t rsz)
{
	uint32_t seq = next_seq();
	if (qpath && qsz) snprintf(qpath, qsz, "/tmp/lac.dns.q.%d.%u", (int)getpid(), seq);
	if (rpath && rsz) snprintf(rpath, rsz, "/tmp/lac.dns.r.%d.%u", (int)getpid(), seq);
}

/* 通用 curl POST/GET 执行器，返回响应字节数或 -1。
   ★ v3 修复（临时文件泄漏）：curl_fetch 只负责生成并清理自己的 rpath；
     query 文件若存在由调用方（doh_query）独立创建/清理。
     原实现两边都调用 temp_paths() 各生成一组，导致外层 qpath 永远没人 unlink——
     每次 DoH 查询泄漏一个 /tmp/lac.dns.q.* 文件。 */
static int curl_fetch(const char *endpoint, const char *extra_hdr1,
                      const char *extra_hdr2, const char *data_arg,
                      const char *url_suffix, const char *accept,
                      uint8_t *resp, size_t respcap, int timeout_sec)
{
	char url[1024], resolve[64], host[256], port[16];
	char rpath[160], to[32], resolv_arg[384];
	char fullurl[2048];   /* 函数顶层声明：存活到 fork+execvp 完成，且每线程独立 */
	char *argv[32];
	int n = 0, st, rc = -1;
	size_t len = 0;
	pid_t pid;

	split_endpoint(endpoint, url, sizeof(url), resolve, sizeof(resolve));
	if (url_host(url, host, sizeof(host), port, sizeof(port)) != 0) return -1;
	/* ★ 只生成本函数负责清理的 rpath；query 文件由 doh_query 自己创建/清理。
	   原实现在这里又 temp_paths() 生成一组路径，导致外层 qpath 永远没人删。 */
	temp_paths(NULL, 0, rpath, sizeof(rpath));
	unlink(rpath);

	snprintf(to, sizeof(to), "%d", timeout_sec > 0 ? timeout_sec : 4);
	argv[n++] = (char *)"curl";
	argv[n++] = (char *)"-sS";
	argv[n++] = (char *)"--max-time";
	argv[n++] = to;
	/* ★ 路由器上若设置了 http_proxy/https_proxy，DoH 请求会被代理转发，
	   代理本身又依赖本插件的 DNS，形成递归；强制直连端点。 */
	argv[n++] = (char *)"--noproxy";
	argv[n++] = (char *)"*";
	if (resolve[0]) {
		snprintf(resolv_arg, sizeof(resolv_arg), "%s:%s:%s", host, port, resolve);
		argv[n++] = (char *)"--resolve";
		argv[n++] = resolv_arg;
	}
	argv[n++] = (char *)"-H";
	argv[n++] = (char *)accept;
	if (extra_hdr1) { argv[n++] = (char *)"-H"; argv[n++] = (char *)extra_hdr1; }
	if (extra_hdr2) { argv[n++] = (char *)"-H"; argv[n++] = (char *)extra_hdr2; }
	if (data_arg) { argv[n++] = (char *)"--data-binary"; argv[n++] = (char *)data_arg; }
	argv[n++] = (char *)"-o";
	argv[n++] = rpath;
	/* ★ fullurl 在函数顶层声明：原先在 {} block 内定义却把指针放进 argv 传给
	   fork+execvp，block 退出后栈变量生命周期结束（UB）；改为函数级局部，
	   每线程独立且存活到 execvp 完成。 */
	{
		int flen = snprintf(fullurl, sizeof(fullurl), "%s%s", url,
		                    url_suffix ? url_suffix : "");
		/* 端点 URL(1023) + wire GET suffix(1199) 可达 2222 > 2048，
		   静默截断会让 curl 请求一个残缺 URL（六轮审计 #1）。 */
		if (flen < 0 || (size_t)flen >= sizeof(fullurl)) {
			log_msg("[doh] 端点 URL 过长被截断，放弃：%s", endpoint);
			goto done;
		}
	}
	argv[n++] = fullurl;
	argv[n] = NULL;

	pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
		/* ★ 多线程 fork 后只能调用 async-signal-safe 函数：
		   execvp 内部可能 malloc（带 PATH 搜索），已改为 execv 绝对路径。 */
		execv("/usr/bin/curl", argv);
		execv("/bin/curl", argv);
		_exit(127);
	}
	if (pid < 0) goto done;
	while (waitpid(pid, &st, 0) < 0) {
		if (errno == EINTR) continue;
		goto done;
	}
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) goto done;
	if (read_file(rpath, resp, respcap, &len) != 0 || len == 0) goto done;
	rc = (int)len;

done:
	unlink(rpath);
	return rc;
}

int doh_query(const char *endpoint, const uint8_t *query, size_t qlen,
              uint8_t *resp, size_t respcap, int timeout_sec)
{
	char qpath[160], atpath[200], rpath[160];
	int rc;
	if (!endpoint || !query || !resp || respcap == 0) return -1;
	temp_paths(qpath, sizeof(qpath), rpath, sizeof(rpath));
	if (write_file(qpath, query, qlen, 0600) != 0) { unlink(qpath); return -1; }
	snprintf(atpath, sizeof(atpath), "@%s", qpath);
	rc = curl_fetch(endpoint,
	                "Content-Type: application/dns-message",
	                NULL, atpath, NULL,
	                "Accept: application/dns-message",
	                resp, respcap, timeout_sec);
	/* ★ 由创建者清理 query 文件：原实现 curl_fetch 内部另生成路径只删新路径，
	   这个 qpath 每次查询都残留，是确定的临时文件泄漏。 */
	unlink(qpath);
	return rc;
}

/* base64url 无填充编码：DNS-JSON 端点只接受 GET ?dns=<base64url> */
static void b64url_encode(const uint8_t *in, size_t len, char *out, size_t outsz)
{
	static const char tbl[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	size_t i, o = 0;
	for (i = 0; i + 2 < len; i += 3) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
		if (o + 4 >= outsz) break;
		out[o++] = tbl[(v >> 18) & 63];
		out[o++] = tbl[(v >> 12) & 63];
		out[o++] = tbl[(v >> 6) & 63];
		out[o++] = tbl[v & 63];
	}
	if (i < len && o + 3 < outsz) {
		uint32_t v = (uint32_t)in[i] << 16;
		if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
		out[o++] = tbl[(v >> 18) & 63];
		out[o++] = tbl[(v >> 12) & 63];
		if (i + 1 < len) out[o++] = tbl[(v >> 6) & 63];
	}
	out[o] = '\0';
}

/* DNS-JSON GET：?dns=<base64url>，Accept: application/dns-message。
   多数 DoH 端点（含 doh.pub）同时支持 wire GET 与 JSON，用 wire 保持解析路径统一。 */
static int doh_query_wire_get(const char *endpoint, const uint8_t *query, size_t qlen,
                              uint8_t *resp, size_t respcap, int timeout_sec)
{
	char b64[1024], suffix[1200], url[1024], resolve[64];
	const char *sep;
	int n;
	b64url_encode(query, qlen, b64, sizeof(b64));
	/* ★ 端点 URL 自带 query string（如 .../dns-query?key=xxx，常见于带鉴权
	   key 的 DoH 服务）时，追加 dns= 必须用 & 而非再开一个 ?，否则参数非法。 */
	split_endpoint(endpoint, url, sizeof(url), resolve, sizeof(resolve));
	sep = strchr(url, '?') ? "&" : "?";
	n = snprintf(suffix, sizeof(suffix), "%sdns=%s", sep, b64);
	if (n < 0 || (size_t)n >= sizeof(suffix)) return -1;
	return curl_fetch(endpoint, NULL, NULL, NULL, suffix,
	                  "Accept: application/dns-message", resp, respcap, timeout_sec);
}

static int doh_query_auto(const char *endpoint, const uint8_t *query, size_t qlen,
                          uint8_t *resp, size_t respcap, int timeout_sec)
{
	char url[1024], resolve[64];
	int r;
	split_endpoint(endpoint, url, sizeof(url), resolve, sizeof(resolve));
	/* /resolve 结尾的端点返回 DNS-JSON（application/dns-json），本版 C 实现
	   只走 RFC8484 wire（application/dns-message），无 JSON 解析器，故跳过这类
	   端点，交由 doh_query_any 尝试列表中的下一个 wire 端点。 */
	if (endpoint_is_json(url)) return -1;
	r = doh_query(endpoint, query, qlen, resp, respcap, timeout_sec);
	if (r > 0) return r;
	/* POST 失败再试 wire GET（部分端点只开 GET） */
	return doh_query_wire_get(endpoint, query, qlen, resp, respcap, timeout_sec);
}

int doh_query_any(const char *endpoints, const char *domain, uint16_t qtype,
                  uint8_t *resp, size_t respcap, int timeout_sec, char *used, size_t usedsz)
{
	char eps[MAX_ENDPOINTS][256];
	int n, i;
	uint8_t query[512];
	size_t qlen = 0;

	if (used && usedsz) used[0] = '\0';
	n = split_words(endpoints, eps, MAX_ENDPOINTS);
	if (n == 0 || dns_build_query(domain, qtype, query, sizeof(query), &qlen) != 0) return -1;
	for (i = 0; i < n; i++) {
		int r = doh_query_auto(eps[i], query, qlen, resp, respcap, timeout_sec);
		if (r > 0) {
			if (used && usedsz) snprintf(used, usedsz, "%s", eps[i]);
			return r;
		}
		log_msg("[doh] 端点失败 %s（%s %s）", eps[i], domain, dns_type_name(qtype));
	}
	return -1;
}

/* A 记录合并：GitHub 的 A 记录在不同 DoH 端点会给出不同线路（实测
   oaifree 给 140.82.x，doh.pub 给 20.x），因此遍历全部端点而不是取第一个。 */
int doh_addresses(const char *endpoints, const char *domain, ip_list_t *out,
                  int timeout_sec, char *used, size_t usedsz)
{
	char eps[MAX_ENDPOINTS][256];
	int n, i, any = 0;
	uint8_t query[512];
	/* ★ resp 8KB 放 BSS：doh_addresses 栈上原有 8KB+512+1KB ≈ 9.5KB，
	   超过 musl 8KB 默认栈。本函数只由 do_probe（持 LOCK_PATH 锁）单线程调用。 */
	static uint8_t s_addr_resp[8192];
	uint8_t *resp = s_addr_resp;
	size_t qlen = 0;
	char ok[1024] = {0};

	if (used && usedsz) used[0] = '\0';
	n = split_words(endpoints, eps, MAX_ENDPOINTS);
	if (n == 0 || dns_build_query(domain, 1, query, sizeof(query), &qlen) != 0) return -1;
	for (i = 0; i < n; i++) {
		int r = doh_query_auto(eps[i], query, qlen, resp, 8192, timeout_sec);
		int before = out->n;
		if (r > 0 && dns_parse_addresses(resp, (size_t)r, out) > before) {
			any = 1;
			if (ok[0]) strncat(ok, ",", sizeof(ok) - strlen(ok) - 1);
			strncat(ok, eps[i], sizeof(ok) - strlen(ok) - 1);
		}
	}
	if (any && used && usedsz) snprintf(used, usedsz, "%s", ok);
	return any ? out->n : -1;
}

int doh_https(const char *endpoints, const char *domain, ip_list_t *hints,
              uint8_t *ech, size_t echcap, size_t *echlen,
              int timeout_sec, char *used, size_t usedsz)
{
	uint8_t *resp = s_wire;
	int r = doh_query_any(endpoints, domain, 65, resp, DNS_MAX_RESP, timeout_sec, used, usedsz);
	if (r <= 0) return -1;
	return dns_parse_https(resp, (size_t)r, hints, ech, echcap, echlen);
}
