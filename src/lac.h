#ifndef LAC_H
#define LAC_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <limits.h>
#include <strings.h>

#define PKG_NAME        "linuxdo-accelerator"
#define CFG_PATH        "/etc/config/linuxdo-accelerator"
#define LOG_PATH        "/tmp/linuxdo-accelerator.log"
#define LOG_DAYS        3
#define LOG_MAX_BYTES   (512 * 1024)
#define LOCK_PATH       "/tmp/linuxdo-accelerator.lock"
#define DAEMON_LOCK_PATH "/tmp/linuxdo-accelerator.daemon.lock"
#define LOG_LOCK_PATH   "/tmp/linuxdo-accelerator.log.lock"
#define TRIGGER_PATH    "/tmp/linuxdo-accelerator.trigger"
#define DNSMASQ_CONF    "/etc/dnsmasq.d/linuxdo-accelerator.conf"
#define PID_PATH        "/var/run/linuxdo-accelerator.pid"
#define STATE_PATH      "/var/run/linuxdo-accelerator.state"
#define HOSTS_DEFAULT   "/etc/hosts"
#define RESOLVE_CACHE   "/var/run/linuxdo-accelerator.resolved"
#define BEGIN_MARK      "# >>> linuxdo accelerator >>> (luci-app-linuxdo-accelerator)"
#define END_MARK        "# <<< linuxdo accelerator <<<"

#define MAX_DOMAINS     64
#define MAX_ENDPOINTS   12
#define MAX_IPS         96
#define MAX_CFG_SECS    16
#define MAX_CFG_ITEMS   256
#define MAX_CFG_VAL     2048
#define MAX_LINE        1024
#define MAX_HOSTS_BUF   131072
#define DNS_PORT        53
#define DNS_PROXY_PORT  5353      /* 条件转发端口：不占用 dnsmasq 的 53 */
#define UPSTREAM_PORT   443

/* DNS 代理缓存容量与上限（参考 Rust 版按 (host,type) 缓存 + TTL） */
#define DNS_CACHE_SLOTS 256
#define DNS_MAX_NAME    192
#define DNS_MAX_RESP    8192
#define DNS_MAX_QUERY   512
#define DNS_TTL_MIN     30
#define DNS_TTL_MAX     86400
#define DNS_NEG_TTL     60        /* 查询成功但无答案时的否定缓存 */

/* ---------------- UCI 轻量解析 ---------------- */
typedef struct {
	char key[64];
	char val[MAX_CFG_VAL];   /* list 项多次出现时用空格拼接 */
} cfg_item_t;

typedef struct {
	char type[32];
	char id[32];
	cfg_item_t items[MAX_CFG_ITEMS];
	int n;
} cfg_section_t;

typedef struct {
	cfg_section_t sec[MAX_CFG_SECS];
	int n;
} config_t;

int  config_load(config_t *cfg, const char *path);
const char *config_get(const config_t *cfg, const char *type, const char *key, const char *def);
int  config_get_int(const config_t *cfg, const char *type, const char *key, int def);
int  config_get_bool(const config_t *cfg, const char *type, const char *key, int def);

/* ---------------- DNS / DoH ---------------- */
typedef struct {
	char ip[48];
	int  ttl;
} ip_t;

typedef struct {
	ip_t item[MAX_IPS];
	int  n;
} ip_list_t;

int  ip_list_add(ip_list_t *list, const char *ip);
void ip_list_unique(ip_list_t *list);
int  dns_build_query(const char *name, uint16_t qtype, uint8_t *buf, size_t cap, size_t *outlen);
int  dns_parse_addresses(const uint8_t *buf, size_t len, ip_list_t *out);
/* 提取指定类型的 answer 区（NAME 重写为 0xC00C），保留完整 RDATA */
int  dns_extract_answers(const uint8_t *buf, size_t len, uint16_t want_type,
                         uint8_t *out, size_t cap, uint32_t *min_ttl, int *count);
int  dns_count_answers(const uint8_t *answers, size_t len);
/* 遍历已规范化（NAME=0xC00C）的 answer 区，逐条回调 RDATA；返回匹配条数，-1=格式错 */
int  dns_foreach_answer(const uint8_t *answers, size_t len, uint16_t want_type,
                        int (*cb)(uint16_t type, const uint8_t *rdata, size_t rdlen, void *ctx),
                        void *ctx);
/* 解析 HTTPS RR：把 ipv4hint/ipv6hint 并入 out，ECHConfigList 原字节写入 ech */
int  dns_parse_https(const uint8_t *buf, size_t len, ip_list_t *out,
                     uint8_t *ech, size_t echcap, size_t *echlen);
/* 把 ECHConfigList 解析成可读摘要（版本 / KEM / public_name） */
int  ech_describe(const uint8_t *raw, size_t len, char *out, size_t outsz);
/* 单个 RFC8484 查询；endpoint 形如 https://host/path 或 https://host/path@1.2.3.4 */
int  doh_query(const char *endpoint, const uint8_t *query, size_t qlen,
               uint8_t *resp, size_t respcap, int timeout_sec);
/* 按端点顺序查询，返回第一个成功的响应；失败返回 -1 */
int  doh_query_any(const char *endpoints, const char *domain, uint16_t qtype,
                   uint8_t *resp, size_t respcap, int timeout_sec, char *used, size_t usedsz);
/* 查询 A + AAAA（IPv6 默认关闭以减小体积），并合并多个端点结果 */
int  doh_addresses(const char *endpoints, const char *domain, ip_list_t *out,
                   int timeout_sec, char *used, size_t usedsz);
/* 查询 HTTPS RR，返回 ECH 配置与 hint IP */
int  doh_https(const char *endpoints, const char *domain, ip_list_t *hints,
               uint8_t *ech, size_t echcap, size_t *echlen,
               int timeout_sec, char *used, size_t usedsz);
/* DNS 代理每 worker 独立的工作缓冲：避免多线程共享静态缓冲导致数据竞争。
   wire/answers 由 cached_resolve 内部使用，obuf/ech/desc/used 由应答构造使用。 */
typedef struct {
	uint8_t wire[DNS_MAX_RESP];
	uint8_t answers[4096];
	uint8_t obuf[DNS_MAX_RESP];
	uint8_t ech[8192];
	char    desc[4096];
	char    used[512];
} dns_worker_buf_t;

/* 带进程内 TTL 缓存的解析：命中直接返回 answer 区字节，避免重复 fork curl。
   wb 为调用方提供的 worker 私有缓冲（多线程下不可共享）；返回 answer 字节数，
   失败返回 -1。缓存命中/统计由内部互斥锁保护。 */
int  cached_resolve(dns_worker_buf_t *wb, const char *endpoints_auth, const char *endpoints_gh,
                    const char *name, uint16_t qtype, int timeout_sec, int prefer_ipv6,
                    uint8_t *resp, size_t respcap, uint32_t *ttl_out,
                    int *hit_out, int *count_out);
void cache_clear(void);
uint64_t dns_cache_hits(void);
uint64_t dns_cache_misses(void);
uint64_t dns_cache_negative(void);
int dns_cache_used(void);

/* ---------------- DNS 代理（条件转发） ---------------- */
/* 解析客户端 DNS 查询：保留 ID/flags/question 原字节，供应答逐字节回填 */
typedef struct {
	uint16_t id;
	uint16_t flags;
	char     name[DNS_MAX_NAME];
	uint16_t qtype;
	uint8_t  question[DNS_MAX_QUERY];   /* 从 offset 12 到 question 结束 */
	size_t   qlen;
} dns_query_t;

/* DNS 报文编解码：与 Rust 版 DnsPacketCodec 对齐 */
int  dns_parse_query(const uint8_t *buf, size_t len, dns_query_t *q);
int  dns_build_response(const dns_query_t *q, uint16_t rcode,
                        const uint8_t *answers, size_t answers_len, int ancount,
                        uint8_t *out, size_t cap);
/* 把 A/AAAA/HTTPS 记录编码成 answer 区字节；HTTPS 带 ECH 与 ipv4/6hint */
int  dns_encode_a(const char *ip, uint32_t ttl, uint8_t *out, size_t cap);
int  dns_encode_aaaa(const char *ip, uint32_t ttl, uint8_t *out, size_t cap);
int  dns_encode_https(const char *target, uint32_t ttl, const ip_list_t *v4,
                      const ip_list_t *v6, const uint8_t *ech, size_t echlen,
                      uint8_t *out, size_t cap);
const char *dns_type_name(uint16_t type);

/* ---------------- 网络探测 ---------------- */
typedef struct {
	char ip[48];
	int  latency_ms;   /* -1 = 不通 */
	int  samples;
} probe_t;

typedef struct {
	probe_t item[MAX_IPS];
	int n;
} probe_list_t;

/* TCP 443 非阻塞并发探测，samples 轮取平均；latency_ms=-1 表示全失败 */
int  probe_ips(ip_list_t *ips, int samples, int timeout_ms, probe_list_t *out);
void probe_sort(probe_list_t *list);
int  probe_pick(probe_list_t *list, char out[][48], int maxn, int distinct24);

/* ---------------- hosts ---------------- */
typedef struct {
	char domain[128];
	char ip[MAX_IPS][48];
	int  n;
} domain_result_t;

int  hosts_has_block(const char *path);
int  hosts_generate_block(const domain_result_t *results, int n, char *out, size_t outsz);
int  hosts_apply(const char *path, const char *block, int backup);
int  hosts_restore(const char *path);
int  hosts_read_pairs(const char *path, domain_result_t *out, int maxn);
void reload_dnsmasq(void);

/* ---------------- 工具 ---------------- */
uint64_t mono_ms(void);
time_t   wall_sec(void);
void     timestamp_str(char *buf, size_t sz);
void     log_configure(const char *path, int days);
void     log_msg(const char *fmt, ...);
void     clear_logs(void);
int      file_exists(const char *path);
int      read_file(const char *path, void *buf, size_t bufsz, size_t *outlen);
int      write_file(const char *path, const void *buf, size_t len, mode_t mode);
int      write_file_atomic(const char *path, const void *buf, size_t len, mode_t mode);
char    *trim(char *s);
int      valid_ipv4(const char *s);
int      valid_ipv6(const char *s);
int      same_l24(const char *a, const char *b);
int      split_words(const char *s, char out[][256], int maxn);
int      count_words(const char *s);
int      acquire_lock(const char *path);
void     release_lock(int fd);
int      daemon_running(void);
void     write_pid(void);
void     save_state(const config_t *cfg, const char *key, const char *val);

/* ---------------- 域名匹配 ---------------- */
/* 精确匹配 + '*.domain' 通配，大小写不敏感；返回 1 命中 */
int  domain_matches(const char *name, const char *patterns);
/* 判断域名是否属于 GitHub 系（精确后缀，不用 strstr 避免误判） */
int  is_github_domain(const char *name);

/* ---------------- DNS 代理命令 ---------------- */
/* lock_fd < 0 时自行获取 DAEMON_LOCK_PATH；>=0 表示调用方（daemon）已持锁，
   退出时由本函数统一释放，避免 daemon 与代理之间出现锁空窗。 */
void cmd_dnsproxy(const config_t *cfg, int lock_fd);
void cmd_dnsinfo(const config_t *cfg);
void config_dnsmasq(const config_t *cfg, int apply);   /* 写入/移除 dnsmasq 条件转发 */

/* ---------------- 命令 ---------------- */
int cmd_probe(const config_t *cfg, int force);
int cmd_health(const config_t *cfg);
int cmd_restore(const config_t *cfg);
int cmd_status(const config_t *cfg);
int cmd_clearlog(const config_t *cfg);
int cmd_resolve(const config_t *cfg, int argc, char **argv);
int cmd_ech(const config_t *cfg, int argc, char **argv);
void cmd_daemon(const config_t *cfg);

#endif /* LAC_H */
