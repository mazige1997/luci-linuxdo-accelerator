#include "lac.h"
#include <sys/wait.h>
#include <ctype.h>
#include <pthread.h>
#include <signal.h>

/* DNS 代理（条件转发）：监听 127.0.0.1:5353，由 dnsmasq 把接管域名转发过来。
   ★ 参考 Rust 版 Android 方案：只接管目标域名，A/AAAA/HTTPS 全返回，
     其余域名靠 dnsmasq 的精确 server= 规则天然不走这里。
   与「Windows 版私有 CA + TLS 终结」不同，DNS 代理让客户端自己完成 ECH 握手，
   因此浏览器必须是支持 HTTPS RR / ECH 的 Chrome/Edge（与 Rust 版同样限制）。

   ★ v3 工程级改造：单线程串行 → 有界 worker 线程池 + 有界队列。
     原实现一个未命中查询会 fork curl 阻塞 4 秒，期间所有客户端查询排队；
     改成多线程后并发查询并行处理，缓存用互斥锁保护，每 worker 独立工作缓冲。 */

#define DNS_WORKERS     8
#define DNS_QUEUE_SIZE  256

typedef struct {
	int      used;
	char     name[DNS_MAX_NAME];
	uint16_t type;
	time_t   expires;
	uint8_t  answers[4096];
	size_t   alen;
	int      acount;
	uint64_t hits;
} cache_slot_t;

static cache_slot_t g_cache[DNS_CACHE_SLOTS];
static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_hits = 0, g_misses = 0, g_negative = 0;
static int g_evict = 0;

/* 请求队列：生产者（UDP 收包线程）→ 消费者（worker 线程）。 */
typedef struct {
	struct sockaddr_in from;
	socklen_t          fromlen;
	uint8_t            qbuf[DNS_MAX_QUERY];
	size_t             qlen;
} dns_job_t;

static dns_job_t g_queue[DNS_QUEUE_SIZE];
static int g_qhead = 0, g_qtail = 0, g_qcount = 0;
static pthread_mutex_t g_queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_queue_not_empty = PTHREAD_COND_INITIALIZER;
/* ★ 原 g_queue_not_full 只 signal 从不 wait（队列满时生产循环直接回 SERVFAIL），
   属无效代码，已删除；有界队列靠 g_qcount 判断而非条件等待。 */

static volatile sig_atomic_t g_stop = 0;
static int g_sock_fd = -1;
/* 队列满时可能每秒收到上千个查询；日志限频，避免磁盘 IO 反过来拖慢代理。 */
static uint64_t g_last_queue_full_log = 0;

void cache_clear(void)
{
	pthread_mutex_lock(&g_cache_lock);
	memset(g_cache, 0, sizeof(g_cache));
	g_hits = g_misses = g_negative = 0;
	g_evict = 0;
	pthread_mutex_unlock(&g_cache_lock);
}

/* ★ 统计值由多个 worker 线程更新；32 位目标上 64 位读写可能撕裂。
   与写侧统一在 g_cache_lock 内读取，dnsinfo 看到的是一致快照。 */
uint64_t dns_cache_hits(void)
{
	uint64_t v;
	pthread_mutex_lock(&g_cache_lock);
	v = g_hits;
	pthread_mutex_unlock(&g_cache_lock);
	return v;
}

uint64_t dns_cache_misses(void)
{
	uint64_t v;
	pthread_mutex_lock(&g_cache_lock);
	v = g_misses;
	pthread_mutex_unlock(&g_cache_lock);
	return v;
}

uint64_t dns_cache_negative(void)
{
	uint64_t v;
	pthread_mutex_lock(&g_cache_lock);
	v = g_negative;
	pthread_mutex_unlock(&g_cache_lock);
	return v;
}
int dns_cache_used(void)
{
	int i, n = 0;
	pthread_mutex_lock(&g_cache_lock);
	for (i = 0; i < DNS_CACHE_SLOTS; i++) if (g_cache[i].used) n++;
	pthread_mutex_unlock(&g_cache_lock);
	return n;
}

/* 缓存键用 (name,type) FNV-1a 哈希，槽位冲突时覆盖最旧的过期项。
   ★ 原实现只把 type 最低 8 位纳入哈希，A(1)/SVCB(257 之类) 会撞键；
     现在把 16 位分两次混入。 */
static uint32_t hash_key(const char *name, uint16_t type)
{
	uint32_t h = 2166136261u;
	const unsigned char *p;
	for (p = (const unsigned char *)name; *p; p++) {
		h ^= tolower(*p);
		h *= 16777619u;
	}
	h ^= (unsigned char)(type & 0xFF);
	h *= 16777619u;
	h ^= (unsigned char)(type >> 8);
	h *= 16777619u;
	return h;
}

/* 必须在 g_cache_lock 持有期间调用。
   ★ 两阶段探测：原实现遇到第一个空槽就 return，但同键条目可能因哈希起点
     不同被放在更后面的槽（例如槽 50 的旧键过期失效后 used=0，而目标键在
     槽 60），此时遍历到槽 50 就返回空槽 → 误判 miss、重复 fork curl，
     还会让同一键存在多个副本。改为：全程先找匹配键，找不到再用空槽/最旧项。 */
static cache_slot_t *slot_for(const char *name, uint16_t type)
{
	uint32_t h = hash_key(name, type);
	int i, start = (int)(h % DNS_CACHE_SLOTS);
	time_t now = wall_sec();
	cache_slot_t *oldest = NULL, *empty = NULL;

	/* 阶段 1：完整走一圈，优先匹配键 */
	for (i = 0; i < DNS_CACHE_SLOTS; i++) {
		cache_slot_t *s = &g_cache[(start + i) % DNS_CACHE_SLOTS];
		if (!s->used) {
			if (!empty) empty = s;
			continue;
		}
		if (s->expires <= now && (!oldest || s->expires < oldest->expires)) oldest = s;
		if (s->type == type && strcasecmp(s->name, name) == 0) {
			if (s->expires > now) return s;      /* 命中且未过期 */
			memset(s, 0, sizeof(*s));            /* 过期：清空整槽，TTL/alen 一并归零 */
			return s;
		}
	}
	/* 阶段 2：无匹配键，优先空槽，其次最旧的过期项 */
	if (empty) return empty;
	if (oldest) { memset(oldest, 0, sizeof(*oldest)); g_evict++; return oldest; }
	/* 全满且均未过期：覆盖起始槽（保证有界，不会无限增长） */
	{
		cache_slot_t *s = &g_cache[start];
		memset(s, 0, sizeof(*s));
		g_evict++;
		return s;
	}
}

/* answer 区由 dns_extract_answers 规范化：每条 RR = NAME(2, 0xC00C) + TYPE(2)
   + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA，故 TTL 固定在偏移 +6。
   ★ 缓存命中时把应答里的 TTL 改写为剩余寿命：原实现把上游原始 TTL（如 300）
     原样返回，下游 dnsmasq 会缓存满 300 秒，而服务端缓存可能只剩 10 秒，
     导致已失效的 IP 被多用数分钟。只改 resp（worker 私有副本），不动共享 slot。 */
static void rebase_answer_ttl(uint8_t *answers, size_t len, uint32_t ttl)
{
	size_t pos = 0;
	while (pos + 12 <= len) {
		uint16_t rdlen = (uint16_t)((answers[pos + 10] << 8) | answers[pos + 11]);
		if (rdlen > len - pos - 12) return;      /* 畸形：停止改写，保持原字节 */
		answers[pos + 6] = (uint8_t)(ttl >> 24);
		answers[pos + 7] = (uint8_t)(ttl >> 16);
		answers[pos + 8] = (uint8_t)(ttl >> 8);
		answers[pos + 9] = (uint8_t)ttl;
		pos += 12 + rdlen;
	}
}

/* 进程内 TTL 缓存：命中直接返回已编码好的 answer 区，零 fork。
   ★ 这是性能关键：Rust 版也是按 (host,type) 缓存 + min(TTL)。 */
int cached_resolve(dns_worker_buf_t *wb, const char *endpoints,
                   const char *name, uint16_t qtype, int timeout_sec,
                   uint8_t *resp, size_t respcap, uint32_t *ttl_out,
                   int *hit_out, int *count_out)
{
	cache_slot_t *slot;
	int n = 0, rc = -1;
	uint32_t ttl = DNS_NEG_TTL;
	const char *eps;

	if (!wb || !resp || respcap == 0) return -1;
	if (hit_out) *hit_out = 0;
	if (count_out) *count_out = 0;

	pthread_mutex_lock(&g_cache_lock);
	slot = slot_for(name, qtype);
	if (slot->used) {
		size_t hit_alen = slot->alen;
		int hit_count = slot->acount;
		/* ★ 原实现命中路径直接 memcpy 不检查 respcap，miss 路径却检查了。
		   虽然当前调用方都传 4096，但接口必须自洽，防止未来调用方缩小缓冲时溢出。 */
		if (hit_alen > respcap) {
			pthread_mutex_unlock(&g_cache_lock);
			return -1;
		}
		memcpy(resp, slot->answers, hit_alen);
		{
			time_t left = slot->expires - wall_sec();
			uint32_t left_ttl = left > 0 ? (uint32_t)left : 0;
			if (ttl_out) *ttl_out = left_ttl;
			/* 把应答里的 TTL 改成剩余寿命，避免下游按原始 TTL 过度缓存 */
			rebase_answer_ttl(resp, hit_alen, left_ttl);
		}
		g_hits++;
		slot->hits++;
		pthread_mutex_unlock(&g_cache_lock);
		/* ★ 原实现解锁后才读 slot->alen / slot->acount，另一个 worker 可能
		   已把该槽覆盖（slot_for 在全满时复用起始槽），返回长度与新内容不一致。
		   锁内先拷到局部变量，解锁后只用局部值。 */
		if (hit_out) *hit_out = 1;
		if (count_out) *count_out = hit_count;
		return (int)hit_alen;
	}
	g_misses++;                 /* 与命中同锁保护，统计准确 */
	pthread_mutex_unlock(&g_cache_lock);

	eps = endpoints;
	if (!eps || !*eps) return -1;

	/* ★ 缓存 miss 时不持锁做 DoH（fork curl 可能耗时数秒），
	   避免阻塞其他 worker 的缓存命中查询。写回时重新加锁并复核。 */
	rc = doh_query_any(eps, name, qtype, wb->wire, DNS_MAX_RESP, timeout_sec,
	                   wb->used, sizeof(wb->used));
	if (rc <= 0) return -1;

	{
		int cnt = 0;
		int alen = dns_extract_answers(wb->wire, (size_t)rc, qtype,
		                               wb->answers, sizeof(wb->answers), &ttl, &cnt);
		if (alen < 0 || alen > (int)respcap) return -1;
		if (cnt == 0) {
			ttl = DNS_NEG_TTL;   /* 否定缓存：查询成功但无答案 */
		}
		if (ttl < DNS_TTL_MIN) ttl = DNS_TTL_MIN;
		if (ttl > DNS_TTL_MAX) ttl = DNS_TTL_MAX;
		/* ★ process_job 传入的 resp 就是 wb->answers；同址 memcpy 在 C 标准里
		   属 UB（区间重叠），只是 glibc 恰好能处理。跳过它减少一次 4KB 拷贝。 */
		if (resp != wb->answers)
			memcpy(resp, wb->answers, (size_t)alen);
		n = alen;
		if (count_out) *count_out = cnt;

		pthread_mutex_lock(&g_cache_lock);
		/* ★ 否定缓存计数与写缓存同锁：原实现在锁外 g_negative++，
		   既存在数据竞争，dnsinfo 又可能读到撕裂值。 */
		if (cnt == 0) g_negative++;
		slot = slot_for(name, qtype);     /* 复核：并发下可能已被别的 worker 写入 */
		slot->used = 1;
		snprintf(slot->name, sizeof(slot->name), "%s", name);
		slot->type = qtype;
		slot->expires = wall_sec() + ttl;
		memcpy(slot->answers, wb->answers, (size_t)alen);
		slot->alen = (size_t)alen;
		slot->acount = cnt;
		slot->hits = 0;
		pthread_mutex_unlock(&g_cache_lock);
	}
	if (ttl_out) *ttl_out = ttl;
	return n;
}

static void send_reply(int fd, const uint8_t *buf, size_t len,
                       const struct sockaddr *to, socklen_t tolen)
{
	size_t off = 0;
	while (off < len) {
		ssize_t w = sendto(fd, buf + off, len - off, 0, to, tolen);
		if (w < 0) { if (errno == EINTR) continue; break; }
		if (w == 0) break;   /* UDP 不会返回 0，防御性退出避免死循环 */
		off += (size_t)w;
	}
}

/* 队列满时把已收到的包回 SERVFAIL：dnsmasq 收到后可自行回退系统 DNS。
   ★ 原实现队列满只 continue，不消费 socket 里的包，poll() 立即再次就绪，
     在端点持续慢时会形成 100% CPU 空转；这里先收包再明确失败。 */
static void send_servfail(int fd, const uint8_t *qbuf, size_t qlen,
                          const struct sockaddr *to, socklen_t tolen)
{
	dns_query_t q;
	uint8_t out[DNS_MAX_QUERY + 16];
	int olen;

	if (qlen >= 12 && dns_parse_query(qbuf, qlen, &q) == 0) {
		olen = dns_build_response(&q, 2, NULL, 0, 0, out, sizeof(out));
	} else if (qlen >= 2) {
		/* 畸形查询拿不到完整 question：只回 12 字节头，至少让客户端知道 SERVFAIL */
		uint16_t flags = (uint16_t)(0x8000 | ((qbuf[2] & 0x01u) << 8) | 0x0080 | 2);
		memset(out, 0, 12);
		out[0] = qbuf[0]; out[1] = qbuf[1];
		out[2] = (uint8_t)(flags >> 8); out[3] = (uint8_t)flags;
		olen = 12;
	} else {
		return;
	}
	if (olen > 0) send_reply(fd, out, (size_t)olen, to, tolen);
}

/* 从 answer 区提取 ech 并写摘要（复用 dns.c 的统一遍历，不再手写偏移） */
typedef struct {
	uint8_t *ech;
	size_t   echcap;
	size_t   echlen;
} ech_ctx_t;

static int ech_svcb_cb(uint16_t type, const uint8_t *rdata, size_t rdlen, void *ctx)
{
	ech_ctx_t *ec = (ech_ctx_t *)ctx;
	size_t rp;
	(void)type;
	if (rdlen < 3) return 0;
	rp = 2;                                  /* SvcPriority */
	if (rdata[rp] == 0) {
		rp++;                                /* root target：最常见 */
	} else if ((rdata[rp] & 0xC0) == 0xC0) {
		/* ★ 压缩指针 TargetName 固定 2 字节。原实现把它当 label 长度
		   （0xC0=192），rp += 193 必定越过 rdlen，后面的 SvcParams 循环
		   直接不执行 → ECH 静默漏读。本代理只透传不求值，跳过 2 字节即可。 */
		if (rp + 2 > rdlen) return 0;
		rp += 2;
	} else {
		/* 非 root target：逐 label 跳过，同时校验每个 label 长度不越界。 */
		while (rp < rdlen && rdata[rp]) {
			size_t l = rdata[rp];
			if (rp + 1 + l > rdlen) return 0;    /* 畸形 label：拒绝 */
			rp += 1 + l;
		}
		if (rp >= rdlen) return 0;               /* 缺少终止字节 */
		rp++;                                    /* 越过终止 0 */
	}
	while (rp + 4 <= rdlen) {
		uint16_t key = (uint16_t)((rdata[rp] << 8) | rdata[rp + 1]);
		uint16_t vlen = (uint16_t)((rdata[rp + 2] << 8) | rdata[rp + 3]);
		rp += 4;
		if (rp + vlen > rdlen) break;
		/* ★ 容量改从 ctx 传入，不再硬编码 8192 与 wb->ech 大小暗耦合。 */
		if (key == 5 && vlen > 0 && vlen <= ec->echcap) {
			memcpy(ec->ech, rdata + rp, vlen);
			ec->echlen = vlen;
		}
		rp += vlen;
	}
	return 0;
}

/* 处理单个查询：worker 线程入口，全部使用 wb 私有缓冲，无共享可变状态。 */
static void process_job(dns_worker_buf_t *wb, const dns_job_t *job,
                        const char *endpoints, const char *patterns,
                        int timeout)
{
	dns_query_t q;
	int hit = 0, cnt = 0;
	uint32_t ttl = 0;
	uint8_t *answers = wb->answers;
	uint8_t *obuf = wb->obuf;
	int olen;

	if (dns_parse_query(job->qbuf, job->qlen, &q) != 0) {
		/* 畸形查询：回 FORMERR */
		olen = dns_build_response(&q, 1, NULL, 0, 0, obuf, DNS_MAX_RESP);
		if (olen > 0) send_reply(g_sock_fd, obuf, (size_t)olen,
		                         (const struct sockaddr *)&job->from, job->fromlen);
		return;
	}
	/* ★ 只接管配置里的域名；其它域名回 REFUSED，让 dnsmasq 走下一个 server。
	   实际上 dnsmasq 的 server=/domain/ 规则已经过滤，这里是第二道保险。 */
	if (!domain_matches(q.name, patterns)) {
		olen = dns_build_response(&q, 5, NULL, 0, 0, obuf, DNS_MAX_RESP);
		if (olen > 0) send_reply(g_sock_fd, obuf, (size_t)olen,
		                         (const struct sockaddr *)&job->from, job->fromlen);
		return;
	}
	/* 只支持 A / AAAA / HTTPS / SVCB，其它类型回 NOTIMP */
	if (q.qtype != 1 && q.qtype != 28 && q.qtype != 65 && q.qtype != 64) {
		olen = dns_build_response(&q, 4, NULL, 0, 0, obuf, DNS_MAX_RESP);
		if (olen > 0) send_reply(g_sock_fd, obuf, (size_t)olen,
		                         (const struct sockaddr *)&job->from, job->fromlen);
		return;
	}

	{
		int alen = cached_resolve(wb, endpoints, q.name, q.qtype, timeout,
		                          answers, sizeof(wb->answers), &ttl, &hit, &cnt);
		if (alen < 0) {
			log_msg("[dns] %s %s 解析失败（端点 %s）", q.name,
			        dns_type_name(q.qtype), wb->used);
			olen = dns_build_response(&q, 2, NULL, 0, 0, obuf, DNS_MAX_RESP);
		} else {
			/* cnt 由 cached_resolve 提供（命中取 slot->acount，新解析取提取条数），
			   无需再对 answer 区重数。原实现手数偏移脆弱，已移除。 */
			if (cnt == 0) {
				olen = dns_build_response(&q, 0, NULL, 0, 0, obuf, DNS_MAX_RESP);
			} else {
				olen = dns_build_response(&q, 0, answers, (size_t)alen, cnt,
				                          obuf, DNS_MAX_RESP);
				/* 命中时没有 DoH 调用，wb->used 为空，日志补 "本地缓存" 避免空白 */
				log_msg("[dns] %s %s -> %d 条 %s TTL=%us via %s",
				        q.name, dns_type_name(q.qtype), cnt,
				        hit ? "缓存" : "新解析", ttl,
				        hit ? "本地缓存" : wb->used);
			}
		}
		if (olen > 0) send_reply(g_sock_fd, obuf, (size_t)olen,
		                         (const struct sockaddr *)&job->from, job->fromlen);

		/* ECH 摘要：从同一份 answer 区解析，不再二次查询 DoH。
		   只在首次解析（非缓存命中）时输出，避免每次命中都刷屏日志。 */
		if (q.qtype == 65 && !hit && alen > 0) {
			ech_ctx_t ec;
			memset(&ec, 0, sizeof(ec));
			ec.ech = wb->ech;
			ec.echcap = sizeof(wb->ech);
			dns_foreach_answer(answers, (size_t)alen, 65, ech_svcb_cb, &ec);
			if (ec.echlen > 0 && ech_describe(ec.ech, ec.echlen, wb->desc,
			                                  sizeof(wb->desc)) > 0)
				log_msg("[ech] %s：%s", q.name, trim(wb->desc));
		}
	}
}

/* worker 上下文：私有缓冲 + 只读配置引用 */
typedef struct {
	dns_worker_buf_t buf;
	const char *endpoints;
	const char *patterns;
	int timeout;
} worker_ctx_t;

static void *dns_worker_loop(void *arg)
{
	worker_ctx_t *ctx = (worker_ctx_t *)arg;
	for (;;) {
		dns_job_t job;
		pthread_mutex_lock(&g_queue_lock);
		while (g_qcount == 0 && !g_stop)
			pthread_cond_wait(&g_queue_not_empty, &g_queue_lock);
		if (g_stop && g_qcount == 0) {
			pthread_mutex_unlock(&g_queue_lock);
			break;
		}
		job = g_queue[g_qhead];
		g_qhead = (g_qhead + 1) % DNS_QUEUE_SIZE;
		g_qcount--;
		pthread_mutex_unlock(&g_queue_lock);

		process_job(&ctx->buf, &job, ctx->endpoints, ctx->patterns, ctx->timeout);
	}
	return NULL;
}

static void on_stop_signal(int sig)
{
	(void)sig;
	g_stop = 1;
	/* 收包循环用 1s poll 超时，最多 1 秒内观察到 g_stop；
	   信号处理器里只做 sig_atomic_t 赋值，不调非异步信号安全函数。 */
}

void cmd_dnsproxy(const config_t *cfg, int lock_fd)
{
	const char *listen = config_get(cfg, "dns", "listen", "127.0.0.1");
	int port = config_get_int(cfg, "dns", "port", DNS_PROXY_PORT);
	int timeout = config_get_int(cfg, "doh", "timeout", 4);
	int workers = config_get_int(cfg, "dns", "workers", 4);
	const char *auth;
	const char *patterns;
	/* ★ worker 在整个 daemon 生命周期引用 auth，必须指向长生命周期存储：
	   函数静态 buffer（本函数只调用一次），不能指向栈上临时数组。 */
	static char s_auth_buf[4096];   /* doh_query_any 内部上限 MAX_ENDPOINTS*256 < 4096 */
	struct sockaddr_in addr;
	worker_ctx_t *ctxs = NULL;
	pthread_t tids[DNS_WORKERS];
	int ntid = 0, i, lock = lock_fd, started = 0;
	char ts[32];
	struct sigaction sa;

	if (timeout < 1) timeout = 1;
	if (timeout > 20) timeout = 20;
	if (workers < 1) workers = 1;
	if (workers > DNS_WORKERS) workers = DNS_WORKERS;
	/* ★ 与 config_dnsmasq 同一兜底：旧配置缺字段时不能让 worker 拿到空
	   patterns 导致所有查询都被放行。日志明确告警，便于用户回查配置。 */
	{
		const char *raw = config_get(cfg, "dns", "managed_domain", "");
		if (!raw || !*raw)
			log_msg("警告：未配置 managed_domain，使用内置默认：%s", DEFAULT_MANAGED_DOMAINS);
	}
	patterns = config_managed_domains(cfg);

	/* ★ 核心 bug 修复：resolve 命令对空端点有兜底，daemon 曾直接把空串传给
	   worker，cached_resolve 里 `if (!eps || !*eps) return -1` 导致所有查询
	   SERVFAIL——表现为「resolve 成功但 nslookup SERVFAIL」。旧配置缺
	   doh.endpoint 或 LuCI 保存后为空都会触发。这里与 resolve 统一兜底。 */
	{
		const char *raw = config_get(cfg, "doh", "endpoint", "");
		if (!raw || !*raw)
			log_msg("警告：未配置 doh.endpoint，使用内置默认：%s", DEFAULT_DOH_ENDPOINT);
		snprintf(s_auth_buf, sizeof(s_auth_buf), "%s",
		         (raw && *raw) ? raw : DEFAULT_DOH_ENDPOINT);
		auth = s_auth_buf;
	}

	if (lock < 0) {
		lock = acquire_lock(DAEMON_LOCK_PATH);
		if (lock < 0) {
			/* ★ 锁被别人持有说明已有实例在跑：绝不能移除它的 dnsmasq 配置。 */
			log_msg("错误：DNS 代理已有实例在运行");
			return;
		}
	}
	g_sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (g_sock_fd < 0) {
		log_msg("错误：无法创建 UDP socket：%s", strerror(errno));
		goto fail;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)port);
	addr.sin_addr.s_addr = inet_addr(listen);
	if (bind(g_sock_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		log_msg("错误：无法绑定 %s:%d：%s", listen, port, strerror(errno));
		close(g_sock_fd); g_sock_fd = -1;
		goto fail;
	}
	/* ★ 设置 FD_CLOEXEC：worker fork curl 时子进程自动关闭监听 fd，
	   避免 curl 意外持有 socket 导致优雅退出后端口仍被占用。 */
	{
		int fl = fcntl(g_sock_fd, F_GETFD, 0);
		if (fl >= 0) fcntl(g_sock_fd, F_SETFD, fl | FD_CLOEXEC);
	}

	write_pid();
	timestamp_str(ts, sizeof(ts));
	save_state(cfg, "dns_listen", listen);
	snprintf(ts, sizeof(ts), "%d", port);
	save_state(cfg, "dns_port", ts);
	save_state(cfg, "dns_mode", "proxy");
	snprintf(ts, sizeof(ts), "%d", workers);
	save_state(cfg, "dns_workers", ts);

	/* 优雅退出：procd 停止 / Ctrl+C 时置位 g_stop，唤醒收包循环并 join worker。 */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);

	ctxs = (worker_ctx_t *)calloc((size_t)workers, sizeof(*ctxs));
	if (!ctxs) {
		log_msg("错误：worker 上下文内存分配失败");
		close(g_sock_fd); g_sock_fd = -1;
		goto fail;
	}
	for (i = 0; i < workers; i++) {
		ctxs[i].endpoints = auth;
		ctxs[i].patterns = patterns;
		ctxs[i].timeout = timeout;
		if (pthread_create(&tids[ntid], NULL, dns_worker_loop, &ctxs[i]) == 0) {
			ntid++;
		} else {
			log_msg("警告：第 %d 个 worker 创建失败，将用现有线程处理", i + 1);
			break;
		}
	}
	if (ntid == 0) {
		log_msg("错误：无法创建任何 worker 线程，DNS 代理退出");
		free(ctxs);
		close(g_sock_fd); g_sock_fd = -1;
		goto fail;
	}
	started = 1;
	log_msg("DNS 代理就绪：%s:%d（%d worker，接管 %s）", listen, port, ntid,
	        patterns && *patterns ? patterns : "（未配置，全部放过）");

	while (!g_stop) {
		dns_job_t incoming;
		ssize_t rlen;
		struct pollfd pfd;

		pfd.fd = g_sock_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int pr = poll(&pfd, 1, 1000);   /* 1s 超时：让 g_stop 有界响应 */
		if (pr < 0) {
			if (errno == EINTR) continue;
			log_msg("DNS 代理 poll 失败：%s", strerror(errno));
			break;
		}
		if (pr == 0) continue;
		if (!(pfd.revents & POLLIN)) break;

		/* ★ 先把包从 socket 取出再判断队列：原实现队列满时 continue，
		   包仍在 socket 缓冲区，poll() 立即再次就绪，形成 100% CPU 空转。
		   现在满队列时明确回 SERVFAIL 并丢包，让 dnsmasq 回退系统 DNS。 */
		incoming.fromlen = sizeof(incoming.from);
		rlen = recvfrom(g_sock_fd, incoming.qbuf, sizeof(incoming.qbuf), 0,
		                (struct sockaddr *)&incoming.from, &incoming.fromlen);
		if (rlen < 0) {
			if (errno == EINTR) continue;
			if (g_stop) break;
			log_msg("DNS 代理 recvfrom 失败：%s", strerror(errno));
			break;
		}
		/* 自唤醒信号发的 1 字节包：直接丢弃 */
		if (rlen < 12) continue;
		incoming.qlen = (size_t)rlen;

		pthread_mutex_lock(&g_queue_lock);
		if (g_qcount >= DNS_QUEUE_SIZE) {
			pthread_mutex_unlock(&g_queue_lock);
			{
				uint64_t now = mono_ms();
				if (now - g_last_queue_full_log >= 1000) {
					log_msg("[dns] 队列已满（%d），回 SERVFAIL 让 dnsmasq 回退", DNS_QUEUE_SIZE);
					g_last_queue_full_log = now;
				}
			}
			send_servfail(g_sock_fd, incoming.qbuf, incoming.qlen,
			              (const struct sockaddr *)&incoming.from, incoming.fromlen);
			continue;
		}
		g_queue[g_qtail] = incoming;
		g_qtail = (g_qtail + 1) % DNS_QUEUE_SIZE;
		g_qcount++;
		pthread_cond_signal(&g_queue_not_empty);
		pthread_mutex_unlock(&g_queue_lock);
	}

	if (started) {
		pthread_mutex_lock(&g_queue_lock);
		pthread_cond_broadcast(&g_queue_not_empty);
		pthread_mutex_unlock(&g_queue_lock);
		for (i = 0; i < ntid; i++) pthread_join(tids[i], NULL);
		free(ctxs);
	}
	/* 移除 dnsmasq 条件转发，避免退出后域名被转发到无人监听的端口 */
	config_dnsmasq(cfg, 0);
	if (g_sock_fd >= 0) close(g_sock_fd);
	g_sock_fd = -1;
	release_lock(lock);
	log_msg("DNS 代理已停止");
	return;

fail:
	/* ★ daemon 在进入本函数前已写条件转发；socket/bind/worker 任何一步失败
	   都必须清掉它，否则客户端 DNS 会一直指向无人监听的端口。 */
	config_dnsmasq(cfg, 0);
	release_lock(lock);
	log_msg("DNS 代理启动失败，已清理 dnsmasq 条件转发");
}
