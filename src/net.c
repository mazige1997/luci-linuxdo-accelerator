#include "lac.h"

/* TCP 443 非阻塞并发探测：不开线程不 fork，一轮内所有候选一起 connect + poll。
   最坏耗时 = samples × timeout，而不是 N × samples × timeout。 */

typedef struct {
	int fd;
	int idx;
	uint64_t start;
} conn_t;

static int connect_one(const char *ip, uint64_t *start)
{
	int fd, flags, rc;
	struct sockaddr_in a4;
	struct sockaddr_in6 a6;
	void *addr;
	socklen_t alen;

	if (valid_ipv4(ip)) {
		memset(&a4, 0, sizeof(a4));
		a4.sin_family = AF_INET;
		a4.sin_port = htons(UPSTREAM_PORT);
		inet_pton(AF_INET, ip, &a4.sin_addr);
		addr = &a4; alen = sizeof(a4);
	} else if (valid_ipv6(ip)) {
		memset(&a6, 0, sizeof(a6));
		a6.sin6_family = AF_INET6;
		a6.sin6_port = htons(UPSTREAM_PORT);
		inet_pton(AF_INET6, ip, &a6.sin6_addr);
		addr = &a6; alen = sizeof(a6);
	} else return -1;

	fd = socket(((struct sockaddr *)addr)->sa_family, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	*start = mono_ms();
	rc = connect(fd, (struct sockaddr *)addr, alen);
	if (rc < 0 && errno != EINPROGRESS) { close(fd); return -1; }
	return fd;
}

static void finish_one(conn_t *c, int *total_ms, int *ok)
{
	int err = 0;
	socklen_t len = sizeof(err);
	*ok = 0;
	if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
		*total_ms += (int)(mono_ms() - c->start);
		*ok = 1;
	}
	close(c->fd);
	c->fd = -1;
}

int probe_ips(ip_list_t *ips, int samples, int timeout_ms, probe_list_t *out)
{
	int i, s, n, done;
	conn_t conns[MAX_IPS];
	struct pollfd pfds[MAX_IPS];
	int sum[MAX_IPS], cnt[MAX_IPS];

	if (!ips || !out || ips->n <= 0) return -1;
	if (samples < 1) samples = 1;
	if (timeout_ms < 100) timeout_ms = 1000;
	memset(out, 0, sizeof(*out));
	out->n = ips->n;
	for (i = 0; i < ips->n; i++) {
		snprintf(out->item[i].ip, sizeof(out->item[i].ip), "%s", ips->item[i].ip);
		out->item[i].latency_ms = -1;
		sum[i] = 0; cnt[i] = 0;
	}

	for (s = 0; s < samples; s++) {
		n = 0;
		for (i = 0; i < ips->n; i++) {
			uint64_t start = 0;
			int fd = connect_one(ips->item[i].ip, &start);
			if (fd < 0) continue;
			conns[n].fd = fd;
			conns[n].idx = i;
			conns[n].start = start;
			pfds[n].fd = fd;
			pfds[n].events = POLLOUT;
			pfds[n].revents = 0;
			n++;
		}
		while (n > 0) {
			int r = poll(pfds, (nfds_t)n, timeout_ms);
			if (r < 0) { if (errno == EINTR) continue; break; }
			if (r == 0) {
				/* poll 超时不代表连通：只有就绪的 fd 才复核 SO_ERROR */
				for (i = 0; i < n; i++) close(pfds[i].fd);
				break;
			}
			done = 0;
			for (i = 0; i < n; i++) {
				int ok;
				if (!pfds[i].revents) continue;
				finish_one(&conns[i], &sum[conns[i].idx], &ok);
				if (ok) cnt[conns[i].idx]++;
				done = 1;
			}
			if (!done) break;
			/* 压缩：把仍存活的连接挪到前面 */
			{
				int w = 0;
				for (i = 0; i < n; i++) {
					if (conns[i].fd < 0) continue;
					if (w != i) {
						conns[w] = conns[i];
						pfds[w] = pfds[i];
					}
					w++;
				}
				n = w;
			}
		}
	}

	for (i = 0; i < out->n; i++) {
		out->item[i].samples = cnt[i];
		if (cnt[i] > 0) out->item[i].latency_ms = sum[i] / cnt[i];
	}
	return out->n;
}

static int cmp_probe(const void *a, const void *b)
{
	const probe_t *x = (const probe_t *)a, *y = (const probe_t *)b;
	if (x->latency_ms < 0 && y->latency_ms >= 0) return 1;
	if (y->latency_ms < 0 && x->latency_ms >= 0) return -1;
	if (x->latency_ms < y->latency_ms) return -1;
	if (x->latency_ms > y->latency_ms) return 1;
	return 0;
}

void probe_sort(probe_list_t *list)
{
	if (list && list->n > 1) qsort(list->item, (size_t)list->n, sizeof(list->item[0]), cmp_probe);
}

/* 选前 maxn 个可达 IP；distinct24=1 时备选尽量避开同 /24（客户端故障切换更有效） */
int probe_pick(probe_list_t *list, char out[][48], int maxn, int distinct24)
{
	int i, n = 0;
	/* ★ chosen 4.6KB 放 BSS：本函数单线程调用（probe 持锁），无重入。 */
	static char chosen[MAX_IPS][48];
	if (!list || maxn <= 0) return 0;
	chosen[0][0] = '\0';
	for (i = 0; i < list->n && n < maxn; i++) {
		int j, dup = 0;
		if (list->item[i].latency_ms < 0) continue;
		if (distinct24) {
			for (j = 0; j < n; j++) {
				if (same_l24(chosen[j], list->item[i].ip)) { dup = 1; break; }
			}
			if (dup) continue;
		}
		snprintf(chosen[n], sizeof(chosen[0]), "%s", list->item[i].ip);
		snprintf(out[n], 48, "%s", list->item[i].ip);
		n++;
	}
	/* 若按 /24 去重后不足，用同 /24 的次优补齐 */
	if (distinct24 && n < maxn) {
		for (i = 0; i < list->n && n < maxn; i++) {
			int j, seen = 0;
			if (list->item[i].latency_ms < 0) continue;
			for (j = 0; j < n; j++) {
				if (strcmp(chosen[j], list->item[i].ip) == 0) { seen = 1; break; }
			}
			if (seen) continue;
			snprintf(out[n], 48, "%s", list->item[i].ip);
			n++;
		}
	}
	return n;
}
