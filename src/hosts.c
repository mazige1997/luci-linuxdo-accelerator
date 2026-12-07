#include "lac.h"
#include <sys/wait.h>

/* hosts 标记块：只替换自己写的那一段，不碰用户原有条目。
   块内不放时间戳，保证相同 IP 集合时字节完全一致，便于跳过无意义写入。

   ★ 大缓冲放 BSS（static）而非栈：OpenWrt musl 默认线程栈仅 8~64KB，
     原实现单次调用栈上累计近 400KB，在嵌入式设备上会直接爆栈。
     本模块所有入口由 cmd_probe 的 LOCK_PATH 串行化，静态缓冲无重入风险。 */
static char s_buf[MAX_HOSTS_BUF];
static char s_out[MAX_HOSTS_BUF + 4096];
static char s_old[MAX_HOSTS_BUF];

/* 有界追加：strcpy/snprintf 的返回值是「本可写入」长度，截断时会虚高，
   累加进 off 会让 sizeof(s_out)-off 下溢成 SIZE_MAX 造成越界写。
   ★ 容量必须由调用方传 sizeof(s_out)（数组名）；第三轮曾修过 sizeof(指针)
     陷阱，但 hosts_restore 里 out 是 char*，sizeof(out) 只有 8 字节，遗漏至今。
   先算剩余空间，不足就返回 -1 让调用方保留原文件，绝不写半截内容。 */
static int block_append(char *out, size_t cap, size_t *off, const char *s)
{
	size_t need, left;
	if (!out || !off || !s || *off > cap) return -1;
	left = cap - *off;
	need = strlen(s);
	if (need >= left) return -1;   /* 预留 1 字节给结尾 NUL */
	memcpy(out + *off, s, need);
	*off += need;
	out[*off] = '\0';
	return 0;
}

int hosts_has_block(const char *path)
{
	size_t len = 0;
	if (read_file(path, s_buf, sizeof(s_buf), &len) != 0) return 0;
	return strstr(s_buf, BEGIN_MARK) != NULL;
}

int hosts_generate_block(const domain_result_t *results, int n, char *out, size_t outsz)
{
	int i, j;
	size_t off = 0, need;
	if (!out || outsz == 0) return -1;
	/* ★ 原实现把 snprintf 返回值（含未写入的字节数）直接加到 off，
	   截断后 off 会超过 outsz，下一行 outsz-off 下溢成 SIZE_MAX，
	   后续 snprintf 越界写。改为先算所需长度再判断，绝不累加虚高值。 */
	need = strlen(BEGIN_MARK) + 1;
	if (off + need >= outsz) return -1;
	memcpy(out + off, BEGIN_MARK, need - 1); off += need - 1;
	out[off++] = '\n';
	for (i = 0; i < n; i++) {
		for (j = 0; j < results[i].n; j++) {
			need = strlen(results[i].ip[j]) + 1 + strlen(results[i].domain) + 1;
			if (off + need >= outsz) return -1;
			off += (size_t)snprintf(out + off, outsz - off, "%s %s\n",
			                        results[i].ip[j], results[i].domain);
		}
	}
	need = strlen(END_MARK) + 1;
	if (off + need >= outsz) return -1;
	memcpy(out + off, END_MARK, need - 1); off += need - 1;
	out[off++] = '\n';
	out[off] = '\0';
	return (int)off;
}

/* 返回 0=已写入，1=残缺标记拒绝写入，2=内容相同无需写，-1=IO 错误 */
static int replace_block(const char *path, const char *block, char *oldblock, size_t oldsz)
{
	char *buf = s_buf, *out = s_out;
	size_t len = 0, off = 0;
	const char *b, *e, *tail;
	int nb = 0, ne = 0;
	const char *p;

	if (read_file(path, buf, MAX_HOSTS_BUF, &len) != 0) return -1;
	for (p = strstr(buf, BEGIN_MARK); p; p = strstr(p + 1, BEGIN_MARK)) nb++;
	for (p = strstr(buf, END_MARK); p; p = strstr(p + 1, END_MARK)) ne++;
	if (nb != ne || nb > 1) return 1;

	b = strstr(buf, BEGIN_MARK);
	if (b) {
		e = strstr(b, END_MARK);
		tail = e ? strchr(e, '\n') : NULL;
		if (e && tail) {
			size_t n = (size_t)(tail + 1 - b);   /* 旧块全文，含两端标记 */
			if (oldblock && oldsz) {
				if (n >= oldsz) n = oldsz - 1;
				memcpy(oldblock, b, n);
				oldblock[n] = '\0';
				if (strcmp(oldblock, block) == 0) return 2;
			}
			off = (size_t)(b - buf);
			memcpy(out, buf, off);
			out[off] = '\0';
			/* ★ 用有界追加：原实现 off += snprintf 累加虚高返回值，
			   block 较大时 off 超出 s_out，下一行容量下溢成 SIZE_MAX 越界写。 */
			if (block_append(out, sizeof(s_out), &off, block) != 0 ||
			    block_append(out, sizeof(s_out), &off, tail + 1) != 0) return -1;
			return write_file_atomic(path, out, off, 0644) == 0 ? 0 : -1;
		}
	}
	/* 没有块：追加到文件末尾（先补换行，避免接在用户最后一行后面） */
	off = len;
	memcpy(out, buf, len);
	out[off] = '\0';
	if (len && buf[len - 1] != '\n') {
		if (block_append(out, sizeof(s_out), &off, "\n") != 0) return -1;
	}
	if (block_append(out, sizeof(s_out), &off, block) != 0) return -1;
	if (oldblock && oldsz) oldblock[0] = '\0';
	return write_file_atomic(path, out, off, 0644) == 0 ? 0 : -1;
}

int hosts_apply(const char *path, const char *block, int backup)
{
	char bak[1024];
	int rc;

	snprintf(bak, sizeof(bak), "%s.lac-bak", path);
	if (backup && !file_exists(bak)) {
		size_t len = 0;
		if (read_file(path, s_buf, MAX_HOSTS_BUF, &len) == 0)
			write_file(bak, s_buf, len, 0644);
	}

	rc = replace_block(path, block, s_old, MAX_HOSTS_BUF);
	if (rc == 2) return 0;   /* 内容与上次完全一致：不重写文件 */
	return rc;
}

int hosts_restore(const char *path)
{
	char *buf = s_buf, *out = s_out;
	size_t len = 0, off = 0;
	int nb = 0, ne = 0;
	const char *b, *e, *tail, *p;

	if (read_file(path, buf, MAX_HOSTS_BUF, &len) != 0) return -1;
	for (p = strstr(buf, BEGIN_MARK); p; p = strstr(p + 1, BEGIN_MARK)) nb++;
	for (p = strstr(buf, END_MARK); p; p = strstr(p + 1, END_MARK)) ne++;
	if (nb != ne || nb > 1) return 1;
	b = strstr(buf, BEGIN_MARK);
	if (!b) return 0;
	e = strstr(b, END_MARK);
	if (!e) return 1;
	/* 要连同 END_MARK 所在行的换行一起删掉，否则还原后多出一个空行 */
	{
		const char *nl = strchr(e, '\n');
		tail = nl ? nl + 1 : e + strlen(END_MARK);
	}

	off = (size_t)(b - buf);
	memcpy(out, buf, off);
	out[off] = '\0';
	/* ★ 原实现写 sizeof(out)，但 out 是 char*（8 字节）：off>8 时容量下溢成
	   SIZE_MAX 越界写，off<8 时 tail 被截成 7 字节、丢掉用户后续条目。 */
	if (block_append(out, sizeof(s_out), &off, tail) != 0) return -1;
	return write_file_atomic(path, out, off, 0644) == 0 ? 0 : -1;
}

int hosts_read_pairs(const char *path, domain_result_t *out, int maxn)
{
	char *buf = s_buf;
	size_t len = 0;
	const char *b, *e, *p;
	int n = 0;

	if (read_file(path, buf, MAX_HOSTS_BUF, &len) != 0) return -1;
	b = strstr(buf, BEGIN_MARK);
	if (!b) return 0;
	e = strstr(b, END_MARK);
	if (!e) return -1;

	p = b + strlen(BEGIN_MARK);
	while (p < e && n < maxn) {
		char line[512], ip[128], domain[160];
		const char *nl = strchr(p, '\n');
		size_t llen = nl ? (size_t)(nl - p) : (size_t)(e - p);
		if (llen >= sizeof(line)) llen = sizeof(line) - 1;
		memcpy(line, p, llen);
		line[llen] = '\0';
		if (sscanf(line, "%127s %159s", ip, domain) == 2 && (valid_ipv4(ip) || valid_ipv6(ip))) {
			int i, found = -1;
			for (i = 0; i < n; i++) {
				if (strcmp(out[i].domain, domain) == 0) { found = i; break; }
			}
			if (found < 0 && n < maxn) {
				snprintf(out[n].domain, sizeof(out[n].domain), "%s", domain);
				out[n].n = 0;
				found = n++;
			}
			if (found >= 0 && out[found].n < MAX_IPS)
				snprintf(out[found].ip[out[found].n++], 48, "%s", ip);
		}
		if (!nl) break;
		p = nl + 1;
	}
	return n;
}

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
