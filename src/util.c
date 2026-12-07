#include "lac.h"
#include <dirent.h>
#include <sys/file.h>
#include <sys/time.h>

#define STATE_OUT_SZ 8192   /* save_state 静态缓冲字节数，避免 sizeof(指针) 误用 */

static char g_log_path[512] = LOG_PATH;
static int  g_log_days = LOG_DAYS;
static char g_log_date[16] = "";

uint64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

time_t wall_sec(void)
{
	return time(NULL);
}

void timestamp_str(char *buf, size_t sz)
{
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	snprintf(buf, sz, "%04d-%02d-%02d %02d:%02d:%02d",
	         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
	         tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* 按天轮转：跨天或超限时把当前日志改名为 <path>.YYYYMMDD[.N]。
   归档清理只按文件名尾部日期匹配，避免误删同目录其它文件。 */
static void cleanup_archives(void)
{
	char dir[512], base[256], *slash;
	struct dirent *de;
	DIR *d;
	int i;

	snprintf(dir, sizeof(dir), "%s", g_log_path);
	slash = strrchr(dir, '/');
	if (slash) {
		snprintf(base, sizeof(base), "%s", slash + 1);
		*slash = '\0';
	} else {
		snprintf(base, sizeof(base), "%s", g_log_path);
		snprintf(dir, sizeof(dir), ".");
	}
	d = opendir(dir);
	if (!d) return;

	while ((de = readdir(d)) != NULL) {
		char stamp[16] = {0};
		size_t blen = strlen(base), nlen = strlen(de->d_name);
		char path[1024];
		if (nlen <= blen + 9 || strncmp(de->d_name, base, blen) != 0 || de->d_name[blen] != '.')
			continue;
		for (i = 0; i < 8 && blen + 1 + i < nlen; i++) {
			char c = de->d_name[blen + 1 + i];
			if (c < '0' || c > '9') break;
			stamp[i] = c;
		}
		stamp[8] = '\0';
		if (strlen(stamp) != 8) continue;
		{
			struct tm tm;
			time_t arch_t;
			memset(&tm, 0, sizeof(tm));
			tm.tm_year = (stamp[0]-'0')*1000 + (stamp[1]-'0')*100 + (stamp[2]-'0')*10 + (stamp[3]-'0') - 1900;
			tm.tm_mon  = (stamp[4]-'0')*10 + (stamp[5]-'0') - 1;
			tm.tm_mday = (stamp[6]-'0')*10 + (stamp[7]-'0');
			tm.tm_hour = 23; tm.tm_min = 59; tm.tm_sec = 59;
			tm.tm_isdst = -1;
			arch_t = mktime(&tm);
			if (arch_t > 0 && time(NULL) - arch_t > (time_t)g_log_days * 86400) {
				snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
				unlink(path);
			}
		}
	}
	closedir(d);
}

static void rotate_log_if_needed(void)
{
	struct stat st;
	char today[16], dest[1024];
	struct tm tm;
	time_t t = time(NULL);

	localtime_r(&t, &tm);
	snprintf(today, sizeof(today), "%04d%02d%02d",
	         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);

	if (g_log_date[0] && strcmp(g_log_date, today) == 0) {
		if (stat(g_log_path, &st) == 0 && (uint64_t)st.st_size > LOG_MAX_BYTES) {
			/* 同一天内超限时用 .N 后缀，不覆盖当天第一份归档 */
			int n = 1;
			do {
				snprintf(dest, sizeof(dest), "%s.%s.%d", g_log_path, today, n++);
			} while (file_exists(dest) && n < 1000);
			rename(g_log_path, dest);
			cleanup_archives();
		}
		return;
	}
	snprintf(g_log_date, sizeof(g_log_date), "%s", today);
	if (stat(g_log_path, &st) == 0 && st.st_size > 0) {
		snprintf(dest, sizeof(dest), "%s.%s", g_log_path, today);
		if (file_exists(dest)) {
			int n = 1;
			do {
				snprintf(dest, sizeof(dest), "%s.%s.%d", g_log_path, today, n++);
			} while (file_exists(dest) && n < 1000);
		}
		rename(g_log_path, dest);
		cleanup_archives();
	}
}

void log_configure(const char *path, int days)
{
	if (path && *path) snprintf(g_log_path, sizeof(g_log_path), "%s", path);
	if (days > 0 && days <= 30) g_log_days = days;
	g_log_date[0] = '\0';
}

void log_msg(const char *fmt, ...)
{
	char line[2048], body[1536], ts[32];
	va_list ap;
	int fd, lfd;

	timestamp_str(ts, sizeof(ts));
	va_start(ap, fmt);
	vsnprintf(body, sizeof(body), fmt, ap);
	va_end(ap);
	snprintf(line, sizeof(line), "[%s] %s\n", ts, body);

	lfd = open(LOG_LOCK_PATH, O_CREAT | O_RDWR, 0644);
	if (lfd >= 0) flock(lfd, LOCK_EX);
	rotate_log_if_needed();
	fd = open(g_log_path, O_CREAT | O_WRONLY | O_APPEND, 0644);
	if (fd >= 0) {
		size_t len = strlen(line);
		size_t off = 0;
		while (off < len) {
			ssize_t w = write(fd, line + off, len - off);
			if (w < 0) { if (errno == EINTR) continue; break; }
			off += (size_t)w;
		}
		close(fd);
	}
	if (lfd >= 0) { flock(lfd, LOCK_UN); close(lfd); }
}

void clear_logs(void)
{
	int lfd = open(LOG_LOCK_PATH, O_CREAT | O_RDWR, 0644);
	if (lfd >= 0) flock(lfd, LOCK_EX);
	unlink(g_log_path);
	g_log_date[0] = '\0';
	if (lfd >= 0) { flock(lfd, LOCK_UN); close(lfd); }
}

int file_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0;
}

/* 读取整文件到 buf，成功返回 0，截断/错误返回 -1。
   ★ 原实现读满 bufsz 时用 buf[bufsz-1]='\0' 覆盖最后一个有效字节——对文本
     无所谓，但 doh.c 用它读 DNS wire（二进制），末字节被破坏却仍按 outlen
     当有效数据交给解析器；bufsz==0 时 bufsz-1 还会下溢越界写。
     现在：bufsz==0 直接拒绝；读满即判截断返回 -1，让调用方丢弃半截响应。 */
int read_file(const char *path, void *buf, size_t bufsz, size_t *outlen)
{
	int fd, rc = -1;
	size_t off = 0;
	if (!buf || bufsz == 0) return -1;
	fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	while (off < bufsz) {
		ssize_t n = read(fd, (char *)buf + off, bufsz - off);
		if (n < 0) { if (errno == EINTR) continue; goto done; }
		if (n == 0) break;
		off += (size_t)n;
	}
	if (off == bufsz) goto done;   /* 读满但不知是否还有数据：按截断拒绝 */
	((char *)buf)[off] = '\0';
	if (outlen) *outlen = off;
	rc = 0;
done:
	close(fd);
	return rc;
}

int write_file(const char *path, const void *buf, size_t len, mode_t mode)
{
	int fd, rc = -1;
	size_t off = 0;
	fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
	if (fd < 0) return -1;
	while (off < len) {
		ssize_t w = write(fd, (const char *)buf + off, len - off);
		if (w < 0) { if (errno == EINTR) continue; goto done; }
		off += (size_t)w;
	}
	rc = 0;
done:
	close(fd);
	return rc;
}

/* 同目录临时文件 + fsync + rename：避免掉电或并发读时看到半截文件 */
int write_file_atomic(const char *path, const void *buf, size_t len, mode_t mode)
{
	char tmp[1024], dir[1024], *slash;
	int fd, dfd, rc = -1;
	size_t off = 0;

	snprintf(tmp, sizeof(tmp), "%s.lac-tmp-%d", path, (int)getpid());
	snprintf(dir, sizeof(dir), "%s", path);
	slash = strrchr(dir, '/');
	if (slash) *slash = '\0'; else snprintf(dir, sizeof(dir), ".");

	fd = open(tmp, O_CREAT | O_WRONLY | O_TRUNC, mode);
	if (fd < 0) return -1;
	while (off < len) {
		ssize_t w = write(fd, (const char *)buf + off, len - off);
		if (w < 0) { if (errno == EINTR) continue; goto done; }
		off += (size_t)w;
	}
	if (fsync(fd) != 0) goto done;
	close(fd);
	fd = -1;
	if (rename(tmp, path) != 0) goto done;
	dfd = open(dir, O_RDONLY);
	if (dfd >= 0) { fsync(dfd); close(dfd); }
	rc = 0;
done:
	if (fd >= 0) close(fd);
	unlink(tmp);
	return rc;
}

char *trim(char *s)
{
	char *p;
	if (!s) return s;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	p = s + strlen(s);
	while (p > s && (p[-1] == ' ' || p[-1] == '\t' || p[-1] == '\r' || p[-1] == '\n')) --p;
	*p = '\0';
	return s;
}

int valid_ipv4(const char *s)
{
	struct in_addr a;
	return s && inet_pton(AF_INET, s, &a) == 1;
}

int valid_ipv6(const char *s)
{
	struct in6_addr a;
	return s && inet_pton(AF_INET6, s, &a) == 1;
}

int same_l24(const char *a, const char *b)
{
	uint32_t x, y;
	if (!valid_ipv4(a) || !valid_ipv4(b)) return 0;
	inet_pton(AF_INET, a, &x);
	inet_pton(AF_INET, b, &y);
	x = ntohl(x); y = ntohl(y);
	return (x >> 8) == (y >> 8);
}

int split_words(const char *s, char out[][256], int maxn)
{
	int n = 0;
	const char *p = s;
	if (!s) return 0;
	while (*p && n < maxn) {
		const char *start;
		size_t len;
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
		if (!*p) break;
		start = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
		len = (size_t)(p - start);
		if (len >= 256) len = 255;
		memcpy(out[n], start, len);
		out[n][len] = '\0';
		n++;
	}
	return n;
}

int count_words(const char *s)
{
	int n = 0;
	const char *p = s;
	if (!s) return 0;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
		if (!*p) break;
		n++;
		while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
	}
	return n;
}

int acquire_lock(const char *path)
{
	int fd = open(path, O_CREAT | O_RDWR, 0644);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return -1; }
	return fd;
}

void release_lock(int fd)
{
	if (fd >= 0) { flock(fd, LOCK_UN); close(fd); }
}

/* PID 复用会误判：额外核对 /proc/<pid>/cmdline 是否含本程序名 */
int daemon_running(void)
{
	char buf[64], cmd[512];
	FILE *f;
	pid_t pid;
	size_t len;
	if (read_file(PID_PATH, buf, sizeof(buf), NULL) != 0) return 0;
	pid = (pid_t)strtol(trim(buf), NULL, 10);
	if (pid <= 0) return 0;
	snprintf(cmd, sizeof(cmd), "/proc/%d/cmdline", (int)pid);
	f = fopen(cmd, "rb");
	if (!f) return 0;
	len = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[len] = '\0';
	return strstr(buf, PKG_NAME) != NULL;
}

void write_pid(void)
{
	char buf[32];
	snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	write_file_atomic(PID_PATH, buf, strlen(buf), 0644);
}

/* 有界追加：原实现 strncat(out, x, cap-strlen(out)-1) 在缓冲接近满时
   减法下溢成 SIZE_MAX，strncat 会一直写到 NUL 才停，造成越界写。 */
static void state_append(char *out, size_t cap, const char *s)
{
	size_t used = strlen(out);
	if (used + 1 >= cap) return;       /* 只剩 NUL 位或已满，丢弃 */
	strncat(out, s, cap - used - 1);
}

void save_state(const config_t *cfg, const char *key, const char *val)
{
	(void)cfg;
	char line[1024], cur[1024];
	/* ★ state 缓冲 8KB 放 BSS：save_state 被多处调用，无重入要求。 */
	static char s_out[STATE_OUT_SZ];
	char *out = s_out;
	FILE *f;
	int found = 0;

	out[0] = '\0';
	snprintf(line, sizeof(line), "%s=%s\n", key, val ? val : "");
	f = fopen(STATE_PATH, "r");
	if (f) {
		while (fgets(cur, sizeof(cur), f)) {
			char k[256];
			if (sscanf(cur, "%255[^=]", k) == 1 && strcmp(k, key) == 0) {
				state_append(out, STATE_OUT_SZ, line);
				found = 1;
			} else {
				state_append(out, STATE_OUT_SZ, cur);
			}
		}
		fclose(f);
	}
	if (!found) state_append(out, STATE_OUT_SZ, line);
	write_file_atomic(STATE_PATH, out, strlen(out), 0644);
}
