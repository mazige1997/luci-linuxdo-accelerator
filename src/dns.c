#include "lac.h"
#include <ctype.h>

/* DNS 报文手工编解码：A / AAAA / HTTPS(65) / SVCB(64)。
   不引入 libresolv / c-ares，保持单 libc 依赖。
   与 Rust 版 DnsPacketCodec 对齐：查询 ID/flags/question 原样保留，
   应答用 0xC00C 压缩指针回指问题区。 */

int ip_list_add(ip_list_t *list, const char *ip)
{
	if (!list || !ip || list->n >= MAX_IPS) return -1;
	if (!valid_ipv4(ip) && !valid_ipv6(ip)) return -1;
	snprintf(list->item[list->n].ip, sizeof(list->item[0].ip), "%s", ip);
	list->item[list->n].ttl = 0;
	list->n++;
	return 0;
}

void ip_list_unique(ip_list_t *list)
{
	int i, j, n = 0;
	if (!list) return;
	for (i = 0; i < list->n; i++) {
		int dup = 0;
		for (j = 0; j < n; j++) {
			if (strcmp(list->item[i].ip, list->item[j].ip) == 0) { dup = 1; break; }
		}
		if (!dup) {
			if (n != i) memmove(&list->item[n], &list->item[i], sizeof(list->item[0]));
			n++;
		}
	}
	list->n = n;
}

int dns_build_query(const char *name, uint16_t qtype, uint8_t *buf, size_t cap, size_t *outlen)
{
	size_t pos = 0;
	const char *p, *label;
	int nlabels = 0;

	if (!name || !*name || !buf || cap < 17) return -1;
	buf[pos++] = 0x12; buf[pos++] = 0x34;   /* ID：固定值即可，无并发状态 */
	buf[pos++] = 0x01; buf[pos++] = 0x00;   /* RD=1 */
	buf[pos++] = 0x00; buf[pos++] = 0x01;   /* QDCOUNT=1 */
	buf[pos++] = 0; buf[pos++] = 0;
	buf[pos++] = 0; buf[pos++] = 0;
	buf[pos++] = 0; buf[pos++] = 0;

	p = name;
	label = p;
	for (;;) {
		if (*p == '.' || *p == '\0') {
			size_t len = (size_t)(p - label);
			if (len == 0 || len > 63 || pos + len + 1 > cap) return -1;
			buf[pos++] = (uint8_t)len;
			memcpy(buf + pos, label, len);
			pos += len;
			nlabels++;
			if (*p == '\0') break;
			p++;
			label = p;
		} else {
			p++;
		}
	}
	if (nlabels == 0 || pos + 5 > cap) return -1;
	buf[pos++] = 0;
	buf[pos++] = (uint8_t)(qtype >> 8);
	buf[pos++] = (uint8_t)(qtype & 0xFF);
	buf[pos++] = 0x00; buf[pos++] = 0x01;
	if (outlen) *outlen = pos;
	return 0;
}

/* 跳过一段域名。★ 用 visited 位图 + 步数上限做循环检测：
   DNS 压缩指针可自引用形成环（恶意/损坏报文），必须防死循环打挂守护进程。 */
static int skip_name(const uint8_t *buf, size_t len, size_t *pos, int allow_compress)
{
	int jumped = 0, steps = 0;
	size_t ret = *pos;
	uint8_t visited[(DNS_MAX_RESP + 7) / 8];

	memset(visited, 0, sizeof(visited));
	for (;;) {
		uint8_t l;
		if (*pos >= len || ++steps > 128) return -1;
		if (*pos / 8 >= sizeof(visited)) return -1;
		if (visited[*pos / 8] & (1u << (*pos % 8))) return -1;
		visited[*pos / 8] |= (uint8_t)(1u << (*pos % 8));

		l = buf[*pos];
		if ((l & 0xC0) == 0xC0) {
			size_t ptr;
			if (!allow_compress || *pos + 1 >= len) return -1;
			/* 必须先读低字节再推进 pos，否则会读到指针之后的 QTYPE */
			ptr = ((size_t)(l & 0x3F) << 8) | buf[*pos + 1];
			if (!jumped) { *pos += 2; ret = *pos; jumped = 1; }
			*pos = ptr;
			if (*pos >= len) return -1;
			continue;
		}
		(*pos)++;
		if (l == 0) break;
		if (*pos + l > len) return -1;
		*pos += l;
	}
	if (jumped) *pos = ret;
	return 0;
}

/* 读出域名文本（含压缩指针解析），供代理判定 qname */
static int read_name(const uint8_t *buf, size_t len, size_t *pos,
                     char *out, size_t outsz)
{
	int jumped = 0, steps = 0;
	size_t ret = *pos, o = 0;
	uint8_t visited[(DNS_MAX_RESP + 7) / 8];

	memset(visited, 0, sizeof(visited));
	if (outsz) out[0] = '\0';
	for (;;) {
		uint8_t l;
		if (*pos >= len || ++steps > 128) return -1;
		if (*pos / 8 >= sizeof(visited)) return -1;
		if (visited[*pos / 8] & (1u << (*pos % 8))) return -1;
		visited[*pos / 8] |= (uint8_t)(1u << (*pos % 8));

		l = buf[*pos];
		if ((l & 0xC0) == 0xC0) {
			size_t ptr;
			if (*pos + 1 >= len) return -1;
			ptr = ((size_t)(l & 0x3F) << 8) | buf[*pos + 1];
			if (!jumped) { *pos += 2; ret = *pos; jumped = 1; }
			*pos = ptr;
			if (*pos >= len) return -1;
			continue;
		}
		(*pos)++;
		if (l == 0) break;
		if (*pos + l > len) return -1;
		if (o + l + 1 >= outsz) return -1;
		if (o > 0 && out[o - 1] != '.') out[o++] = '.';
		memcpy(out + o, buf + *pos, l);
		o += l;
		out[o] = '\0';
		*pos += l;
	}
	if (jumped) *pos = ret;
	return 0;
}

static int rr_header_ok(const uint8_t *buf, size_t len, size_t *pos,
                        uint16_t *type, uint16_t *rdlen, uint32_t *ttl)
{
	uint16_t class;
	if (skip_name(buf, len, pos, 1) != 0 || *pos + 10 > len) return -1;
	*type = (uint16_t)((buf[*pos] << 8) | buf[*pos + 1]);
	class = (uint16_t)((buf[*pos + 2] << 8) | buf[*pos + 3]);
	*ttl = ((uint32_t)buf[*pos + 4] << 24) | ((uint32_t)buf[*pos + 5] << 16) |
	       ((uint32_t)buf[*pos + 6] << 8) | buf[*pos + 7];
	*rdlen = (uint16_t)((buf[*pos + 8] << 8) | buf[*pos + 9]);
	*pos += 10;
	(void)class;
	if (*pos + *rdlen > len) return -1;
	return 0;
}

static int parse_resp_head(const uint8_t *buf, size_t len, size_t *pos, int *ancount)
{
	uint16_t flags, qd;
	if (!buf || len < 12) return -1;
	flags = (uint16_t)((buf[2] << 8) | buf[3]);
	if ((flags & 0x000F) != 0) return -1;          /* RCODE != NOERROR */
	/* ★ TC=1 表示响应被截断，答案不完整，不能缓存半截数据 */
	if (flags & 0x0200) return -1;
	qd = (uint16_t)((buf[4] << 8) | buf[5]);
	*ancount = (buf[6] << 8) | buf[7];
	*pos = 12;
	while (qd-- > 0) {
		if (skip_name(buf, len, pos, 1) != 0 || *pos + 4 > len) return -1;
		*pos += 4;
	}
	return 0;
}

int dns_parse_addresses(const uint8_t *buf, size_t len, ip_list_t *out)
{
	size_t pos = 0;
	int ancount = 0, i;
	char ip[64];
	struct in_addr a4;
	struct in6_addr a6;

	if (parse_resp_head(buf, len, &pos, &ancount) != 0) return -1;
	for (i = 0; i < ancount; i++) {
		uint16_t type, rdlen;
		uint32_t ttl;
		if (rr_header_ok(buf, len, &pos, &type, &rdlen, &ttl) != 0) return -1;
		if (type == 1 && rdlen == 4) {
			memcpy(&a4, buf + pos, 4);
			if (inet_ntop(AF_INET, &a4, ip, sizeof(ip))) ip_list_add(out, ip);
		} else if (type == 28 && rdlen == 16) {
			memcpy(&a6, buf + pos, 16);
			if (inet_ntop(AF_INET6, &a6, ip, sizeof(ip))) ip_list_add(out, ip);
		}
		pos += rdlen;
	}
	ip_list_unique(out);
	return out->n;
}

int dns_parse_https(const uint8_t *buf, size_t len, ip_list_t *out,
                    uint8_t *ech, size_t echcap, size_t *echlen)
{
	size_t pos = 0;
	int ancount = 0, i, found = 0;

	if (echlen) *echlen = 0;
	if (parse_resp_head(buf, len, &pos, &ancount) != 0) return -1;
	for (i = 0; i < ancount; i++) {
		uint16_t type, rdlen;
		uint32_t ttl;
		size_t end, rpos;
		char ip[64];
		struct in_addr a4;
		struct in6_addr a6;

		if (rr_header_ok(buf, len, &pos, &type, &rdlen, &ttl) != 0) return -1;
		end = pos + rdlen;
		if ((type != 65 && type != 64) || rdlen < 3) { pos = end; continue; }
		rpos = pos + 2;                          /* 跳过 SvcPriority */
		if (skip_name(buf, end, &rpos, 0) != 0) {
			if (rpos + 2 <= end && (buf[rpos] & 0xC0) == 0xC0) rpos += 2;
			else { pos = end; continue; }
		}
		while (rpos + 4 <= end) {
			uint16_t key = (uint16_t)((buf[rpos] << 8) | buf[rpos + 1]);
			uint16_t vlen = (uint16_t)((buf[rpos + 2] << 8) | buf[rpos + 3]);
			const uint8_t *val;
			rpos += 4;
			if (rpos + vlen > end) break;
			val = buf + rpos;
			if (key == 4 && out) {
				int k;
				for (k = 0; k + 4 <= (int)vlen; k += 4) {
					memcpy(&a4, val + k, 4);
					if (inet_ntop(AF_INET, &a4, ip, sizeof(ip))) ip_list_add(out, ip);
				}
			} else if (key == 6 && out) {
				int k;
				for (k = 0; k + 16 <= (int)vlen; k += 16) {
					memcpy(&a6, val + k, 16);
					if (inet_ntop(AF_INET6, &a6, ip, sizeof(ip))) ip_list_add(out, ip);
				}
			} else if (key == 5 && ech && echcap > 0) {
				size_t n = vlen < echcap ? vlen : echcap;
				memcpy(ech, val, n);
				if (echlen) *echlen = n;
			}
			rpos += vlen;
			found = 1;
		}
		pos = end;
	}
	ip_list_unique(out);
	return found;
}

/* 从已缓存的 answer 区中数 RR 条数（每条 NAME=0xC00C 固定 2 字节 + 10 字节头 + RDLENGTH） */
int dns_count_answers(const uint8_t *answers, size_t len)
{
	size_t pos = 0;
	int n = 0;
	while (pos + 12 <= len) {
		uint16_t rdlen = (uint16_t)((answers[pos + 10] << 8) | answers[pos + 11]);
		if (rdlen > len - pos - 12) return -1;
		pos += 12 + rdlen;
		n++;
	}
	return pos == len ? n : -1;
}

/* ★ 回声 answer 区里的每条 RDATA（供代理把 ECH / hint 透传给客户端）。
   与 dns_extract_answers 配对使用：那条函数已把 NAME 统一重写为 0xC00C，
   所以这里按固定 12 字节头偏移是安全的（不能对原始 DoH wire 用）。 */
int dns_foreach_answer(const uint8_t *answers, size_t len, uint16_t want_type,
                       int (*cb)(uint16_t type, const uint8_t *rdata, size_t rdlen, void *ctx),
                       void *ctx)
{
	size_t pos = 0;
	int n = 0;
	if (!answers || !cb) return -1;
	while (pos + 12 <= len) {
		uint16_t type = (uint16_t)((answers[pos + 2] << 8) | answers[pos + 3]);
		uint16_t rdlen = (uint16_t)((answers[pos + 10] << 8) | answers[pos + 11]);
		if (rdlen > len - pos - 12) return -1;
		if (want_type == 0 || type == want_type) {
			if (cb(type, answers + pos + 12, rdlen, ctx) != 0) return -1;
			n++;
		}
		pos += 12 + rdlen;
	}
	return pos == len ? n : -1;
}

/* 从 wire 响应提取指定类型的完整 answer 区（NAME 重写为 0xC00C），
   供缓存与代理应答原样复用，保留 alpn/ech/hint 全部 SvcParams。 */
int dns_extract_answers(const uint8_t *buf, size_t len, uint16_t want_type,
                        uint8_t *out, size_t cap, uint32_t *min_ttl, int *count)
{
	size_t pos = 0, off = 0;
	int ancount = 0, i, n = 0;
	uint32_t ttl_min = DNS_TTL_MAX;

	if (out && cap) out[0] = '\0';
	if (min_ttl) *min_ttl = 0;
	if (count) *count = 0;
	if (parse_resp_head(buf, len, &pos, &ancount) != 0) return -1;
	for (i = 0; i < ancount; i++) {
		uint16_t type, rdlen;
		uint32_t ttl;
		size_t type_off, rdata_off;
		if (rr_header_ok(buf, len, &pos, &type, &rdlen, &ttl) != 0) return -1;
		/* ★ 不能假设 NAME 恰好 2 字节：rr_header_ok 跳过 NAME 后把 pos 停在第 10 字节
		   头之后，故 TYPE 起点 = pos-10、RDATA 起点 = pos。上游给未压缩 NAME 时，
		   原实现从 rr_start+2 起拷会切掉 TYPE 首字节，应答变垃圾。 */
		type_off = pos - 10;
		rdata_off = pos;
		pos += rdlen;
		if (want_type != 0 && type != want_type) continue;
		if (ttl < ttl_min) ttl_min = ttl;
		if (off + 12 + rdlen > cap) return -1;
		out[off++] = 0xC0; out[off++] = 0x0C;      /* 重写 NAME 指向问题区 */
		memcpy(out + off, buf + type_off, 10);     /* TYPE/CLASS/TTL/RDLENGTH */
		off += 10;
		memcpy(out + off, buf + rdata_off, rdlen); /* RDATA 整段，保留 ECH/hint */
		off += rdlen;
		n++;
	}
	if (min_ttl) *min_ttl = ttl_min == DNS_TTL_MAX ? DNS_NEG_TTL : ttl_min;
	if (count) *count = n;
	return (int)off;
}

static const char *kem_name(uint16_t id)
{
	switch (id) {
	case 0x0010: return "P256";
	case 0x0011: return "P384";
	case 0x0012: return "P521";
	case 0x0020: return "X25519";
	case 0x0021: return "X448";
	case 0x0110: return "X25519MLKEM768";
	default: return "unknown";
	}
}

/* ECHConfigList：uint16 总长 + 若干「uint16 版本 + uint16 长度 + 内容」。
   只认 RFC 9849 的 0xFE0D；单条畸形跳过，不让坏数据废掉整个能力。 */
int ech_describe(const uint8_t *raw, size_t len, char *out, size_t outsz)
{
	size_t pos = 0, total, end;
	int n = 0;
	if (!raw || !out || outsz == 0) return -1;
	if (len < 2) return -1;
	total = ((size_t)raw[0] << 8) | raw[1];
	pos = 2;
	end = total + 2 < len ? total + 2 : len;
	out[0] = '\0';
	while (pos + 4 <= end) {
		uint16_t ver = (uint16_t)((raw[pos] << 8) | raw[pos + 1]);
		uint16_t clen = (uint16_t)((raw[pos + 2] << 8) | raw[pos + 3]);
		size_t cpos = pos + 4, cend;
		char line[512];
		pos += 4 + clen;
		if (ver != 0xFE0D || cpos + clen > end) continue;
		cend = cpos + clen;
		if (cpos + 7 > cend) continue;
		{
			uint8_t config_id = raw[cpos];
			uint16_t kem = (uint16_t)((raw[cpos + 1] << 8) | raw[cpos + 2]);
			uint16_t pklen = (uint16_t)((raw[cpos + 3] << 8) | raw[cpos + 4]);
			size_t p = cpos + 5;
			uint16_t cs_len, name_len;
			char name[256];
			size_t name_copy;
			if (p + pklen + 2 > cend) continue;
			p += pklen;
			cs_len = (uint16_t)((raw[p] << 8) | raw[p + 1]);
			p += 2;
			if (p + cs_len + 2 > cend) continue;
			p += cs_len;
			if (p + 2 > cend) continue;
			p++;
			name_len = raw[p++];
			name_copy = name_len < sizeof(name) - 1 ? name_len : sizeof(name) - 1;
			if (p + name_copy > cend) name_copy = cend > p ? cend - p : 0;
			memcpy(name, raw + p, name_copy);
			name[name_copy] = '\0';
			snprintf(line, sizeof(line),
			         "  #%d version=0x%04X kem=%s(0x%04X) config_id=%u public_name=%s cipher_suites=%u\n",
			         n, ver, kem_name(kem), kem, config_id, name, cs_len / 2);
			/* ★ 原写法 outsz-strlen(out)-1 在缓冲已满时下溢成 SIZE_MAX，
			   strncat 会越界写。先算剩余，留 1 字节给结尾 NUL。 */
			{
				size_t used = strlen(out);
				if (used + 1 < outsz) strncat(out, line, outsz - used - 1);
			}
			n++;
		}
	}
	return n;
}

/* ---------------- DNS 代理报文编解码 ---------------- */

const char *dns_type_name(uint16_t type)
{
	switch (type) {
	case 1:  return "A";
	case 5:  return "CNAME";
	case 28: return "AAAA";
	case 64: return "SVCB";
	case 65: return "HTTPS";
	default: return "TYPE";
	}
}

int dns_parse_query(const uint8_t *buf, size_t len, dns_query_t *q)
{
	size_t pos;
	int qd;
	if (!buf || !q || len < 12) return -1;
	memset(q, 0, sizeof(*q));
	q->id = (uint16_t)((buf[0] << 8) | buf[1]);
	q->flags = (uint16_t)((buf[2] << 8) | buf[3]);
	/* 只处理标准查询（OPCODE=0，QR=0） */
	if ((q->flags & 0x7800) != 0 || (q->flags & 0x8000)) return -1;
	qd = (buf[4] << 8) | buf[5];
	if (qd < 1) return -1;
	pos = 12;
	if (read_name(buf, len, &pos, q->name, sizeof(q->name)) != 0) return -1;
	if (!q->name[0] || pos + 4 > len) return -1;
	q->qtype = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
	pos += 4;                                  /* QTYPE + QCLASS */
	if (pos > len || pos > sizeof(q->question)) return -1;
	q->qlen = pos - 12;
	memcpy(q->question, buf + 12, q->qlen);
	return 0;
}

int dns_build_response(const dns_query_t *q, uint16_t rcode,
                       const uint8_t *answers, size_t answers_len, int ancount,
                       uint8_t *out, size_t cap)
{
	size_t pos;
	uint16_t flags;
	if (!q || !out || cap < 13 + q->qlen + answers_len) return -1;
	/* QR=1，保留 RD 位，RA=1，回写 RCODE */
	flags = (uint16_t)(0x8000 | (q->flags & 0x0100) | 0x0080 | (rcode & 0x000F));
	pos = 0;
	out[pos++] = (uint8_t)(q->id >> 8);
	out[pos++] = (uint8_t)q->id;
	out[pos++] = (uint8_t)(flags >> 8);
	out[pos++] = (uint8_t)flags;
	out[pos++] = 0; out[pos++] = 1;             /* QDCOUNT=1 */
	out[pos++] = (uint8_t)(ancount >> 8);
	out[pos++] = (uint8_t)ancount;
	out[pos++] = 0; out[pos++] = 0;             /* NSCOUNT */
	out[pos++] = 0; out[pos++] = 0;             /* ARCOUNT */
	memcpy(out + pos, q->question, q->qlen);
	pos += q->qlen;
	if (answers && answers_len) {
		memcpy(out + pos, answers, answers_len);
		pos += answers_len;
	}
	return (int)pos;
}

static int put_u16(uint8_t *out, size_t *off, size_t cap, uint16_t v)
{
	if (*off + 2 > cap) return -1;
	out[(*off)++] = (uint8_t)(v >> 8);
	out[(*off)++] = (uint8_t)v;
	return 0;
}

static int put_u32(uint8_t *out, size_t *off, size_t cap, uint32_t v)
{
	if (*off + 4 > cap) return -1;
	out[(*off)++] = (uint8_t)(v >> 24);
	out[(*off)++] = (uint8_t)(v >> 16);
	out[(*off)++] = (uint8_t)(v >> 8);
	out[(*off)++] = (uint8_t)v;
	return 0;
}

static int put_rr_head(uint8_t *out, size_t *off, size_t cap,
                       uint16_t type, uint32_t ttl, uint16_t rdlen)
{
	if (put_u16(out, off, cap, 0xC00C) != 0) return -1;
	if (put_u16(out, off, cap, type) != 0) return -1;
	if (put_u16(out, off, cap, 1) != 0) return -1;
	if (put_u32(out, off, cap, ttl) != 0) return -1;
	if (put_u16(out, off, cap, rdlen) != 0) return -1;
	return 0;
}

int dns_encode_a(const char *ip, uint32_t ttl, uint8_t *out, size_t cap)
{
	struct in_addr a;
	size_t off = 0;
	if (!valid_ipv4(ip) || inet_pton(AF_INET, ip, &a) != 1) return -1;
	if (put_rr_head(out, &off, cap, 1, ttl, 4) != 0) return -1;
	if (off + 4 > cap) return -1;
	memcpy(out + off, &a, 4);
	return (int)(off + 4);
}

int dns_encode_aaaa(const char *ip, uint32_t ttl, uint8_t *out, size_t cap)
{
	struct in6_addr a;
	size_t off = 0;
	if (!valid_ipv6(ip) || inet_pton(AF_INET6, ip, &a) != 1) return -1;
	if (put_rr_head(out, &off, cap, 28, ttl, 16) != 0) return -1;
	if (off + 16 > cap) return -1;
	memcpy(out + off, &a, 16);
	return (int)(off + 16);
}

/* HTTPS RR：SvcPriority(2) + TargetName(root,不压缩) + SvcParams(key,len,val)。
   参考 Rust 版：alpn=h2 + ipv4hint + ech + ipv6hint。 */
int dns_encode_https(const char *target, uint32_t ttl, const ip_list_t *v4,
                     const ip_list_t *v6, const uint8_t *ech, size_t echlen,
                     uint8_t *out, size_t cap)
{
	size_t off = 0, rdata_start, i;
	struct in_addr a4;
	struct in6_addr a6;
	(void)target;   /* 本代理以 root 为 target，避免额外域名压缩 */
	if (put_rr_head(out, &off, cap, 65, ttl, 0) != 0) return -1;
	rdata_start = off;
	if (put_u16(out, &off, cap, 1) != 0) return -1;   /* SvcPriority=1 */
	if (off >= cap) return -1;
	out[off++] = 0;                                  /* TargetName = root */
	if (put_u16(out, &off, cap, 1) != 0 || put_u16(out, &off, cap, 3) != 0) return -1;
	if (off + 3 > cap) return -1;
	out[off++] = 2; out[off++] = 'h'; out[off++] = '2';   /* alpn="h2" */
	if (v4 && v4->n > 0) {
		if (put_u16(out, &off, cap, 4) != 0 ||
		    put_u16(out, &off, cap, (uint16_t)(v4->n * 4)) != 0) return -1;
		for (i = 0; i < (size_t)v4->n; i++) {
			if (inet_pton(AF_INET, v4->item[i].ip, &a4) != 1 || off + 4 > cap) return -1;
			memcpy(out + off, &a4, 4);
			off += 4;
		}
	}
	if (ech && echlen > 0) {
		if (put_u16(out, &off, cap, 5) != 0 ||
		    put_u16(out, &off, cap, (uint16_t)echlen) != 0) return -1;
		if (off + echlen > cap) return -1;
		memcpy(out + off, ech, echlen);
		off += echlen;
	}
	if (v6 && v6->n > 0) {
		if (put_u16(out, &off, cap, 6) != 0 ||
		    put_u16(out, &off, cap, (uint16_t)(v6->n * 16)) != 0) return -1;
		for (i = 0; i < (size_t)v6->n; i++) {
			if (inet_pton(AF_INET6, v6->item[i].ip, &a6) != 1 || off + 16 > cap) return -1;
			memcpy(out + off, &a6, 16);
			off += 16;
		}
	}
	{
		uint16_t rdlen = (uint16_t)(off - rdata_start);
		out[rdata_start - 2] = (uint8_t)(rdlen >> 8);
		out[rdata_start - 1] = (uint8_t)rdlen;
	}
	return (int)off;
}

/* ---------------- 域名匹配 ---------------- */

/* 精确 + '*.domain' 通配，大小写不敏感。Rust 版 Android 只接管
   linux.do / *.linux.do，这里泛化到 UCI 配置的模式列表。 */
int domain_matches(const char *name, const char *patterns)
{
	/* ★ 原实现每次查询都在栈上分配 16KB pats；musl worker 默认栈有限。
	   改用 GCC __thread：每个 worker 独立，既省栈又不引入跨线程数据竞争。 */
	static __thread char pats[MAX_DOMAINS][256];   /* split_words 固定每槽 256 字节 */
	char lower[DNS_MAX_NAME], patlower[DNS_MAX_NAME];
	int n, i, j;

	if (!name || !*name || !patterns) return 0;
	for (i = 0; name[i]; i++) lower[i] = (char)tolower((unsigned char)name[i]);
	lower[i] = '\0';
	n = split_words(patterns, pats, MAX_DOMAINS);
	for (i = 0; i < n; i++) {
		for (j = 0; pats[i][j]; j++) patlower[j] = (char)tolower((unsigned char)pats[i][j]);
		patlower[j] = '\0';
		if (patlower[0] == '*' && patlower[1] == '.') {
			const char *suffix = patlower + 2;
			size_t sl = strlen(suffix), nl = strlen(lower);
			if (nl > sl && lower[nl - sl - 1] == '.' &&
			    strcmp(lower + nl - sl, suffix) == 0) return 1;
		} else if (strcmp(lower, patlower) == 0) {
			return 1;
		}
	}
	return 0;
}

/* GitHub 系：后缀精确匹配，不用 strstr（否则 notgithub.evil.com 会误判） */
int is_github_domain(const char *name)
{
	static const char *suffixes[] = {
		"github.com", "githubusercontent.com", "githubassets.com", "github.io",
		"githubcopilot.com", "ghcr.io", "githubstatus.com"
	};
	size_t i, nl;
	if (!name) return 0;
	nl = strlen(name);
	for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
		size_t sl = strlen(suffixes[i]);
		if (nl >= sl && strcasecmp(name + nl - sl, suffixes[i]) == 0 &&
		    (nl == sl || name[nl - sl - 1] == '.')) return 1;
	}
	return 0;
}
