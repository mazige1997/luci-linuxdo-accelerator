#include "lac.h"

/* UCI 配置轻量解析：只读我们需要的 section/option/list，不链接 libuci。
   list 项多次出现时拼进同一个 val（空格分隔），调用方自行 split_words。 */

static void unquote(const char *src, char *dst, size_t cap)
{
	const char *p = src;
	size_t n = 0;
	if (*p == '\'' || *p == '"') {
		char q = *p++;
		while (*p && *p != q && n + 1 < cap) {
			if (*p == '\\' && p[1]) p++;
			dst[n++] = *p++;
		}
	} else {
		while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && n + 1 < cap) {
			if (*p == '\\' && p[1]) p++;
			dst[n++] = *p++;
		}
	}
	dst[n] = '\0';
}

int config_load(config_t *cfg, const char *path)
{
	FILE *f;
	/* ★ 4KB 行缓冲放 BSS：config_load 只在启动/命令入口调用，无重入，
	   避免嵌入式栈压力。 */
	static char s_line[4096];
	char *line = s_line;
	cfg_section_t *cur = NULL;

	if (!cfg) return -1;
	memset(cfg, 0, sizeof(*cfg));
	f = fopen(path, "r");
	if (!f) return -1;

	while (fgets(line, sizeof(line), f)) {
		char *p = trim(line);
		char word[64], key[64], val[MAX_CFG_VAL];
		int is_list;

		if (!*p || *p == '#') continue;
		if (strncmp(p, "config", 6) != 0 || (p[6] != ' ' && p[6] != '\t')) {
			if (strncmp(p, "option", 6) != 0 && strncmp(p, "list", 4) != 0) {
				continue;
			}
		}

		if (strncmp(p, "config", 6) == 0) {
			if (cfg->n >= MAX_CFG_SECS) break;
			p = trim(p + 6);
			memset(word, 0, sizeof(word));
			{
				char *q = p;
				size_t n = 0;
				while (*q && *q != ' ' && *q != '\t' && n + 1 < sizeof(word)) word[n++] = *q++;
				word[n] = '\0';
			}
			cur = &cfg->sec[cfg->n++];
			snprintf(cur->type, sizeof(cur->type), "%s", word);
			p = trim(p + strlen(word));
			if (*p) unquote(p, cur->id, sizeof(cur->id));
			continue;
		}

		is_list = (strncmp(p, "list", 4) == 0);
		p = trim(p + (is_list ? 4 : 6));
		{
			char *q = p;
			size_t n = 0;
			while (*q && *q != ' ' && *q != '\t' && n + 1 < sizeof(key)) key[n++] = *q++;
			key[n] = '\0';
		}
		p = trim(p + strlen(key));
		unquote(p, val, sizeof(val));

		if (!cur || !*key) continue;
		{
			int i, found = -1;
			for (i = 0; i < cur->n; i++) {
				if (strcmp(cur->items[i].key, key) == 0) { found = i; break; }
			}
			if (found < 0) {
				if (cur->n >= MAX_CFG_ITEMS) continue;
				found = cur->n++;
				snprintf(cur->items[found].key, sizeof(cur->items[found].key), "%s", key);
				cur->items[found].val[0] = '\0';
			}
			if (is_list && cur->items[found].val[0]) {
				strncat(cur->items[found].val, " ", sizeof(cur->items[found].val) - strlen(cur->items[found].val) - 1);
			}
			strncat(cur->items[found].val, val, sizeof(cur->items[found].val) - strlen(cur->items[found].val) - 1);
		}
	}
	fclose(f);
	return 0;
}

const char *config_get(const config_t *cfg, const char *type, const char *key, const char *def)
{
	int i, j;
	if (!cfg) return def;
	for (i = 0; i < cfg->n; i++) {
		if (strcmp(cfg->sec[i].type, type) != 0) continue;
		for (j = 0; j < cfg->sec[i].n; j++) {
			if (strcmp(cfg->sec[i].items[j].key, key) == 0)
				return cfg->sec[i].items[j].val;
		}
	}
	return def;
}

int config_get_int(const config_t *cfg, const char *type, const char *key, int def)
{
	const char *s = config_get(cfg, type, key, NULL);
	char *end;
	long v;
	if (!s || !*s) return def;
	errno = 0;
	v = strtol(s, &end, 10);
	if (errno == ERANGE || end == s || *end != '\0' || v < INT32_MIN || v > INT32_MAX) return def;
	return (int)v;
}

int config_get_bool(const config_t *cfg, const char *type, const char *key, int def)
{
	const char *s = config_get(cfg, type, key, NULL);
	if (!s) return def;
	if (strcmp(s, "1") == 0 || strcasecmp(s, "true") == 0 || strcasecmp(s, "on") == 0 || strcasecmp(s, "yes") == 0) return 1;
	if (strcmp(s, "0") == 0 || strcasecmp(s, "false") == 0 || strcasecmp(s, "off") == 0 || strcasecmp(s, "no") == 0) return 0;
	return def;
}

const char *config_managed_domains(const config_t *cfg)
{
	const char *s = config_get(cfg, "dns", "managed_domain", "");
	return (s && *s) ? s : DEFAULT_MANAGED_DOMAINS;
}
