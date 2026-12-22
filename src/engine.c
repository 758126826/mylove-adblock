/*
 * young_hosts - DNS ad-blocking daemon (NFQUEUE, raw netlink)
 * Single-file C, no libnetfilter_queue dependency.
 * Only DNS packets (udp/tcp 53, queued by iptables) reach userspace.
 * Fail-open: iptables uses --queue-bypass and queue flag FAIL_OPEN,
 * so if this daemon dies, traffic passes instead of breaking network.
 */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>

#define YH_VERSION "1.1"
#define MAX_DOMAIN 253
#define DEFAULT_QUEUE 42137

/* ---------------- utilities ---------------- */
static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { perror("malloc"); exit(1); }
    return p;
}
static void *xcalloc(size_t n, size_t s) {
    void *p = calloc(n ? n : 1, s ? s : 1);
    if (!p) { perror("calloc"); exit(1); }
    return p;
}
static char *xstrdup(const char *s) {
    char *p = strdup(s);
    if (!p) { perror("strdup"); exit(1); }
    return p;
}
static uint32_t fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}
static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    return s;
}

/* ---------------- domain handling ---------------- */
/* Validate + normalize (lowercase, strip trailing dot) into out.
 * Returns 1 if valid blockable domain. Rejects IPs, single labels,
 * wildcards, paths, ports. Underscore allowed (seen in ad SDK names). */
int normalize_domain(const char *in, char *out, size_t outsz) {
    if (!in || !out || outsz < 4) return 0;
    size_t len = strlen(in);
    if (len == 0 || len > MAX_DOMAIN) return 0;
    if (len >= outsz) return 0;
    for (size_t i = 0; i < len; i++) out[i] = tolower((unsigned char)in[i]);
    out[len] = 0;
    if (len > 1 && out[len - 1] == '.') out[--len] = 0;
    if (!strchr(out, '.')) return 0;
    /* reject IPv4 literal */
    struct in_addr a4;
    if (inet_pton(AF_INET, out, &a4) == 1) return 0;
    int label_len = 0, labels = 0, tld_all_digit = 1;
    const char *tld = strrchr(out, '.') + 1;
    for (const char *p = tld; *p; p++) if (!isdigit((unsigned char)*p)) tld_all_digit = 0;
    if (tld_all_digit) return 0;
    for (size_t i = 0; i <= len; i++) {
        char c = out[i];
        if (c == '.' || c == 0) {
            if (label_len == 0 || label_len > 63) return 0;
            if (out[i - label_len] == '-' || out[i - 1] == '-') return 0;
            labels++; label_len = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            label_len++;
        } else return 0;
    }
    return labels >= 2;
}

/* ---------------- string set (open addressing) ---------------- */
typedef struct {
    char **slots;
    size_t cap, count;
} StrSet;

void set_init(StrSet *s) { s->cap = 1024; s->count = 0; s->slots = xcalloc(s->cap, sizeof(char *)); }
void set_free(StrSet *s) {
    if (!s->slots) return;
    for (size_t i = 0; i < s->cap; i++) free(s->slots[i]);
    free(s->slots); s->slots = NULL; s->cap = s->count = 0;
}
static void set_grow(StrSet *s) {
    size_t ncap = s->cap * 2;
    char **nslots = xcalloc(ncap, sizeof(char *));
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->slots[i]) continue;
        size_t j = fnv1a(s->slots[i]) & (ncap - 1);
        while (nslots[j]) j = (j + 1) & (ncap - 1);
        nslots[j] = s->slots[i];
    }
    free(s->slots); s->slots = nslots; s->cap = ncap;
}
/* returns 1 if newly inserted, 0 if already present */
int set_insert(StrSet *s, const char *str) {
    if (!s->slots) set_init(s);
    if ((s->count + 1) * 10 > s->cap * 7) set_grow(s);
    size_t j = fnv1a(str) & (s->cap - 1);
    while (s->slots[j]) {
        if (strcmp(s->slots[j], str) == 0) return 0;
        j = (j + 1) & (s->cap - 1);
    }
    s->slots[j] = xstrdup(str);
    s->count++;
    return 1;
}
int set_contains(const StrSet *s, const char *str) {
    if (!s->slots || s->count == 0) return 0;
    size_t j = fnv1a(str) & (s->cap - 1);
    while (s->slots[j]) {
        if (strcmp(s->slots[j], str) == 0) return 1;
        j = (j + 1) & (s->cap - 1);
    }
    return 0;
}
/* Suffix match: domain or any parent (down to 2 labels) in set. */
int set_suffix_match(const StrSet *s, const char *domain) {
    const char *p = domain;
    while (strchr(p, '.')) {
        if (set_contains(s, p)) return 1;
        p = strchr(p, '.') + 1;
    }
    return 0;
}
/* 1 if a strict parent of domain is in set (domain redundant under suffix match) */
int set_parent_match(const StrSet *s, const char *domain) {
    const char *dot = strchr(domain, '.');
    if (!dot) return 0;
    return set_suffix_match(s, dot + 1);
}

typedef struct {
    StrSet black, white;
} Rules;

void rules_init(Rules *r) { set_init(&r->black); set_init(&r->white); }
void rules_free(Rules *r) { set_free(&r->black); set_free(&r->white); }
/* whitelist (absolute) wins over blacklist */
int rules_is_blocked(const Rules *r, const char *domain) {
    if (set_suffix_match(&r->white, domain)) return 0;
    return set_suffix_match(&r->black, domain);
}

/* ---------------- rule line parsing ---------------- */
typedef struct {
    long input_lines, parsed_black, parsed_white, duplicates,
         skipped, invalid, white_removed, suffix_redundant;
} MergeStats;

static int is_block_ip(const char *tok) {
    return strcmp(tok, "0.0.0.0") == 0 || strcmp(tok, "127.0.0.1") == 0 ||
           strcmp(tok, "::") == 0 || strcmp(tok, "::1") == 0;
}
static int looks_like_ip(const char *tok) {
    struct in_addr a4; struct in6_addr a6;
    return inet_pton(AF_INET, tok, &a4) == 1 || inet_pton(AF_INET6, tok, &a6) == 1;
}

/* Parse one non-hosts rule token (plain / ||domain^ / @@...).
 * On success fills domain, sets *is_white, returns 1. */
int parse_rule_token(const char *tok_in, char *domain, size_t dsz, int *is_white) {
    char buf[512];
    if (!tok_in || strlen(tok_in) >= sizeof(buf)) return 0;
    strcpy(buf, tok_in);
    char *t = trim(buf);
    *is_white = 0;
    if (t[0] == '@' && t[1] == '@') { *is_white = 1; t += 2; }
    if (t[0] == '|' && t[1] == '|') t += 2;
    else if (t[0] == '|' || t[0] == '*') return 0;
    /* strip AdGuard options / separator / path */
    for (char *p = t; *p; p++) {
        if (*p == '^' || *p == '$' || *p == '/' || *p == ':' || *p == '#') { *p = 0; break; }
    }
    if (strchr(t, '*')) return 0;
    return normalize_domain(t, domain, dsz);
}

/* Feed one line into rules. Returns: 1 parsed, 0 skipped/comment, -1 invalid.
 * Handles hosts lines with multiple hostnames. */
int rules_add_line(Rules *r, const char *line_in, MergeStats *st) {
    char buf[2048];
    if (!line_in || strlen(line_in) >= sizeof(buf)) { if (st) st->invalid++; return -1; }
    strcpy(buf, line_in);
    char *line = trim(buf);
    if (!*line || line[0] == '#' || line[0] == '!' || line[0] == '[' ||
        line[0] == ';') { if (st) st->skipped++; return 0; }
    /* strip inline comment (space + #) for hosts/plain lines */
    if (line[0] != '@' && line[0] != '|') {
        char *hash = strstr(line, " #");
        if (hash) *hash = 0;
        line = trim(line);
        if (!*line) { if (st) st->skipped++; return 0; }
    }
    if (strstr(line, "##") || strstr(line, "#@#") || strstr(line, "#$#")) {
        if (st) st->skipped++;
        return 0; /* cosmetic rules: not DNS */
    }
    /* tokenize copy for hosts detection */
    char tokbuf[2048]; strcpy(tokbuf, line);
    char *save = NULL;
    char *first = strtok_r(tokbuf, " \t", &save);
    if (!first) { if (st) st->skipped++; return 0; }
    if (looks_like_ip(first)) {
        if (!is_block_ip(first)) { if (st) st->skipped++; return 0; } /* redirect: not blocking */
        int any = 0;
        char *tok;
        while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
            if (tok[0] == '#') break;
            char dom[MAX_DOMAIN + 1];
            if (!normalize_domain(tok, dom, sizeof(dom))) { if (st) st->invalid++; continue; }
            if (strcmp(dom, "localhost") == 0) continue;
            any = 1;
            if (set_insert(&r->black, dom)) { if (st) st->parsed_black++; }
            else if (st) st->duplicates++;
        }
        return any ? 1 : 0;
    }
    /* single-token formats; extra tokens mean not a plain rule */
    char dom[MAX_DOMAIN + 1]; int white = 0;
    if (!parse_rule_token(first, dom, sizeof(dom), &white)) {
        if (st) st->invalid++;
        return -1;
    }
    StrSet *set = white ? &r->white : &r->black;
    if (set_insert(set, dom)) { if (st) { if (white) st->parsed_white++; else st->parsed_black++; } }
    else if (st) st->duplicates++;
    return 1;
}

int rules_load_file(Rules *r, const char *path, MergeStats *st) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char *line = NULL; size_t cap = 0; ssize_t n;
    while ((n = getline(&line, &cap, f)) >= 0) {
        if (st) st->input_lines++;
        rules_add_line(r, line, st);
    }
    free(line); fclose(f);
    return 0;
}

/* Remove black entries covered by whitelist, then suffix-minimize both sets.
 * Returns new Rules via out (caller frees). Updates stats. */
void rules_minimize(const Rules *in, Rules *out, MergeStats *st) {
    rules_init(out);
    for (size_t i = 0; i < in->white.cap; i++) {
        const char *d = in->white.slots[i];
        if (!d) continue;
        if (set_parent_match(&in->white, d)) { if (st) st->suffix_redundant++; continue; }
        set_insert(&out->white, d);
    }
    for (size_t i = 0; i < in->black.cap; i++) {
        const char *d = in->black.slots[i];
        if (!d) continue;
        if (set_suffix_match(&in->white, d)) { if (st) st->white_removed++; continue; }
        if (set_parent_match(&in->black, d)) { if (st) st->suffix_redundant++; continue; }
        set_insert(&out->black, d);
    }
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static int write_set_sorted(FILE *f, const StrSet *s, const char *prefix) {
    if (s->count == 0) return 0;
    char **arr = xmalloc(s->count * sizeof(char *));
    size_t n = 0;
    for (size_t i = 0; i < s->cap; i++) if (s->slots[i]) arr[n++] = s->slots[i];
    qsort(arr, n, sizeof(char *), cmp_str);
    for (size_t i = 0; i < n; i++) fprintf(f, "%s%s\n", prefix, arr[i]);
    free(arr);
    return 0;
}
/* Atomic write: tmp + rename */
int rules_write_file(const Rules *r, const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "# young_hosts merged rules: black=%zu white=%zu\n",
            r->black.count, r->white.count);
    write_set_sorted(f, &r->white, "@@");
    write_set_sorted(f, &r->black, "");
    if (fclose(f) != 0) { unlink(tmp); return -1; }
    chmod(tmp, 0644);
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

/* ---------------- config ---------------- */
typedef struct {
    int scope_apps;      /* 0=global (allow list exempts), 1=apps (only listed) */
    int block_quic;
    int log_enabled;
    int response_nxdomain; /* 0=zero address, 1=NXDOMAIN */
    int queue_num;
    int profile_full;      /* 0=light seed rules, 1=full merged rules */
} Config;
void config_defaults(Config *c) {
    c->scope_apps = 0; c->block_quic = 1; c->log_enabled = 0;
    c->response_nxdomain = 0; c->queue_num = DEFAULT_QUEUE; c->profile_full = 0;
}
int config_load(Config *c, const char *path) {
    config_defaults(c);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *t = trim(line);
        if (!*t || *t == '#') continue;
        char *eq = strchr(t, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = trim(t), *v = trim(eq + 1);
        if (strcmp(k, "scope") == 0) c->scope_apps = (strcmp(v, "apps") == 0);
        else if (strcmp(k, "block_quic") == 0) c->block_quic = atoi(v) != 0;
        else if (strcmp(k, "log") == 0) c->log_enabled = atoi(v) != 0;
        else if (strcmp(k, "response") == 0) c->response_nxdomain = (strcmp(v, "nxdomain") == 0);
        else if (strcmp(k, "queue") == 0) { int q = atoi(v); if (q > 0 && q < 65536) c->queue_num = q; }
        else if (strcmp(k, "profile") == 0) c->profile_full = (strcmp(v, "full") == 0);
    }
    fclose(f);
    return 0;
}
int config_save(const Config *c, const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "scope=%s\nblock_quic=%d\nlog=%d\nresponse=%s\nqueue=%d\nprofile=%s\n",
            c->scope_apps ? "apps" : "global", c->block_quic, c->log_enabled,
            c->response_nxdomain ? "nxdomain" : "zero", c->queue_num,
            c->profile_full ? "full" : "light");
    if (fclose(f) != 0) { unlink(tmp); return -1; }
    chmod(tmp, 0644);
    return rename(tmp, path);
}

/* ---------------- UID lists (per-app scope) ---------------- */
typedef struct { uint32_t *v; size_t n, cap; } UidList;
static void uidlist_add(UidList *l, uint32_t uid) {
    for (size_t i = 0; i < l->n; i++) if (l->v[i] == uid) return;
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 16;
        l->v = realloc(l->v, l->cap * sizeof(uint32_t));
        if (!l->v) { perror("realloc"); exit(1); }
    }
    l->v[l->n++] = uid;
}
int uidlist_contains(const UidList *l, uint32_t uid) {
    for (size_t i = 0; i < l->n; i++) if (l->v[i] == uid) return 1;
    return 0;
}
/* packages.list line: "pkg.name uid ..." ; app list file: one pkg or uid per line */
int uidlist_load(UidList *l, const char *apps_path, const char *packages_path) {
    l->v = NULL; l->n = l->cap = 0;
    FILE *f = fopen(apps_path, "r");
    if (!f) return -1;
    /* read wanted package names */
    char (*pkgs)[256] = NULL; size_t npkg = 0, capp = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *t = trim(line);
        if (!*t || *t == '#') continue;
        char *end = NULL;
        long uid = strtol(t, &end, 10);
        if (end && *end == 0 && uid >= 0) { uidlist_add(l, (uint32_t)uid); continue; }
        if (npkg == capp) {
            capp = capp ? capp * 2 : 16;
            pkgs = realloc(pkgs, capp * sizeof(*pkgs));
            if (!pkgs) { perror("realloc"); exit(1); }
        }
        snprintf(pkgs[npkg], 256, "%s", t); npkg++;
    }
    fclose(f);
    if (npkg == 0) { free(pkgs); return 0; }
    FILE *pf = fopen(packages_path, "r");
    if (!pf) { free(pkgs); return -1; }
    while (fgets(line, sizeof(line), pf)) {
        char pkg[256]; long uid;
        if (sscanf(line, "%255s %ld", pkg, &uid) != 2) continue;
        for (size_t i = 0; i < npkg; i++)
            if (strcmp(pkgs[i], pkg) == 0) { uidlist_add(l, (uint32_t)uid); break; }
    }
    fclose(pf); free(pkgs);
    return 0;
}
int should_intercept(const Config *c, const UidList *allow,
                     const UidList *block, uint32_t uid, int uid_known) {
    if (!uid_known) return !c->scope_apps; /* global: intercept; apps: cannot attribute */
    if (c->scope_apps) return uidlist_contains(block, uid);
    return !uidlist_contains(allow, uid);
}

/* ---------------- verdict cache ---------------- */
#define CACHE_CAP 8192
typedef struct { char *domain; int8_t blocked; } CacheEntry;
typedef struct { CacheEntry e[CACHE_CAP]; size_t count; } Cache;
void cache_clear(Cache *c) {
    for (size_t i = 0; i < CACHE_CAP; i++) { free(c->e[i].domain); c->e[i].domain = NULL; }
    c->count = 0;
}
int cache_get(Cache *c, const char *domain, int *blocked) {
    size_t j = fnv1a(domain) & (CACHE_CAP - 1);
    while (c->e[j].domain) {
        if (strcmp(c->e[j].domain, domain) == 0) { *blocked = c->e[j].blocked; return 1; }
        j = (j + 1) & (CACHE_CAP - 1);
    }
    return 0;
}
void cache_put(Cache *c, const char *domain, int blocked) {
    if (c->count > CACHE_CAP * 7 / 10) cache_clear(c);
    size_t j = fnv1a(domain) & (CACHE_CAP - 1);
    while (c->e[j].domain) {
        if (strcmp(c->e[j].domain, domain) == 0) { c->e[j].blocked = blocked; return; }
        j = (j + 1) & (CACHE_CAP - 1);
    }
    c->e[j].domain = xstrdup(domain);
    c->e[j].blocked = blocked;
    c->count++;
}

/* ---------------- DNS ---------------- */
/* Parse first question. Returns 1 on success. */
int dns_parse_question(const uint8_t *buf, size_t len, char *qname, size_t qsz,
                       uint16_t *qtype, uint16_t *qclass, size_t *question_end) {
    if (len < 12) return 0;
    uint16_t flags = (buf[2] << 8) | buf[3];
    if (flags & 0x8000) return 0; /* response, not query */
    uint16_t qd = (buf[4] << 8) | buf[5];
    if (qd < 1) return 0;
    size_t pos = 12, out = 0;
    while (1) {
        if (pos >= len) return 0;
        uint8_t lab = buf[pos++];
        if (lab == 0) break;
        if (lab & 0xC0) return 0; /* compression in question: reject */
        if (pos + lab > len) return 0;
        if (out > 0) { if (out + 1 >= qsz) return 0; qname[out++] = '.'; }
        if (out + lab >= qsz) return 0;
        for (int i = 0; i < lab; i++) qname[out++] = tolower(buf[pos + i]);
        pos += lab;
        if (out > MAX_DOMAIN) return 0;
    }
    qname[out] = 0;
    if (pos + 4 > len) return 0;
    *qtype = (buf[pos] << 8) | buf[pos + 1];
    *qclass = (buf[pos + 2] << 8) | buf[pos + 3];
    *question_end = pos + 4;
    return out > 0;
}
/* Build response into out. Returns length or 0. */
size_t dns_build_response(const uint8_t *query, size_t qlen, uint16_t qtype,
                          int nxdomain_mode, uint8_t *out, size_t outsz) {
    char qname[MAX_DOMAIN + 1]; uint16_t qt, qc; size_t qend;
    if (!dns_parse_question(query, qlen, qname, sizeof(qname), &qt, &qc, &qend)) return 0;
    int answer = 0, rcode = 0;
    if (nxdomain_mode) rcode = 3;
    else if (qtype == 1 || qtype == 28) answer = 1; /* A / AAAA zero address */
    else rcode = 3; /* other types: NXDOMAIN */
    size_t need = qend + (answer ? (qtype == 1 ? 16 : 28) : 0);
    if (need > outsz) return 0;
    memcpy(out, query, qend);
    uint16_t flags = (query[2] << 8) | query[3];
    flags = 0x8000 | (flags & 0x7800) | (flags & 0x0100) | 0x0080 | rcode; /* QR, opcode, RD, RA */
    out[2] = flags >> 8; out[3] = flags & 0xff;
    out[4] = 0; out[5] = 1;                 /* qdcount */
    out[6] = 0; out[7] = answer ? 1 : 0;    /* ancount */
    out[8] = out[9] = out[10] = out[11] = 0;
    if (answer) {
        uint8_t *p = out + qend;
        *p++ = 0xC0; *p++ = 0x0C;           /* name pointer to question */
        *p++ = qtype >> 8; *p++ = qtype & 0xff;
        *p++ = 0; *p++ = 1;                /* class IN */
        *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 60; /* TTL */
        if (qtype == 1) { *p++ = 0; *p++ = 4; memset(p, 0, 4); p += 4; }
        else { *p++ = 0; *p++ = 16; memset(p, 0, 16); p += 16; }
    }
    return need;
}
uint16_t ip_checksum(const void *data, size_t len) {
    const uint8_t *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += (p[0] << 8) | p[1]; p += 2; len -= 2; }
    if (len) sum += p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return htons(~sum & 0xffff);
}
static uint16_t udp_checksum_v4(uint32_t src, uint32_t dst,
                                const uint8_t *udp, size_t len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src, 4); memcpy(pseudo + 4, &dst, 4);
    pseudo[8] = 0; pseudo[9] = IPPROTO_UDP;
    pseudo[10] = len >> 8; pseudo[11] = len & 0xff;
    uint32_t sum = 0;
    const uint8_t *parts[2] = { pseudo, udp };
    size_t lens[2] = { 12, len };
    for (int k = 0; k < 2; k++) {
        const uint8_t *p = parts[k]; size_t n = lens[k];
        while (n > 1) { sum += (p[0] << 8) | p[1]; p += 2; n -= 2; }
        if (n) sum += p[0] << 8;
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    uint16_t r = ~sum & 0xffff;
    return htons(r ? r : 0xffff);
}
static uint16_t udp_checksum_v6(const struct in6_addr *src,
                                const struct in6_addr *dst,
                                const uint8_t *udp, size_t len) {
    uint32_t sum = 0;
    const uint8_t *addrs[2] = { src->s6_addr, dst->s6_addr };
    for (int k = 0; k < 2; k++) {
        const uint8_t *p = addrs[k];
        for (int i = 0; i < 16; i += 2) sum += (p[i] << 8) | p[i + 1];
    }
    sum += (len >> 16) + (len & 0xffff) + IPPROTO_UDP;
    const uint8_t *p = udp; size_t n = len;
    while (n > 1) { sum += (p[0] << 8) | p[1]; p += 2; n -= 2; }
    if (n) sum += p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    uint16_t r = ~sum & 0xffff;
    return htons(r ? r : 0xffff);
}

/* ---------------- IP packet parsing ---------------- */
typedef struct {
    int version;            /* 4 or 6 */
    int proto;              /* IPPROTO_UDP / TCP */
    struct in_addr src4, dst4;
    struct in6_addr src6, dst6;
    uint16_t sport, dport;  /* host order */
    const uint8_t *payload;
    size_t payload_len;
} PacketInfo;

int packet_parse(const uint8_t *buf, size_t len, PacketInfo *pi) {
    memset(pi, 0, sizeof(*pi));
    if (len < 1) return 0;
    pi->version = buf[0] >> 4;
    const uint8_t *l4 = NULL; size_t l4len = 0;
    if (pi->version == 4) {
        if (len < 20) return 0;
        size_t ihl = (buf[0] & 0x0f) * 4;
        if (ihl < 20 || ihl > len) return 0;
        uint16_t tot = (buf[2] << 8) | buf[3];
        if (tot > len) tot = len;
        if (tot < ihl) return 0;
        uint16_t frag = (buf[6] << 8) | buf[7];
        if (frag & 0x3fff) return 0; /* fragmented: cannot parse, caller accepts */
        pi->proto = buf[9];
        memcpy(&pi->src4, buf + 12, 4);
        memcpy(&pi->dst4, buf + 16, 4);
        l4 = buf + ihl; l4len = tot - ihl;
    } else if (pi->version == 6) {
        if (len < 40) return 0;
        uint16_t plen = (buf[4] << 8) | buf[5];
        size_t total = 40 + (size_t)plen;
        if (total > len) total = len;
        pi->proto = buf[6];
        memcpy(&pi->src6, buf + 8, 16);
        memcpy(&pi->dst6, buf + 24, 16);
        size_t off = 40;
        int hops = 0;
        while (pi->proto == 0 || pi->proto == 43 || pi->proto == 60 ||
               pi->proto == 44 || pi->proto == 51) {
            if (pi->proto == 44) return 0; /* fragment */
            if (off + 2 > total || hops++ > 8) return 0;
            int next = buf[off];
            size_t extlen = (pi->proto == 51) ? (buf[off + 1] + 2) * 4
                                              : (buf[off + 1] + 1) * 8;
            if (off + extlen > total) return 0;
            pi->proto = next; off += extlen;
        }
        l4 = buf + off; l4len = total - off;
    } else return 0;
    if (pi->proto == IPPROTO_UDP) {
        if (l4len < 8) return 0;
        pi->sport = (l4[0] << 8) | l4[1];
        pi->dport = (l4[2] << 8) | l4[3];
        uint16_t ulen = (l4[4] << 8) | l4[5];
        if (ulen < 8) return 0;
        if (ulen > l4len) ulen = l4len;
        pi->payload = l4 + 8;
        pi->payload_len = ulen - 8;
        return 1;
    }
    if (pi->proto == IPPROTO_TCP) {
        if (l4len < 20) return 0;
        size_t thl = (l4[12] >> 4) * 4;
        if (thl < 20 || thl > l4len) return 0;
        pi->sport = (l4[0] << 8) | l4[1];
        pi->dport = (l4[2] << 8) | l4[3];
        pi->payload = l4 + thl;
        pi->payload_len = l4len - thl;
        return 1;
    }
    return 0;
}
/* Build full IPv4+UDP packet (for raw send + tests). Returns length. */
size_t build_ipv4_udp(struct in_addr src, struct in_addr dst,
                      uint16_t sport, uint16_t dport,
                      const uint8_t *payload, size_t plen,
                      uint8_t *out, size_t outsz) {
    size_t total = 20 + 8 + plen;
    if (total > outsz || total > 65535) return 0;
    memset(out, 0, total);
    out[0] = 0x45;
    out[2] = total >> 8; out[3] = total & 0xff;
    out[8] = 64; out[9] = IPPROTO_UDP;
    memcpy(out + 12, &src, 4); memcpy(out + 16, &dst, 4);
    uint16_t c = ip_checksum(out, 20);
    memcpy(out + 10, &c, 2);
    uint8_t *u = out + 20;
    u[0] = sport >> 8; u[1] = sport & 0xff;
    u[2] = dport >> 8; u[3] = dport & 0xff;
    size_t ulen = 8 + plen;
    u[4] = ulen >> 8; u[5] = ulen & 0xff;
    memcpy(u + 8, payload, plen);
    uint16_t uc = udp_checksum_v4(src.s_addr, dst.s_addr, u, ulen);
    memcpy(u + 6, &uc, 2);
    return total;
}
/* Build UDP segment with v6 checksum (kernel adds IPv6 header on raw send). */
size_t build_udp_v6(const struct in6_addr *src, const struct in6_addr *dst,
                    uint16_t sport, uint16_t dport,
                    const uint8_t *payload, size_t plen,
                    uint8_t *out, size_t outsz) {
    size_t ulen = 8 + plen;
    if (ulen > outsz) return 0;
    memset(out, 0, ulen);
    out[0] = sport >> 8; out[1] = sport & 0xff;
    out[2] = dport >> 8; out[3] = dport & 0xff;
    out[4] = ulen >> 8; out[5] = ulen & 0xff;
    memcpy(out + 8, payload, plen);
    uint16_t uc = udp_checksum_v6(src, dst, out, ulen);
    memcpy(out + 6, &uc, 2);
    return ulen;
}

/* ---------------- daemon ---------------- */
typedef struct {
    char data_dir[512];
    Config cfg;
    Rules rules;
    UidList allow_uids, block_uids;
    Cache cache;
    int nl_sock, raw4, raw6;
    long stat_queries, stat_blocked, stat_allowed, stat_errors;
    time_t started, last_state_write;
    FILE *logf;
} Daemon;

static volatile sig_atomic_t g_reload = 0, g_stop = 0, g_stats = 0;
static void on_signal(int sig) {
    if (sig == SIGHUP) g_reload = 1;
    else if (sig == SIGUSR1) g_stats = 1;
    else g_stop = 1;
}
static void path_join(char *out, size_t sz, const char *dir, const char *name) {
    snprintf(out, sz, "%s/%s", dir, name);
}
static void daemon_write_state(Daemon *d) {
    char path[640], tmp[700];
    path_join(path, sizeof(path), d->data_dir, "runtime.state");
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "pid=%ld\nstarted=%lld\nblack=%zu\nwhite=%zu\nqueries=%ld\n"
               "blocked=%ld\nallowed=%ld\nerrors=%ld\nscope=%s\nblock_quic=%d\nlog=%d\nprofile=%s\n",
            (long)getpid(), (long long)d->started,
            d->rules.black.count, d->rules.white.count,
            d->stat_queries, d->stat_blocked, d->stat_allowed, d->stat_errors,
            d->cfg.scope_apps ? "apps" : "global", d->cfg.block_quic,
            d->cfg.log_enabled, d->cfg.profile_full ? "full" : "light");
    fclose(f);
    rename(tmp, path);
    d->last_state_write = time(NULL);
}
/* Load profile rules file; fall back to legacy rules.txt, then the other
 * profile, so a missing full file never leaves the engine rule-less. */
static int load_profile_rules(Rules *r, const char *data_dir, int profile_full) {
    char path[640];
    const char *primary = profile_full ? "rules_full.txt" : "rules_light.txt";
    const char *other = profile_full ? "rules_light.txt" : "rules_full.txt";
    path_join(path, sizeof(path), data_dir, primary);
    if (rules_load_file(r, path, NULL) == 0) return 0;
    path_join(path, sizeof(path), data_dir, "rules.txt");
    if (rules_load_file(r, path, NULL) == 0) return 0;
    path_join(path, sizeof(path), data_dir, other);
    return rules_load_file(r, path, NULL);
}
static int daemon_load_all(Daemon *d) {
    char path[640];
    path_join(path, sizeof(path), d->data_dir, "config.conf");
    config_load(&d->cfg, path);
    Rules fresh; rules_init(&fresh);
    path_join(path, sizeof(path), d->data_dir, "rules.txt");
    int have_rules = rules_load_file(&fresh, path, NULL) == 0;
    path_join(path, sizeof(path), d->data_dir, "custom_rules.txt");
    rules_load_file(&fresh, path, NULL); /* optional */
    rules_free(&d->rules);
    d->rules = fresh;
    cache_clear(&d->cache);
    free(d->allow_uids.v); free(d->block_uids.v);
    char apps[640];
    path_join(apps, sizeof(apps), d->data_dir, "allow_apps.txt");
    uidlist_load(&d->allow_uids, apps, "/data/system/packages.list");
    path_join(apps, sizeof(apps), d->data_dir, "block_apps.txt");
    uidlist_load(&d->block_uids, apps, "/data/system/packages.list");
    if (d->logf) { fclose(d->logf); d->logf = NULL; }
    if (d->cfg.log_enabled) {
        path_join(path, sizeof(path), d->data_dir, "dns.log");
        d->logf = fopen(path, "a");
    }
    daemon_write_state(d);
    return have_rules ? 0 : -1;
}
static void daemon_log(Daemon *d, const char *domain, int blocked, uint32_t uid) {
    if (!d->logf) return;
    fprintf(d->logf, "%lld %s %s uid=%" PRIu32 "\n", (long long)time(NULL),
            blocked ? "BLOCK" : "ALLOW", domain, uid);
    fflush(d->logf);
}

/* --- NFQUEUE raw netlink --- */
static int nl_add_attr(uint8_t *buf, size_t bufsz, size_t *off,
                       uint16_t type, const void *data, size_t len) {
    size_t attr_len = sizeof(struct nlattr) + len;
    size_t padded = (attr_len + 3) & ~3u;
    if (*off + padded > bufsz) return -1;
    struct nlattr *a = (struct nlattr *)(buf + *off);
    a->nla_type = type;
    a->nla_len = attr_len;
    memset(buf + *off, 0, padded);
    a->nla_type = type; a->nla_len = attr_len;
    if (len) memcpy(buf + *off + sizeof(struct nlattr), data, len);
    *off += padded;
    return 0;
}
static int nfq_send_config(int sock, uint16_t queue, uint8_t cmd, uint16_t pf,
                           const void *extra_attr, size_t extra_len, uint16_t extra_type) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = 1;
    struct nfgenmsg *nfgen = (struct nfgenmsg *)(buf + sizeof(*nlh));
    nfgen->nfgen_family = AF_UNSPEC;
    nfgen->version = NFNETLINK_V0;
    nfgen->res_id = htons(queue);
    size_t off = sizeof(*nlh) + sizeof(*nfgen);
    if (cmd != NFQNL_CFG_CMD_NONE) {
        struct nfqnl_msg_config_cmd c;
        memset(&c, 0, sizeof(c));
        c.command = cmd; c.pf = htons(pf);
        if (nl_add_attr(buf, sizeof(buf), &off, NFQA_CFG_CMD, &c, sizeof(c)) < 0) return -1;
    }
    if (extra_attr && nl_add_attr(buf, sizeof(buf), &off, extra_type, extra_attr, extra_len) < 0)
        return -1;
    nlh->nlmsg_len = off;
    struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    return sendto(sock, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0 ? -1 : 0;
}
static int nfq_setup(Daemon *d) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (s < 0) return -1;
    struct sockaddr_nl addr; memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(s); return -1; }
    uint16_t q = (uint16_t)d->cfg.queue_num;
    nfq_send_config(s, 0, NFQNL_CFG_CMD_PF_BIND, AF_INET, NULL, 0, 0);
    nfq_send_config(s, 0, NFQNL_CFG_CMD_PF_BIND, AF_INET6, NULL, 0, 0);
    if (nfq_send_config(s, q, NFQNL_CFG_CMD_BIND, 0, NULL, 0, 0) < 0) { close(s); return -1; }
    struct nfqnl_msg_config_params params;
    memset(&params, 0, sizeof(params));
    params.copy_range = htonl(0xffff);
    params.copy_mode = NFQNL_COPY_PACKET;
    nfq_send_config(s, q, NFQNL_CFG_CMD_NONE, 0, &params, sizeof(params), NFQA_CFG_PARAMS);
    uint32_t maxlen = htonl(1024);
    nfq_send_config(s, q, NFQNL_CFG_CMD_NONE, 0, &maxlen, 4, NFQA_CFG_QUEUE_MAXLEN);
    /* request UID/GID per packet + fail-open at queue level */
    uint8_t buf[512]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    struct nfgenmsg *nfgen = (struct nfgenmsg *)(buf + sizeof(*nlh));
    nfgen->nfgen_family = AF_UNSPEC; nfgen->version = NFNETLINK_V0;
    nfgen->res_id = htons(q);
    size_t off = sizeof(*nlh) + sizeof(*nfgen);
    uint32_t mask = htonl(NFQA_CFG_F_UID_GID | NFQA_CFG_F_FAIL_OPEN);
    uint32_t flags = mask;
    nl_add_attr(buf, sizeof(buf), &off, NFQA_CFG_MASK, &mask, 4);
    nl_add_attr(buf, sizeof(buf), &off, NFQA_CFG_FLAGS, &flags, 4);
    nlh->nlmsg_len = off;
    struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst)); dst.nl_family = AF_NETLINK;
    sendto(s, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst));
    d->nl_sock = s;
    return 0;
}
static void nfq_verdict(Daemon *d, uint32_t packet_id, uint32_t verdict) {
    uint8_t buf[256]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    struct nfgenmsg *nfgen = (struct nfgenmsg *)(buf + sizeof(*nlh));
    nfgen->nfgen_family = AF_UNSPEC; nfgen->version = NFNETLINK_V0;
    nfgen->res_id = htons((uint16_t)d->cfg.queue_num);
    size_t off = sizeof(*nlh) + sizeof(*nfgen);
    struct nfqnl_msg_verdict_hdr vh;
    vh.verdict = htonl(verdict); vh.id = htonl(packet_id);
    nl_add_attr(buf, sizeof(buf), &off, NFQA_VERDICT_HDR, &vh, sizeof(vh));
    nlh->nlmsg_len = off;
    struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst)); dst.nl_family = AF_NETLINK;
    sendto(d->nl_sock, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst));
}

/* Forge DNS response back to the querying socket. Returns 0 on success. */
static int forge_response(Daemon *d, const PacketInfo *pi,
                          const uint8_t *dns_resp, size_t resp_len) {
    if (pi->version == 4) {
        if (d->raw4 < 0) return -1;
        uint8_t pkt[2048];
        size_t n = build_ipv4_udp(pi->dst4, pi->src4, pi->dport, pi->sport,
                                  dns_resp, resp_len, pkt, sizeof(pkt));
        if (!n) return -1;
        struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET; dst.sin_addr = pi->src4;
        return sendto(d->raw4, pkt, n, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0 ? -1 : 0;
    }
    if (d->raw6 < 0) return -1;
    uint8_t seg[2048];
    size_t n = build_udp_v6(&pi->dst6, &pi->src6, pi->dport, pi->sport,
                            dns_resp, resp_len, seg, sizeof(seg));
    if (!n) return -1;
    struct sockaddr_in6 dst; memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6; dst.sin6_addr = pi->src6;
    /* set source address to the DNS server the app queried */
    struct in6_pktinfo pktinfo; memset(&pktinfo, 0, sizeof(pktinfo));
    pktinfo.ipi6_addr = pi->dst6;
    char cbuf[CMSG_SPACE(sizeof(pktinfo))];
    struct iovec iov = { seg, n };
    struct msghdr msg; memset(&msg, 0, sizeof(msg));
    msg.msg_name = &dst; msg.msg_namelen = sizeof(dst);
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = IPPROTO_IPV6;
    cmsg->cmsg_type = IPV6_PKTINFO;
    cmsg->cmsg_len = CMSG_LEN(sizeof(pktinfo));
    memcpy(CMSG_DATA(cmsg), &pktinfo, sizeof(pktinfo));
    return sendmsg(d->raw6, &msg, 0) < 0 ? -1 : 0;
}

static void handle_packet(Daemon *d, uint32_t packet_id,
                          const uint8_t *payload, size_t len,
                          uint32_t uid, int uid_known) {
    PacketInfo pi;
    if (!packet_parse(payload, len, &pi) || pi.dport != 53) {
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    const uint8_t *dns = pi.payload;
    size_t dns_len = pi.payload_len;
    if (pi.proto == IPPROTO_TCP) {
        /* TCP DNS: 2-byte length prefix; segmented streams may not parse.
         * Limitation: blocked queries are DROPped (client retries/fails),
         * no forged response over TCP. */
        if (dns_len < 2) { nfq_verdict(d, packet_id, NF_ACCEPT); return; }
        size_t mlen = (dns[0] << 8) | dns[1];
        if (mlen > dns_len - 2) mlen = dns_len - 2;
        dns += 2; dns_len = mlen;
    }
    char qname[MAX_DOMAIN + 1]; uint16_t qtype, qclass; size_t qend;
    if (!dns_parse_question(dns, dns_len, qname, sizeof(qname), &qtype, &qclass, &qend)) {
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    d->stat_queries++;
    if (!should_intercept(&d->cfg, &d->allow_uids, &d->block_uids, uid, uid_known)) {
        d->stat_allowed++;
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    int blocked;
    if (!cache_get(&d->cache, qname, &blocked)) {
        blocked = rules_is_blocked(&d->rules, qname);
        cache_put(&d->cache, qname, blocked);
    }
    daemon_log(d, qname, blocked, uid_known ? uid : 0);
    if (!blocked) {
        d->stat_allowed++;
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    d->stat_blocked++;
    if (pi.proto == IPPROTO_UDP) {
        uint8_t resp[2048];
        size_t rlen = dns_build_response(dns, dns_len, qtype,
                                         d->cfg.response_nxdomain,
                                         resp, sizeof(resp));
        if (rlen && forge_response(d, &pi, resp, rlen) < 0) d->stat_errors++;
    }
    nfq_verdict(d, packet_id, NF_DROP);
    /* throttled state write: at most once per 5s, only when traffic flows */
    if (time(NULL) - d->last_state_write >= 5) daemon_write_state(d);
}

static int run_daemon(const char *data_dir, int daemonize) {
    Daemon d; memset(&d, 0, sizeof(d));
    snprintf(d.data_dir, sizeof(d.data_dir), "%s", data_dir);
    d.nl_sock = d.raw4 = d.raw6 = -1;
    d.started = time(NULL);
    rules_init(&d.rules);
    mkdir(data_dir, 0755);
    /* pidfile lock: single instance */
    char pidpath[640];
    path_join(pidpath, sizeof(pidpath), data_dir, "daemon.pid");
    int pidfd = open(pidpath, O_RDWR | O_CREAT, 0644);
    if (pidfd < 0) { perror("pidfile"); return 1; }
    if (flock(pidfd, LOCK_EX | LOCK_NB) < 0) {
        fprintf(stderr, "young_hosts: already running\n");
        return 1;
    }
    if (daemonize) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 1; }
        if (pid > 0) return 0;
        setsid();
        pid = fork();
        if (pid > 0) _exit(0);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
        }
        /* re-acquire lock in final child (flock is per open-file-description,
         * inherited fd keeps it; rewrite pid below) */
    }
    if (ftruncate(pidfd, 0) == 0) {
        char pb[32]; int n = snprintf(pb, sizeof(pb), "%ld\n", (long)getpid());
        if (write(pidfd, pb, n) < 0) { /* non-fatal */ }
    }
    /* neutral process name, no module identifier */
    prctl(PR_SET_NAME, "dns_guard", 0, 0, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal; /* no SA_RESTART: recvmsg wakes on signal */
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    daemon_load_all(&d);
    if (nfq_setup(&d) < 0) {
        fprintf(stderr, "young_hosts: NFQUEUE setup failed: %s\n", strerror(errno));
        return 1;
    }
    d.raw4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (d.raw4 >= 0) {
        int one = 1;
        setsockopt(d.raw4, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
    }
    d.raw6 = socket(AF_INET6, SOCK_RAW, IPPROTO_UDP);
    if (d.raw6 >= 0) {
#ifdef IPV6_FREEBIND
        int one = 1;
        setsockopt(d.raw6, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));
#endif
    }
    int ep = epoll_create1(0);
    struct epoll_event ev; memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN; ev.data.fd = d.nl_sock;
    epoll_ctl(ep, EPOLL_CTL_ADD, d.nl_sock, &ev);
    daemon_write_state(&d);

    static uint8_t buf[65536];
    while (!g_stop) {
        if (g_reload) { g_reload = 0; daemon_load_all(&d); }
        if (g_stats) { g_stats = 0; daemon_write_state(&d); }
        struct epoll_event events[4];
        int n = epoll_wait(ep, events, 4, -1); /* event-driven, no polling */
        if (n < 0) { if (errno == EINTR) continue; break; }
        for (int i = 0; i < n; i++) {
            ssize_t r;
            while ((r = recv(d.nl_sock, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
                struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
                if (!NLMSG_OK(nlh, (size_t)r)) continue;
                if ((nlh->nlmsg_type & 0xff) != NFQNL_MSG_PACKET) continue;
                size_t off = sizeof(*nlh) + sizeof(struct nfgenmsg);
                uint32_t packet_id = 0, uid = 0; int uid_known = 0;
                const uint8_t *payload = NULL; size_t plen = 0;
                while (off + sizeof(struct nlattr) <= (size_t)r) {
                    struct nlattr *a = (struct nlattr *)(buf + off);
                    if (a->nla_len < sizeof(struct nlattr) ||
                        off + a->nla_len > (size_t)r) break;
                    const uint8_t *val = buf + off + sizeof(struct nlattr);
                    size_t vlen = a->nla_len - sizeof(struct nlattr);
                    switch (a->nla_type) {
                    case NFQA_PACKET_HDR:
                        if (vlen >= sizeof(struct nfqnl_msg_packet_hdr)) {
                            const struct nfqnl_msg_packet_hdr *h =
                                (const struct nfqnl_msg_packet_hdr *)val;
                            packet_id = ntohl(h->packet_id);
                        }
                        break;
                    case NFQA_PAYLOAD: payload = val; plen = vlen; break;
                    case NFQA_UID:
                        if (vlen >= 4) { memcpy(&uid, val, 4); uid = ntohl(uid); uid_known = 1; }
                        break;
                    default: break;
                    }
                    off += (a->nla_len + 3) & ~3u;
                }
                if (payload && packet_id)
                    handle_packet(&d, packet_id, payload, plen, uid, uid_known);
                else if (packet_id)
                    nfq_verdict(&d, packet_id, NF_ACCEPT);
            }
        }
    }
    daemon_write_state(&d);
    if (d.logf) fclose(d.logf);
    close(ep);
    if (d.nl_sock >= 0) close(d.nl_sock);
    if (d.raw4 >= 0) close(d.raw4);
    if (d.raw6 >= 0) close(d.raw6);
    unlink(pidpath);
    close(pidfd);
    return 0;
}

/* ---------------- CLI ---------------- */
#ifndef UNIT_TEST
static void usage(void) {
    fprintf(stderr,
        "young_hosts %s\n"
        "  --daemon [--data-dir DIR] [--daemonize]\n"
        "  --merge-rules --out FILE [--stats FILE] INPUT...\n"
        "  --check-domain DOMAIN [--data-dir DIR]\n"
        "  --version\n", YH_VERSION);
}
int main(int argc, char **argv) {
    const char *data_dir = "/data/adb/young_hosts";
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("young_hosts %s\n", YH_VERSION);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--merge-rules") == 0) {
        const char *out = NULL, *stats_path = NULL;
        Rules in; rules_init(&in);
        MergeStats st; memset(&st, 0, sizeof(st));
        int inputs = 0, loaded = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out = argv[++i];
            else if (strcmp(argv[i], "--stats") == 0 && i + 1 < argc) stats_path = argv[++i];
            else {
                inputs++;
                if (rules_load_file(&in, argv[i], &st) == 0) loaded++;
                else fprintf(stderr, "young_hosts: cannot read %s\n", argv[i]);
            }
        }
        if (!out || inputs == 0 || loaded == 0) {
            fprintf(stderr, "young_hosts: merge needs --out and >=1 readable input\n");
            return 1;
        }
        Rules merged;
        rules_minimize(&in, &merged, &st);
        if (merged.black.count == 0) {
            fprintf(stderr, "young_hosts: merged result empty, refusing to write\n");
            return 1;
        }
        if (rules_write_file(&merged, out) < 0) {
            perror("write rules");
            return 1;
        }
        if (stats_path) {
            FILE *f = fopen(stats_path, "w");
            if (f) {
                fprintf(f, "input_lines=%ld\nparsed_black=%ld\nparsed_white=%ld\n"
                           "duplicates=%ld\nskipped=%ld\ninvalid=%ld\n"
                           "white_removed=%ld\nsuffix_redundant=%ld\n"
                           "final_black=%zu\nfinal_white=%zu\nupdated=%lld\n",
                        st.input_lines, st.parsed_black, st.parsed_white,
                        st.duplicates, st.skipped, st.invalid,
                        st.white_removed, st.suffix_redundant,
                        merged.black.count, merged.white.count,
                        (long long)time(NULL));
                fclose(f);
            }
        }
        printf("merged: black=%zu white=%zu duplicates=%ld suffix_redundant=%ld "
               "white_removed=%ld invalid=%ld\n",
               merged.black.count, merged.white.count, st.duplicates,
               st.suffix_redundant, st.white_removed, st.invalid);
        rules_free(&in); rules_free(&merged);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--check-domain") == 0) {
        for (int i = 3; i + 1 < argc; i++)
            if (strcmp(argv[i], "--data-dir") == 0) data_dir = argv[i + 1];
        char dom[MAX_DOMAIN + 1];
        if (!normalize_domain(argv[2], dom, sizeof(dom))) {
            printf("invalid\n"); return 2;
        }
        Rules r; rules_init(&r);
        char path[640];
        Config cfg; path_join(path, sizeof(path), data_dir, "config.conf");
        config_load(&cfg, path);
        load_profile_rules(&r, data_dir, cfg.profile_full);
        path_join(path, sizeof(path), data_dir, "custom_rules.txt");
        rules_load_file(&r, path, NULL);
        int blocked = rules_is_blocked(&r, dom);
        printf("%s\n", blocked ? "block" : "allow");
        rules_free(&r);
        return blocked ? 0 : 3;
    }
    if (argc >= 2 && strcmp(argv[1], "--daemon") == 0) {
        int daemonize = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--daemonize") == 0) daemonize = 1;
            else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        }
        return run_daemon(data_dir, daemonize);
    }
    usage();
    return 1;
}
#endif /* UNIT_TEST */
