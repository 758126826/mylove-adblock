/*
 * My Love ad-blocking engine (young_hosts) - DNS filter daemon
 * (NFQUEUE, raw netlink). Single translation unit, no
 * libnetfilter_queue dependency; Ed25519 manifest verification is
 * vendored under src/vendor/ and included below.
 * DNS packets (udp/tcp 53, queued by iptables) reach userspace;
 * with deep_mode=1 ctl also queues TCP 443 first packets and
 * connmarked DNS responses for the v3.3 deep layer (TLS SNI /
 * known DoH IP / CNAME target checks, all fail-open on parse
 * failure and fully inert when deep_mode=0).
 * Fail-open everywhere: iptables uses --queue-bypass and queue flag
 * FAIL_OPEN, and any internal failure (forge, parse, verdict) lets
 * the original packet through instead of breaking the network.
 *宁可漏拦，不断网。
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
#include <poll.h>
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

#include "vendor/ed25519_verify.c"

#ifndef ML_VERSION
#define ML_VERSION "3.1"
#endif
#define MAX_DOMAIN 253
#define DEFAULT_QUEUE 42137
#define RULES_FILE_MAX (32u * 1024u * 1024u) /* hard cap per rules file */
#define RULE_LINE_MAX 2048                    /* longer lines are skipped */
#define LOG_FILE_MAX (1024u * 1024u)          /* rotate dns.log at 1MB */
#define MANIFEST_MAX (1024u * 1024u)

/* ---------------- utilities ---------------- */
/* v1.7 永生设计：分配失败绝不 exit。瞬时 OOM 时降级（跳过缓存/
 * Top/单条规则、保留旧规则集），引擎进程本身不死。所有调用方
 * 均已审计处理 NULL。旧版 x* exit(1) 是确证的无日志死亡通道。 */
static void *xmalloc(size_t n) { return malloc(n ? n : 1); }
static void *xcalloc(size_t n, size_t s) { return calloc(n ? n : 1, s ? s : 1); }
static char *xstrdup(const char *s) { return strdup(s); }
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
/* fsync the directory containing path so a rename survives power loss. */
static void fsync_dir_of(const char *path) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == dir) slash[1] = 0;
    else if (slash) *slash = 0;
    else snprintf(dir, sizeof(dir), ".");
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd >= 0) { fsync(fd); close(fd); }
}
/* Finish an atomic write: flush (+ optional fsync) tmp file, rename
 * (+ optional fsync dir). Rules/ready files fsync (must survive
 * power loss); runtime.state passes do_fsync=0 (v3.1 P2: status is
 * rewritten on every stats request, fsyncing it each time only wears
 * flash -- losing the last counters on power loss is acceptable,
 * rename still gives readers a whole old or whole new file). */
static int atomic_finish_ex(FILE *f, const char *tmp, const char *path,
                            int do_fsync) {
    if (fflush(f) != 0 || (do_fsync && fsync(fileno(f)) != 0)) {
        fclose(f); unlink(tmp); return -1;
    }
    if (fclose(f) != 0) { unlink(tmp); return -1; }
    chmod(tmp, 0644);
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    if (do_fsync) fsync_dir_of(path);
    return 0;
}
static int atomic_finish(FILE *f, const char *tmp, const char *path) {
    return atomic_finish_ex(f, tmp, path, 1);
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

/* ---------------- string set (open addressing, tombstones) ---------------- */
#define SET_TOMBSTONE ((char *)(uintptr_t)1)
typedef struct ArenaBlock { struct ArenaBlock *next; size_t used, cap; char data[]; } ArenaBlock;
typedef struct {
    char **slots;
    size_t cap, count, used; /* used = count + tombstones */
    ArenaBlock *arena;       /* v2.9: strings packed in blocks, no per-string malloc overhead */
} StrSet;
static char *set_strdup(StrSet *s, const char *str) {
    size_t n = strlen(str) + 1;
    if (!s->arena || s->arena->used + n > s->arena->cap) {
        size_t cap = n > 65536 ? n : 65536;
        ArenaBlock *b = xmalloc(sizeof(ArenaBlock) + cap);
        if (!b) return NULL;
        b->next = s->arena; b->used = 0; b->cap = cap; s->arena = b;
    }
    char *dst = s->arena->data + s->arena->used;
    memcpy(dst, str, n); s->arena->used += n;
    return dst;
}

void set_init(StrSet *s) {
    s->cap = 1024; s->count = 0; s->used = 0; s->arena = NULL;
    s->slots = xcalloc(s->cap, sizeof(char *));
    if (!s->slots) s->cap = 0; /* 分配失败：空集降级，不退出 */
}
void set_free(StrSet *s) {
    free(s->slots); s->slots = NULL; s->cap = s->count = s->used = 0;
    while (s->arena) { ArenaBlock *nx = s->arena->next; free(s->arena); s->arena = nx; }
}
static int set_grow(StrSet *s) {
    size_t ncap = s->cap ? s->cap * 2 : 1024;
    char **nslots = xcalloc(ncap, sizeof(char *));
    if (!nslots) return -1; /* 保留旧表，继续运行 */
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->slots[i] || s->slots[i] == SET_TOMBSTONE) continue;
        size_t j = fnv1a(s->slots[i]) & (ncap - 1);
        while (nslots[j]) j = (j + 1) & (ncap - 1);
        nslots[j] = s->slots[i];
    }
    free(s->slots); s->slots = nslots; s->cap = ncap; s->used = s->count;
    return 0;
}
/* returns 1 if newly inserted, 0 if already present */
int set_insert(StrSet *s, const char *str) {
    if (!s->slots) set_init(s);
    if (!s->slots || s->cap == 0) return 0;
    if ((s->used + 1) * 10 > s->cap * 7) set_grow(s);
    if (s->used >= s->cap) return 0; /* 表满且扩容失败：跳过本条 */
    size_t j = fnv1a(str) & (s->cap - 1);
    size_t first_tomb = (size_t)-1;
    for (size_t probe = 0; probe < s->cap && s->slots[j]; probe++) {
        if (s->slots[j] == SET_TOMBSTONE) {
            if (first_tomb == (size_t)-1) first_tomb = j;
        } else if (strcmp(s->slots[j], str) == 0) return 0;
        j = (j + 1) & (s->cap - 1);
    }
    if (s->slots[j] && first_tomb == (size_t)-1) return 0;
    if (first_tomb != (size_t)-1) j = first_tomb;
    else s->used++;
    s->slots[j] = set_strdup(s, str);
    if (!s->slots[j]) { s->slots[j] = SET_TOMBSTONE; return 0; }
    s->count++;
    return 1;
}
int set_contains(const StrSet *s, const char *str) {
    if (!s->slots || s->count == 0) return 0;
    size_t j = fnv1a(str) & (s->cap - 1);
    for (size_t probe = 0; probe < s->cap && s->slots[j]; probe++) {
        if (s->slots[j] != SET_TOMBSTONE && strcmp(s->slots[j], str) == 0) return 1;
        j = (j + 1) & (s->cap - 1);
    }
    return 0;
}
/* Remove exact entry (for $badfilter). Returns 1 if it was present. */
int set_remove(StrSet *s, const char *str) {
    if (!s->slots || s->count == 0) return 0;
    size_t j = fnv1a(str) & (s->cap - 1);
    for (size_t probe = 0; probe < s->cap && s->slots[j]; probe++) {
        if (s->slots[j] != SET_TOMBSTONE && strcmp(s->slots[j], str) == 0) {
            s->slots[j] = SET_TOMBSTONE; /* arena memory reclaimed at set_free */
            s->count--;
            return 1;
        }
        j = (j + 1) & (s->cap - 1);
    }
    return 0;
}
/* Suffix match: domain or any parent (down to 2 labels) in set.
 * If matched != NULL, copies the longest (most specific) matching
 * suffix rule into it. */
int set_suffix_match_ex(const StrSet *s, const char *domain,
                        char *matched, size_t msz) {
    const char *p = domain;
    while (strchr(p, '.')) {
        if (set_contains(s, p)) {
            if (matched && msz) snprintf(matched, msz, "%s", p);
            return 1;
        }
        p = strchr(p, '.') + 1;
    }
    return 0;
}
int set_suffix_match(const StrSet *s, const char *domain) {
    return set_suffix_match_ex(s, domain, NULL, 0);
}
/* 1 if a strict parent of domain is in set (domain redundant under suffix match) */
int set_parent_match(const StrSet *s, const char *domain) {
    const char *dot = strchr(domain, '.');
    if (!dot) return 0;
    return set_suffix_match(s, dot + 1);
}

/* Shared-platform / public-suffix parents: a rule naming exactly one
 * of these would suffix-block every tenant subdomain, so exact-parent
 * blacklist entries are refused. Rules for specific subdomains
 * (ads.github.io) are kept as usual. */
static const char *const SHARED_PARENTS[] = {
    "github.io", "gitlab.io", "bitbucket.io", "blogspot.com",
    "wordpress.com", "herokuapp.com", "netlify.app", "vercel.app",
    "firebaseapp.com", "web.app", "appspot.com", "azurewebsites.net",
    "cloudfront.net", "s3.amazonaws.com", "pages.dev", "workers.dev",
    "r2.dev", "surge.sh", "neocities.org", "glitch.me", "replit.dev",
    "repl.co", "deno.dev", "fly.dev", "onrender.com", "streamlit.app",
    "hf.space", "sourceforge.net", "tumblr.com", "weebly.com",
    "wixsite.com", "squarespace.com", "myshopify.com",
    /* common public suffixes that must never be suffix-blocked whole */
    "co.uk", "org.uk", "com.cn", "net.cn", "org.cn", "com.tw",
    "com.au", "co.jp", "com.br", "co.in", "com.mx", "co.kr",
    "com.hk", "com.sg", "co.nz", "com.ar", "com.pl", "pl.ua",
    NULL
};
int is_shared_parent(const char *domain) {
    for (int i = 0; SHARED_PARENTS[i]; i++)
        if (strcmp(domain, SHARED_PARENTS[i]) == 0) return 1;
    return 0;
}

typedef struct {
    StrSet black, white;         /* normal rules */
    StrSet black_imp, white_imp; /* $important rules */
    /* $badfilter targets seen before the rule they cancel: exact
     * domain suppressed when the matching rule is later inserted. */
    StrSet bad_black, bad_white, bad_black_imp, bad_white_imp;
} Rules;

void rules_init(Rules *r) {
    set_init(&r->black); set_init(&r->white);
    set_init(&r->black_imp); set_init(&r->white_imp);
    set_init(&r->bad_black); set_init(&r->bad_white);
    set_init(&r->bad_black_imp); set_init(&r->bad_white_imp);
}
void rules_free(Rules *r) {
    set_free(&r->black); set_free(&r->white);
    set_free(&r->black_imp); set_free(&r->white_imp);
    set_free(&r->bad_black); set_free(&r->bad_white);
    set_free(&r->bad_black_imp); set_free(&r->bad_white_imp);
}
size_t rules_black_count(const Rules *r) { return r->black.count + r->black_imp.count; }
size_t rules_white_count(const Rules *r) { return r->white.count + r->white_imp.count; }
/* Priority (AdGuard semantics): important white > important black >
 * normal white > normal black. Returns 1 if blocked; matched (if
 * given) receives the winning rule suffix, or "" when nothing hit. */
int rules_match(const Rules *r, const char *domain, char *matched, size_t msz) {
    if (matched && msz) matched[0] = 0;
    if (set_suffix_match_ex(&r->white_imp, domain, matched, msz)) return 0;
    if (set_suffix_match_ex(&r->black_imp, domain, matched, msz)) return 1;
    if (set_suffix_match_ex(&r->white, domain, matched, msz)) return 0;
    if (set_suffix_match_ex(&r->black, domain, matched, msz)) return 1;
    if (matched && msz) matched[0] = 0;
    return 0;
}
int rules_is_blocked(const Rules *r, const char *domain) {
    return rules_match(r, domain, NULL, 0);
}
/* 1 if any whitelist entry (normal or $important) suffix-covers
 * domain. Used by the CNAME deep check: a whitelisted qname keeps
 * its whole resolution chain, even through a blocked target. */
int rules_is_whitelisted(const Rules *r, const char *domain) {
    return set_suffix_match(&r->white_imp, domain) ||
           set_suffix_match(&r->white, domain);
}

/* ---------------- rule line parsing ---------------- */
typedef struct {
    long input_lines, parsed_black, parsed_white, duplicates,
         skipped, invalid, white_removed, suffix_redundant,
         badfilter_removed, unknown_modifier, shared_exempt,
         oversized_lines;
} MergeStats;

static int is_block_ip(const char *tok) {
    return strcmp(tok, "0.0.0.0") == 0 || strcmp(tok, "127.0.0.1") == 0 ||
           strcmp(tok, "::") == 0 || strcmp(tok, "::1") == 0;
}
static int looks_like_ip(const char *tok) {
    struct in_addr a4; struct in6_addr a6;
    return inet_pton(AF_INET, tok, &a4) == 1 || inet_pton(AF_INET6, tok, &a6) == 1;
}

typedef struct {
    char domain[MAX_DOMAIN + 1];
    int is_white, important, badfilter;
} RuleToken;
/* Parse one non-hosts rule token (plain / ||domain^ / @@...).
 * Return: 1 ok, 0 invalid, -2 unknown $modifier (skip whole line:
 * guessing would mis-block, e.g. $badfilter read as a block rule). */
int parse_rule_token_ex(const char *tok_in, RuleToken *out) {
    char buf[512];
    if (!tok_in || strlen(tok_in) >= sizeof(buf) || !out) return 0;
    strcpy(buf, tok_in);
    char *t = trim(buf);
    memset(out, 0, sizeof(*out));
    if (t[0] == '@' && t[1] == '@') { out->is_white = 1; t += 2; }
    if (t[0] == '|' && t[1] == '|') t += 2;
    else if (t[0] == '|' || t[0] == '*') return 0;
    /* split off $modifiers (after optional ^ separator) */
    char *mods = NULL;
    for (char *p = t; *p; p++) {
        if (*p == '$') { *p = 0; mods = p + 1; break; }
        if (*p == '^') {
            /* v3.1 P2: ^ must end the rule or be followed only by
             * $modifiers. "||example.com^/ads" is a path rule --
             * swallowing the path would block the whole domain. */
            if (p[1] == 0) { *p = 0; break; }
            if (p[1] == '$') { *p = 0; mods = p + 2; break; }
            return 0;
        }
        if (*p == '/' || *p == ':' || *p == '#') {
            /* path/port/fragment rules are URL rules, not DNS rules;
             * blocking the whole domain for them would mis-kill */
            return 0;
        }
    }
    if (strchr(t, '*')) return 0;
    if (mods) {
        if (!*mods) return -2;
        char *save = NULL;
        for (char *m = strtok_r(mods, ",", &save); m;
             m = strtok_r(NULL, ",", &save)) {
            if (strcmp(m, "important") == 0) out->important = 1;
            else if (strcmp(m, "badfilter") == 0) out->badfilter = 1;
            else return -2; /* unknown modifier: skip, never guess */
        }
    }
    return normalize_domain(t, out->domain, sizeof(out->domain)) ? 1 : 0;
}
/* Compatibility wrapper: plain block/white tokens only. */
int parse_rule_token(const char *tok_in, char *domain, size_t dsz, int *is_white) {
    RuleToken rt;
    if (parse_rule_token_ex(tok_in, &rt) != 1 || rt.badfilter) return 0;
    if (strlen(rt.domain) >= dsz) return 0;
    strcpy(domain, rt.domain);
    *is_white = rt.is_white;
    return 1;
}
/* Insert one parsed rule, honouring $badfilter (removes / pre-cancels
 * the identical rule) and the shared-parent exemption.
 * Returns 1 inserted, 0 duplicate/exempt/cancelled, 2 badfilter applied. */
static int rules_insert_token(Rules *r, const RuleToken *rt, MergeStats *st) {
    StrSet *set = rt->is_white ? (rt->important ? &r->white_imp : &r->white)
                               : (rt->important ? &r->black_imp : &r->black);
    StrSet *bad = rt->is_white ? (rt->important ? &r->bad_white_imp : &r->bad_white)
                               : (rt->important ? &r->bad_black_imp : &r->bad_black);
    if (rt->badfilter) {
        set_insert(bad, rt->domain); /* also cancels a later identical rule */
        set_remove(set, rt->domain);
        if (st) st->badfilter_removed++;
        return 2;
    }
    if (set_contains(bad, rt->domain)) {
        if (st) st->skipped++;
        return 0;
    }
    if (!rt->is_white && is_shared_parent(rt->domain)) {
        if (st) st->shared_exempt++;
        return 0;
    }
    if (set_insert(set, rt->domain)) {
        if (st) { if (rt->is_white) st->parsed_white++; else st->parsed_black++; }
        return 1;
    }
    if (st) st->duplicates++;
    return 0;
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
            if (strchr(tok, '*')) { if (st) st->skipped++; continue; } /* wildcard: explicit skip, never counted as loaded */
            if (!normalize_domain(tok, dom, sizeof(dom))) { if (st) st->invalid++; continue; }
            if (strcmp(dom, "localhost") == 0) continue;
            any = 1;
            RuleToken rt; memset(&rt, 0, sizeof(rt));
            snprintf(rt.domain, sizeof(rt.domain), "%s", dom);
            rules_insert_token(r, &rt, st);
        }
        return any ? 1 : 0;
    }
    /* Wildcard lines (e.g. *-ad.* from upstream): suffix matching
     * cannot express them, so skip explicitly and count as skipped
     * -- never as loaded, never silently as a dead "black" entry. */
    if (strchr(first, '*')) { if (st) st->skipped++; return 0; }
    /* Single-token formats; an extra non-comment token means this
     * is not a plain DNS rule (v3.1 P2: previously the extra token
     * was silently ignored and the first token blocked whole). */
    {
        char *extra = strtok_r(NULL, " \t", &save);
        if (extra && extra[0] != '#') { if (st) st->skipped++; return 0; }
    }
    RuleToken rt;
    int pr = parse_rule_token_ex(first, &rt);
    if (pr == -2) {
        if (st) { st->unknown_modifier++; st->skipped++; }
        return 0;
    }
    if (pr != 1) {
        if (st) st->invalid++;
        return -1;
    }
    rules_insert_token(r, &rt, st);
    return 1;
}

/* Load a rules file. Hard caps: file <= 32MB (else -2, nothing
 * loaded), single line <= 2048 bytes (longer lines skipped+counted).
 * Returns 0 ok, -1 cannot open, -2 oversized file. */
int rules_load_file(Rules *r, const char *path, MergeStats *st) {
    struct stat sb;
    if (stat(path, &sb) != 0) return -1;
    if (sb.st_size > (off_t)RULES_FILE_MAX) return -2;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    /* v3.1 P2: bounded reader. getline() allocated the whole line
     * before the length check, so one 32MB line spiked memory.
     * Read in fixed chunks; a line longer than RULE_LINE_MAX
     * (including its newline, same accounting as before) is
     * counted oversized and its remainder discarded. */
    char buf[RULE_LINE_MAX + 2];
    while (fgets(buf, sizeof(buf), f)) {
        size_t n = strlen(buf);
        int has_nl = n > 0 && buf[n - 1] == '\n';
        if (!has_nl && !feof(f)) {
            /* chunk filled without newline: line continues */
            int c;
            while ((c = fgetc(f)) != EOF && c != '\n') {}
            if (st) { st->input_lines++; st->oversized_lines++; st->skipped++; }
            continue;
        }
        if (st) st->input_lines++;
        if (n > RULE_LINE_MAX) {
            if (st) { st->oversized_lines++; st->skipped++; }
            continue;
        }
        rules_add_line(r, buf, st);
    }
    fclose(f);
    return 0;
}

/* Suffix-minimize under priority white_imp > black_imp > white >
 * black: drop entries that can never win (covered by a higher or
 * equal-priority winner) and entries redundant under a parent in
 * their own set. Badfilter sets are not carried over (already
 * applied). Returns new Rules via out (caller frees). */
static void minimize_set(const StrSet *src, StrSet *dst,
                         const StrSet *cover1, const StrSet *cover2,
                         MergeStats *st, int cover_is_white) {
    for (size_t i = 0; i < src->cap; i++) {
        const char *d = src->slots[i];
        if (!d || d == SET_TOMBSTONE) continue;
        if ((cover1 && set_suffix_match(cover1, d)) ||
            (cover2 && set_suffix_match(cover2, d))) {
            if (st) { if (cover_is_white) st->white_removed++; else st->suffix_redundant++; }
            continue;
        }
        if (set_parent_match(src, d)) { if (st) st->suffix_redundant++; continue; }
        set_insert(dst, d);
    }
}
void rules_minimize(const Rules *in, Rules *out, MergeStats *st) {
    rules_init(out);
    minimize_set(&in->white_imp, &out->white_imp, NULL, NULL, st, 0);
    /* black_imp loses only to white_imp */
    minimize_set(&in->black_imp, &out->black_imp, &in->white_imp, NULL, st, 1);
    /* normal white loses to white_imp (redundant) and black_imp */
    minimize_set(&in->white, &out->white, &in->white_imp, &in->black_imp, st, 0);
    /* normal black loses to white_imp, black_imp (redundant), white */
    minimize_set(&in->black, &out->black, &in->white_imp, &in->white, st, 1);
    /* second pass for black under black_imp parents (kept separate so
     * the white_removed accounting above stays meaningful) */
    Rules tmp; rules_init(&tmp);
    minimize_set(&out->black, &tmp.black, &in->black_imp, NULL, st, 0);
    set_free(&out->black);
    out->black = tmp.black;
    tmp.black.slots = NULL; tmp.black.arena = NULL; /* ownership moved to out */
    tmp.black.cap = tmp.black.count = tmp.black.used = 0;
    rules_free(&tmp);
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static int write_set_sorted(FILE *f, const StrSet *s, const char *fmt) {
    if (s->count == 0) return 0;
    char **arr = xmalloc(s->count * sizeof(char *));
    if (!arr) return -1;
    size_t n = 0;
    for (size_t i = 0; i < s->cap; i++)
        if (s->slots[i] && s->slots[i] != SET_TOMBSTONE) arr[n++] = s->slots[i];
    qsort(arr, n, sizeof(char *), cmp_str);
    for (size_t i = 0; i < n; i++) fprintf(f, fmt, arr[i]);
    free(arr);
    return ferror(f) ? -1 : 0;
}
/* Atomic write: tmp + fsync + rename + fsync dir */
int rules_write_file(const Rules *r, const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "# My Love merged rules: black=%zu white=%zu\n",
            rules_black_count(r), rules_white_count(r));
    /* v3.1 P2: allocation/write failure must not rename a partial
     * rules file over a good one. */
    if (write_set_sorted(f, &r->white_imp, "@@||%s^$important\n") < 0 ||
        write_set_sorted(f, &r->black_imp, "||%s^$important\n") < 0 ||
        write_set_sorted(f, &r->white, "@@%s\n") < 0 ||
        write_set_sorted(f, &r->black, "%s\n") < 0 ||
        ferror(f)) {
        fclose(f); unlink(tmp); return -1;
    }
    return atomic_finish(f, tmp, path);
}

/* ---------------- config ---------------- */
typedef struct {
    int scope_apps;      /* 0=global (allow list exempts), 1=apps (only listed) */
    int block_quic;
    int log_enabled;
    int response_mode; /* 0=zero 1=NXDOMAIN 2=NODATA 3=REFUSED 4=DROP 5=localhost 6=SERVFAIL */
    int queue_num;
    int profile_full;      /* 0=light seed rules, 1=full merged rules */
    int block_dot;         /* script-layer iptables switch; engine
                              only stores/echoes it in runtime.state */
    int mp_ad;         /* 1 (default): extra official-account/mini-program ad domains */
    int block_doh;     /* 1 (default): block known DoH provider hostnames so
                          hostname-based DoH falls back to system DNS */
    int tcp_strict;        /* 1: incomplete TCP DNS segment -> DROP;
                              0 (default): let it through (no stream
                              reassembly; strict can break legit
                              large-EDNS TCP queries, hence opt-in) */
    int deep_mode;         /* v3.3 deep purification, 0 (default) = off:
                              TCP 443 SNI / DoH-IP and DNS-response
                              CNAME checks for deep_apps.txt apps only.
                              Off = every deep packet accepted uncounted,
                              exactly the pre-v3.3 behaviour. */
} Config;
void config_defaults(Config *c) {
    c->scope_apps = 0; c->block_quic = 1; c->log_enabled = 0;
    c->response_mode = 0; c->queue_num = DEFAULT_QUEUE; c->profile_full = 0;
    c->block_dot = 0; c->tcp_strict = 0; c->mp_ad = 1; c->block_doh = 1;
    c->deep_mode = 0;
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
        else if (strcmp(k, "response") == 0)
            c->response_mode = strcmp(v, "nxdomain") == 0 ? 1 :
                strcmp(v, "nodata") == 0 ? 2 :
                strcmp(v, "refused") == 0 ? 3 :
                strcmp(v, "drop") == 0 ? 4 :
                strcmp(v, "localhost") == 0 ? 5 :
                strcmp(v, "servfail") == 0 ? 6 : 0;
        else if (strcmp(k, "queue") == 0) { int q = atoi(v); if (q > 0 && q < 65536) c->queue_num = q; }
        else if (strcmp(k, "profile") == 0) c->profile_full = (strcmp(v, "full") == 0);
        else if (strcmp(k, "block_dot") == 0) c->block_dot = atoi(v) != 0;
        else if (strcmp(k, "tcp_strict") == 0) c->tcp_strict = atoi(v) != 0;
        else if (strcmp(k, "block_doh") == 0) c->block_doh = atoi(v) != 0;
        else if (strcmp(k, "deep_mode") == 0) c->deep_mode = atoi(v) != 0;
        else if (strcmp(k, "mp_ad") == 0 || strcmp(k, "tencent_ad") == 0 || strcmp(k, "wechat_ad") == 0) c->mp_ad = atoi(v) != 0;
        /* unknown keys are tolerated (script layer owns e.g. wifi_only) */
    }
    fclose(f);
    return 0;
}
/* On reload the NFQUEUE socket stays bound to the startup queue, so
 * a queue= change in config must be ignored until engine restart;
 * otherwise verdicts would go to a queue nobody bound (P0-4).
 * Returns 1 if a change was ignored. */
int config_reload_preserve_queue(Config *c, int bound_queue) {
    if (bound_queue <= 0 || c->queue_num == bound_queue) return 0;
    c->queue_num = bound_queue;
    return 1;
}

/* ---------------- UID lists (per-app scope) ---------------- */
typedef struct { uint32_t *v; size_t n, cap; } UidList;
static void uidlist_add(UidList *l, uint32_t uid) {
    for (size_t i = 0; i < l->n; i++) if (l->v[i] == uid) return;
    if (l->n == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 16;
        uint32_t *nv = realloc(l->v, ncap * sizeof(uint32_t));
        if (!nv) return; /* 分配失败跳过本条，不退出、不丢旧表 */
        l->v = nv; l->cap = ncap;
    }
    l->v[l->n++] = uid;
}
/* Android UID = userId*100000 + appId. The app list resolves a
 * package to its primary-user UID (appId), but the same app under
 * a work profile / dual-app clone / secondary user runs with
 * userId>=1 (e.g. listed 10123, clone 1010123). Match on appId so
 * clones follow the same scope decision (v3.1 P1-3). Matching is
 * symmetric: a listed full clone UID also covers the primary. */
int uid_matches(uint32_t listed, uint32_t uid) {
    return listed == uid || (listed % 100000u) == (uid % 100000u);
}
int uidlist_contains(const UidList *l, uint32_t uid) {
    for (size_t i = 0; i < l->n; i++) if (uid_matches(l->v[i], uid)) return 1;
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
            size_t ncapp = capp ? capp * 2 : 16;
            char (*np)[256] = realloc(pkgs, ncapp * sizeof(*pkgs));
            if (!np) break; /* 分配失败：用已读部分继续，不退出 */
            pkgs = np; capp = ncapp;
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

/* ---------------- verdict cache ----------------
 * Direct-mapped: one entry per hash slot, collisions evict the old
 * entry. No whole-table clears, so random-subdomain floods cannot
 * flush the cache or cause allocation churn (P1-16). Only blocked
 * verdicts are cached by the daemon (allowed lookups are cheap and
 * unbounded in variety). */
#define CACHE_CAP 8192
typedef struct { char *domain; char *matched; int8_t blocked; } CacheEntry;
typedef struct { CacheEntry e[CACHE_CAP]; size_t count; } Cache;
void cache_clear(Cache *c) {
    for (size_t i = 0; i < CACHE_CAP; i++) {
        free(c->e[i].domain); c->e[i].domain = NULL;
        free(c->e[i].matched); c->e[i].matched = NULL;
    }
    c->count = 0;
}
int cache_get_ex(Cache *c, const char *domain, int *blocked,
                 char *matched, size_t msz) {
    CacheEntry *e = &c->e[fnv1a(domain) & (CACHE_CAP - 1)];
    if (!e->domain || strcmp(e->domain, domain) != 0) return 0;
    *blocked = e->blocked;
    if (matched && msz) snprintf(matched, msz, "%s", e->matched ? e->matched : "");
    return 1;
}
int cache_get(Cache *c, const char *domain, int *blocked) {
    return cache_get_ex(c, domain, blocked, NULL, 0);
}
void cache_put_ex(Cache *c, const char *domain, int blocked, const char *matched) {
    CacheEntry *e = &c->e[fnv1a(domain) & (CACHE_CAP - 1)];
    if (e->domain && strcmp(e->domain, domain) == 0) {
        e->blocked = blocked;
        free(e->matched);
        e->matched = matched ? xstrdup(matched) : NULL;
        return;
    }
    char *nd = xstrdup(domain);
    if (!nd) return; /* 分配失败保留旧条目，不留半成品 */
    char *nm = matched ? xstrdup(matched) : NULL;
    if (!e->domain) c->count++;
    free(e->domain); free(e->matched);
    e->domain = nd;
    e->matched = nm;
    e->blocked = blocked;
}
void cache_put(Cache *c, const char *domain, int blocked) {
    cache_put_ex(c, domain, blocked, NULL);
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
/* v3.1 P2 fail-open gate: only bog-standard queries get judged
 * (and possibly answered with a forged response). Non-zero opcode
 * (IQUERY/STATUS/NOTIFY/UPDATE), TC set, qdcount != 1, or a
 * non-IN qclass (CH/ANY/...) are let through untouched -- forging
 * a normal answer for them would be wrong, and they are not how
 * apps resolve ad domains. Call after dns_parse_question. */
int dns_query_is_standard(const uint8_t *buf, size_t len, uint16_t qclass) {
    if (!buf || len < 12) return 0;
    uint16_t flags = (buf[2] << 8) | buf[3];
    if (flags & 0x8000) return 0;          /* QR: response */
    if ((flags >> 11) & 0x0f) return 0;    /* opcode != QUERY */
    if (flags & 0x0200) return 0;          /* TC */
    uint16_t qd = (buf[4] << 8) | buf[5];
    if (qd != 1) return 0;
    if (qclass != 1) return 0;             /* IN only */
    return 1;
}
/* v3.1 P2: qname bytes come straight off the wire and may contain
 * newlines/control characters; writing them raw to dns.log lets a
 * crafted query forge log lines. Keep [a-z0-9._:-] (colon so a
 * deep-mode DoH IPv6 literal stays readable), replace the
 * rest with '?'. Returns out. */
char *sanitize_log_domain(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return out;
    size_t i = 0;
    if (in) {
        for (; in[i] && i + 1 < outsz; i++) {
            unsigned char c = (unsigned char)in[i];
            out[i] = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '.' || c == '_' || c == '-' || c == ':') ? (char)c : '?';
        }
    }
    out[i] = 0;
    return out;
}
/* Find EDNS OPT in the additional section; returns advertised UDP
 * size (512..4096) or 0 when the query carries no OPT. */
uint16_t dns_query_edns_size(const uint8_t *buf, size_t len, size_t qend) {
    if (!buf || len < 12 || qend > len) return 0;
    uint16_t an = (buf[6] << 8) | buf[7];
    uint16_t ns = (buf[8] << 8) | buf[9];
    uint16_t ar = (buf[10] << 8) | buf[11];
    size_t pos = qend;
    int total = an + ns + ar;
    for (int i = 0; i < total; i++) {
        /* skip name (labels or compression pointer) */
        while (1) {
            if (pos >= len) return 0;
            uint8_t lab = buf[pos++];
            if (lab == 0) break;
            if ((lab & 0xC0) == 0xC0) { pos++; break; }
            if (lab & 0xC0) return 0;
            pos += lab;
            if (pos > len) return 0;
        }
        if (pos + 10 > len) return 0;
        uint16_t type = (buf[pos] << 8) | buf[pos + 1];
        uint16_t class_ = (buf[pos + 2] << 8) | buf[pos + 3];
        uint16_t rdlen = (buf[pos + 8] << 8) | buf[pos + 9];
        pos += 10;
        if (pos + rdlen > len) return 0;
        if (type == 41 && i >= an + ns) {   /* OPT in additional */
            if (class_ < 512) class_ = 512;
            if (class_ > 4096) class_ = 4096;
            return class_;
        }
        pos += rdlen;
    }
    return 0;
}
/* Build response into out. Returns length or 0.
 * A/AAAA: zero-address answer, TTL 10 (short, so unblocking takes
 * effect fast), qclass preserved. HTTPS(65)/SVCB(64): NODATA
 * (empty NOERROR) instead of NXDOMAIN, which would break ECH /
 * connection setup for the whole name. Modes: zero/localhost
 * answer A/AAAA (other types NXDOMAIN), NXDOMAIN=3, NODATA=empty
 * NOERROR, REFUSED=5, SERVFAIL=2, DROP=no response at all. EDNS OPT
 * echoed when the query had one (DO cleared:
 * we do not do DNSSEC validation). */
size_t dns_build_response(const uint8_t *query, size_t qlen, uint16_t qtype,
                          int response_mode, uint8_t *out, size_t outsz) {
    char qname[MAX_DOMAIN + 1]; uint16_t qt, qc; size_t qend;
    if (!dns_parse_question(query, qlen, qname, sizeof(qname), &qt, &qc, &qend)) return 0;
    (void)qtype; qtype = qt;
    if (response_mode == 4) return 0; /* DROP: intentionally no reply */
    int answer = 0, rcode = 0;
    if (qtype == 65 || qtype == 64 || response_mode == 2) { answer = 0; rcode = 0; } /* NODATA */
    else if (response_mode == 1) rcode = 3;
    else if (response_mode == 3) rcode = 5;
    else if (response_mode == 6) rcode = 2;
    else if (qtype == 1 || qtype == 28) answer = 1;
    else rcode = 3;
    uint16_t edns = dns_query_edns_size(query, qlen, qend);
    size_t need = qend + (answer ? (qtype == 1 ? 16 : 28) : 0) + (edns ? 11 : 0);
    if (need > outsz) return 0;
    memcpy(out, query, qend);
    uint16_t flags = (query[2] << 8) | query[3];
    /* QR, opcode, RD, RA, CD preserved; AD/Z cleared */
    flags = 0x8000 | (flags & 0x7800) | (flags & 0x0100) | 0x0080 |
            (flags & 0x0010) | rcode;
    out[2] = flags >> 8; out[3] = flags & 0xff;
    out[4] = 0; out[5] = 1;                 /* qdcount */
    out[6] = 0; out[7] = answer ? 1 : 0;    /* ancount */
    out[8] = out[9] = 0;                    /* nscount */
    out[10] = 0; out[11] = edns ? 1 : 0;    /* arcount */
    uint8_t *p = out + qend;
    if (answer) {
        *p++ = 0xC0; *p++ = 0x0C;           /* name pointer to question */
        *p++ = qtype >> 8; *p++ = qtype & 0xff;
        uint16_t cls = qc ? qc : 1;
        *p++ = cls >> 8; *p++ = cls & 0xff; /* preserve qclass */
        *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 10; /* TTL 10s */
        if (qtype == 1) { *p++ = 0; *p++ = 4; memset(p, 0, 4);
            if (response_mode == 5) { p[0] = 127; p[3] = 1; } p += 4; }
        else { *p++ = 0; *p++ = 16; memset(p, 0, 16);
            if (response_mode == 5) p[15] = 1;
            p += 16; }
    }
    if (edns) {
        *p++ = 0;                            /* root name */
        *p++ = 0; *p++ = 41;                /* OPT */
        *p++ = edns >> 8; *p++ = edns & 0xff;
        *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 0; /* ext-rcode/ver/DO=0 */
        *p++ = 0; *p++ = 0;                 /* rdlen */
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
    uint8_t tcp_flags;      /* TCP only: FIN/SYN/RST/PSH/ACK/... */
    uint32_t tcp_seq, tcp_ack; /* TCP only, host order */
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
        pi->tcp_seq = ((uint32_t)l4[4] << 24) | ((uint32_t)l4[5] << 16) |
                      ((uint32_t)l4[6] << 8) | l4[7];
        pi->tcp_ack = ((uint32_t)l4[8] << 24) | ((uint32_t)l4[9] << 16) |
                      ((uint32_t)l4[10] << 8) | l4[11];
        pi->tcp_flags = l4[13];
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

/* v3.10 forge6 EINVAL 根因：旧版用 IPV6_PKTINFO 把源地址设成
 * 被查询的 DNS 服务器（非本机地址），内核校验源地址必须是本机
 * 已分配地址，直接 EINVAL，真机每次启动 20 条 forge6 失败。
 * 改与 IPv4 相同：IPV6_HDRINCL + 自建完整 IPv6 头伪造源地址。 */
size_t build_ipv6_udp(const struct in6_addr *src, const struct in6_addr *dst,
                      uint16_t sport, uint16_t dport,
                      const uint8_t *payload, size_t plen,
                      uint8_t *out, size_t outsz) {
    size_t total = 40 + 8 + plen;
    if (total > outsz || plen + 8 > 65535) return 0;
    memset(out, 0, total);
    out[0] = 0x60; /* version 6 */
    out[4] = (uint8_t)((8 + plen) >> 8); out[5] = (uint8_t)(8 + plen);
    out[6] = IPPROTO_UDP; out[7] = 64; /* next header / hop limit */
    memcpy(out + 8, src, 16); memcpy(out + 24, dst, 16);
    build_udp_v6(src, dst, sport, dport, payload, plen, out + 40, outsz - 40);
    return total;
}

/* fe80::/10 link-local check (v3.1 P1-2). */
int is_link_local6(const struct in6_addr *a) {
    return a && a->s6_addr[0] == 0xfe && (a->s6_addr[1] & 0xc0) == 0x80;
}
/* Scope/interface for a forged IPv6 response. When either address
 * is link-local the kernel needs an interface: the app's query
 * leaves via OUTPUT (outdev set, indev=0) or arrives via INPUT
 * (indev set), so take whichever NFQUEUE reported, outdev first.
 * Global addresses need no scope (0). */
uint32_t forge_scope_ifindex(const PacketInfo *pi,
                             uint32_t indev, uint32_t outdev) {
    if (!pi || pi->version != 6) return 0;
    if (!is_link_local6(&pi->src6) && !is_link_local6(&pi->dst6)) return 0;
    return outdev ? outdev : indev;
}
static uint16_t tcp_checksum_v4(uint32_t src, uint32_t dst,
                                const uint8_t *tcp, size_t len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src, 4); memcpy(pseudo + 4, &dst, 4);
    pseudo[8] = 0; pseudo[9] = IPPROTO_TCP;
    pseudo[10] = len >> 8; pseudo[11] = len & 0xff;
    uint32_t sum = 0;
    const uint8_t *parts[2] = { pseudo, tcp };
    size_t lens[2] = { 12, len };
    for (int k = 0; k < 2; k++) {
        const uint8_t *p = parts[k]; size_t n = lens[k];
        while (n > 1) { sum += (p[0] << 8) | p[1]; p += 2; n -= 2; }
        if (n) sum += p[0] << 8;
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return htons(~sum & 0xffff);
}
static uint16_t tcp_checksum_v6(const struct in6_addr *src,
                                const struct in6_addr *dst,
                                const uint8_t *tcp, size_t len) {
    uint32_t sum = 0;
    const uint8_t *addrs[2] = { src->s6_addr, dst->s6_addr };
    for (int k = 0; k < 2; k++) {
        const uint8_t *p = addrs[k];
        for (int i = 0; i < 16; i += 2) sum += (p[i] << 8) | p[i + 1];
    }
    sum += (len >> 16) + (len & 0xffff) + IPPROTO_TCP;
    const uint8_t *p = tcp; size_t n = len;
    while (n > 1) { sum += (p[0] << 8) | p[1]; p += 2; n -= 2; }
    if (n) sum += p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return htons(~sum & 0xffff);
}
/* Fill a bare 20-byte TCP RST segment (no payload). seq is the
 * value the peer expects next from the "server": the ACK number
 * of the segment being answered. Window 0. */
static void fill_tcp_rst(uint8_t *tcp, uint16_t sport, uint16_t dport,
                         uint32_t seq) {
    memset(tcp, 0, 20);
    tcp[0] = sport >> 8; tcp[1] = sport & 0xff;
    tcp[2] = dport >> 8; tcp[3] = dport & 0xff;
    tcp[4] = seq >> 24; tcp[5] = seq >> 16; tcp[6] = seq >> 8; tcp[7] = seq;
    tcp[12] = 5 << 4;              /* data offset 20 bytes */
    tcp[13] = 0x04;                /* RST */
}
/* Build full IPv4+TCP RST packet answering pi (server -> app).
 * Returns length or 0. Only meaningful for a TCP pi with ACK set;
 * caller checks. */
size_t build_ipv4_tcp_rst(const PacketInfo *pi, uint8_t *out, size_t outsz) {
    if (!pi || pi->version != 4 || outsz < 40) return 0;
    memset(out, 0, 40);
    out[0] = 0x45; out[3] = 40; out[8] = 64; out[9] = IPPROTO_TCP;
    memcpy(out + 12, &pi->dst4, 4); memcpy(out + 16, &pi->src4, 4);
    uint16_t c = ip_checksum(out, 20);
    memcpy(out + 10, &c, 2);
    fill_tcp_rst(out + 20, pi->dport, pi->sport, pi->tcp_ack);
    uint16_t tc = tcp_checksum_v4(pi->dst4.s_addr, pi->src4.s_addr, out + 20, 20);
    memcpy(out + 20 + 16, &tc, 2);
    return 40;
}
/* Build TCP RST segment for IPv6 raw send (kernel adds IPv6 hdr). */
size_t build_tcp_rst_v6(const PacketInfo *pi, uint8_t *out, size_t outsz) {
    if (!pi || pi->version != 6 || outsz < 20) return 0;
    fill_tcp_rst(out, pi->dport, pi->sport, pi->tcp_ack);
    uint16_t tc = tcp_checksum_v6(&pi->dst6, &pi->src6, out, 20);
    memcpy(out + 16, &tc, 2);
    return 20;
}

/* ---------------- v3.3 deep purification parsers ----------------
 * Three fail-open checks for deep-listed apps only (ctl queues the
 * packets; the daemon handlers below gate on deep_mode + deep UID
 * list). Every parser is strict-bounds: truncated, segmented,
 * malformed or unrecognised input is let through uncounted --
 * 宁可漏拦，不断网。No stream reassembly anywhere. */

/* Parse a TLS ClientHello (single record, as carried in one TCP
 * segment) and extract the SNI host_name, normalised (lowercase,
 * trailing dot stripped) into out.
 * Returns 1 = SNI found, 0 = well-formed ClientHello without a
 * usable SNI (no server_name extension, no host_name entry, or
 * ECH present -- the outer SNI of an ECH hello is a cover name
 * and must not be judged), -1 = not a ClientHello / truncated /
 * segmented / malformed. Callers let 0 and -1 through. */
int tls_parse_sni(const uint8_t *buf, size_t len, char *out, size_t outsz) {
    if (out && outsz) out[0] = 0;
    if (!buf || !out || outsz < 4) return -1;
    if (len < 5) return -1;
    if (buf[0] != 22 || buf[1] != 3 || buf[2] > 4) return -1; /* handshake record */
    size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
    if (rec_len < 4 || rec_len > len - 5) return -1; /* fragmented/truncated */
    const uint8_t *hs = buf + 5;
    if (hs[0] != 1) return -1; /* not ClientHello */
    size_t hs_len = ((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | hs[3];
    if (hs_len > rec_len - 4) return -1;
    const uint8_t *p = hs + 4;
    const uint8_t *end = p + hs_len;
    if (end - p < 34) return -1;          /* legacy version + random */
    p += 34;
    if (end - p < 1) return -1;
    size_t sid_len = p[0]; p++;
    if (sid_len > 32 || (size_t)(end - p) < sid_len) return -1;
    p += sid_len;
    if (end - p < 2) return -1;
    size_t cs_len = ((size_t)p[0] << 8) | p[1]; p += 2;
    if (cs_len < 2 || (cs_len & 1) || (size_t)(end - p) < cs_len) return -1;
    p += cs_len;
    if (end - p < 1) return -1;
    size_t comp_len = p[0]; p++;
    if (comp_len < 1 || (size_t)(end - p) < comp_len) return -1;
    p += comp_len;
    if (p == end) return 0;               /* no extensions: no SNI */
    if (end - p < 2) return -1;
    size_t ext_total = ((size_t)p[0] << 8) | p[1]; p += 2;
    if (ext_total != (size_t)(end - p)) return -1;
    int seen_sni = 0, seen_ech = 0;
    char sni[MAX_DOMAIN + 1] = "";
    while (p < end) {
        if (end - p < 4) return -1;
        unsigned type = ((unsigned)p[0] << 8) | p[1];
        size_t elen = ((size_t)p[2] << 8) | p[3];
        p += 4;
        if ((size_t)(end - p) < elen) return -1;
        const uint8_t *edata = p;
        p += elen;
        if (type == 0xfe0d) {             /* encrypted_client_hello */
            seen_ech = 1;
        } else if (type == 0) {           /* server_name */
            if (seen_sni) return -1;      /* duplicate extension */
            seen_sni = 1;
            if (elen < 2) return -1;
            size_t list_len = ((size_t)edata[0] << 8) | edata[1];
            if (list_len != elen - 2) return -1;
            const uint8_t *q = edata + 2;
            const uint8_t *qend = edata + elen;
            int seen_host = 0;
            while (q < qend) {
                if (qend - q < 3) return -1;
                unsigned ntype = q[0];
                size_t nlen = ((size_t)q[1] << 8) | q[2];
                q += 3;
                if ((size_t)(qend - q) < nlen) return -1;
                if (ntype == 0) {         /* host_name */
                    if (seen_host) return -1;
                    seen_host = 1;
                    if (nlen == 0 || nlen > MAX_DOMAIN) return -1;
                    if (memchr(q, 0, nlen)) return -1;
                    char raw[MAX_DOMAIN + 1];
                    memcpy(raw, q, nlen); raw[nlen] = 0;
                    if (!normalize_domain(raw, sni, sizeof(sni))) return -1;
                }
                q += nlen;
            }
        }
    }
    if (seen_ech) return 0;               /* ECH: never judge outer SNI */
    if (!seen_sni || !sni[0]) return 0;
    if (strlen(sni) >= outsz) return -1;
    strcpy(out, sni);
    return 1;
}
/* v3.47 深度净化加强口径（Young 拍板）：只封广告专用门，
 * 保正常功能。正文与广告共用的主域名（公众号文章、应用
 * 接口/登录/小程序主域名等）深度路径永不封，哪怕规则文件
 * 里误含其父域；同域名广告只能断素材、卡位删不掉，这是
 * 原理上限。广告专用域名（素材/统计/联盟/SDK/投放）不在
 * 此表，SNI/DoH/CNAME 绕 DNS 路径照常封。 */
static const char *const DEEP_SHARED_MAIN[] = {
    "mp.weixin.qq.com", "api.weixin.qq.com", "open.weixin.qq.com",
    "servicewechat.com", "api.coolapk.com", "www.coolapk.com",
    "api.bilibili.com", "www.bilibili.com", "api.zhihu.com",
    "www.zhihu.com", "api.weibo.cn", "m.weibo.cn",
    "api.douyin.com", "www.douyin.com", "api.kuaishou.com",
    "www.kuaishou.com", "api.taobao.com", "www.taobao.com",
    "api.jd.com", "www.jd.com", "api.pinduoduo.com",
    "mobile.yangkeduo.com", "api.iqiyi.com", "www.iqiyi.com",
    "api.youku.com", "www.youku.com",
};
int deep_shared_main(const char *name) {
    if (!name || !*name) return 0;
    size_t nl = strlen(name);
    for (size_t i = 0; i < sizeof(DEEP_SHARED_MAIN)/sizeof(*DEEP_SHARED_MAIN); i++) {
        const char *d = DEEP_SHARED_MAIN[i];
        size_t dl = strlen(d);
        if (nl == dl && strcmp(name, d) == 0) return 1;
        if (nl > dl && name[nl - dl - 1] == '.'
                && strcmp(name + nl - dl, d) == 0) return 1;
    }
    return 0;
}
/* SNI deep decision: 1 if the ClientHello SNI hits the rule set
 * (including the mp/DoH built-in domains, which live in the same
 * Rules). sni/matched (if given) receive the parsed name and the
 * winning rule. No SNI / ECH / malformed -> 0 (let through). */
int deep_sni_blocked(const Rules *r, const uint8_t *payload, size_t len,
                     char *sni, size_t sni_sz, char *matched, size_t msz) {
    if (sni && sni_sz) sni[0] = 0;
    if (matched && msz) matched[0] = 0;
    char name[MAX_DOMAIN + 1];
    if (tls_parse_sni(payload, len, name, sizeof(name)) != 1) return 0;
    if (sni && sni_sz) snprintf(sni, sni_sz, "%s", name);
    if (deep_shared_main(name)) return 0; /* 共用主域名永不封 */
    return rules_match(r, name, matched, msz);
}

/* Known public DoH providers' dedicated anycast IPs. TCP 443 to
 * one of these from a deep-listed app is a hardcoded-IP DoH
 * bypass (the hostname list cannot see it). Only these dedicated
 * DNS IPs are listed -- never shared CDN addresses -- so blocking
 * them cannot take out ordinary HTTPS content. The same IPs also
 * serve plain DNS on 53; only the 443 path is judged here. */
static const char *const DOH_IPS_V4[] = {
    "8.8.8.8", "8.8.4.4",                 /* Google */
    "1.1.1.1", "1.0.0.1",                 /* Cloudflare */
    "9.9.9.9", "149.112.112.112",         /* Quad9 */
    "94.140.14.14", "94.140.15.15",       /* AdGuard */
    "208.67.222.222", "208.67.220.220",   /* OpenDNS */
    "223.5.5.5", "223.6.6.6",             /* AliDNS */
    "1.12.12.12", "120.53.53.53",         /* DNSPod */
};
static const char *const DOH_IPS_V6[] = {
    "2001:4860:4860::8888", "2001:4860:4860::8844",   /* Google */
    "2606:4700:4700::1111", "2606:4700:4700::1001",   /* Cloudflare */
    "2620:fe::fe", "2620:fe::fe:9",                   /* Quad9 */
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",         /* AdGuard */
};
/* 1 if the packet's destination is a known DoH IP above. */
int doh_ip_match(const PacketInfo *pi) {
    if (!pi) return 0;
    if (pi->version == 4) {
        for (size_t i = 0; i < sizeof(DOH_IPS_V4) / sizeof(*DOH_IPS_V4); i++) {
            struct in_addr a;
            if (inet_pton(AF_INET, DOH_IPS_V4[i], &a) == 1 &&
                memcmp(&a, &pi->dst4, 4) == 0) return 1;
        }
        return 0;
    }
    if (pi->version == 6) {
        for (size_t i = 0; i < sizeof(DOH_IPS_V6) / sizeof(*DOH_IPS_V6); i++) {
            struct in6_addr a;
            if (inet_pton(AF_INET6, DOH_IPS_V6[i], &a) == 1 &&
                memcmp(&a, &pi->dst6, 16) == 0) return 1;
        }
        return 0;
    }
    return 0;
}

/* Parse one DNS name at pos, following compression pointers.
 * Sequential bytes (before the first pointer) must stay inside
 * [pos, wire_limit); pointer targets may land anywhere in the
 * message. Output is lowercased, dot-joined, no trailing dot
 * (root name -> ""). *next receives the offset just past the
 * name's wire form at pos. Strict bounds, reserved label types
 * rejected, pointer loops capped by jump count + output length.
 * Returns 1 on success, 0 on any malformation. */
static int dns_name_parse(const uint8_t *buf, size_t len, size_t pos,
                          size_t wire_limit, char *out, size_t outsz,
                          size_t *next) {
    if (!buf || !out || outsz < 2 || wire_limit > len || pos >= wire_limit)
        return 0;
    size_t out_len = 0, cur = pos, limit = wire_limit, after = 0;
    int jumped = 0, jumps = 0;
    out[0] = 0;
    while (1) {
        if (cur >= limit) return 0;
        uint8_t lab = buf[cur];
        if (lab == 0) {
            if (!jumped) after = cur + 1;
            break;
        }
        if ((lab & 0xc0) == 0xc0) {       /* compression pointer */
            if (cur + 2 > limit) return 0;
            size_t target = ((size_t)(lab & 0x3f) << 8) | buf[cur + 1];
            if (!jumped) { after = cur + 2; jumped = 1; }
            if (target >= len) return 0;
            if (++jumps > 16) return 0;   /* pointer loop */
            cur = target;
            limit = len;
            continue;
        }
        if (lab & 0xc0) return 0;         /* reserved label type */
        if (cur + 1 + lab > limit) return 0;
        if (out_len > 0) {
            if (out_len + 1 >= outsz) return 0;
            out[out_len++] = '.';
        }
        if (out_len + lab >= outsz) return 0;
        for (int i = 0; i < lab; i++)
            out[out_len++] = (char)tolower(buf[cur + 1 + i]);
        if (out_len > MAX_DOMAIN) return 0;
        cur += 1 + lab;
    }
    out[out_len] = 0;
    if (next) *next = after;
    return 1;
}
#define DNS_CNAME_MAX_TARGETS 32
typedef struct {
    char qname[MAX_DOMAIN + 1];           /* first question, "" if none/root */
    char targets[DNS_CNAME_MAX_TARGETS][MAX_DOMAIN + 1];
    int target_count;                     /* stored targets (<= MAX) */
} DnsCnameInfo;
/* Extract the question name and every answer-section CNAME target
 * from a DNS response (QR=1, opcode QUERY). Authority/additional
 * sections are not judged and not required to parse. Returns the
 * number of stored targets (>= 0; further CNAMEs past the cap are
 * still bounds-checked but not stored), or -1 if the message is
 * not a response or anything in the question/answer sections is
 * malformed -- callers let -1 through untouched. */
int dns_response_cname_targets(const uint8_t *buf, size_t len,
                               DnsCnameInfo *info) {
    if (!buf || !info) return -1;
    memset(info, 0, sizeof(*info));
    if (len < 12) return -1;
    uint16_t flags = ((uint16_t)buf[2] << 8) | buf[3];
    if (!(flags & 0x8000)) return -1;             /* QR: query, not response */
    if ((flags >> 11) & 0x0f) return -1;          /* opcode != QUERY */
    uint16_t qd = ((uint16_t)buf[4] << 8) | buf[5];
    uint16_t an = ((uint16_t)buf[6] << 8) | buf[7];
    size_t pos = 12;
    for (int i = 0; i < qd; i++) {
        char name[MAX_DOMAIN + 1];
        size_t next;
        if (!dns_name_parse(buf, len, pos, len, name, sizeof(name), &next))
            return -1;
        if (i == 0) snprintf(info->qname, sizeof(info->qname), "%s", name);
        if (next + 4 > len) return -1;
        pos = next + 4;                           /* qtype + qclass */
    }
    for (int i = 0; i < an; i++) {
        char owner[MAX_DOMAIN + 1];
        size_t next;
        if (!dns_name_parse(buf, len, pos, len, owner, sizeof(owner), &next))
            return -1;
        pos = next;
        if (pos + 10 > len) return -1;
        uint16_t type = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
        uint16_t rdlen = ((uint16_t)buf[pos + 8] << 8) | buf[pos + 9];
        size_t rdata = pos + 10;
        if (rdlen > len - rdata) return -1;
        if (type == 5) {                          /* CNAME */
            if (rdlen == 0) return -1;
            char target[MAX_DOMAIN + 1];
            size_t tnext;
            if (!dns_name_parse(buf, len, rdata, rdata + rdlen,
                                target, sizeof(target), &tnext))
                return -1;
            if (tnext != rdata + rdlen) return -1; /* rdata is exactly the name */
            if (target[0] && info->target_count < DNS_CNAME_MAX_TARGETS) {
                snprintf(info->targets[info->target_count],
                         sizeof(info->targets[0]), "%s", target);
                info->target_count++;
            }
        }
        pos = rdata + rdlen;
    }
    return info->target_count;
}
/* CNAME deep decision: 1 if any answer CNAME target hits the rule
 * set and the qname is not whitelist-covered (a whitelisted qname
 * keeps its whole chain). target/matched (if given) receive the
 * first blocked target and the winning rule. Malformed response
 * or no CNAME -> 0 (let through). */
int deep_cname_blocked(const Rules *r, const uint8_t *dns, size_t len,
                       char *target, size_t tsz, char *matched, size_t msz) {
    if (target && tsz) target[0] = 0;
    if (matched && msz) matched[0] = 0;
    /* ~8.6KB: BSS, not stack (v1.9 stack lesson); packet path is
     * single-threaded. */
    static DnsCnameInfo info;
    int n = dns_response_cname_targets(dns, len, &info);
    if (n <= 0) return 0;
    if (info.qname[0] && rules_is_whitelisted(r, info.qname)) return 0;
    for (int i = 0; i < n; i++) {
        if (deep_shared_main(info.targets[i])) continue;
        if (rules_match(r, info.targets[i], matched, msz)) {
            if (target && tsz) snprintf(target, tsz, "%s", info.targets[i]);
            return 1;
        }
    }
    if (matched && msz) matched[0] = 0;
    return 0;
}

/* ---------------- daemon ---------------- */
/* Top blocked-rule counter (bounded hash table, no deletions) */
#define TOP_CAP 4096
/* v3.1 P2: bounded probing. With no deletions, an entry always
 * sits before the first empty slot of its cluster, so capping the
 * scan cannot create duplicates; when the table is full a long
 * cluster just drops the sample instead of scanning all 4096
 * slots (~25us) for every long-tail blocked query. */
#define TOP_PROBE_MAX 64
typedef struct { char *domain; long count; } TopEntry;
typedef struct { TopEntry e[TOP_CAP]; } TopTable;
void top_add(TopTable *t, const char *domain, long delta) {
    if (!domain || !*domain || delta <= 0) return;
    size_t j = fnv1a(domain) & (TOP_CAP - 1);
    for (size_t probe = 0; probe < TOP_PROBE_MAX; probe++) {
        TopEntry *e = &t->e[(j + probe) & (TOP_CAP - 1)];
        if (!e->domain) {
            char *nd = xstrdup(domain);
            if (nd) { e->domain = nd; e->count = delta; }
            return;
        }
        if (strcmp(e->domain, domain) == 0) { e->count += delta; return; }
    }
    /* table full: drop the sample rather than grow unbounded */
}
long top_count_of(const TopTable *t, const char *domain) {
    size_t j = fnv1a(domain) & (TOP_CAP - 1);
    for (size_t probe = 0; probe < TOP_PROBE_MAX; probe++) {
        const TopEntry *e = &t->e[(j + probe) & (TOP_CAP - 1)];
        if (!e->domain) return 0;
        if (strcmp(e->domain, domain) == 0) return e->count;
    }
    return 0;
}
/* Format top-5 as "domain:count,domain:count" (may be empty). */
void top_format(const TopTable *t, char *out, size_t outsz) {
    const TopEntry *best[5] = {0};
    for (size_t i = 0; i < TOP_CAP; i++) {
        const TopEntry *e = &t->e[i];
        if (!e->domain || e->count <= 0) continue;
        for (int k = 0; k < 5; k++) {
            if (!best[k] || e->count > best[k]->count) {
                for (int m = 4; m > k; m--) best[m] = best[m - 1];
                best[k] = e;
                break;
            }
        }
    }
    size_t off = 0;
    if (!out || outsz == 0) return;
    out[0] = 0;
    for (int k = 0; k < 5 && best[k]; k++) {
        if (off >= outsz - 1) break;
        int n = snprintf(out + off, outsz - off,
                         "%s%s:%ld", k ? "," : "", best[k]->domain, best[k]->count);
        if (n < 0) break;
        /* snprintf returns would-be length: clamp, never let off
         * run past the buffer (v1.9 audit: out+off OOB pointer). */
        if ((size_t)n >= outsz - off) { off = outsz - 1; break; }
        off += (size_t)n;
    }
}

typedef struct {
    char data_dir[512];
    Config cfg;
    Rules rules;
    int have_rules;          /* a good rule set is currently loaded */
    int load_error;          /* last load/reload failed (old kept) */
    long reload_seq;         /* v3.7: increments per load, ctl verifies reload */
    int bound_queue;         /* queue actually bound at startup */
    UidList allow_uids, block_uids;
    UidList deep_uids;       /* v3.3 deep_apps.txt (package/UID per line) */
    Cache cache;
    TopTable top;
    int nl_sock, raw4, raw6, raw6tcp; /* raw6tcp: forged TCP RST over IPv6 */
    long stat_queries, stat_blocked, stat_allowed, stat_errors;
    long stat_deep_blocked, stat_sni_blocked, stat_cname_blocked,
         stat_doh_ip_blocked; /* v3.3 deep counters (deep = sum of the three) */
    long stat_enobufs, stat_verdict_errors;
    int verdict_fail_streak; /* consecutive verdict send failures */
    int nl_broken;           /* verdicts keep failing: main loop rebuilds
                                the NFQUEUE socket, releasing held packets
                                fail-open instead of hanging them forever */
    uint64_t rules_fingerprint; /* stat fingerprint of last good rules load */
    int rules_fp_valid;
    time_t last_raw_retry;   /* throttle raw-socket reopen attempts */
    time_t last_state_write; /* throttle retry-loop state writes (P1-6) */
    time_t started;
    FILE *logf;
    char log_path[640];
    long log_bytes;
    long log_rotate_next;    /* retry rotation only past this size */
} Daemon;

static volatile sig_atomic_t g_reload = 0, g_stop = 0, g_stats = 0;
static volatile sig_atomic_t g_stop_sig = 0;
/* v3.3 SIGTERM 来源鉴别（真机 v3.1 引擎自动关闭根因修复）：
 * 证据：engine.exit reason=signal-stop SIGTERM、desired=on、无看护，
 * 两次 start 后又被 TERM 杀掉。仓内所有 kill 引擎路径（ctl stop 先写
 * desired=off、kill_legacy_watchdog 只认 ctl.sh watchdog、uninstall、
 * update_rules 只杀下载子进程）都解释不了 desired=on 时的 SIGTERM，
 * 发送者只能是仓外进程（系统/管理器进程组回收、电池管理、其它 root
 * 工具误杀等），且旧 handler 不记发送者，无据可查。Young 拒绝看护
 * 拉起（耗电），故引擎自证+自愈：SA_SIGINFO 记录 si_pid/si_uid/
 * si_code；daemonize 后只认「授权停止」——desired=off（ctl stop 先
 * 写）、.stop_requested 标记（ctl/uninstall 写，含发送者 pid+时刻+
 * 目标引擎 pid，120 秒内有效）、模块 disable/remove 存在、发送者
 * 为 init/内核（关机）、或 120 秒内连发 3 次（人/系统坚持停止）。
 * 未授权 TERM 忽略并留痕（stderr 立即一行 + engine.signal.log 含
 * 发送者 comm/cmdline + runtime.state 计数），引擎继续运行不靠
 * 轮询拉起。救砖不受影响：kill -9 永远有效、安全模式禁用模块后
 * 引擎根本不启动、连发 3 次 TERM 放行、ctl stop 正常放行。
 * 前台（非 daemonize，测试/调试）不鉴别，Ctrl-C 照常停。 */
static volatile sig_atomic_t g_daemonized = 0;
static volatile sig_atomic_t g_term_sender_pid = 0;
static volatile sig_atomic_t g_term_sender_uid = -1;
static volatile sig_atomic_t g_term_sender_code = 0;
/* v3.10：授权停止也记发送者 comm/cmdline + 放行原因。真机
 * pid=1384 root 反复 SIGTERM 且 term_ignored=0，说明走了授权
 * 通道（desired=off/停止标记/模块禁用/连发3次之一），旧版只记
 * pid 分不清是哪条、更不知道 1384 是谁。handler 内 open/read
 * /proc（async-signal-safe），engine.exit 直接可定因。 */
static char g_term_sender_comm[64] = "";
static char g_term_sender_cmdline[256] = "";
static volatile sig_atomic_t g_term_auth_reason = 0;
static const char *term_auth_reason_name(int r) {
    switch (r) {
        case 1: return "foreground";
        case 2: return "init-or-kernel";
        case 3: return "desired-off";
        case 4: return "stop-marker";
        case 5: return "module-disabled";
        case 6: return "unauth-x3";
        default: return "none";
    }
}
static volatile sig_atomic_t g_term_ignored = 0;
static volatile sig_atomic_t g_term_ignored_pending = 0;
static volatile sig_atomic_t g_last_ignored_pid = 0;
static volatile sig_atomic_t g_last_ignored_uid = -1;
static volatile sig_atomic_t g_last_ignored_code = 0;
static volatile sig_atomic_t g_last_ignored_sig = 0;
static volatile long g_last_ignored_at = 0;
static volatile sig_atomic_t g_unauth_count = 0;
static volatile long g_unauth_first_at = 0;
static char g_desired_path[640] = "";
static char g_stop_marker_path[640] = "";
static char g_disable_path[640] = "";
static char g_remove_path[640] = "";
/* 纯判定（可单测）：返回 1 放行退出、0 忽略。未授权计数窗口
 * 120 秒内累计 3 次放行；窗口过期重新计数，周期性误杀（如每
 * 十几分钟一次）永远凑不满，不会被误杀源磨死。 */
static int term_stop_authorized(int daemonized, long sender_pid,
                                int desired_off, int marker_match,
                                int module_disabled, long now,
                                int *unauth_count, long *unauth_first_at) {
    if (!daemonized) return 1;
    if (sender_pid <= 1) return 1; /* init 关机 / 内核发送 */
    if (desired_off || marker_match || module_disabled) return 1;
    if (*unauth_count == 0 || now < *unauth_first_at ||
        now - *unauth_first_at > 120) {
        *unauth_count = 1;
        *unauth_first_at = now;
    } else {
        (*unauth_count)++;
    }
    return *unauth_count >= 3;
}
static char g_data_dir[512] = "";
static time_t g_started_at = 0;
static char g_exit_reason[256] = "";
/* v1.9 SIGSEGV 深挖：阶段标记 + 最近包元信息。真机 8 秒段错误，
 * 模拟未复现，必须让崩溃日志自带 fault address 与处理阶段，
 * Young 复制诊断即可定因。全部为普通全局量，包路径只写内存
 * 不做 IO，不耗电。 */
enum {
    STAGE_BOOT = 0, STAGE_LOAD_RULES, STAGE_NFQ_SETUP, STAGE_EPOLL,
    STAGE_RECV, STAGE_NL_PARSE, STAGE_PACKET_PARSE, STAGE_DNS_PARSE,
    STAGE_RULE_MATCH, STAGE_CACHE_TOP, STAGE_FORGE, STAGE_VERDICT,
    STAGE_STATE_WRITE, STAGE_RELOAD, STAGE_LOG_WRITE
};
static volatile sig_atomic_t g_stage = STAGE_BOOT;
static volatile sig_atomic_t g_last_proto = 0, g_last_version = 0;
static volatile sig_atomic_t g_last_qtype = 0, g_last_plen = 0;
static volatile sig_atomic_t g_last_uid = -1;
static volatile long g_last_packet_id = 0;
static volatile long g_pkt_queries = 0, g_pkt_blocked = 0, g_pkt_allowed = 0;
static const char *stage_name(int st) {
    switch (st) {
        case STAGE_BOOT: return "boot";
        case STAGE_LOAD_RULES: return "load-rules";
        case STAGE_NFQ_SETUP: return "nfq-setup";
        case STAGE_EPOLL: return "epoll";
        case STAGE_RECV: return "recv";
        case STAGE_NL_PARSE: return "nl-parse";
        case STAGE_PACKET_PARSE: return "packet-parse";
        case STAGE_DNS_PARSE: return "dns-parse";
        case STAGE_RULE_MATCH: return "rule-match";
        case STAGE_CACHE_TOP: return "cache-top";
        case STAGE_FORGE: return "forge";
        case STAGE_VERDICT: return "verdict";
        case STAGE_STATE_WRITE: return "state-write";
        case STAGE_RELOAD: return "reload";
        case STAGE_LOG_WRITE: return "log-write";
        default: return "unknown";
    }
}
/* v1.6 真机：自启成功后引擎短时间死亡且无任何日志。退出原因必须
 * 落盘 engine.exit + stderr，诊断区可见：正常停/信号/崩溃/epoll 错误
 * 分得清，不再靠猜。SIGHUP 改为忽略（重载改 SIGUSR2）：会话/worker
 * 退出连带 HUP 杀不掉引擎。 */
static const char *sig_name(int sig) {
    switch (sig) {
        case SIGHUP: return "SIGHUP"; case SIGINT: return "SIGINT";
        case SIGTERM: return "SIGTERM"; case SIGSEGV: return "SIGSEGV";
        case SIGABRT: return "SIGABRT"; case SIGBUS: return "SIGBUS";
        case SIGFPE: return "SIGFPE"; case SIGKILL: return "SIGKILL";
        default: return "SIG?";
    }
}
/* Async-signal-safe formatting for the crash path: no snprintf /
 * time / malloc (crash may be inside libc). Manual decimal/hex. */
static size_t fmt_long(char *out, long long v) {
    char tmp[24]; size_t n = 0, i = 0;
    unsigned long long u;
    if (v < 0) { out[n++] = '-'; u = (unsigned long long)(-(v + 1)) + 1; }
    else u = (unsigned long long)v;
    if (u == 0) tmp[i++] = '0';
    while (u) { tmp[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i) out[n++] = tmp[--i];
    return n;
}
static size_t fmt_hex(char *out, unsigned long long v) {
    static const char hexd[] = "0123456789abcdef";
    char tmp[16]; size_t n = 0, i = 0;
    out[n++] = '0'; out[n++] = 'x';
    if (v == 0) tmp[i++] = '0';
    while (v) { tmp[i++] = hexd[v & 0xf]; v >>= 4; }
    while (i) out[n++] = tmp[--i];
    return n;
}
static size_t fmt_str(char *out, const char *s) {
    size_t n = 0;
    while (s && s[n]) { out[n] = s[n]; n++; }
    return n;
}
/* Persistent crash counter (v3.1 P2: crash count was inaccurate --
 * engine.exit is overwritten each time, so diagnostics could only
 * ever see "crashed once"). crash.count holds one decimal number;
 * the crash handler bumps it with plain open/read/write (async-
 * signal-safe calls only) and stamps the new total into
 * engine.exit. Normal/signal exits never bump it. */
static long read_crash_count_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    long v = 0;
    for (ssize_t i = 0; i < n && buf[i] >= '0' && buf[i] <= '9'; i++)
        v = v * 10 + (buf[i] - '0');
    return v;
}
static long bump_crash_count_file(const char *path) {
    long v = read_crash_count_file(path) + 1;
    char buf[32];
    size_t n = fmt_long(buf, v);
    buf[n++] = '\n';
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { if (write(fd, buf, n) < 0) {} close(fd); }
    return v;
}
static void write_engine_exit_ex(const char *reason, int sig,
                                 void *fault_addr, int sig_code) {
    if (!g_data_dir[0]) return;
    char path[640]; size_t pn = 0;
    pn += fmt_str(path + pn, g_data_dir);
    pn += fmt_str(path + pn, "/engine.exit");
    path[pn] = 0;
    /* bump the persistent counter only for real crashes */
    long crash_count = -1;
    if (reason && reason[0] == 'c' && reason[1] == 'r' && reason[2] == 'a' &&
        reason[3] == 's' && reason[4] == 'h' && reason[5] == 0) {
        char cpath[640]; size_t cn = 0;
        cn += fmt_str(cpath + cn, g_data_dir);
        cn += fmt_str(cpath + cn, "/crash.count");
        cpath[cn] = 0;
        crash_count = bump_crash_count_file(cpath);
    }
    char buf[2048]; size_t n = 0;
    n += fmt_str(buf + n, "pid="); n += fmt_long(buf + n, (long long)getpid());
    n += fmt_str(buf + n, "\nstarted="); n += fmt_long(buf + n, (long long)g_started_at);
    n += fmt_str(buf + n, "\nreason="); n += fmt_str(buf + n, reason ? reason : "?");
    n += fmt_str(buf + n, "\nsignal="); n += fmt_long(buf + n, sig);
    n += fmt_str(buf + n, " "); n += fmt_str(buf + n, sig ? sig_name(sig) : "-");
    n += fmt_str(buf + n, "\nsig_code="); n += fmt_long(buf + n, sig_code);
    n += fmt_str(buf + n, "\nfault_addr=");
    n += fmt_hex(buf + n, (unsigned long long)(uintptr_t)fault_addr);
    n += fmt_str(buf + n, "\nstage="); n += fmt_str(buf + n, stage_name((int)g_stage));
    n += fmt_str(buf + n, "\nlast_packet_id="); n += fmt_long(buf + n, g_last_packet_id);
    n += fmt_str(buf + n, "\nlast_proto="); n += fmt_long(buf + n, (int)g_last_proto);
    n += fmt_str(buf + n, "\nlast_ip_version="); n += fmt_long(buf + n, (int)g_last_version);
    n += fmt_str(buf + n, "\nlast_qtype="); n += fmt_long(buf + n, (int)g_last_qtype);
    n += fmt_str(buf + n, "\nlast_plen="); n += fmt_long(buf + n, (int)g_last_plen);
    n += fmt_str(buf + n, "\nlast_uid="); n += fmt_long(buf + n, (int)g_last_uid);
    n += fmt_str(buf + n, "\nqueries="); n += fmt_long(buf + n, g_pkt_queries);
    n += fmt_str(buf + n, "\nblocked="); n += fmt_long(buf + n, g_pkt_blocked);
    n += fmt_str(buf + n, "\nallowed="); n += fmt_long(buf + n, g_pkt_allowed);
    n += fmt_str(buf + n, "\ncrash_count="); n += fmt_long(buf + n, crash_count);
    /* v3.3：停止信号发送者自证（siginfo），未授权 TERM 忽略计数。
     * 下次再被外部杀，诊断区直接能看到是谁发的。 */
    n += fmt_str(buf + n, "\nterm_sender_pid="); n += fmt_long(buf + n, (int)g_term_sender_pid);
    n += fmt_str(buf + n, "\nterm_sender_uid="); n += fmt_long(buf + n, (int)g_term_sender_uid);
    n += fmt_str(buf + n, "\nterm_sender_code="); n += fmt_long(buf + n, (int)g_term_sender_code);
    n += fmt_str(buf + n, "\nauth_reason=");
    n += fmt_str(buf + n, term_auth_reason_name((int)g_term_auth_reason));
    n += fmt_str(buf + n, "\nterm_sender_comm=");
    n += fmt_str(buf + n, g_term_sender_comm);
    n += fmt_str(buf + n, "\nterm_sender_cmdline=");
    n += fmt_str(buf + n, g_term_sender_cmdline);
    n += fmt_str(buf + n, "\nterm_ignored_count="); n += fmt_long(buf + n, (int)g_term_ignored);
    n += fmt_str(buf + n, "\nlast_ignored_pid="); n += fmt_long(buf + n, (int)g_last_ignored_pid);
    n += fmt_str(buf + n, "\nlast_ignored_uid="); n += fmt_long(buf + n, (int)g_last_ignored_uid);
    n += fmt_str(buf + n, "\nlast_ignored_at="); n += fmt_long(buf + n, g_last_ignored_at);
    n += fmt_str(buf + n, "\n");
    if (n > sizeof(buf)) n = sizeof(buf);
    /* v3.10 原子落盘：tmp+rename，state-write 阶段被杀也不留半写文件 */
    char tpath[720]; size_t tn = 0;
    tn += fmt_str(tpath + tn, path);
    tn += fmt_str(tpath + tn, ".tmp.");
    tn += fmt_long(tpath + tn, (long long)getpid());
    tpath[tn] = 0;
    int fd = open(tpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        if (write(fd, buf, n) < 0) {}
        close(fd);
        if (rename(tpath, path) != 0) unlink(tpath);
    }
    if (write(STDERR_FILENO, buf, n) < 0) {}
}
static void write_engine_exit(const char *reason, int sig) {
    write_engine_exit_ex(reason, sig, NULL, 0);
}
static void on_crash_signal(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    write_engine_exit_ex("crash", sig,
                         info ? info->si_addr : NULL,
                         info ? info->si_code : 0);
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}
/* v2.0 耗电优化：信号自管道。旧版 epoll_wait 5s 超时兜底查信号
 * 标志，空闲也每 5 秒唤醒一次（17280 次/天）。改自管道后信号
 * 写一字节唤醒 epoll，空闲无限等待零唤醒；管道建失败才退回
 * 5s 超时兜底，功能不降级。 */
static volatile sig_atomic_t g_sigpipe_w = -1;
static int g_sigpipe_r = -1;
/* handler 内只用 async-signal-safe 调用（open/read/close/access/
 * time/write/getpid 均在 POSIX 名单内）；单线程无锁，被打断代码
 * 不持有这些文件状态。判定在 handler 内完成，未授权 TERM 根本
 * 不置 g_stop，所有既有退出/重试路径无需改动。 */
static int sig_read_small(const char *path, char *buf, size_t cap) {
    if (!path || !path[0] || cap < 2) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return (int)n;
}
static int sig_desired_is_off(void) {
    char buf[32];
    if (sig_read_small(g_desired_path, buf, sizeof(buf)) < 0) return 0;
    return buf[0] == 'o' && buf[1] == 'f' && buf[2] == 'f' &&
           (buf[3] == 0 || buf[3] == '\n' || buf[3] == '\r' ||
            buf[3] == ' ' || buf[3] == '\t');
}
static long sig_parse_long(const char *s, size_t len, size_t *pos) {
    size_t i = *pos;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
                       s[i] == '\r')) i++;
    long v = 0; int any = 0, neg = 0;
    if (i < len && s[i] == '-') { neg = 1; i++; }
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        v = v * 10 + (s[i] - '0'); any = 1; i++;
    }
    *pos = i;
    return any ? (neg ? -v : v) : -1;
}
/* .stop_requested 内容："<发送者pid> <epoch秒> <目标引擎pid>"。
 * 三者全对且 120 秒内才算数：陈旧标记、上一实例标记、PID 复用
 * 都冒充不了。ctl 的 kill 是 shell 内建时发送者=ctl pid；若是
 * 外部 kill 程序发送者对不上，desired=off 仍放行（双保险）。 */
static int sig_stop_marker_matches(long sender_pid, long now) {
    char buf[96];
    int n = sig_read_small(g_stop_marker_path, buf, sizeof(buf));
    if (n <= 0) return 0;
    size_t pos = 0;
    long ctl_pid = sig_parse_long(buf, (size_t)n, &pos);
    long epoch = sig_parse_long(buf, (size_t)n, &pos);
    long engine_pid = sig_parse_long(buf, (size_t)n, &pos);
    if (ctl_pid <= 1 || epoch <= 0 || engine_pid <= 1) return 0;
    if (ctl_pid != sender_pid) return 0;
    if (engine_pid != (long)getpid()) return 0;
    return now >= epoch && now - epoch <= 120;
}
static int sig_module_disabled(void) {
    if (g_disable_path[0] && access(g_disable_path, F_OK) == 0) return 1;
    if (g_remove_path[0] && access(g_remove_path, F_OK) == 0) return 1;
    return 0;
}
static void sig_capture_sender(long spid) {
    g_term_sender_comm[0] = 0; g_term_sender_cmdline[0] = 0;
    if (spid <= 1) return;
    char p[96]; size_t pn = 0;
    pn += fmt_str(p + pn, "/proc/");
    pn += fmt_long(p + pn, spid);
    pn += fmt_str(p + pn, "/comm"); p[pn] = 0;
    int n = sig_read_small(p, g_term_sender_comm, sizeof(g_term_sender_comm));
    if (n > 0) {
        while (n > 0 && (g_term_sender_comm[n-1] == '\n' ||
                         g_term_sender_comm[n-1] == '\r'))
            g_term_sender_comm[--n] = 0;
    } else g_term_sender_comm[0] = 0;
    pn = 0;
    pn += fmt_str(p + pn, "/proc/");
    pn += fmt_long(p + pn, spid);
    pn += fmt_str(p + pn, "/cmdline"); p[pn] = 0;
    n = sig_read_small(p, g_term_sender_cmdline,
                       sizeof(g_term_sender_cmdline));
    if (n > 0) {
        for (int i = 0; i < n; i++)
            if ((unsigned char)g_term_sender_cmdline[i] < 0x20)
                g_term_sender_cmdline[i] = ' ';
        while (n > 0 && g_term_sender_cmdline[n-1] == ' ')
            g_term_sender_cmdline[--n] = 0;
    } else g_term_sender_cmdline[0] = 0;
}
static void on_signal_info(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    if (sig == SIGUSR2) g_reload = 1;
    else if (sig == SIGUSR1) g_stats = 1;
    else { /* SIGTERM / SIGINT：先鉴别来源，未授权忽略并留痕 */
        long spid = info ? (long)info->si_pid : 0;
        long suid = info ? (long)info->si_uid : -1;
        int scode = info ? info->si_code : 0;
        long now = (long)time(NULL);
        int uc = (int)g_unauth_count;
        long uf = g_unauth_first_at;
        int d_off = sig_desired_is_off();
        int m_match = sig_stop_marker_matches(spid, now);
        int m_dis = sig_module_disabled();
        int auth = term_stop_authorized((int)g_daemonized, spid,
                                        d_off, m_match, m_dis, now,
                                        &uc, &uf);
        g_unauth_count = uc;
        g_unauth_first_at = uf;
        if (auth) {
            g_term_auth_reason = !g_daemonized ? 1 : spid <= 1 ? 2 :
                d_off ? 3 : m_match ? 4 : m_dis ? 5 : 6;
            sig_capture_sender(spid);
            g_term_sender_pid = (sig_atomic_t)spid;
            g_term_sender_uid = (sig_atomic_t)suid;
            g_term_sender_code = scode;
            g_stop_sig = sig;
            g_stop = 1;
        } else {
            g_term_ignored++;
            g_term_ignored_pending = 1;
            g_last_ignored_pid = (sig_atomic_t)spid;
            g_last_ignored_uid = (sig_atomic_t)suid;
            g_last_ignored_code = scode;
            g_last_ignored_sig = sig;
            g_last_ignored_at = now;
            /* stderr 立即留痕（ctl 重定向到 engine.log）：主循环
             * 稍后补写含发送者 comm/cmdline 的 engine.signal.log */
            char buf[224]; size_t n = 0;
            n += fmt_str(buf + n, "young_hosts: ignored unauthorized ");
            n += fmt_str(buf + n, sig_name(sig));
            n += fmt_str(buf + n, " from pid="); n += fmt_long(buf + n, spid);
            n += fmt_str(buf + n, " uid="); n += fmt_long(buf + n, suid);
            n += fmt_str(buf + n, " code="); n += fmt_long(buf + n, scode);
            n += fmt_str(buf + n, " count="); n += fmt_long(buf + n, (int)g_term_ignored);
            n += fmt_str(buf + n, " (desired=on, no stop marker; engine keeps running)\n");
            if (write(STDERR_FILENO, buf, n) < 0) {}
        }
    }
    if (g_sigpipe_w >= 0) {
        char b = (char)sig;
        ssize_t r = write((int)g_sigpipe_w, &b, 1);
        (void)r; /* 管道满说明已有待处理信号，标志位已置，无需再写 */
    }
}
static void path_join(char *out, size_t sz, const char *dir, const char *name) {
    snprintf(out, sz, "%s/%s", dir, name);
}
/* forge_ok=1 only when both raw sockets are usable; per-packet
 * forge failure still falls back to NF_ACCEPT either way. */
static int daemon_forge_ok(const Daemon *d) {
    return d->raw4 >= 0 && d->raw6 >= 0;
}
/* Retry backoff (P1-6): 1,2,4,8,16,30,30... hard cap 30s at every
 * rebuild site. The old inline `if (bo < 30) bo *= 2` overshot to
 * 32s and stayed there; one helper keeps all sites at the cap. */
static int backoff_next(int cur) {
    if (cur < 1) return 1;
    if (cur >= 30) return 30;
    return cur * 2 > 30 ? 30 : cur * 2;
}
/* State-write rate limit for retry loops (P1-6): NFQUEUE bind
 * failure used to rewrite runtime.state on every retry (1s apart
 * at first, forever if the queue stayed taken) -- pointless flash
 * wear for a state that does not change between retries. First
 * write is immediate; repeats at most once per min_interval.
 * Reload / SIGUSR1 / stop stay forced (ctl waits on those). */
static int state_write_due(time_t last, time_t now, int min_interval) {
    if (last == 0 || now < last) return 1;
    return now - last >= min_interval;
}
/* State is written only at start / reload / SIGUSR1 / stop, never
 * periodically (flash wear, P2-2). Counters persist across restarts
 * by restoring from the previous runtime.state at startup. */
static void daemon_write_state(Daemon *d) {
    g_stage = STAGE_STATE_WRITE;
    /* v3.10 优雅落盘：写状态期间屏蔽 TERM/INT（写完恢复，待处理
     * 信号随后送达走正常退出），配合 tmp+rename 原子写，半写
     * 状态文件不可能出现。 */
    sigset_t block, prev;
    sigemptyset(&block); sigaddset(&block, SIGTERM); sigaddset(&block, SIGINT);
    sigprocmask(SIG_BLOCK, &block, &prev);
    char path[640], tmp[700], top[1024];
    path_join(path, sizeof(path), d->data_dir, "runtime.state");
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) { sigprocmask(SIG_SETMASK, &prev, NULL); return; }
    top_format(&d->top, top, sizeof(top));
    char cpath[640];
    path_join(cpath, sizeof(cpath), d->data_dir, "crash.count");
    fprintf(f, "pid=%ld\nstarted=%lld\nversion=%s\nblack=%zu\nwhite=%zu\nqueries=%ld\n"
               "blocked=%ld\nallowed=%ld\nerrors=%ld\nscope=%s\nblock_quic=%d\nlog=%d\n"
               "profile=%s\nblock_dot=%d\ntcp_strict=%d\nforge_ok=%d\nforge4=%d\nforge6=%d\nqueue=%d\nload_error=%d\n"
               "enobufs=%ld\nverdict_errors=%ld\ncrash_count=%ld\n"
               "deep_mode=%d\ndeep_blocked=%ld\nsni_blocked=%ld\n"
               "cname_blocked=%ld\ndoh_ip_blocked=%ld\n"
               "term_ignored=%ld\nlast_term_pid=%ld\nreload_seq=%ld\ntop=%s\n",
            (long)getpid(), (long long)d->started, ML_VERSION,
            rules_black_count(&d->rules), rules_white_count(&d->rules),
            d->stat_queries, d->stat_blocked, d->stat_allowed, d->stat_errors,
            d->cfg.scope_apps ? "apps" : "global", d->cfg.block_quic,
            d->cfg.log_enabled, d->cfg.profile_full ? "full" : "light",
            d->cfg.block_dot, d->cfg.tcp_strict,
            daemon_forge_ok(d), d->raw4 >= 0, d->raw6 >= 0, d->bound_queue, d->load_error,
            d->stat_enobufs, d->stat_verdict_errors,
            read_crash_count_file(cpath),
            d->cfg.deep_mode, d->stat_deep_blocked, d->stat_sni_blocked,
            d->stat_cname_blocked, d->stat_doh_ip_blocked,
            (long)g_term_ignored, (long)g_last_ignored_pid, d->reload_seq, top);
    atomic_finish_ex(f, tmp, path, 0); /* status: no fsync (see atomic_finish_ex) */
    d->last_state_write = time(NULL);
    if (d->logf) fflush(d->logf);
    sigprocmask(SIG_SETMASK, &prev, NULL);
}
static int daemon_write_state_throttled(Daemon *d, int min_interval) {
    if (!state_write_due(d->last_state_write, time(NULL), min_interval))
        return 0;
    daemon_write_state(d);
    return 1;
}
/* v3.3 未授权 TERM 详细留痕（主循环/退避睡眠醒来时调用，非
 * handler）：发送者 comm/cmdline 还活着就一并记下，诊断区复制
 * engine.signal.log 即可定因。文件封顶 16KB 保留尾部，罕见事件
 * 才写，不耗电不磨闪存。 */
static Daemon *g_daemon_for_log = NULL;
static void service_ignored_term_log(void) {
    if (!g_term_ignored_pending) return;
    g_term_ignored_pending = 0;
    Daemon *d = g_daemon_for_log;
    if (!d || !d->data_dir[0]) return;
    long spid = (long)g_last_ignored_pid;
    char comm[64] = "?", cmdline[320] = "?";
    if (spid > 1) {
        char p[96];
        snprintf(p, sizeof(p), "/proc/%ld/comm", spid);
        FILE *f = fopen(p, "r");
        if (f) {
            if (fgets(comm, sizeof(comm), f)) {
                size_t l = strlen(comm);
                while (l && (comm[l-1] == '\n' || comm[l-1] == '\r'))
                    comm[--l] = 0;
                if (!l) snprintf(comm, sizeof(comm), "?");
            }
            fclose(f);
        }
        snprintf(p, sizeof(p), "/proc/%ld/cmdline", spid);
        f = fopen(p, "rb");
        if (f) {
            size_t n = fread(cmdline, 1, sizeof(cmdline) - 1, f);
            fclose(f);
            if (n) {
                cmdline[n] = 0;
                for (size_t i = 0; i < n; i++)
                    if ((unsigned char)cmdline[i] < 0x20)
                        cmdline[i] = ' ';
            } else snprintf(cmdline, sizeof(cmdline), "?");
        }
    }
    char path[640];
    path_join(path, sizeof(path), d->data_dir, "engine.signal.log");
    struct stat st;
    if (stat(path, &st) == 0 && st.st_size > 16384) {
        /* 保留尾部 8KB，防无限增长 */
        FILE *f = fopen(path, "rb");
        if (f) {
            static char tail[8192];
            if (fseek(f, -8192, SEEK_END) == 0) {
                size_t n = fread(tail, 1, sizeof(tail), f);
                fclose(f);
                f = fopen(path, "wb");
                if (f) { if (fwrite(tail, 1, n, f) < n) {} fclose(f); }
            } else fclose(f);
        }
    }
    FILE *f = fopen(path, "a");
    if (f) {
        fprintf(f, "[%lld] ignored %s pid=%ld uid=%ld code=%ld count=%ld "
                   "comm=%s cmdline=%s\n",
                (long long)g_last_ignored_at,
                sig_name((int)g_last_ignored_sig), spid,
                (long)g_last_ignored_uid, (long)g_last_ignored_code,
                (long)g_term_ignored, comm, cmdline);
        fclose(f);
    }
    daemon_write_state(d); /* runtime.state 同步 term_ignored 计数 */
}
static long clamp_counter(const char *v) {
    long n = atol(v);
    if (n < 0) return 0;
    if (n > 1000000000000L) return 1000000000000L;
    return n;
}
/* Restore persisted counters + top list from a previous state file. */
static void daemon_restore_stats(Daemon *d) {
    char path[640];
    path_join(path, sizeof(path), d->data_dir, "runtime.state");
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char *t = trim(line);
        char *eq = strchr(t, '=');
        if (!eq) continue;
        *eq = 0;
        const char *k = t, *v = eq + 1;
        if (strcmp(k, "queries") == 0) d->stat_queries = clamp_counter(v);
        else if (strcmp(k, "blocked") == 0) d->stat_blocked = clamp_counter(v);
        else if (strcmp(k, "allowed") == 0) d->stat_allowed = clamp_counter(v);
        else if (strcmp(k, "errors") == 0) d->stat_errors = clamp_counter(v);
        else if (strcmp(k, "enobufs") == 0) d->stat_enobufs = clamp_counter(v);
        else if (strcmp(k, "verdict_errors") == 0) d->stat_verdict_errors = clamp_counter(v);
        else if (strcmp(k, "deep_blocked") == 0) d->stat_deep_blocked = clamp_counter(v);
        else if (strcmp(k, "sni_blocked") == 0) d->stat_sni_blocked = clamp_counter(v);
        else if (strcmp(k, "cname_blocked") == 0) d->stat_cname_blocked = clamp_counter(v);
        else if (strcmp(k, "doh_ip_blocked") == 0) d->stat_doh_ip_blocked = clamp_counter(v);
        /* deep_mode itself comes from config.conf, never restored */
        else if (strcmp(k, "top") == 0) {
            char buf[1024];
            snprintf(buf, sizeof(buf), "%s", v);
            char *save = NULL;
            for (char *tok = strtok_r(buf, ",", &save); tok;
                 tok = strtok_r(NULL, ",", &save)) {
                char *colon = strrchr(tok, ':');
                if (!colon) continue;
                *colon = 0;
                char dom[MAX_DOMAIN + 1];
                if (normalize_domain(tok, dom, sizeof(dom)))
                    top_add(&d->top, dom, clamp_counter(colon + 1));
            }
        }
    }
    fclose(f);
}
/* Load profile rules file; fall back to legacy rules.txt, then the other
 * profile, so a missing full file never leaves the engine rule-less. */
static int load_profile_rules(Rules *r, const char *data_dir, int profile_full) {
    char path[640];
    const char *primary = profile_full ? "rules_full.txt" : "rules_light.txt";
    const char *other = profile_full ? "rules_light.txt" : "rules_full.txt";
    path_join(path, sizeof(path), data_dir, primary);
    if (rules_load_file(r, path, NULL) == 0 && rules_black_count(r) > 0) return 0;
    /* primary missing/empty/corrupt: fall back but report (return 1) */
    Rules fb; rules_init(&fb);
    path_join(path, sizeof(path), data_dir, "rules.txt");
    if (rules_load_file(&fb, path, NULL) == 0 && rules_black_count(&fb) > 0) {
        rules_free(r); *r = fb; return 1;
    }
    rules_free(&fb); rules_init(&fb);
    path_join(path, sizeof(path), data_dir, other);
    if (rules_load_file(&fb, path, NULL) == 0 && rules_black_count(&fb) > 0) {
        rules_free(r); *r = fb; return 1;
    }
    rules_free(&fb);
    return -1;
}
/* 公众号去广告加强（默认开）：公众号文章广告位/小程序激励广告所用的广告专用域名。
 * 公众号文章域名 mp.weixin.qq.com 不在内、绝不误杀；与文章同
 * 域名下发的图文广告 DNS 层无法区分，如实标注盲区。 */
static const char *TENCENT_AD_DOMAINS[] = {
    "gdt.qq.com", "pgdt.gtimg.cn", "gdtimg.com", "ad.weixin.qq.com",
    /* v3.2 公众号列表/小程序广告卡补漏：微信广告投放主域 wxs.qq.com
     * （含 wxa/wximg/wxsmw 小程序广告子域）、广点通素材域 ugdtimg.com、
     * 朋友圈广告素材 wxsnsad/wxsnsdy。云规则双档多已含 wxs，种子/轻量
     * 未同步时靠加强清单兜底。订阅列表广告卡由微信长连接/mp 域名
     * 同域下发时 DNS 删不掉卡片本身，只能断素材/投放请求。 */
    "wxs.qq.com", "ugdtimg.com",
    "wxsnsad.tc.qq.com", "wxsnsdy.tc.qq.com", "wxsnsdy.video.qq.com",
};
static void rules_add_mp_ad(Rules *r) {
    for (size_t i = 0; i < sizeof(TENCENT_AD_DOMAINS)/sizeof(*TENCENT_AD_DOMAINS); i++) {
        char line[300];
        snprintf(line, sizeof(line), "||%s^$important\n", TENCENT_AD_DOMAINS[i]);
        rules_add_line(r, line, NULL);
    }
}
/* v2.9 阻止 DoH 绕过（默认开）+ v3.0 补 DoT 主机名：已知公共
 * DoH/DoT 服务商的专用域名。Young 日志实证 dot.pub 大量放行是绕过
 * 漏洞（应用先普通 DNS 解析 DoT 主机名再走 853 加密查询）。
 * 只收加密 DNS 专用主机名，不收兼作其它服务的域名（如 one.one.one.one、
 * doh.dns.apple.com 私人中继），避免误杀主域名；白名单优先，用户可用
 * @@域名 单独放行。系统私人 DNS 若填了这些主机名会被一并拦下，
 * 界面已明示，关开关或加白名单即可。应用硬编码 IP 时仍拦不到。 */
static const char *DOH_DOMAINS[] = {
    "dns.google", "dns64.dns.google",
    "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "security.cloudflare-dns.com", "family.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net",
    "dns11.quad9.net", "dns12.quad9.net",
    "dns.adguard-dns.com", "family.adguard-dns.com",
    "unfiltered.adguard-dns.com",
    "doh.opendns.com", "doh.familyshield.opendns.com",
    "dns.nextdns.io", "doh.pub", "dns.alidns.com", "doh.360.cn",
    "doh.dns.sb", "doh.cleanbrowsing.org",
    "family-filter-dns.cleanbrowsing.org",
    "adult-filter-dns.cleanbrowsing.org",
    "dns.controld.com", "doh.mullvad.net", "dns.mullvad.net",
    "doh.libredns.gr", "doh.twnic.tw", "use-application-dns.net",
    "doh.iqiyi.com", "doh.ptqy.gitv.tv",
    /* v3.0 DoT 专用主机名（853 私人 DNS） */
    "dot.pub", "dot.360.cn", "dot.sb",
    "1dot1dot1dot1.cloudflare-dns.com", "tls.adguard-dns.com",
    "dot.dns.yandex.net", "dot.libredns.gr",
    "dot1.applied-privacy.net", "dot.ffmuc.net",
    "dns.digitale-gesellschaft.ch", "freedns.controld.com",
    "security-filter-dns.cleanbrowsing.org",
    "canadianshield.cira.ca", "dns.twnic.tw",
    "dot.dns.gcore.com", "dns.gcore.com", "dns.cmrg.net",
};
static void rules_add_doh(Rules *r) {
    for (size_t i = 0; i < sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS); i++) {
        char line[300];
        snprintf(line, sizeof(line), "||%s^$important\n", DOH_DOMAINS[i]);
        rules_add_line(r, line, NULL);
    }
}

/* v3.6 built-in functional whitelist (white $important): captcha,
 * login, image-CDN and Sogou cloud-keyboard domains verified
 * 2026-12-22. Embedded in the engine so a stale cloud rule file
 * on the device can never re-block them (Young log: ws-keyboard
 * BLOCK despite the whitelist in current cloud rules). Same list
 * as data whitelist files; keep in sync. */
static const char *BUILTIN_WHITE[] = {
    "ws-keyboard.shouji.sogou.com",
    "cm.passport.iqiyi.com",
    "youku-acs.m.taobao.com",
    "verify.mob.com",
    "sms.mob.com",
    "static.tongdun.net",
    "sphinx.tongdun.net",
    "fp.tongdun.net",
    "a.hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "imgs.hcaptcha.com",
    "challenges.cloudflare.com",
    "static.geetest.com",
    "gcaptcha4.geetest.com",
    "cstaticdun.126.net",
    "verification.jiguang.cn",
    "p1-tt.byteimg.com",
    "p2-tt.byteimg.com",
    "p3-tt.byteimg.com",
    "p5-tt.byteimg.com",
    "p6-tt.byteimg.com",
    "sf1-ttcdn-tos.pstatp.com",
    "sf3-ttcdn-tos.pstatp.com",
    "sf6-ttcdn-tos.pstatp.com",
    "mmbiz.qpic.cn",
    "i0.hdslb.com",
    "i1.hdslb.com",
    "i2.hdslb.com",
    "s1.hdslb.com"
};
/* v3.6: ad-SDK domains seen ALLOW in Young log (Coolapk session):
 * Kuaishou ad JS host js.a.kspkg.com was in no rule set. */
/* v3.8: domestic ad-SDK parent domains missing from seed/light
 * (default profile) -- Coolapk ads leaked via GroMore numbered
 * pangolin-sdk-toutiaoN parents (only api-access. enumerated),
 * Mintegral/Rayjump/Tanx parents absent in light, etc. Verified
 * zero conflict with core domains + BUILTIN_WHITE. User
 * @@domain$important still wins (white important > black). */
static const char *BUILTIN_BLACK[] = {
    "a.kspkg.com", "pangolin-sdk-toutiao0.com", "pangolin-sdk-toutiao1.com",
    "pangolin-sdk-toutiao2.com", "pangolin-sdk-toutiao3.com", "pangolin-sdk-toutiao4.com",
    "pangolin-sdk-toutiao5.com", "pangolin-sdk-toutiao6.com", "pangolin-sdk-toutiao7.com",
    "pangolin-sdk-toutiao8.com", "pangolin-sdk-toutiao9.com", "pangolin-sdk-toutiao10.com",
    "pangolin-sdk-toutiao11.com", "pangolin-sdk-toutiao12.com", "pangolin-sdk-toutiao13.com",
    "pangolin-sdk-toutiao14.com", "pangolin-sdk-toutiao15.com", "pangolin-sdk-toutiao16.com",
    "pangolin-sdk-toutiao17.com", "pangolin-sdk-toutiao18.com", "pangolin-sdk-toutiao19.com",
    "pangolin-sdk-toutiao20.com", "pangolin-sdk-toutiao21.com", "pangolin-sdk-toutiao22.com",
    "pangolin-sdk-toutiao23.com", "pangolin-sdk-toutiao24.com", "pangolin-sdk-toutiao25.com",
    "pangolin-sdk-toutiao26.com", "pangolin-sdk-toutiao27.com", "pangolin-sdk-toutiao28.com",
    "pangolin-sdk-toutiao29.com", "pangolin-sdk-toutiao30.com", "pangolin-sdk-toutiao31.com",
    "pangolin-sdk-toutiao0-b.com", "pangolin-sdk-toutiao1-b.com", "pangolin-sdk-toutiao2-b.com",
    "pangolin-sdk-toutiao3-b.com", "pangolin-sdk-toutiao4-b.com", "pangolin-sdk-toutiao5-b.com",
    "pangolin-sdk-toutiao6-b.com", "pangolin-sdk-toutiao7-b.com", "pangolin-sdk-toutiao8-b.com",
    "pangolin-sdk-toutiao9-b.com", "pangolin-sdk-toutiao10-b.com", "pangolin-sdk-toutiao11-b.com",
    "pangolin-sdk-toutiao12-b.com", "pangolin-sdk-toutiao13-b.com", "pangolin-sdk-toutiao14-b.com",
    "pangolin-sdk-toutiao15-b.com", "pangolin-sdk-toutiao16-b.com", "pangolin-sdk-toutiao17-b.com",
    "pangolin-sdk-toutiao18-b.com", "pangolin-sdk-toutiao19-b.com", "pangolin-sdk-toutiao20-b.com",
    "pangolin-sdk-toutiao21-b.com", "pangolin-sdk-toutiao22-b.com", "pangolin-sdk-toutiao23-b.com",
    "pangolin-sdk-toutiao24-b.com", "pangolin-sdk-toutiao25-b.com", "pangolin-sdk-toutiao26-b.com",
    "pangolin-sdk-toutiao27-b.com", "pangolin-sdk-toutiao28-b.com", "pangolin-sdk-toutiao29-b.com",
    "pangolin-sdk-toutiao30-b.com", "pangolin-sdk-toutiao31-b.com", "pglstatp-sdk-toutiao.com",
    "pglstatp-snssdk-toutiao.com", "mintegral.com", "mintegral.net",
    "rayjump.com", "mobvista.com", "tanx.com",
    "ad.gifshow.com", "ubmcmm.baidustatic.com", "ubmcvideo.baidustatic.com",
    "ecma.bdimg.com", "ironsrc.com", "ironsrc.mobi",
    "chartboost.com", "chartboosts.com", "fyber.com",
    "youmi.net", "tradplus.com", "admobile.com",
    "hiad.vmall.com", "httpdns-api.aliyuncs.com", "httpdns-sc.aliyuncs.com",
    "dig.bdurl.net", "ad.coolapk.com", "ads.coolapk.com",
    "ad.snssdk.com", "pangolin-hl.snssdk.com", "pangolin-lf.snssdk.com",
    "pangolin-lq.snssdk.com", "analytics.oceanengine.com", "lf-event-manager.oceanengine.com",
    "ad.kuaishou.com", "ads.kuaishou.com", "open.e.kuaishou.com",
    "open.e.kuaishou.cn", "log-sdk.gifshow.com", "mobads-logs.baidu.com",
    "mobads-logs.baidu.cn", "duclick.baidu.com", "ad.baidu.com",
    "ads.baidu.com", "bes-mtj.baidu.com", "drmcmm.baidu.com",
    "spcode.baidu.com", "ad.meituan.com", "ads.meituan.com",
    "impdsp.meituan.com", "ad.jd.com", "ads.jd.com",
    "mercury.jd.com", "cupid.iqiyi.com", "ad.iqiyi.com",
    "ad.bilibili.com", "cm.bilibili.com", "ad.zhihu.com",
    "ad.pinduoduo.com", "ad.sogou.com", "ad.360.cn",
    "union.360.cn", "ads.qq.com", "gdtqq.cn",
    "ad.huawei.com", "adx.huawei.com", "mistat.xiaomi.com",
    "tracking.miui.com", "applovin.com", "beizi.biz",
    "domob.cn", "domob.com.cn", "waps.cn",
    "admobile.top", "taboola.com", "outbrain.com",
    "criteo.com", "openx.net", "pubmatic.com",
    "rubiconproject.com", "adnxs.com", "dig.zjurl.cn",
    "httpdns.meituan.com",
    /* v3.9 Coolapk repeat-ad audit: ad-SDK parents present in full
     * cloud rules but absent from seed/light and builtin, so a
     * stale/light rule file leaked them; Kuaishou ad service host
     * was in no set at all. HTTPDNS hosts included (bypass). */
    "ads.service.kuaishou.com", "pangolin-sdk-toutiao.com",
    "pangolin-sdk-toutiao-b.com", "sigmob.cn", "sigmob.com",
    "anythinktech.com", "toponad.com", "mobads.baidu.com",
    "cpro.baidu.com", "httpdns.qq.com", "httpdns.alicdn.com",
    /* v3.47 深度加强：已知广告专用域名（素材/联盟/统计投放，
     * 无正常正文功能），深度名单应用绕 DNS 直连也封；
     * 共用主域名不在此列且有 DEEP_SHARED_MAIN 保护。 */
    "doubleclick.net", "googlesyndication.com",
    "googleadservices.com", "adservice.google.com",
    "ads.facebook.com", "an.facebook.com",
    "advertising.twitter.com", "ads.linkedin.com",
    "bat.bing.com", "ads.pinterest.com",
};
static void rules_add_builtin_white(Rules *r) {
    for (size_t i = 0; i < sizeof(BUILTIN_BLACK)/sizeof(*BUILTIN_BLACK); i++) {
        char line[300];
        snprintf(line, sizeof(line), "||%s^$important\n", BUILTIN_BLACK[i]);
        rules_add_line(r, line, NULL);
    }
    for (size_t i = 0; i < sizeof(BUILTIN_WHITE)/sizeof(*BUILTIN_WHITE); i++) {
        char line[300];
        snprintf(line, sizeof(line), "@@||%s^$important\n", BUILTIN_WHITE[i]);
        rules_add_line(r, line, NULL);
    }
}
static void maybe_reopen_raw(Daemon *d, time_t now);
/* Stat fingerprint of everything that determines the loaded rule
 * set: the three profile files + custom rules (existence, inode,
 * size, mtime) and the config toggles that add built-in domains.
 * Scripts replace rule files atomically, so inode/mtime move on
 * any real change. */
static uint64_t rules_fingerprint(Daemon *d) {
    static const char *names[] = {
        "rules_light.txt", "rules_full.txt", "rules.txt", "custom_rules.txt"
    };
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        char path[640];
        path_join(path, sizeof(path), d->data_dir, names[i]);
        struct stat sb;
        uint64_t vals[5];
        if (stat(path, &sb) == 0) {
            vals[0] = 1; vals[1] = (uint64_t)sb.st_ino;
            vals[2] = (uint64_t)sb.st_size;
            vals[3] = (uint64_t)sb.st_mtime;
            vals[4] = (uint64_t)sb.st_mtim.tv_nsec;
        } else {
            vals[0] = vals[1] = vals[2] = vals[3] = vals[4] = 0;
        }
        for (int k = 0; k < 5; k++) {
            h ^= vals[k] + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
            h *= 1099511628211ull;
        }
    }
    h ^= (uint64_t)(d->cfg.profile_full ? 1 : 0) |
         ((uint64_t)(d->cfg.mp_ad ? 1 : 0) << 1) |
         ((uint64_t)(d->cfg.block_doh ? 1 : 0) << 2);
    return h;
}
/* (Re)load config + rules + uid lists + log.
 * Reload safety (P1-6): if the new rule set fails to load or is
 * empty and a good set is already active, the old set is kept and
 * load_error is set; blocking never silently turns off. Queue
 * changes are ignored until restart (P0-4).
 * v3.1 P2: when the rules fingerprint is unchanged since the last
 * good load, skip re-parsing the (possibly 435k-entry) rule set
 * and keep the verdict cache; config/UID/log still reload. */
static int daemon_load_all(Daemon *d) {
    g_stage = STAGE_LOAD_RULES;
    char path[640];
    path_join(path, sizeof(path), d->data_dir, "config.conf");
    config_load(&d->cfg, path);
    config_reload_preserve_queue(&d->cfg, d->bound_queue);
    maybe_reopen_raw(d, time(NULL)); /* raw sockets may work by now */
    uint64_t fp = rules_fingerprint(d);
    int fresh_ok;
    if (d->have_rules && d->rules_fp_valid && fp == d->rules_fingerprint) {
        fresh_ok = 1; /* unchanged: keep rules + cache as they are */
        if (d->load_error == 1) d->load_error = 0; /* v3.6 stale error */
    } else {
        Rules fresh; rules_init(&fresh);
        int profile_rc = load_profile_rules(&fresh, d->data_dir,
                                            d->cfg.profile_full);
        int profile_ok = profile_rc >= 0;
        path_join(path, sizeof(path), d->data_dir, "custom_rules.txt");
        rules_load_file(&fresh, path, NULL); /* optional */
        if (d->cfg.mp_ad) rules_add_mp_ad(&fresh);
        if (d->cfg.block_doh) rules_add_doh(&fresh);
        rules_add_builtin_white(&fresh);
        fresh_ok = profile_ok && rules_black_count(&fresh) > 0;
        if (fresh_ok) {
            rules_free(&d->rules);
            d->rules = fresh;
            d->have_rules = 1;
            d->load_error = profile_rc > 0 ? 2 : 0; /* 2 = fallback profile */
            d->rules_fingerprint = fp;
            d->rules_fp_valid = 1;
            cache_clear(&d->cache);
        } else {
            d->load_error = 1;
            if (d->have_rules) {
                rules_free(&fresh); /* keep old rules + cache */
            } else {
                rules_free(&d->rules);
                d->rules = fresh;   /* startup: adopt whatever we have */
                cache_clear(&d->cache);
            }
        }
    }
    free(d->allow_uids.v); free(d->block_uids.v); free(d->deep_uids.v);
    char apps[640];
    path_join(apps, sizeof(apps), d->data_dir, "allow_apps.txt");
    uidlist_load(&d->allow_uids, apps, "/data/system/packages.list");
    path_join(apps, sizeof(apps), d->data_dir, "block_apps.txt");
    uidlist_load(&d->block_uids, apps, "/data/system/packages.list");
    path_join(apps, sizeof(apps), d->data_dir, "deep_apps.txt");
    uidlist_load(&d->deep_uids, apps, "/data/system/packages.list");
    if (d->logf) { fclose(d->logf); d->logf = NULL; }
    if (d->cfg.log_enabled) {
        path_join(d->log_path, sizeof(d->log_path), d->data_dir, "dns.log");
        struct stat sb;
        d->log_bytes = stat(d->log_path, &sb) == 0 ? (long)sb.st_size : 0;
        d->log_rotate_next = 0;
        d->logf = fopen(d->log_path, "a");
        if (d->logf) setvbuf(d->logf, NULL, _IOFBF, 8192);
    }
    d->reload_seq++;
    daemon_write_state(d);
    return fresh_ok ? 0 : -1;
}
/* Rotate dns.log -> dns.log.1 -> dns.log.2 (keep 2 old copies). */
int log_rotate(const char *path) {
    char p1[700], p2[700];
    snprintf(p1, sizeof(p1), "%s.1", path);
    snprintf(p2, sizeof(p2), "%s.2", path);
    rename(p1, p2); /* overwrites oldest */
    return rename(path, p1);
}
static void daemon_log(Daemon *d, const char *domain, int blocked, uint32_t uid) {
    if (!d->logf) return;
    if (d->log_bytes >= (long)LOG_FILE_MAX &&
        d->log_bytes >= d->log_rotate_next) {
        fclose(d->logf);
        int rc = log_rotate(d->log_path);
        d->logf = fopen(d->log_path, "a");
        if (!d->logf) return;
        setvbuf(d->logf, NULL, _IOFBF, 8192);
        if (rc == 0) {
            d->log_bytes = 0;
            d->log_rotate_next = 0;
        } else {
            /* v3.1 P2: rotation failed -- do not pretend the log
             * restarted. Keep the true byte count (the file keeps
             * growing) and retry only after another 64KB instead
             * of rename()-ing on every line. */
            struct stat sb;
            if (stat(d->log_path, &sb) == 0) d->log_bytes = (long)sb.st_size;
            d->log_rotate_next = d->log_bytes + 65536;
        }
    }
    char safe[MAX_DOMAIN + 1];
    sanitize_log_domain(domain, safe, sizeof(safe));
    int n = fprintf(d->logf, "%lld %s %s uid=%" PRIu32 "\n",
                    (long long)time(NULL),
                    blocked ? "BLOCK" : "ALLOW", safe, uid);
    if (n > 0) d->log_bytes += n;
    /* v3.12: 逐行落盘，刚连的域名立刻能被抓取读到（日志默认关，
     * 开着时每行一次 write，量小可接受） */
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
static uint32_t g_nl_seq = 1;
/* 等内核 ACK：NLMSG_ERROR error=0 成功，负数即 -errno。
 * 无 ACK 时队列被占用/标志未生效也会假报就绪（假守护）。 */
static int nfq_wait_ack(int sock, uint32_t seq) {
    uint8_t buf[8192];
    for (int i = 0; i < 50; i++) {
        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) { if (errno == EINTR) continue; return -1; }
        if (pr == 0) continue;
        ssize_t r = recv(sock, buf, sizeof(buf), 0);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        /* 手工严格边界解析（v1.9）：不用 NLMSG_OK/NEXT 宏——
         * remaining 为无符号时对齐推进可下溢成天文数字，
         * 随后越界读 nlmsg_len 即 SIGSEGV（模糊测试实锤）。 */
        size_t off = 0;
        while (off + sizeof(struct nlmsghdr) <= (size_t)r) {
            struct nlmsghdr h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.nlmsg_len < sizeof(struct nlmsghdr) ||
                h.nlmsg_len > (size_t)r - off) break;
            if ((h.nlmsg_type & 0xff) == NFQNL_MSG_PACKET &&
                h.nlmsg_len >= sizeof(struct nlmsghdr) + sizeof(struct nfgenmsg)) {
                /* 设置期旧链送来的包：直接放行，别让它悬挂/被吞。
                 * 解析 packet_id + queue 后发 ACCEPT verdict。 */
                struct nfgenmsg g;
                memcpy(&g, buf + off + sizeof(h), sizeof(g));
                size_t aoff = off + sizeof(h) + sizeof(g);
                size_t aend = off + h.nlmsg_len;
                uint32_t pid32 = 0;
                while (aoff + sizeof(struct nlattr) <= aend) {
                    struct nlattr a;
                    memcpy(&a, buf + aoff, sizeof(a));
                    if (a.nla_len < sizeof(struct nlattr) ||
                        a.nla_len > aend - aoff) break;
                    if (a.nla_type == NFQA_PACKET_HDR &&
                        a.nla_len >= sizeof(struct nlattr) +
                                     sizeof(struct nfqnl_msg_packet_hdr)) {
                        struct nfqnl_msg_packet_hdr ph;
                        memcpy(&ph, buf + aoff + sizeof(a), sizeof(ph));
                        pid32 = ntohl(ph.packet_id);
                    }
                    aoff += (a.nla_len + 3u) & ~3u;
                }
                if (pid32) {
                    uint8_t vb[256]; memset(vb, 0, sizeof(vb));
                    struct nlmsghdr *vh = (struct nlmsghdr *)vb;
                    vh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
                    vh->nlmsg_flags = NLM_F_REQUEST;
                    struct nfgenmsg *vg = (struct nfgenmsg *)(vb + sizeof(*vh));
                    vg->nfgen_family = AF_UNSPEC; vg->version = NFNETLINK_V0;
                    vg->res_id = g.res_id;
                    size_t voff = sizeof(*vh) + sizeof(*vg);
                    struct nfqnl_msg_verdict_hdr vhdr;
                    vhdr.verdict = htonl(NF_ACCEPT); vhdr.id = htonl(pid32);
                    if (nl_add_attr(vb, sizeof(vb), &voff, NFQA_VERDICT_HDR,
                                    &vhdr, sizeof(vhdr)) == 0) {
                        vh->nlmsg_len = voff;
                        struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst));
                        dst.nl_family = AF_NETLINK;
                        if (sendto(sock, vb, voff, 0,
                                   (struct sockaddr *)&dst, sizeof(dst)) < 0) {}
                    }
                }
            }
            if (h.nlmsg_seq == seq) {
                if (h.nlmsg_type == NLMSG_ERROR) {
                    if (h.nlmsg_len < sizeof(h) + sizeof(struct nlmsgerr)) {
                        errno = EPROTO; return -1;
                    }
                    struct nlmsgerr e;
                    memcpy(&e, buf + off + sizeof(h), sizeof(e));
                    if (e.error == 0) return 0;
                    errno = -e.error;
                    return -1;
                }
                if (h.nlmsg_type == NLMSG_DONE) return 0;
            }
            size_t adv = (h.nlmsg_len + 3u) & ~3u;
            if (adv == 0 || adv > (size_t)r - off) break;
            off += adv;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}
static int nfq_send_config(int sock, uint16_t queue, uint8_t cmd, uint16_t pf,
                           const void *extra_attr, size_t extra_len, uint16_t extra_type) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = g_nl_seq++;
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
    if (sendto(sock, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
        return -1;
    return nfq_wait_ack(sock, nlh->nlmsg_seq);
}
static int nfq_setup(Daemon *d) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (s < 0) return -1;
    int rcvbuf = 1024 * 1024; /* absorb DNS bursts; kernel may cap it */
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_nl addr; memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(s); return -1; }
    uint16_t q = (uint16_t)d->cfg.queue_num;
    if (nfq_send_config(s, 0, NFQNL_CFG_CMD_PF_BIND, AF_INET, NULL, 0, 0) < 0)
        fprintf(stderr, "young_hosts: PF_BIND IPv4: %s\n", strerror(errno));
    if (nfq_send_config(s, 0, NFQNL_CFG_CMD_PF_BIND, AF_INET6, NULL, 0, 0) < 0)
        fprintf(stderr, "young_hosts: PF_BIND IPv6: %s\n", strerror(errno));
    if (nfq_send_config(s, q, NFQNL_CFG_CMD_BIND, 0, NULL, 0, 0) < 0) {
        fprintf(stderr, "young_hosts: NFQUEUE %u bind failed: %s\n",
                q, strerror(errno));
        close(s); return -1;
    }
    struct nfqnl_msg_config_params params;
    memset(&params, 0, sizeof(params));
    /* DNS packets are small (P2-1); 4096 also covers a whole TLS
     * ClientHello (incl. post-quantum key shares) in one queued
     * TCP 443 packet for the v3.3 deep SNI check. The kernel copies
     * min(packet, range), so small DNS packets cost no more. */
    params.copy_range = htonl(4096);
    params.copy_mode = NFQNL_COPY_PACKET;
    if (nfq_send_config(s, q, NFQNL_CFG_CMD_NONE, 0, &params, sizeof(params), NFQA_CFG_PARAMS) < 0) {
        /* v3.6: without COPY_PACKET the queue may deliver no
         * payload and everything would pass while reporting
         * ready -- refuse to fake-guard. */
        fprintf(stderr, "young_hosts: NFQUEUE params: %s\n", strerror(errno));
        close(s); return -1;
    }
    uint32_t maxlen = htonl(4096);
    if (nfq_send_config(s, q, NFQNL_CFG_CMD_NONE, 0, &maxlen, 4, NFQA_CFG_QUEUE_MAXLEN) < 0)
        fprintf(stderr, "young_hosts: NFQUEUE maxlen: %s\n", strerror(errno));
    /* Request UID/GID per packet + fail-open at queue level.
     * NFQA_IFINDEX_INDEV/OUTDEV need no config flag: the kernel
     * attaches them to every packet message whose hook saw a
     * device (OUTPUT: outdev, INPUT: indev). process_nl_buffer
     * parses them for the IPv6 link-local scope_id (P1-2). */
    uint8_t buf[512]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = g_nl_seq++;
    struct nfgenmsg *nfgen = (struct nfgenmsg *)(buf + sizeof(*nlh));
    nfgen->nfgen_family = AF_UNSPEC; nfgen->version = NFNETLINK_V0;
    nfgen->res_id = htons(q);
    size_t off = sizeof(*nlh) + sizeof(*nfgen);
    uint32_t mask = htonl(NFQA_CFG_F_UID_GID | NFQA_CFG_F_FAIL_OPEN);
    uint32_t flags = mask;
    if (nl_add_attr(buf, sizeof(buf), &off, NFQA_CFG_MASK, &mask, 4) < 0 ||
        nl_add_attr(buf, sizeof(buf), &off, NFQA_CFG_FLAGS, &flags, 4) < 0) {
        close(s); return -1;
    }
    nlh->nlmsg_len = off;
    struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst)); dst.nl_family = AF_NETLINK;
    if (sendto(s, buf, off, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0 ||
        nfq_wait_ack(s, nlh->nlmsg_seq) < 0) {
        /* FAIL_OPEN/UID_GID 标志未生效不许假守护 */
        fprintf(stderr, "young_hosts: NFQUEUE flags failed: %s\n",
                strerror(errno));
        close(s); return -1;
    }
    d->nl_sock = s;
    d->bound_queue = d->cfg.queue_num;
    return 0;
}
/* Verdict always goes to the queue bound at startup, never to a
 * config value changed by reload (P0-4).
 * v3.1 P2 fail-open: a lost verdict leaves the packet held in the
 * kernel queue with no timeout. Retry a few times (brief poll on
 * EAGAIN/ENOBUFS so a momentarily full netlink buffer drains);
 * if verdicts keep failing, flag nl_broken so the main loop
 * rebuilds the NFQUEUE socket -- closing it releases every held
 * packet fail-open instead of hanging them. */
#define VERDICT_FAIL_REBUILD 32
static int nfq_verdict(Daemon *d, uint32_t packet_id, uint32_t verdict) {
    uint8_t buf[256]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    struct nfgenmsg *nfgen = (struct nfgenmsg *)(buf + sizeof(*nlh));
    nfgen->nfgen_family = AF_UNSPEC; nfgen->version = NFNETLINK_V0;
    int q = d->bound_queue > 0 ? d->bound_queue : d->cfg.queue_num;
    nfgen->res_id = htons((uint16_t)q);
    size_t off = sizeof(*nlh) + sizeof(*nfgen);
    struct nfqnl_msg_verdict_hdr vh;
    vh.verdict = htonl(verdict); vh.id = htonl(packet_id);
    if (nl_add_attr(buf, sizeof(buf), &off, NFQA_VERDICT_HDR, &vh, sizeof(vh)) < 0)
        return -1;
    nlh->nlmsg_len = off;
    struct sockaddr_nl dst; memset(&dst, 0, sizeof(dst)); dst.nl_family = AF_NETLINK;
    for (int attempt = 0; attempt < 4; attempt++) {
        if (sendto(d->nl_sock, buf, off, 0,
                   (struct sockaddr *)&dst, sizeof(dst)) >= 0) {
            d->verdict_fail_streak = 0;
            return 0;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            struct pollfd pfd = { .fd = d->nl_sock, .events = POLLOUT };
            poll(&pfd, 1, 1); /* 1ms max, only on buffer pressure */
        }
        /* other errors: immediate retry, no sleep (v1.7 lesson:
         * sleeping per failed verdict throttles the whole engine) */
    }
    d->stat_verdict_errors++;
    d->stat_errors++;
    if (++d->verdict_fail_streak >= VERDICT_FAIL_REBUILD)
        d->nl_broken = 1;
    return -1;
}
/* Blocked-packet verdict policy: a query judged blocked is always
 * dropped. The forged response only makes the app fail fast. */
int verdict_for_blocked(int is_udp, int forge_ok) {
    (void)is_udp; (void)forge_ok;
    /* v3.6: forge is only a fast-fail courtesy. The domain was
     * already judged blocked; letting the query through when the
     * forged reply fails (seen on IPv6: dot.pub ALLOW bursts,
     * dns.alidns.com alternating ALLOW/BLOCK in Young log) leaks
     * exactly the DoH/DoT bypass this module must close. Drop the
     * blocked query either way, same as TCP. Allowed domains are
     * never affected. */
    return NF_DROP;
}
/* Incomplete TCP DNS segment (length prefix beyond this segment):
 * default let through (no stream reassembly in engine; most apps
 * use UDP and legit large-EDNS TCP queries can segment). Strict
 * mode drops it to close the segmentation bypass, at the risk of
 * breaking those legit queries until they retry. */
int response_tcp_rst(int response_mode) { return response_mode != 4; }
int verdict_for_tcp_incomplete(int tcp_strict) {
    return tcp_strict ? NF_DROP : NF_ACCEPT;
}

/* Forge DNS response back to the querying socket. Returns 0 on
 * success. scope_ifindex (from NFQA_IFINDEX_INDEV/OUTDEV) is
 * required when either IPv6 address is link-local (fe80::/10,
 * e.g. a router answering on fe80::1): without sin6_scope_id /
 * pktinfo ifindex sendmsg fails and the block silently leaks
 * fail-open (v3.1 P1-2). */
static int forge_response(Daemon *d, const PacketInfo *pi,
                          const uint8_t *dns_resp, size_t resp_len,
                          uint32_t scope_ifindex) {
    if (pi->version == 4) {
        if (d->raw4 < 0) { maybe_reopen_raw(d, time(NULL)); }
        if (d->raw4 < 0) return -1;
        uint8_t pkt[2048];
        size_t n = build_ipv4_udp(pi->dst4, pi->src4, pi->dport, pi->sport,
                                  dns_resp, resp_len, pkt, sizeof(pkt));
        if (!n) return -1;
        struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET; dst.sin_addr = pi->src4; dst.sin_port = htons(pi->sport);
        return sendto(d->raw4, pkt, n, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0 ? -1 : 0;
    }
    if (d->raw6 < 0) { maybe_reopen_raw(d, time(NULL)); }
    if (d->raw6 < 0) return -1;
    /* v3.10：完整 IPv6 头 + IPV6_HDRINCL 伪造源地址（旧 pktinfo
     * 指定非本机源地址必 EINVAL）；scope 只在链路本地时由调用方
     * 传入，全球地址为 0。 */
    uint8_t pkt[2048];
    size_t n = build_ipv6_udp(&pi->dst6, &pi->src6, pi->dport, pi->sport,
                              dns_resp, resp_len, pkt, sizeof(pkt));
    if (!n) return -1;
    struct sockaddr_in6 dst; memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6; dst.sin6_addr = pi->src6;
    /* v3.12 forge6 EINVAL 真根因：IPv6 raw socket 的 sin6_port
     * 必须为 0，非零内核直接 EINVAL（raw(7) 明示）。v3.10 把
     * 应用端口填进去，每次必失败。端口在自建 UDP 头里。 */
    dst.sin6_port = 0;
    dst.sin6_scope_id = scope_ifindex;
    if (sendto(d->raw6, pkt, n, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0)
        return 0;
    { static long forge_err_n; if (++forge_err_n <= 20 || forge_err_n % 1000 == 0)
        fprintf(stderr, "young_hosts: forge6 sendto: %s (n=%ld)\n",
                strerror(errno), forge_err_n); }
    return -1;
}
/* v3.1 P2: best-effort forged RST for a blocked TCP segment, so
 * the app fails fast instead of retransmitting the dropped
 * segment until timeout (battery + latency). Only for an
 * established segment (ACK set, seq = its ACK number, which the
 * peer's stack accepts as in-window). Failure is harmless: the
 * segment is DROPped either way, exactly as before. */
static int forge_tcp_rst(Daemon *d, const PacketInfo *pi,
                         uint32_t scope_ifindex) {
    if (!(pi->tcp_flags & 0x10)) return -1; /* no ACK: no safe seq */
    if (pi->version == 4) {
        if (d->raw4 < 0) { maybe_reopen_raw(d, time(NULL)); }
        if (d->raw4 < 0) return -1;
        uint8_t pkt[40];
        size_t n = build_ipv4_tcp_rst(pi, pkt, sizeof(pkt));
        if (!n) return -1;
        struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET; dst.sin_addr = pi->src4;
        dst.sin_port = htons(pi->sport);
        return sendto(d->raw4, pkt, n, 0,
                      (struct sockaddr *)&dst, sizeof(dst)) < 0 ? -1 : 0;
    }
    if (d->raw6tcp < 0) { maybe_reopen_raw(d, time(NULL)); }
    if (d->raw6tcp < 0) return -1;
    uint8_t seg[20];
    size_t sn = build_tcp_rst_v6(pi, seg, sizeof(seg));
    if (!sn) return -1;
    uint8_t pkt[60]; memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60; pkt[5] = 20; pkt[6] = IPPROTO_TCP; pkt[7] = 64;
    memcpy(pkt + 8, &pi->dst6, 16); memcpy(pkt + 24, &pi->src6, 16);
    memcpy(pkt + 40, seg, 20);
    struct sockaddr_in6 dst; memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6; dst.sin6_addr = pi->src6;
    dst.sin6_port = 0; /* v3.12: raw6 sin6_port 非零必 EINVAL */
    dst.sin6_scope_id = scope_ifindex;
    return sendto(d->raw6tcp, pkt, sizeof(pkt), 0,
                  (struct sockaddr *)&dst, sizeof(dst)) < 0 ? -1 : 0;
}

static void sync_pkt_globals(Daemon *d) {
    g_pkt_queries = d->stat_queries;
    g_pkt_blocked = d->stat_blocked;
    g_pkt_allowed = d->stat_allowed;
}
/* One DNS message decision. kind: 0 = pass uncounted (unparseable
 * or non-standard, fail-open), 1 = counted allowed, 2 = counted
 * blocked (caller settles blocked/allowed once the packet verdict
 * is known, so a forge failure counts as allowed, not blocked),
 * 3 = counted allowed but scope-exempt (not logged, as before). */
typedef struct {
    int kind;
    uint16_t qtype;
    char qname[MAX_DOMAIN + 1];
    char matched[MAX_DOMAIN + 1];
} DnsDecision;
static void evaluate_dns_message(Daemon *d, const uint8_t *dns, size_t dns_len,
                                 uint32_t uid, int uid_known,
                                 DnsDecision *dec) {
    memset(dec, 0, sizeof(*dec));
    g_stage = STAGE_DNS_PARSE;
    uint16_t qclass; size_t qend;
    if (!dns_parse_question(dns, dns_len, dec->qname, sizeof(dec->qname),
                            &dec->qtype, &qclass, &qend))
        return;
    if (!dns_query_is_standard(dns, dns_len, qclass))
        return; /* opcode/TC/qd/qclass: fail-open, uncounted */
    g_last_qtype = dec->qtype;
    d->stat_queries++;
    if (!should_intercept(&d->cfg, &d->allow_uids, &d->block_uids,
                          uid, uid_known)) {
        d->stat_allowed++;
        dec->kind = 3;
        sync_pkt_globals(d);
        return;
    }
    g_stage = STAGE_RULE_MATCH;
    int blocked;
    if (!cache_get_ex(&d->cache, dec->qname, &blocked,
                      dec->matched, sizeof(dec->matched))) {
        blocked = rules_match(&d->rules, dec->qname,
                              dec->matched, sizeof(dec->matched));
        /* cache blocked verdicts only: allowed names are unbounded
         * in variety (random subdomains) and cheap to re-check */
        if (blocked) cache_put_ex(&d->cache, dec->qname, 1, dec->matched);
    }
    if (blocked) {
        dec->kind = 2;
    } else {
        d->stat_allowed++;
        dec->kind = 1;
    }
    sync_pkt_globals(d);
}
/* Log + Top for settled decisions. The log records the effective
 * outcome: a blocked query whose forge failed was let through, so
 * it logs ALLOW, not BLOCK (v3.1 P2). */
static void settle_decisions(Daemon *d, DnsDecision *decs, int ndec,
                             uint32_t verdict, uint32_t uid, int uid_known) {
    for (int i = 0; i < ndec; i++) {
        DnsDecision *dec = &decs[i];
        if (dec->kind == 2) {
            if (verdict == NF_DROP) {
                d->stat_blocked++;
                g_stage = STAGE_CACHE_TOP;
                top_add(&d->top, dec->matched[0] ? dec->matched : dec->qname, 1);
            } else {
                d->stat_allowed++; /* forge failed: let through (P0-2) */
            }
        }
        if (dec->kind == 1 || dec->kind == 2) {
            g_stage = STAGE_LOG_WRITE;
            daemon_log(d, dec->qname,
                       dec->kind == 2 && verdict == NF_DROP,
                       uid_known ? uid : 0);
        }
    }
    sync_pkt_globals(d);
}

/* ---- v3.3 deep handlers ----
 * ctl queues, for deep-listed apps only: TCP 443 first packets
 * (connbytes), TCP 443 to known DoH IPs, and DNS responses on
 * connmarked connections. The engine re-checks deep_mode on every
 * packet, so turning it off (config reload) instantly restores
 * pre-v3.3 behaviour even if stale iptables rules still queue:
 * every deep packet is accepted and nothing is counted.
 * Deep blocks are DROP (plus a best-effort forged RST on TCP so
 * the app fails fast); unlike UDP DNS there is no forge-or-accept
 * fallback, because dropping the segment/response is itself the
 * block. Deep counters are separate from queries/blocked/allowed
 * so the DNS invariant queries = blocked + allowed is untouched. */
static void handle_deep_tcp443(Daemon *d, uint32_t packet_id,
                               const PacketInfo *pi,
                               uint32_t uid, int uid_known,
                               uint32_t scope) {
    uint32_t verdict = NF_ACCEPT;
    /* UID gate: a known UID outside the deep list is let through
     * (stale rule / shared queue safety). An unknown UID was
     * already selected by ctl's per-UID rule, so judge it. */
    if (d->cfg.deep_mode &&
        (!uid_known || uidlist_contains(&d->deep_uids, uid))) {
        char sni[MAX_DOMAIN + 1], matched[MAX_DOMAIN + 1];
        g_stage = STAGE_RULE_MATCH;
        if (deep_sni_blocked(&d->rules, pi->payload, pi->payload_len,
                             sni, sizeof(sni), matched, sizeof(matched))) {
            verdict = NF_DROP;
            d->stat_sni_blocked++;
            d->stat_deep_blocked++;
            g_stage = STAGE_CACHE_TOP;
            top_add(&d->top, matched[0] ? matched : sni, 1);
            g_stage = STAGE_LOG_WRITE;
            daemon_log(d, sni, 1, uid_known ? uid : 0);
            g_stage = STAGE_FORGE;
            forge_tcp_rst(d, pi, scope); /* best-effort fast fail */
        } else if (doh_ip_match(pi)) {
            /* Checked after SNI so a named DoH hello counts as SNI;
             * SYNs, fragmented hellos and cover-SNI hellos to a
             * dedicated DoH IP still land here. A SYN has no ACK,
             * so forge_tcp_rst cannot RST it -- DROP alone, the
             * retransmitted SYNs are dropped the same way. */
            verdict = NF_DROP;
            d->stat_doh_ip_blocked++;
            d->stat_deep_blocked++;
            char ip[INET6_ADDRSTRLEN] = "?";
            if (pi->version == 4)
                inet_ntop(AF_INET, &pi->dst4, ip, sizeof(ip));
            else
                inet_ntop(AF_INET6, &pi->dst6, ip, sizeof(ip));
            g_stage = STAGE_LOG_WRITE;
            daemon_log(d, ip, 1, uid_known ? uid : 0);
            g_stage = STAGE_FORGE;
            forge_tcp_rst(d, pi, scope);
        }
    }
    g_stage = STAGE_VERDICT;
    nfq_verdict(d, packet_id, verdict);
}
/* DNS response (sport 53) on a connmarked deep connection: drop
 * the response when a CNAME target is rule-blocked and the qname
 * is not whitelist-covered. No UID gate here -- the connmark is
 * the authority (INPUT responses carry no reliable owner UID, and
 * ctl only marks connections from deep-listed apps). TCP
 * responses are length-prefixed, possibly several messages per
 * segment; a segment starting mid-message or carrying only a
 * partial message cannot be judged and is let through. */
static void handle_deep_dns_response(Daemon *d, uint32_t packet_id,
                                     const PacketInfo *pi,
                                     uint32_t uid, int uid_known) {
    uint32_t verdict = NF_ACCEPT;
    if (d->cfg.deep_mode) {
        char target[MAX_DOMAIN + 1], matched[MAX_DOMAIN + 1];
        int blocked = 0;
        g_stage = STAGE_RULE_MATCH;
        if (pi->proto == IPPROTO_UDP) {
            blocked = deep_cname_blocked(&d->rules, pi->payload,
                                         pi->payload_len,
                                         target, sizeof(target),
                                         matched, sizeof(matched));
        } else {
            size_t off = 0;
            while (pi->payload_len - off >= 2) {
                size_t mlen = ((size_t)pi->payload[off] << 8) |
                              pi->payload[off + 1];
                if (mlen == 0 || mlen > pi->payload_len - off - 2)
                    break; /* partial message: fail-open */
                if (deep_cname_blocked(&d->rules, pi->payload + off + 2,
                                       mlen, target, sizeof(target),
                                       matched, sizeof(matched))) {
                    blocked = 1;
                    break;
                }
                off += 2 + mlen;
            }
        }
        if (blocked) {
            verdict = NF_DROP;
            d->stat_cname_blocked++;
            d->stat_deep_blocked++;
            g_stage = STAGE_CACHE_TOP;
            top_add(&d->top, target, 1);
            g_stage = STAGE_LOG_WRITE;
            daemon_log(d, target, 1, uid_known ? uid : 0);
        }
    }
    g_stage = STAGE_VERDICT;
    nfq_verdict(d, packet_id, verdict);
}

static void handle_packet_ex(Daemon *d, uint32_t packet_id,
                             const uint8_t *payload, size_t len,
                             uint32_t uid, int uid_known,
                             uint32_t indev, uint32_t outdev) {
    g_stage = STAGE_PACKET_PARSE;
    g_last_packet_id = (long)packet_id;
    g_last_plen = (int)len;
    g_last_uid = uid_known ? (int)uid : -1;
    PacketInfo pi;
    if (!packet_parse(payload, len, &pi)) {
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    g_last_proto = pi.proto; g_last_version = pi.version;
    uint32_t scope = forge_scope_ifindex(&pi, indev, outdev);
    /* v3.3 deep routing. Everything else keeps the pre-v3.3 path:
     * DNS queries (dport 53) below, anything unrecognised accepted.
     * A sport-53/dport-53 packet stays on the query path. */
    if (pi.proto == IPPROTO_TCP && pi.dport == 443) {
        handle_deep_tcp443(d, packet_id, &pi, uid, uid_known, scope);
        return;
    }
    if (pi.sport == 53 && pi.dport != 53 &&
        (pi.proto == IPPROTO_UDP || pi.proto == IPPROTO_TCP)) {
        handle_deep_dns_response(d, packet_id, &pi, uid, uid_known);
        return;
    }
    if (pi.dport != 53) {
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    if (pi.proto == IPPROTO_UDP) {
        DnsDecision dec;
        evaluate_dns_message(d, pi.payload, pi.payload_len,
                             uid, uid_known, &dec);
        uint32_t verdict = NF_ACCEPT;
        if (dec.kind == 2) {
            int forge_ok = 0;
            g_stage = STAGE_FORGE;
            uint8_t resp[2048];
            size_t rlen = dns_build_response(pi.payload, pi.payload_len,
                                             dec.qtype,
                                             d->cfg.response_mode,
                                             resp, sizeof(resp));
            if (d->cfg.response_mode == 4) forge_ok = 1; /* DROP is intentional, not an error */
            else {
                forge_ok = rlen && forge_response(d, &pi, resp, rlen, scope) == 0;
                if (!forge_ok) d->stat_errors++;
            }
            verdict = verdict_for_blocked(1, forge_ok);
        }
        settle_decisions(d, &dec, 1, verdict, uid, uid_known);
        g_stage = STAGE_VERDICT;
        nfq_verdict(d, packet_id, verdict);
        return;
    }
    /* TCP DNS: 2-byte length-prefixed messages, possibly several
     * pipelined in one segment (v3.1 P2: the second query used to
     * leak past). No stream reassembly: a message split across
     * segments cannot be judged here -- default let it through,
     * tcp_strict=1 drops it. Zero-payload control segments (SYN,
     * pure ACK, FIN, RST) carry no query and are always let
     * through, strict mode included (v3.1 P1-1: strict used to
     * DROP them and break TCP DNS entirely). */
    if (pi.payload_len == 0) {
        nfq_verdict(d, packet_id, NF_ACCEPT);
        return;
    }
    /* copy_range caps the payload at 4096 bytes; 128 decisions
     * cover realistic pipelining and a longer tail is treated as
     * incomplete. */
    static DnsDecision decs[128]; /* BSS, not stack (v1.9 stack lesson);
                                     single-threaded packet path */
    int ndec = 0, any_blocked = 0, incomplete = 0;
    size_t off = 0;
    while (off < pi.payload_len) {
        if (pi.payload_len - off < 2 || ndec >= 128) { incomplete = 1; break; }
        size_t mlen = (pi.payload[off] << 8) | pi.payload[off + 1];
        if (mlen == 0 || mlen > pi.payload_len - off - 2) {
            incomplete = 1;
            break;
        }
        evaluate_dns_message(d, pi.payload + off + 2, mlen,
                             uid, uid_known, &decs[ndec]);
        if (decs[ndec].kind == 2) any_blocked = 1;
        ndec++;
        off += 2 + mlen;
    }
    uint32_t verdict;
    if (any_blocked) {
        verdict = NF_DROP;
        g_stage = STAGE_FORGE;
        if (response_tcp_rst(d->cfg.response_mode))
            forge_tcp_rst(d, &pi, scope); /* DROP mode: no reply/RST */
    } else if (incomplete) {
        verdict = verdict_for_tcp_incomplete(d->cfg.tcp_strict);
    } else {
        verdict = NF_ACCEPT;
    }
    settle_decisions(d, decs, ndec, verdict, uid, uid_known);
    g_stage = STAGE_VERDICT;
    nfq_verdict(d, packet_id, verdict);
    /* no periodic state write; SIGUSR1/reload/stop persist counters */
}
/* Convenience wrapper without interface indices (tests/tools). */
static void __attribute__((unused)) handle_packet(
                          Daemon *d, uint32_t packet_id,
                          const uint8_t *payload, size_t len,
                          uint32_t uid, int uid_known) {
    handle_packet_ex(d, packet_id, payload, len, uid, uid_known, 0, 0);
}

/* NFQA_IFINDEX_INDEV/OUTDEV numeric values from the kernel enum
 * (nfnetlink_queue.h); spelled out so an older header without the
 * names still builds. The kernel attaches these to every packet
 * message whose hook saw a device -- no config flag requests them. */
#define ML_NFQA_IFINDEX_INDEV 5
#define ML_NFQA_IFINDEX_OUTDEV 6
/* Process every nlmsg in one recv buffer (kernel may batch several
 * queued packets per recv). Returns packets handled. Every queued
 * packet gets a verdict: unparseable ones are accepted.
 * v3.1 P2 fail-open: a malformed nlmsg/attr used to abandon the
 * rest of the buffer, leaving those packets held in the kernel
 * queue with no verdict and no timeout. Now a malformed message
 * is salvaged as far as the buffer allows: attrs are scanned
 * bounded by the buffer end, and if a packet_id is found it gets
 * NF_ACCEPT before giving up on resynchronising (messages after a
 * corrupt length cannot be located reliably -- principle limit,
 * but the corrupt packet itself no longer hangs). */
static int process_nl_buffer(Daemon *d, uint8_t *buf, size_t len) {
    int processed = 0;
    if (!buf || len < sizeof(struct nlmsghdr)) return 0;
    g_stage = STAGE_NL_PARSE;
    size_t off = 0;
    /* 手工严格边界解析（v1.9 SIGSEGV 深挖实锤）：旧版
     * NLMSG_OK/NEXT + size_t remaining，nlmsg_len 未对齐且贴
     * 缓冲尾时对齐推进使 remaining 下溢，下一轮越界读
     * nlmsg_len。真机内核批量包/截断包即可触发段错误。
     * 属性头/包头一律 memcpy 读，杜绝 aarch64 未对齐访问。 */
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr h;
        memcpy(&h, buf + off, sizeof(h));
        int malformed = 0;
        size_t msg_end;
        if (h.nlmsg_len < sizeof(struct nlmsghdr) + sizeof(struct nfgenmsg)) {
            malformed = 1;
            msg_end = len; /* salvage scan to buffer end, then stop */
        } else if (h.nlmsg_len > len - off) {
            malformed = 1;
            msg_end = len;
        } else {
            msg_end = off + h.nlmsg_len;
        }
        if ((h.nlmsg_type & 0xff) == NFQNL_MSG_PACKET &&
            off + sizeof(h) + sizeof(struct nfgenmsg) <= len) {
            uint32_t packet_id = 0, uid = 0; int uid_known = 0;
            uint32_t indev = 0, outdev = 0;
            const uint8_t *payload = NULL; size_t plen = 0;
            size_t aoff = off + sizeof(h) + sizeof(struct nfgenmsg);
            while (aoff + sizeof(struct nlattr) <= msg_end) {
                struct nlattr a;
                memcpy(&a, buf + aoff, sizeof(a));
                if (a.nla_len < sizeof(struct nlattr) ||
                    a.nla_len > msg_end - aoff) { malformed = 1; break; }
                const uint8_t *val = buf + aoff + sizeof(a);
                size_t vlen = a.nla_len - sizeof(a);
                switch (a.nla_type) {
                case NFQA_PACKET_HDR:
                    if (vlen >= sizeof(struct nfqnl_msg_packet_hdr)) {
                        struct nfqnl_msg_packet_hdr ph;
                        memcpy(&ph, val, sizeof(ph));
                        packet_id = ntohl(ph.packet_id);
                    }
                    break;
                case NFQA_PAYLOAD: payload = val; plen = vlen; break;
                case NFQA_UID:
                    if (vlen >= 4) { memcpy(&uid, val, 4); uid = ntohl(uid); uid_known = 1; }
                    break;
                case ML_NFQA_IFINDEX_INDEV:
                    if (vlen >= 4) { memcpy(&indev, val, 4); indev = ntohl(indev); }
                    break;
                case ML_NFQA_IFINDEX_OUTDEV:
                    if (vlen >= 4) { memcpy(&outdev, val, 4); outdev = ntohl(outdev); }
                    break;
                default: break;
                }
                size_t adv = (a.nla_len + 3u) & ~3u;
                if (adv == 0 || adv > msg_end - aoff) { malformed = 1; break; }
                aoff += adv;
            }
            if (packet_id) {
                processed++;
                g_last_packet_id = (long)packet_id;
                g_last_plen = (int)plen;
                g_last_uid = uid_known ? (int)uid : -1;
                if (payload && !malformed)
                    handle_packet_ex(d, packet_id, payload, plen,
                                     uid, uid_known, indev, outdev);
                else
                    nfq_verdict(d, packet_id, NF_ACCEPT); /* fail-open */
                g_stage = STAGE_NL_PARSE;
            }
        }
        if (malformed) break; /* cannot resync past a corrupt length */
        size_t adv = (h.nlmsg_len + 3u) & ~3u;
        if (adv == 0 || adv > len - off) break;
        off += adv;
    }
    return processed;
}

/* v1.7 永生：退避睡眠（可被停止信号打断检查），瞬时错误进程内
 * 重试，绝不因 epoll/recv/NFQUEUE/iptables 临时失败退出。 */
static void immortal_sleep(int sec) {
    struct timespec ts = { sec, 0 };
    /* g_stop 先查：授权停止到达后不许再睡满退避（ctl stop 只等
     * 5 秒就 kill -9，虽能停但不干净）。未授权 TERM 打断睡眠时
     * 立即补写发送者日志再继续睡满剩余时间。 */
    while (!g_stop && nanosleep(&ts, &ts) < 0 && errno == EINTR) {
        service_ignored_term_log();
    }
}
static int make_epoll(Daemon *d) {
    int ep = epoll_create1(0);
    if (ep < 0) return -1;
    struct epoll_event ev; memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN; ev.data.fd = d->nl_sock;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, d->nl_sock, &ev) < 0) { close(ep); return -1; }
    if (g_sigpipe_r >= 0) {
        struct epoll_event sev; memset(&sev, 0, sizeof(sev));
        sev.events = EPOLLIN; sev.data.fd = g_sigpipe_r;
        if (epoll_ctl(ep, EPOLL_CTL_ADD, g_sigpipe_r, &sev) < 0) {
            /* 自管道加不进 epoll：关掉它，退回超时兜底，不退出 */
            close(g_sigpipe_r); g_sigpipe_r = -1;
            close((int)g_sigpipe_w); g_sigpipe_w = -1;
        }
    }
    return ep;
}
static void reopen_raw(Daemon *d) {
    if (d->raw4 < 0) {
        d->raw4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (d->raw4 >= 0) { int one = 1; setsockopt(d->raw4, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)); }
    }
    /* v3.10：IPv6 伪造走 IPV6_HDRINCL 自建完整头（见 build_ipv6_udp）；
     * HDRINCL 设置失败就关掉如实报 forge6=false，不假装可用。 */
    if (d->raw6 < 0) {
        d->raw6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
        if (d->raw6 >= 0) { int one = 1;
            if (setsockopt(d->raw6, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0) {
                fprintf(stderr, "young_hosts: IPV6_HDRINCL udp: %s\n", strerror(errno));
                close(d->raw6); d->raw6 = -1;
            } }
    }
    if (d->raw6tcp < 0) {
        d->raw6tcp = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
        if (d->raw6tcp >= 0) { int one = 1;
            if (setsockopt(d->raw6tcp, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0) {
                fprintf(stderr, "young_hosts: IPV6_HDRINCL tcp: %s\n", strerror(errno));
                close(d->raw6tcp); d->raw6tcp = -1;
            } }
    }
}
/* v3.1 P2: raw-socket creation failure at startup used to be
 * permanent (blocking silently fail-open forever, only a status
 * clue). Retry at most once per 5s, driven by reloads and by
 * forge attempts that find a socket missing. No timer, no idle
 * wakeup: retries only happen on work the engine already does. */
static void maybe_reopen_raw(Daemon *d, time_t now) {
    if (d->raw4 >= 0 && d->raw6 >= 0 && d->raw6tcp >= 0) return;
    if (d->last_raw_retry != 0 && now - d->last_raw_retry < 5) return;
    d->last_raw_retry = now;
    reopen_raw(d);
}
static int __attribute__((unused)) run_daemon(const char *data_dir, int daemonize,
                                              const char *moddir) {
    /* Daemon 内含 8192 条缓存 + 4096 条 Top，约 262KB。放栈上在
     * service/ksud 栈上限未知时是真机栈压力嫌疑（v1.9 改 BSS）。 */
    static Daemon d_storage;
    Daemon *dp = &d_storage;
    memset(dp, 0, sizeof(*dp));
#define d (*dp)
    snprintf(d.data_dir, sizeof(d.data_dir), "%s", data_dir);
    snprintf(g_data_dir, sizeof(g_data_dir), "%s", data_dir);
    g_daemonized = daemonize ? 1 : 0;
    g_daemon_for_log = dp;
    /* v3.3 TERM 鉴别路径（handler 内只读这些预计算路径） */
    path_join(g_desired_path, sizeof(g_desired_path), data_dir,
              ".engine_desired");
    path_join(g_stop_marker_path, sizeof(g_stop_marker_path), data_dir,
              ".stop_requested");
    if (moddir && moddir[0]) {
        path_join(g_disable_path, sizeof(g_disable_path), moddir, "disable");
        path_join(g_remove_path, sizeof(g_remove_path), moddir, "remove");
    } else {
        /* 无 --moddir（旧 ctl/手动启动）：按数据目录推导模块目录
         * /data/adb/young_hosts -> /data/adb/modules/young_hosts */
        char parent[512];
        snprintf(parent, sizeof(parent), "%s", data_dir);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = 0;
            snprintf(g_disable_path, sizeof(g_disable_path),
                     "%s/modules/young_hosts/disable", parent);
            snprintf(g_remove_path, sizeof(g_remove_path),
                     "%s/modules/young_hosts/remove", parent);
        }
    }
    d.nl_sock = d.raw4 = d.raw6 = d.raw6tcp = -1;
    d.started = time(NULL);
    g_started_at = d.started;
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
        pid_t pid = -1;
        for (int i = 0; i < 50 && pid < 0; i++) {
            pid = fork();
            if (pid < 0) { struct timespec ts = {0, 200*1000*1000}; nanosleep(&ts, NULL); }
        }
        if (pid < 0) { perror("fork"); return 1; } /* 连续50次失败才放弃（启动期） */
        if (pid > 0) return 0;
        setsid(); /* 独立会话：脱离 service worker / WebUI 进程组 */
        pid = fork();
        if (pid > 0) _exit(0);
        umask(022);
        if (data_dir[0] == '/') { if (chdir("/") < 0) {} }
        prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0); /* 父进程死不连带 */
        { /* 降低被 LMK/OOM 优先回收的概率（尽力而为，失败无妨） */
            int ofd = open("/proc/self/oom_score_adj", O_WRONLY);
            if (ofd >= 0) { if (write(ofd, "-900\n", 5) < 0) {} close(ofd); }
        }
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            /* stderr 保留：ctl 重定向到 engine.log，诊断区可见失败原因 */
        }
        /* re-acquire lock in final child (flock is per open-file-description,
         * inherited fd keeps it; rewrite pid below) */
    }
    if (ftruncate(pidfd, 0) == 0) {
        char pb[32]; int n = snprintf(pb, sizeof(pb), "%ld\n", (long)getpid());
        if (write(pidfd, pb, n) < 0) { /* non-fatal */ }
    }
    char readypath[640];
    path_join(readypath, sizeof(readypath), data_dir, "daemon.ready");
    unlink(readypath); /* stale ready from a previous run */
    unlink(g_stop_marker_path); /* 上一实例的停止标记不许杀本实例 */
    /* neutral process name, no module identifier */
    prctl(PR_SET_NAME, "dns_guard", 0, 0, 0);
    {   /* 信号自管道（在装 handler 前建好，handler 才能写） */
        int fds[2];
        if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0) {
            g_sigpipe_r = fds[0]; g_sigpipe_w = fds[1];
        }
    }
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_signal_info; /* SA_SIGINFO 记发送者 */
    sa.sa_flags = SA_SIGINFO; /* no SA_RESTART: recvmsg wakes on signal */
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGTERM);
    sigaddset(&sa.sa_mask, SIGINT);
    sigaddset(&sa.sa_mask, SIGUSR1);
    sigaddset(&sa.sa_mask, SIGUSR2);
    signal(SIGHUP, SIG_IGN); /* v1.6：HUP 不再杀/重载引擎，重载走 USR2 */
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR2, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
#ifdef SIGXFSZ
    signal(SIGXFSZ, SIG_IGN); /* 日志/状态写满不杀引擎 */
#endif
#ifdef SIGQUIT
    signal(SIGQUIT, SIG_IGN);
#endif
    /* 崩溃处理用独立信号栈：栈溢出类崩溃也能写下诊断 */
    static char crash_stack[65536];
    stack_t ss; memset(&ss, 0, sizeof(ss));
    ss.ss_sp = crash_stack; ss.ss_size = sizeof(crash_stack);
    sigaltstack(&ss, NULL);
    struct sigaction ca; memset(&ca, 0, sizeof(ca));
    ca.sa_sigaction = on_crash_signal;
    ca.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&ca.sa_mask);
    sigaction(SIGSEGV, &ca, NULL);
    sigaction(SIGABRT, &ca, NULL);
    sigaction(SIGBUS, &ca, NULL);
    sigaction(SIGFPE, &ca, NULL);
    sigaction(SIGILL, &ca, NULL);

    fprintf(stderr, "young_hosts: engine start pid=%ld version=%s daemonized=%d\n",
            (long)getpid(), ML_VERSION, (int)g_daemonized);
    fflush(stderr);
    daemon_restore_stats(&d); /* counters persist across restarts */
    daemon_load_all(&d);
    /* NFQUEUE 绑定失败（队列被占/开机早期 netfilter 未就绪）进程内
     * 退避重试直到成功或手动停止，绝不退出。ready 文件成功后才写，
     * ctl 等待超时也不会杀引擎（v1.7 ctl 同步修改）。 */
    int backoff = 1;
    g_stage = STAGE_NFQ_SETUP;
    while (nfq_setup(&d) < 0) {
        fprintf(stderr, "young_hosts: NFQUEUE setup failed: %s, retry in %ds\n",
                strerror(errno), backoff);
        d.load_error = 1; daemon_write_state_throttled(&d, 30);
        if (g_stop) break;
        immortal_sleep(backoff);
        backoff = backoff_next(backoff);
    }
    if (g_stop) { /* 启动期被授权停止也要留 engine.exit（含发送者） */
        service_ignored_term_log();
        write_engine_exit("signal-stop", (int)g_stop_sig);
        unlink(readypath); unlink(pidpath); close(pidfd); return 0;
    }
    reopen_raw(&d);
    int ep = -1; backoff = 1;
    while ((ep = make_epoll(&d)) < 0 && !g_stop) {
        fprintf(stderr, "young_hosts: epoll create failed: %s, retry in %ds\n",
                strerror(errno), backoff);
        immortal_sleep(backoff);
        backoff = backoff_next(backoff);
    }
    if (g_stop) {
        service_ignored_term_log();
        write_engine_exit("signal-stop", (int)g_stop_sig);
        unlink(readypath); unlink(pidpath); close(pidfd); return 0;
    }
    daemon_write_state(&d);
    /* Ready flag only after queue bound + sockets up: ctl waits for
     * this file instead of trusting the pidfile (P1-9). */
    {
        char tmp[700];
        snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", readypath, (long)getpid());
        FILE *f = fopen(tmp, "w");
        if (f) {
            fprintf(f, "%ld\n", (long)getpid());
            atomic_finish(f, tmp, readypath);
        }
    }

    fprintf(stderr, "young_hosts: engine ready pid=%ld queue=%d forge4=%d forge6=%d\n",
            (long)getpid(), d.bound_queue, d.raw4 >= 0, d.raw6 >= 0);
    fflush(stderr);
    static uint8_t buf[262144];
    while (!g_stop) {
        service_ignored_term_log();
        if (g_reload) { g_reload = 0; daemon_load_all(&d); }
        if (g_stats) { g_stats = 0; daemon_write_state(&d); }
        if (g_reload || g_stats) continue; /* 重载期间到的信号不吞 */
        if (d.nl_broken) {
            /* Verdicts keep failing: held packets have no kernel
             * timeout. Closing the NFQUEUE socket releases them
             * fail-open; rebuild and carry on (never exit). */
            fprintf(stderr, "young_hosts: verdicts failing, rebuilding queue\n");
            d.nl_broken = 0;
            d.verdict_fail_streak = 0;
            close(ep); ep = -1;
            if (d.nl_sock >= 0) close(d.nl_sock);
            d.nl_sock = -1;
            int bo = 1;
            while (!g_stop) {
                if (nfq_setup(&d) == 0 && (ep = make_epoll(&d)) >= 0) break;
                if (d.nl_sock >= 0) { close(d.nl_sock); d.nl_sock = -1; }
                immortal_sleep(bo);
                bo = backoff_next(bo);
            }
            reopen_raw(&d);
            continue;
        }
        struct epoll_event events[4];
        /* 自管道在位时无限等待：包或信号才唤醒，空闲零唤醒；
         * 管道不可用才退回 5s 超时兜底查信号标志。 */
        g_stage = STAGE_EPOLL;
        int n = epoll_wait(ep, events, 4, g_sigpipe_r >= 0 ? -1 : 5000);
        if (n < 0) {
            if (errno == EINTR) continue;
            /* v1.7 永生：epoll 出错绝不退出。记录、重建 epoll、
             * 退避后继续。旧版此处 break 退出是确证死亡通道。 */
            fprintf(stderr, "young_hosts: epoll_wait failed errno=%d %s, rebuilding\n",
                    errno, strerror(errno));
            d.stat_errors++;
            close(ep); ep = -1;
            int bo = 1;
            while ((ep = make_epoll(&d)) < 0 && !g_stop) {
                immortal_sleep(bo);
                bo = backoff_next(bo);
                /* nl 套接字可能已坏：重建 NFQUEUE 绑定再试 */
                if (bo >= 4) {
                    if (d.nl_sock >= 0) close(d.nl_sock);
                    d.nl_sock = -1;
                    if (nfq_setup(&d) < 0) continue;
                }
            }
            continue;
        }
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == g_sigpipe_r) {
                char drain[64];
                while (read(g_sigpipe_r, drain, sizeof(drain)) > 0) {}
                continue; /* 信号标志在循环顶处理 */
            }
            int enobufs_streak = 0;
            /* v3.1 P2: bounded drain. Unbounded recv looping let a
             * DNS flood starve stop/reload signals indefinitely.
             * Cap buffers per wakeup; epoll is level-triggered, so
             * remaining packets re-fire immediately after the loop
             * top has had a chance to service signals. */
            for (int drained = 0; drained < 128; drained++) {
                g_stage = STAGE_RECV;
                ssize_t r = recv(d.nl_sock, buf, sizeof(buf), MSG_DONTWAIT);
                if (r > 0) {
                    enobufs_streak = 0;
                    process_nl_buffer(&d, buf, (size_t)r);
                    if (d.nl_broken) break; /* rebuild at loop top */
                    continue;
                }
                if (r < 0 && errno == ENOBUFS) {
                    /* kernel dropped queued packets: count it and
                     * keep draining what remains */
                    d.stat_enobufs++;
                    d.stat_errors++;
                    if (++enobufs_streak > 16) break;
                    continue;
                }
                if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    /* v1.7：recv 持续错误进程内重建 NFQUEUE 套接字，
                     * 不退出；重建期间 queue-bypass fail-open 不断网。 */
                    fprintf(stderr, "young_hosts: recv failed errno=%d %s, rebuilding queue\n",
                            errno, strerror(errno));
                    d.stat_errors++;
                    close(ep); ep = -1;
                    if (d.nl_sock >= 0) close(d.nl_sock);
                    d.nl_sock = -1;
                    int bo = 1;
                    while (!g_stop) {
                        if (nfq_setup(&d) == 0 && (ep = make_epoll(&d)) >= 0) break;
                        if (d.nl_sock >= 0) { close(d.nl_sock); d.nl_sock = -1; }
                        immortal_sleep(bo);
                        bo = backoff_next(bo);
                    }
                    reopen_raw(&d);
                }
                break; /* EAGAIN: drained */
            }
        }
    }
    service_ignored_term_log();
    daemon_write_state(&d);
    if (g_exit_reason[0]) write_engine_exit(g_exit_reason, 0);
    else write_engine_exit(g_stop_sig ? "signal-stop" : "loop-exit", (int)g_stop_sig);
    if (d.logf) fclose(d.logf);
    close(ep);
    if (d.nl_sock >= 0) close(d.nl_sock);
    if (d.raw4 >= 0) close(d.raw4);
    if (d.raw6 >= 0) close(d.raw6);
    if (d.raw6tcp >= 0) close(d.raw6tcp);
    unlink(readypath);
    unlink(pidpath);
    close(pidfd);
    return 0;
#undef d
}

/* ---------------- manifest signature verification ----------------
 * Update manifest is signed offline with Ed25519; the private key
 * never ships. Only public keys are embedded. Signature file
 * format: one line of base64 text encoding the raw 64-byte
 * signature (trailing newline allowed).
 *
 * v3.1 P1-15 backup-key slot: verification accepts a signature
 * from EITHER the primary or the backup public key, so a lost or
 * compromised primary private key no longer dead-ends updates.
 * Rotation procedure:
 *   1. Generate the backup keypair offline NOW, before it is
 *      needed; fill MANIFEST_PUBKEY_BACKUP below with its public
 *      key and ship that in a normal module release, while the
 *      primary key still works.
 *   2. Keep both private keys offline, encrypted, in two places.
 *   3. If the primary is lost/compromised, start signing
 *      manifests with the backup private key -- already-installed
 *      engines accept it, no emergency module update needed.
 *   4. In the next module release, promote the backup to primary,
 *      generate a fresh backup, and repeat.
 * Until step 1 is done the slot is all-zero, which is treated as
 * "no backup key" and never passed to the verifier (an all-zero
 * Ed25519 public key is a degenerate point and must not be
 * trusted to reject forged signatures). */
static const uint8_t MANIFEST_PUBKEY[32] = {
    0xc7,0x86,0xf6,0x4b,0xb0,0xbb,0x4b,0x29,0xde,0x88,0xdc,0xb9,0x90,0xbc,0xf6,0x7d,
    0x70,0x3a,0x35,0x15,0xc6,0xb5,0x67,0xb4,0x1e,0x8d,0x85,0x1a,0xbf,0x50,0x38,0x84
};
static const uint8_t MANIFEST_PUBKEY_BACKUP[32] = {0}; /* placeholder, see above */
int manifest_pubkey_is_set(const uint8_t pubkey[32]) {
    if (!pubkey) return 0;
    for (int i = 0; i < 32; i++) if (pubkey[i]) return 1;
    return 0;
}
/* Verify against primary, then backup (skipped when unset).
 * Returns 1 if either key validates the signature. */
int verify_manifest_signature(const uint8_t *manifest, size_t mlen,
                              const uint8_t sig[64],
                              const uint8_t primary[32],
                              const uint8_t backup[32]) {
    if (!manifest || !sig) return 0;
    if (manifest_pubkey_is_set(primary) &&
        ed25519_verify(primary, manifest, mlen, sig))
        return 1;
    if (manifest_pubkey_is_set(backup) &&
        ed25519_verify(backup, manifest, mlen, sig))
        return 1;
    return 0;
}
int base64_decode(const char *in, uint8_t *out, size_t outsz, size_t *outlen) {
    static const signed char T[256] = {
        ['A']=0,['B']=1,['C']=2,['D']=3,['E']=4,['F']=5,['G']=6,['H']=7,['I']=8,
        ['J']=9,['K']=10,['L']=11,['M']=12,['N']=13,['O']=14,['P']=15,['Q']=16,
        ['R']=17,['S']=18,['T']=19,['U']=20,['V']=21,['W']=22,['X']=23,['Y']=24,
        ['Z']=25,['a']=26,['b']=27,['c']=28,['d']=29,['e']=30,['f']=31,['g']=32,
        ['h']=33,['i']=34,['j']=35,['k']=36,['l']=37,['m']=38,['n']=39,['o']=40,
        ['p']=41,['q']=42,['r']=43,['s']=44,['t']=45,['u']=46,['v']=47,['w']=48,
        ['x']=49,['y']=50,['z']=51,['0']=52,['1']=53,['2']=54,['3']=55,['4']=56,
        ['5']=57,['6']=58,['7']=59,['8']=60,['9']=61,['+']=62,['/']=63,
    };
    /* distinguish value 0 ('A') from invalid via explicit check */
    size_t n = 0;
    int acc = 0, accbits = 0, seen_pad = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        if (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') continue;
        if (*p == '=') { seen_pad = 1; continue; }
        if (seen_pad) return 0;
        int v;
        if (*p == 'A') v = 0;
        else if ((v = T[*p]) == 0) return 0;
        acc = ((acc << 6) | v) & 0x3fffff; /* 防长串累加器溢出 UB */
        accbits += 6;
        if (accbits >= 8) {
            accbits -= 8;
            if (n >= outsz) return 0;
            out[n++] = (acc >> accbits) & 0xff;
        }
    }
    if (outlen) *outlen = n;
    return 1;
}
static uint8_t *read_file_capped(const char *path, size_t cap, size_t *len_out) {
    struct stat sb;
    if (stat(path, &sb) != 0 || sb.st_size < 0 || (size_t)sb.st_size > cap)
        return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t len = (size_t)sb.st_size;
    uint8_t *buf = xmalloc(len + 1);
    if (!buf) { fclose(f); return NULL; }
    if (len && fread(buf, 1, len, f) != len) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[len] = 0;
    *len_out = len;
    return buf;
}
/* Verify manifest file against base64 signature file with the
 * embedded public key. Returns 0 valid, nonzero otherwise. */
int verify_manifest_files(const char *manifest_path, const char *sig_path) {
    size_t mlen = 0, slen = 0;
    uint8_t *manifest = read_file_capped(manifest_path, MANIFEST_MAX, &mlen);
    if (!manifest) return 1;
    uint8_t *sig_text = read_file_capped(sig_path, 4096, &slen);
    if (!sig_text) { free(manifest); return 1; }
    uint8_t sig[64];
    size_t sig_len = 0;
    int ok = base64_decode((const char *)sig_text, sig, sizeof(sig), &sig_len) &&
             sig_len == 64 &&
             verify_manifest_signature(manifest, mlen, sig,
                                       MANIFEST_PUBKEY,
                                       MANIFEST_PUBKEY_BACKUP);
    free(manifest);
    free(sig_text);
    return ok ? 0 : 1;
}


/* v3.43 真 JSON 解析校验开屏跳过规则文件：递归下降解析完整
 * JSON 语法（字符串转义/数字/字面量/嵌套/尾随垃圾全查），
 * 并核对结构：format 若有必须为 mylove-skip-rules/1 且带
 * version；无 format 的自定义文件必须带 popup_rules 或
 * keywords；rules/popup_rules/keywords 必须是数组；
 * matches/keywords 必须是非空字符串数组；popup_rules 必须
 * 是非空对象数组。坏文件返回 1 并报出错字节位置，调用方
 * 保留旧规则不落盘。只读校验，绝不写文件。 */
typedef struct {
    const char *t; size_t len; size_t pos;
    int err; size_t err_pos; const char *err_msg;
    int seen_format_ok, seen_version, seen_popup, seen_keywords;
    int exec_arrays, popup_objs, rule_objs;
} JsonCheck;
static void jc_fail(JsonCheck *j, const char *msg) {
    if (!j->err) { j->err = 1; j->err_pos = j->pos; j->err_msg = msg; }
}
static void jc_ws(JsonCheck *j) {
    while (j->pos < j->len) {
        char c = j->t[j->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') j->pos++;
        else break;
    }
}
/* 解析字符串，解码写入 out（截断标记 *trunc），返回 1 成功 */
static int jc_string(JsonCheck *j, char *out, size_t outsz, int *trunc) {
    if (trunc) *trunc = 0;
    if (out && outsz) out[0] = 0;
    if (j->pos >= j->len || j->t[j->pos] != '"') { jc_fail(j, "应为字符串"); return 0; }
    j->pos++;
    size_t o = 0;
    while (j->pos < j->len) {
        unsigned char c = (unsigned char)j->t[j->pos++];
        if (c == '"') { if (out && outsz) out[o < outsz ? o : outsz - 1] = 0; return 1; }
        if (c < 0x20) { jc_fail(j, "字符串含控制字符"); return 0; }
        char buf[4]; int bl = 0;
        if (c == '\\') {
            if (j->pos >= j->len) break;
            char e = j->t[j->pos++];
            switch (e) {
            case '"': buf[bl++] = '"'; break;
            case '\\': buf[bl++] = '\\'; break;
            case '/': buf[bl++] = '/'; break;
            case 'b': buf[bl++] = '\b'; break;
            case 'f': buf[bl++] = '\f'; break;
            case 'n': buf[bl++] = '\n'; break;
            case 'r': buf[bl++] = '\r'; break;
            case 't': buf[bl++] = '\t'; break;
            case 'u': {
                if (j->pos + 4 > j->len) { jc_fail(j, "\\u 转义不完整"); return 0; }
                unsigned cp = 0;
                for (int i = 0; i < 4; i++) {
                    char h = j->t[j->pos++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp += (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp += (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp += (unsigned)(h - 'A' + 10);
                    else { jc_fail(j, "\\u 转义非法"); return 0; }
                }
                if (cp >= 0xD800 && cp <= 0xDBFF
                        && j->pos + 6 <= j->len
                        && j->t[j->pos] == '\\' && j->t[j->pos + 1] == 'u') {
                    unsigned lo = 0; int oklo = 1;
                    for (int i = 0; i < 4; i++) {
                        char h = j->t[j->pos + 2 + i]; lo <<= 4;
                        if (h >= '0' && h <= '9') lo += (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') lo += (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') lo += (unsigned)(h - 'A' + 10);
                        else oklo = 0;
                    }
                    if (oklo && lo >= 0xDC00 && lo <= 0xDFFF) {
                        j->pos += 6;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                }
                if (cp < 0x80) buf[bl++] = (char)cp;
                else if (cp < 0x800) {
                    buf[bl++] = (char)(0xC0 | (cp >> 6));
                    buf[bl++] = (char)(0x80 | (cp & 0x3F));
                } else if (cp < 0x10000) {
                    buf[bl++] = (char)(0xE0 | (cp >> 12));
                    buf[bl++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    buf[bl++] = (char)(0x80 | (cp & 0x3F));
                } else {
                    buf[bl++] = (char)(0xF0 | (cp >> 18));
                    buf[bl++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                    buf[bl++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    buf[bl++] = (char)(0x80 | (cp & 0x3F));
                }
                break;
            }
            default: jc_fail(j, "非法转义"); return 0;
            }
        } else buf[bl++] = (char)c;
        for (int i = 0; i < bl; i++) {
            if (out && o + 1 < outsz) out[o++] = buf[i];
            else if (trunc) *trunc = 1;
        }
    }
    jc_fail(j, "字符串没有闭合");
    return 0;
}
static int jc_value(JsonCheck *j, int depth, const char *key);
static int jc_array(JsonCheck *j, int depth, const char *key) {
    /* j->t[j->pos] == '[' */
    j->pos++; jc_ws(j);
    int is_exec = key && (strcmp(key, "matches") == 0
                          || strcmp(key, "keywords") == 0);
    int is_popup = key && strcmp(key, "popup_rules") == 0;
    int is_rules = key && strcmp(key, "rules") == 0;
    if (key && (is_rules || is_popup || strcmp(key, "keywords") == 0)) {
        if (is_popup) j->seen_popup = 1;
        if (key && strcmp(key, "keywords") == 0) j->seen_keywords = 1;
    }
    int count = 0;
    if (j->pos < j->len && j->t[j->pos] == ']') {
        j->pos++;
        if (is_exec || is_popup || is_rules) {
            jc_fail(j, "规则数组为空"); return 0;
        }
        return 1;
    }
    for (;;) {
        jc_ws(j);
        if (is_exec) {
            char tmp[8]; int tr = 0;
            size_t save = j->pos;
            if (!jc_string(j, tmp, sizeof(tmp), &tr)) return 0;
            if (tmp[0] == 0 && !tr) {
                j->pos = save; jc_fail(j, "matches/keywords 含空字符串");
                return 0;
            }
        } else if (is_popup || is_rules) {
            if (j->pos >= j->len || j->t[j->pos] != '{') {
                jc_fail(j, "rules/popup_rules 元素应为对象"); return 0;
            }
            if (!jc_value(j, depth + 1, NULL)) return 0;
            if (is_popup) j->popup_objs++; else j->rule_objs++;
        } else {
            if (!jc_value(j, depth + 1, NULL)) return 0;
        }
        count++;
        jc_ws(j);
        if (j->pos < j->len && j->t[j->pos] == ',') { j->pos++; continue; }
        if (j->pos < j->len && j->t[j->pos] == ']') { j->pos++; break; }
        jc_fail(j, "数组缺逗号或右方括号"); return 0;
    }
    if (is_exec) j->exec_arrays++;
    (void)count;
    return 1;
}
static int jc_object(JsonCheck *j, int depth) {
    j->pos++; jc_ws(j); /* consume '{' */
    if (j->pos < j->len && j->t[j->pos] == '}') { j->pos++; return 1; }
    for (;;) {
        jc_ws(j);
        char key[64]; int ktr = 0;
        if (!jc_string(j, key, sizeof(key), &ktr)) return 0;
        if (ktr) key[0] = 0; /* 超长键不参与结构判断 */
        jc_ws(j);
        if (j->pos >= j->len || j->t[j->pos] != ':') {
            jc_fail(j, "对象缺冒号"); return 0;
        }
        j->pos++;
        if (!jc_value(j, depth + 1, key[0] ? key : NULL)) return 0;
        jc_ws(j);
        if (j->pos < j->len && j->t[j->pos] == ',') { j->pos++; continue; }
        if (j->pos < j->len && j->t[j->pos] == '}') { j->pos++; break; }
        jc_fail(j, "对象缺逗号或右花括号"); return 0;
    }
    return 1;
}
static int jc_value(JsonCheck *j, int depth, const char *key) {
    if (depth > 32) { jc_fail(j, "嵌套过深"); return 0; }
    jc_ws(j);
    if (j->pos >= j->len) { jc_fail(j, "文件意外结束"); return 0; }
    char c = j->t[j->pos];
    int struct_arr = key && (strcmp(key, "rules") == 0
        || strcmp(key, "popup_rules") == 0
        || strcmp(key, "keywords") == 0
        || strcmp(key, "matches") == 0);
    if (struct_arr && c != '[') {
        jc_fail(j, "rules/popup_rules/keywords/matches 应为数组");
        return 0;
    }
    if (c == '{') return jc_object(j, depth);
    if (c == '[') return jc_array(j, depth, key);
    if (c == '"') {
        char val[128]; int tr = 0;
        if (!jc_string(j, val, sizeof(val), &tr)) return 0;
        if (key && strcmp(key, "format") == 0) {
            if (!tr && strcmp(val, "mylove-skip-rules/1") == 0)
                j->seen_format_ok = 1;
            else { jc_fail(j, "format 不是 mylove-skip-rules/1"); return 0; }
        }
        if (key && strcmp(key, "version") == 0 && val[0])
            j->seen_version = 1;
        return 1;
    }
    if (c == 't' && j->pos + 4 <= j->len
            && memcmp(j->t + j->pos, "true", 4) == 0) { j->pos += 4; return 1; }
    if (c == 'f' && j->pos + 5 <= j->len
            && memcmp(j->t + j->pos, "false", 5) == 0) { j->pos += 5; return 1; }
    if (c == 'n' && j->pos + 4 <= j->len
            && memcmp(j->t + j->pos, "null", 4) == 0) { j->pos += 4; return 1; }
    if (c == '-' || (c >= '0' && c <= '9')) {
        size_t i = j->pos;
        if (j->t[i] == '-') i++;
        if (i >= j->len) { jc_fail(j, "数字不完整"); return 0; }
        if (j->t[i] == '0') i++;
        else if (j->t[i] >= '1' && j->t[i] <= '9')
            while (i < j->len && j->t[i] >= '0' && j->t[i] <= '9') i++;
        else { jc_fail(j, "数字非法"); return 0; }
        if (i < j->len && j->t[i] == '.') {
            i++;
            if (i >= j->len || j->t[i] < '0' || j->t[i] > '9') {
                jc_fail(j, "小数部分非法"); return 0;
            }
            while (i < j->len && j->t[i] >= '0' && j->t[i] <= '9') i++;
        }
        if (i < j->len && (j->t[i] == 'e' || j->t[i] == 'E')) {
            i++;
            if (i < j->len && (j->t[i] == '+' || j->t[i] == '-')) i++;
            if (i >= j->len || j->t[i] < '0' || j->t[i] > '9') {
                jc_fail(j, "指数部分非法"); return 0;
            }
            while (i < j->len && j->t[i] >= '0' && j->t[i] <= '9') i++;
        }
        j->pos = i;
        return 1;
    }
    jc_fail(j, "非法 JSON 值");
    return 0;
}
static int check_skip_rules_file(const char *path) {
    size_t len = 0;
    uint8_t *buf = read_file_capped(path, 65536, &len);
    if (!buf || len == 0) { printf("bad: 规则文件不存在/为空/超过64KB\n"); free(buf); return 1; }
    JsonCheck j; memset(&j, 0, sizeof(j));
    j.t = (const char *)buf; j.len = len;
    jc_ws(&j);
    /* v3.44 纯顶层 keywords 数组 ["跳过","关闭广告"] 也合法，
     * 与 shell 放行口径一致，不再报不是格式 */
    if (j.pos < j.len && j.t[j.pos] == '[') {
        if (!jc_array(&j, 0, "keywords")) {
            printf("bad: JSON 解析失败（位置 %zu：%s）\n",
                   j.err_pos, j.err_msg ? j.err_msg : "语法错误");
            free(buf); return 1;
        }
    } else if (j.pos >= j.len || j.t[j.pos] != '{') {
        printf("bad: 顶层应为 JSON 对象或 keywords 数组（位置 %zu）\n", j.pos);
        free(buf); return 1;
    } else if (!jc_value(&j, 0, NULL)) {
        printf("bad: JSON 解析失败（位置 %zu：%s）\n",
               j.err_pos, j.err_msg ? j.err_msg : "语法错误");
        free(buf); return 1;
    }
    jc_ws(&j);
    if (j.pos != j.len) {
        printf("bad: JSON 后有尾随内容（位置 %zu）\n", j.pos);
        free(buf); return 1;
    }
    if (j.seen_format_ok && !j.seen_version) {
        printf("bad: 缺 version 字段\n"); free(buf); return 1;
    }
    if (!j.seen_format_ok && !j.seen_popup && !j.seen_keywords) {
        printf("bad: 不是 mylove-skip-rules/1 格式（缺 format/popup_rules/keywords）\n");
        free(buf); return 1;
    }
    int total = j.exec_arrays + j.popup_objs;
    if (total < 1) {
        printf("bad: 没有可执行规则（缺 matches/keywords/popup_rules）\n");
        free(buf); return 1;
    }
    if (total > 2000) {
        printf("bad: 规则条数超过2000上限\n"); free(buf); return 1;
    }
    printf("ok rules=%d\n", total);
    free(buf);
    return 0;
}
/* ---------------- CLI ---------------- */
#ifndef UNIT_TEST
static void usage(void) {
    fprintf(stderr,
        "young_hosts %s\n"
        "  --daemon [--data-dir DIR] [--moddir DIR] [--daemonize]\n"
        "  --merge-rules --out FILE [--stats FILE] INPUT...\n"
        "  --check-domain DOMAIN [--data-dir DIR]\n"
        "  --verify-manifest MANIFEST_FILE SIG_FILE\n"
        "  --check-skip-rules FILE\n"
        "  --version\n", ML_VERSION);
}
int main(int argc, char **argv) {
    const char *data_dir = "/data/adb/young_hosts";
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("young_hosts %s\n", ML_VERSION);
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
        if (rules_black_count(&merged) == 0) {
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
                           "badfilter_removed=%ld\nunknown_modifier=%ld\n"
                           "shared_exempt=%ld\noversized_lines=%ld\n"
                           "final_black=%zu\nfinal_white=%zu\nupdated=%lld\n",
                        st.input_lines, st.parsed_black, st.parsed_white,
                        st.duplicates, st.skipped, st.invalid,
                        st.white_removed, st.suffix_redundant,
                        st.badfilter_removed, st.unknown_modifier,
                        st.shared_exempt, st.oversized_lines,
                        rules_black_count(&merged), rules_white_count(&merged),
                        (long long)time(NULL));
                fclose(f);
            }
        }
        printf("merged: black=%zu white=%zu duplicates=%ld suffix_redundant=%ld "
               "white_removed=%ld invalid=%ld badfilter=%ld unknown_modifier=%ld "
               "shared_exempt=%ld\n",
               rules_black_count(&merged), rules_white_count(&merged),
               st.duplicates, st.suffix_redundant, st.white_removed,
               st.invalid, st.badfilter_removed, st.unknown_modifier,
               st.shared_exempt);
        rules_free(&in); rules_free(&merged);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--check-domain") == 0) {
        for (int i = 3; i + 1 < argc; i++)
            if (strcmp(argv[i], "--data-dir") == 0) data_dir = argv[i + 1];
        char dom[MAX_DOMAIN + 1];
        if (!normalize_domain(argv[2], dom, sizeof(dom))) {
            printf("invalid\nmatched=\n"); return 2;
        }
        Rules r; rules_init(&r);
        char path[640];
        Config cfg; path_join(path, sizeof(path), data_dir, "config.conf");
        config_load(&cfg, path);
        if (load_profile_rules(&r, data_dir, cfg.profile_full) < 0) {
            printf("error\nmatched=\n");
            rules_free(&r);
            return 1;
        }
        path_join(path, sizeof(path), data_dir, "custom_rules.txt");
        rules_load_file(&r, path, NULL);
        if (cfg.mp_ad) rules_add_mp_ad(&r);
        if (cfg.block_doh) rules_add_doh(&r);
        rules_add_builtin_white(&r);
        char matched[MAX_DOMAIN + 1];
        int blocked = rules_match(&r, dom, matched, sizeof(matched));
        printf("%s\nmatched=%s\n", blocked ? "block" : "allow", matched);
        rules_free(&r);
        return blocked ? 0 : 3;
    }
    if (argc >= 3 && strcmp(argv[1], "--fsync") == 0) {
        int rc = 0;
        for (int i = 2; i < argc; i++) {
            int fd = open(argv[i], O_RDONLY);
            if (fd < 0 || fsync(fd) != 0) rc = 1;
            if (fd >= 0) close(fd);
        }
        return rc;
    }
    if (argc >= 3 && strcmp(argv[1], "--check-skip-rules") == 0)
        return check_skip_rules_file(argv[2]);
    if (argc >= 4 && strcmp(argv[1], "--verify-manifest") == 0) {
        return verify_manifest_files(argv[2], argv[3]);
    }
    if (argc >= 2 && strcmp(argv[1], "--daemon") == 0) {
        int daemonize = 0;
        const char *moddir = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--daemonize") == 0) daemonize = 1;
            else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
            else if (strcmp(argv[i], "--moddir") == 0 && i + 1 < argc) moddir = argv[++i];
        }
        return run_daemon(data_dir, daemonize, moddir);
    }
    usage();
    return 1;
}
#endif /* UNIT_TEST */
