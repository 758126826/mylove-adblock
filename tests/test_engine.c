#define UNIT_TEST 1
#include "../src/engine.c"
#include <assert.h>
static int passed = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); exit(1); } passed++; } while (0)

static size_t build_query(uint8_t *buf, const char *name, uint16_t qtype) {
    memset(buf, 0, 512);
    buf[0] = 0x12; buf[1] = 0x34; buf[2] = 0x01; buf[5] = 1;
    size_t pos = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lab = dot ? (size_t)(dot - p) : strlen(p);
        buf[pos++] = lab; memcpy(buf + pos, p, lab); pos += lab;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0;
    buf[pos++] = qtype >> 8; buf[pos++] = qtype & 0xff;
    buf[pos++] = 0; buf[pos++] = 1;
    return pos;
}
static void write_text(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    fputs(content, f);
    fclose(f);
}
static int file_contains(const char *path, const char *needle) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = 0;
    fclose(f);
    return strstr(buf, needle) != NULL;
}
/* v3.1 helpers: IPv4 TCP/UDP packet to 8.8.8.8:53 */
static size_t build_tcp_packet(uint8_t *pkt, const uint8_t *payload,
                               size_t plen, uint8_t flags,
                               uint32_t seq, uint32_t ack) {
    memset(pkt, 0, 2048);
    size_t total = 20 + 20 + plen;
    pkt[0] = 0x45; pkt[2] = total >> 8; pkt[3] = total & 0xff;
    pkt[8] = 64; pkt[9] = IPPROTO_TCP;
    pkt[12] = 10; pkt[15] = 2; pkt[16] = 8; pkt[17] = 8; pkt[18] = 8; pkt[19] = 8;
    uint8_t *tcp = pkt + 20;
    tcp[0] = 12345 >> 8; tcp[1] = 12345 & 0xff;
    tcp[2] = 0; tcp[3] = 53;
    tcp[4] = seq >> 24; tcp[5] = seq >> 16; tcp[6] = seq >> 8; tcp[7] = seq;
    tcp[8] = ack >> 24; tcp[9] = ack >> 16; tcp[10] = ack >> 8; tcp[11] = ack;
    tcp[12] = 5 << 4; tcp[13] = flags;
    if (plen) memcpy(tcp + 20, payload, plen);
    return total;
}
static size_t build_udp_packet(uint8_t *pkt, const uint8_t *payload, size_t plen) {
    struct in_addr src, dst;
    inet_pton(AF_INET, "10.0.0.2", &src); inet_pton(AF_INET, "8.8.8.8", &dst);
    return build_ipv4_udp(src, dst, 12345, 53, payload, plen, pkt, 2048);
}

/* ---- v3.3 deep test vectors ---- */
static size_t build_client_hello(uint8_t *buf, const char *sni, int ech) {
    uint8_t ext[1024]; size_t el = 0;
    /* ALPN extension (must be skipped by the SNI parser) */
    ext[el++] = 0; ext[el++] = 16; ext[el++] = 0; ext[el++] = 5;
    ext[el++] = 0; ext[el++] = 3; ext[el++] = 2; ext[el++] = 'h'; ext[el++] = '2';
    if (sni) {
        size_t nl = strlen(sni);
        ext[el++] = 0; ext[el++] = 0;                       /* server_name */
        ext[el++] = (2 + 3 + nl) >> 8; ext[el++] = (2 + 3 + nl) & 0xff;
        ext[el++] = (3 + nl) >> 8; ext[el++] = (3 + nl) & 0xff; /* list len */
        ext[el++] = 0;                                      /* host_name */
        ext[el++] = nl >> 8; ext[el++] = nl & 0xff;
        memcpy(ext + el, sni, nl); el += nl;
    }
    if (ech) {
        ext[el++] = 0xfe; ext[el++] = 0x0d;                 /* ECH */
        ext[el++] = 0; ext[el++] = 4;
        ext[el++] = 1; ext[el++] = 2; ext[el++] = 3; ext[el++] = 4;
    }
    size_t pos = 0;
    buf[pos++] = 22; buf[pos++] = 3; buf[pos++] = 1;        /* record hdr */
    size_t rec_len_at = pos; pos += 2;
    buf[pos++] = 1;                                         /* ClientHello */
    size_t hs_len_at = pos; pos += 3;
    size_t body_at = pos;
    buf[pos++] = 3; buf[pos++] = 3;                         /* legacy version */
    for (int i = 0; i < 32; i++) buf[pos++] = (uint8_t)i;   /* random */
    buf[pos++] = 0;                                         /* session id */
    buf[pos++] = 0; buf[pos++] = 4;                         /* cipher suites */
    buf[pos++] = 0x13; buf[pos++] = 0x01; buf[pos++] = 0x13; buf[pos++] = 0x02;
    buf[pos++] = 1; buf[pos++] = 0;                         /* compression */
    buf[pos++] = el >> 8; buf[pos++] = el & 0xff;           /* extensions */
    memcpy(buf + pos, ext, el); pos += el;
    size_t hs_len = pos - body_at;
    buf[hs_len_at] = hs_len >> 16; buf[hs_len_at + 1] = hs_len >> 8;
    buf[hs_len_at + 2] = hs_len & 0xff;
    size_t rec_len = pos - 5;
    buf[rec_len_at] = rec_len >> 8; buf[rec_len_at + 1] = rec_len & 0xff;
    return pos;
}
static size_t encode_dns_name(uint8_t *buf, size_t pos, const char *name) {
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lab = dot ? (size_t)(dot - p) : strlen(p);
        buf[pos++] = (uint8_t)lab; memcpy(buf + pos, p, lab); pos += lab;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0;
    return pos;
}
/* DNS response: qname A, one CNAME answer (owner = ptr to question) */
static size_t build_cname_response(uint8_t *buf, const char *qname,
                                   const char *target) {
    memset(buf, 0, 2048);
    buf[0] = 0x12; buf[1] = 0x34; buf[2] = 0x81; buf[3] = 0x80; /* QR RD RA */
    buf[5] = 1; buf[7] = 1;                                     /* qd=1 an=1 */
    size_t pos = encode_dns_name(buf, 12, qname);
    buf[pos++] = 0; buf[pos++] = 1; buf[pos++] = 0; buf[pos++] = 1;
    buf[pos++] = 0xC0; buf[pos++] = 0x0C;                       /* owner ptr */
    buf[pos++] = 0; buf[pos++] = 5;                             /* CNAME */
    buf[pos++] = 0; buf[pos++] = 1;                             /* IN */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 60;
    size_t rdlen_at = pos; pos += 2;
    size_t rdata_at = pos;
    pos = encode_dns_name(buf, pos, target);
    buf[rdlen_at] = (pos - rdata_at) >> 8;
    buf[rdlen_at + 1] = (pos - rdata_at) & 0xff;
    return pos;
}
static size_t build_tcp_packet_ports(uint8_t *pkt, const char *src_ip,
                                     const char *dst_ip,
                                     uint16_t sport, uint16_t dport,
                                     const uint8_t *payload, size_t plen,
                                     uint8_t flags) {
    memset(pkt, 0, 2048);
    size_t total = 20 + 20 + plen;
    pkt[0] = 0x45; pkt[2] = total >> 8; pkt[3] = total & 0xff;
    pkt[8] = 64; pkt[9] = IPPROTO_TCP;
    struct in_addr a;
    inet_pton(AF_INET, src_ip, &a); memcpy(pkt + 12, &a, 4);
    inet_pton(AF_INET, dst_ip, &a); memcpy(pkt + 16, &a, 4);
    uint8_t *tcp = pkt + 20;
    tcp[0] = sport >> 8; tcp[1] = sport & 0xff;
    tcp[2] = dport >> 8; tcp[3] = dport & 0xff;
    tcp[7] = 1000 & 0xff; tcp[6] = 1000 >> 8;                  /* seq */
    tcp[11] = 2000 & 0xff; tcp[10] = 2000 >> 8;                /* ack */
    tcp[12] = 5 << 4; tcp[13] = flags;
    if (plen) memcpy(tcp + 20, payload, plen);
    return total;
}
static size_t build_udp_response_packet(uint8_t *pkt, const uint8_t *payload,
                                        size_t plen) {
    struct in_addr src, dst;
    inet_pton(AF_INET, "8.8.8.8", &src); inet_pton(AF_INET, "10.0.0.2", &dst);
    return build_ipv4_udp(src, dst, 53, 12345, payload, plen, pkt, 2048);
}
static void daemon_init_test(Daemon *d, const char *dir) {
    memset(d, 0, sizeof(*d));
    snprintf(d->data_dir, sizeof(d->data_dir), "%s", dir);
    d->nl_sock = d->raw4 = d->raw6 = d->raw6tcp = -1;
    d->bound_queue = 42137;
    d->last_raw_retry = time(NULL); /* no raw-socket creation in tests */
    config_defaults(&d->cfg);
    rules_init(&d->rules);
}
static int unhex(const char *s, uint8_t *o) {
    int n = 0;
    while (s[2 * n]) { unsigned v; sscanf(s + 2 * n, "%2x", &v); o[n++] = (uint8_t)v; }
    return n;
}
int main(void) {
    char dom[256]; int white;
    /* normalize */
    CHECK(normalize_domain("Ads.Example.COM.", dom, sizeof(dom)) && strcmp(dom, "ads.example.com") == 0);
    CHECK(!normalize_domain("1.2.3.4", dom, sizeof(dom)));
    CHECK(!normalize_domain("localhost", dom, sizeof(dom)));
    CHECK(!normalize_domain("*.example.com", dom, sizeof(dom)));
    CHECK(!normalize_domain("-bad.example.com", dom, sizeof(dom)));
    CHECK(!normalize_domain("example.123", dom, sizeof(dom)));
    /* rule tokens: four formats */
    CHECK(parse_rule_token("||ads.example.com^", dom, sizeof(dom), &white) && !white && strcmp(dom, "ads.example.com") == 0);
    CHECK(parse_rule_token("@@||good.example.com^$important", dom, sizeof(dom), &white) && white);
    CHECK(parse_rule_token("plain.example.com", dom, sizeof(dom), &white) && !white);
    CHECK(parse_rule_token("@@white.example.com", dom, sizeof(dom), &white) && white);
    CHECK(!parse_rule_token("||*.example.com^", dom, sizeof(dom), &white));
    /* rules: hosts, redirect skip, whitelist priority, suffix */
    Rules r; rules_init(&r); MergeStats st; memset(&st, 0, sizeof(st));
    rules_add_line(&r, "0.0.0.0 ads.example.com tracker.example.net # comment", &st);
    rules_add_line(&r, "123.6.13.6 bigota.d.miui.com", &st); /* redirect: skipped */
    rules_add_line(&r, "||doubleclick.net^", &st);
    rules_add_line(&r, "@@||good.doubleclick.net^", &st);
    rules_add_line(&r, "0.0.0.0 ads.example.com", &st); /* duplicate */
    CHECK(rules_is_blocked(&r, "ads.example.com"));
    CHECK(rules_is_blocked(&r, "x.y.ads.example.com"));
    CHECK(rules_is_blocked(&r, "tracker.example.net"));
    CHECK(!rules_is_blocked(&r, "bigota.d.miui.com"));
    CHECK(rules_is_blocked(&r, "a.doubleclick.net"));
    CHECK(!rules_is_blocked(&r, "good.doubleclick.net"));
    CHECK(!rules_is_blocked(&r, "x.good.doubleclick.net")); /* whitelist priority */
    CHECK(!rules_is_blocked(&r, "example.com"));
    CHECK(st.duplicates == 1);
    /* v2.9 DoH 清单：专用域名全拦、白名单可单独放行、配置默认开 */
    Rules doh; rules_init(&doh); rules_add_doh(&doh);
    CHECK(rules_black_count(&doh) == sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS));
    CHECK(rules_is_blocked(&doh, "dns.google"));
    CHECK(rules_is_blocked(&doh, "mozilla.cloudflare-dns.com"));
    CHECK(rules_is_blocked(&doh, "doh.pub"));
    /* v3.0 DoT 主机名：dot.pub 等全拦，主域名不误杀 */
    CHECK(rules_is_blocked(&doh, "dot.pub"));
    CHECK(rules_is_blocked(&doh, "dot.360.cn"));
    CHECK(rules_is_blocked(&doh, "dot.sb"));
    CHECK(rules_is_blocked(&doh, "common.dot.dns.yandex.net"));
    CHECK(!rules_is_blocked(&doh, "pub"));
    CHECK(!rules_is_blocked(&doh, "360.cn"));
    CHECK(!rules_is_blocked(&doh, "yandex.net"));
    CHECK(rules_is_blocked(&doh, "x.dns.alidns.com"));
    CHECK(!rules_is_blocked(&doh, "google.com"));
    CHECK(!rules_is_blocked(&doh, "cloudflare.com"));
    CHECK(!rules_is_blocked(&doh, "one.one.one.one"));
    CHECK(!rules_is_blocked(&doh, "doh.dns.apple.com"));
    rules_add_line(&doh, "@@dns.google", NULL);
    CHECK(rules_is_blocked(&doh, "dns.google")); /* v3.6 普通白压不过重要黑 */
    rules_add_line(&doh, "@@||dns.google^$important", NULL);
    CHECK(!rules_is_blocked(&doh, "dns.google")); /* 重要白放行 */
    rules_add_line(&doh, "@@||dot.pub^$important", NULL);
    CHECK(!rules_is_blocked(&doh, "dot.pub")); /* 私人 DNS 可单独放行 */
    rules_free(&doh);
    Config cfg9; config_defaults(&cfg9); CHECK(cfg9.block_doh == 1);
    /* P1-6 退避上限：1,2,4,8,16,30,30 永不超 30（旧内联写法涨到 32） */
    { int bo = 1; const int want[] = {2,4,8,16,30,30,30};
      for (size_t i = 0; i < sizeof(want)/sizeof(*want); i++) {
          bo = backoff_next(bo); CHECK(bo == want[i]); }
      CHECK(backoff_next(0) == 1); CHECK(backoff_next(-5) == 1);
      CHECK(backoff_next(29) == 30); CHECK(backoff_next(1000) == 30); }
    /* P1-6 状态写盘限频：首次立即、间隔内不写、到点写、时钟回拨写 */
    CHECK(state_write_due(0, 1000, 30));
    CHECK(!state_write_due(1000, 1000, 30));
    CHECK(!state_write_due(1000, 1029, 30));
    CHECK(state_write_due(1000, 1030, 30));
    CHECK(state_write_due(1000, 500, 30));
    /* DoH/DoT 清单实数 49（文案统一口径，增删须同步文档） */
    CHECK(sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS) == 49);
    /* v2.9 arena：大量插入/删除/释放不崩，删除后可重插 */
    Rules ar; rules_init(&ar);
    for (int i = 0; i < 5000; i++) {
        char ln[64]; snprintf(ln, sizeof(ln), "ad%d.example.com", i);
        rules_add_line(&ar, ln, NULL);
    }
    CHECK(rules_black_count(&ar) == 5000);
    rules_add_line(&ar, "ad42.example.com$badfilter", NULL);
    CHECK(!rules_is_blocked(&ar, "ad42.example.com"));
    CHECK(rules_is_blocked(&ar, "ad43.example.com"));
    rules_free(&ar);
    /* minimize: subdomain redundant, white-covered removed */
    Rules in; rules_init(&in); MergeStats st2; memset(&st2, 0, sizeof(st2));
    const char *lines[] = {"ads.com","a.ads.com","b.a.ads.com","keep.com",
                           "@@safe.ads.com","x.safe.ads.com","@@white.com","sub.white.com"};
    for (size_t i = 0; i < sizeof(lines)/sizeof(*lines); i++) rules_add_line(&in, lines[i], &st2);
    Rules out; MergeStats st3; memset(&st3, 0, sizeof(st3));
    rules_minimize(&in, &out, &st3);
    CHECK(out.black.count == 2); /* ads.com, keep.com */
    CHECK(out.white.count == 2);
    CHECK(st3.suffix_redundant >= 2);
    CHECK(rules_is_blocked(&out, "deep.a.ads.com"));
    CHECK(!rules_is_blocked(&out, "x.safe.ads.com"));
    /* DNS parse + response */
    uint8_t q[512], resp[512];
    size_t qlen = build_query(q, "Ads.Example.com", 1);
    char qname[256]; uint16_t qt, qc; size_t qend;
    CHECK(dns_parse_question(q, qlen, qname, sizeof(qname), &qt, &qc, &qend));
    CHECK(strcmp(qname, "ads.example.com") == 0 && qt == 1);
    size_t rlen = dns_build_response(q, qlen, 1, 0, resp, sizeof(resp));
    CHECK(rlen == qend + 16);
    CHECK(resp[2] & 0x80);                 /* QR */
    CHECK(resp[6] == 0 && resp[7] == 1);   /* ancount */
    CHECK(resp[qend] == 0xC0 && resp[qend+1] == 0x0C);
    CHECK(resp[rlen-4] == 0 && resp[rlen-1] == 0); /* 0.0.0.0 */
    qlen = build_query(q, "ads.example.com", 28);
    rlen = dns_build_response(q, qlen, 28, 0, resp, sizeof(resp));
    CHECK(rlen == qend + 28);
    int allzero = 1; for (int i = 0; i < 16; i++) if (resp[rlen-16+i]) allzero = 0;
    CHECK(allzero); /* :: */
    qlen = build_query(q, "ads.example.com", 16); /* TXT -> NXDOMAIN */
    rlen = dns_build_response(q, qlen, 16, 0, resp, sizeof(resp));
    CHECK((resp[3] & 0x0f) == 3 && resp[7] == 0);
    rlen = dns_build_response(q, qlen, 1, 1, resp, sizeof(resp)); /* nxdomain mode */
    CHECK((resp[3] & 0x0f) == 3);
    qlen = build_query(q, "ads.example.com", 1);
    rlen = dns_build_response(q, qlen, 1, 2, resp, sizeof(resp)); /* nodata mode */
    CHECK((resp[3] & 0x0f) == 0 && resp[7] == 0 && rlen == qend);
    qlen = build_query(q, "ads.example.com", 28);
    rlen = dns_build_response(q, qlen, 28, 2, resp, sizeof(resp));
    CHECK((resp[3] & 0x0f) == 0 && resp[7] == 0 && rlen == qend);
    /* v3.51 seven response modes */
    qlen = build_query(q, "ads.example.com", 1);
    rlen = dns_build_response(q, qlen, 1, 3, resp, sizeof(resp)); /* REFUSED */
    CHECK((resp[3] & 0x0f) == 5 && resp[7] == 0);
    CHECK(dns_build_response(q, qlen, 1, 4, resp, sizeof(resp)) == 0); /* DROP */
    CHECK(response_tcp_rst(4) == 0 && response_tcp_rst(0) == 1);
    rlen = dns_build_response(q, qlen, 1, 5, resp, sizeof(resp)); /* localhost v4 */
    CHECK(resp[7] == 1 && resp[rlen-4] == 127 && resp[rlen-1] == 1);
    qlen = build_query(q, "ads.example.com", 28);
    rlen = dns_build_response(q, qlen, 28, 5, resp, sizeof(resp)); /* localhost v6 */
    CHECK(resp[7] == 1 && resp[rlen-1] == 1 && resp[rlen-16] == 0);
    qlen = build_query(q, "ads.example.com", 1);
    rlen = dns_build_response(q, qlen, 1, 6, resp, sizeof(resp)); /* SERVFAIL */
    CHECK((resp[3] & 0x0f) == 2 && resp[7] == 0);
    qlen = build_query(q, "ads.example.com", 65);
    rlen = dns_build_response(q, qlen, 65, 3, resp, sizeof(resp)); /* HTTPS stays NODATA */
    CHECK((resp[3] & 0x0f) == 0 && resp[7] == 0);
    /* malformed DNS */
    uint8_t bad[12] = {0};
    CHECK(!dns_parse_question(bad, sizeof(bad), qname, sizeof(qname), &qt, &qc, &qend));
    /* IPv4 packet build/parse + checksums */
    struct in_addr src, dst;
    inet_pton(AF_INET, "10.0.0.2", &src); inet_pton(AF_INET, "8.8.8.8", &dst);
    qlen = build_query(q, "ads.example.com", 1);
    uint8_t pkt[2048];
    size_t plen = build_ipv4_udp(dst, src, 53, 53535, q, qlen, pkt, sizeof(pkt));
    CHECK(plen == 20 + 8 + qlen);
    CHECK(ip_checksum(pkt, 20) == 0); /* valid header checksum verifies to 0 */
    PacketInfo pi;
    CHECK(packet_parse(pkt, plen, &pi));
    CHECK(pi.version == 4 && pi.sport == 53 && pi.dport == 53535);
    CHECK(pi.payload_len == qlen && memcmp(pi.payload, q, qlen) == 0);
    /* IPv6 UDP segment checksum verifies */
    struct in6_addr s6, d6;
    inet_pton(AF_INET6, "2400:3200::1", &s6); inet_pton(AF_INET6, "fe80::2", &d6);
    uint8_t seg[2048];
    size_t slen = build_udp_v6(&s6, &d6, 53, 12345, q, qlen, seg, sizeof(seg));
    /* v3.10 full IPv6 header builder (HDRINCL forge) */
    { uint8_t pkt6[2048];
      size_t p6 = build_ipv6_udp(&s6, &d6, 53, 12345, q, qlen, pkt6, sizeof(pkt6));
      CHECK(p6 == 40 + slen);
      CHECK(pkt6[0] == 0x60 && pkt6[6] == IPPROTO_UDP);
      CHECK(((pkt6[4] << 8) | pkt6[5]) == (int)slen);
      CHECK(memcmp(pkt6 + 8, &s6, 16) == 0 && memcmp(pkt6 + 24, &d6, 16) == 0);
      CHECK(memcmp(pkt6 + 40, seg, slen) == 0);
      CHECK(build_ipv6_udp(&s6, &d6, 53, 12345, q, qlen, pkt6, 40) == 0);
    }
    CHECK(slen == 8 + qlen);
    uint16_t saved; memcpy(&saved, seg + 6, 2);
    CHECK(udp_checksum_v6(&s6, &d6, seg, slen) == 0 || saved != 0);
    /* IPv6 packet parse */
    uint8_t pkt6[2048]; memset(pkt6, 0, sizeof(pkt6));
    pkt6[0] = 0x60;
    size_t paylen = 8 + qlen;
    pkt6[4] = paylen >> 8; pkt6[5] = paylen & 0xff; pkt6[6] = IPPROTO_UDP; pkt6[7] = 64;
    memcpy(pkt6 + 8, &d6, 16); memcpy(pkt6 + 24, &s6, 16);
    memcpy(pkt6 + 40, seg, slen);
    /* seg was src=s6 dst=d6; in pkt6 src=d6 dst=s6, ports still 53->12345 */
    CHECK(packet_parse(pkt6, 40 + slen, &pi));
    CHECK(pi.version == 6 && pi.dport == 12345);
    /* config parse incl. new keys + unknown-key tolerance */
    write_text("/tmp/yh_test_config.conf",
               "scope=apps\nblock_quic=0\nlog=1\nresponse=nxdomain\n"
               "queue=12345\nprofile=full\nblock_dot=1\ntcp_strict=1\n"
               "wifi_only=1\nsome_future_key=xyz\n");
    Config c2; CHECK(config_load(&c2, "/tmp/yh_test_config.conf") == 0);
    CHECK(c2.scope_apps == 1 && c2.block_quic == 0 && c2.log_enabled == 1 &&
          c2.response_mode == 1 && c2.profile_full == 1 &&
          c2.queue_num == 12345 && c2.block_dot == 1 && c2.tcp_strict == 1);
    /* reload must ignore queue change (bound queue wins) */
    { const char *modes[] = {"zero","nxdomain","nodata","refused","drop","localhost","servfail"};
      for (int i = 0; i < 7; i++) { char buf[64];
        snprintf(buf, sizeof(buf), "response=%s\n", modes[i]);
        write_text("/tmp/yh_test_config.conf", buf);
        Config cm; CHECK(config_load(&cm, "/tmp/yh_test_config.conf") == 0);
        CHECK(cm.response_mode == i); } }
    CHECK(config_reload_preserve_queue(&c2, 42137) == 1 && c2.queue_num == 42137);
    CHECK(config_reload_preserve_queue(&c2, 42137) == 0);
    CHECK(config_reload_preserve_queue(&c2, 0) == 0 && c2.queue_num == 42137);
    /* scope decision */
    UidList allow = {0}, block = {0};
    uidlist_add(&allow, 10123); uidlist_add(&block, 10456);
    Config g; config_defaults(&g);
    CHECK(should_intercept(&g, &allow, &block, 9999, 1));
    CHECK(!should_intercept(&g, &allow, &block, 10123, 1));
    g.scope_apps = 1;
    CHECK(should_intercept(&g, &allow, &block, 10456, 1));
    CHECK(!should_intercept(&g, &allow, &block, 9999, 1));
    CHECK(!should_intercept(&g, &allow, &block, 0, 0));
    /* packages.list mapping */
    FILE *f = fopen("/tmp/yh_test_packages.list", "w");
    fputs("com.example.app 10234 0 /data/user/0/com.example.app\ncom.other 10555 0 /x\n", f); fclose(f);
    f = fopen("/tmp/yh_test_apps.txt", "w"); fputs("com.example.app\n10777\n", f); fclose(f);
    UidList u; CHECK(uidlist_load(&u, "/tmp/yh_test_apps.txt", "/tmp/yh_test_packages.list") == 0);
    CHECK(uidlist_contains(&u, 10234) && uidlist_contains(&u, 10777) && !uidlist_contains(&u, 10555));
    /* cache */
    Cache cache; memset(&cache, 0, sizeof(cache));
    int b = -1;
    CHECK(!cache_get(&cache, "a.com", &b));
    cache_put(&cache, "a.com", 1);
    CHECK(cache_get(&cache, "a.com", &b) && b == 1);
    cache_clear(&cache);
    CHECK(!cache_get(&cache, "a.com", &b));

    /* ---- v1.2: $badfilter removes / pre-cancels identical rule ---- */
    {
        Rules br; rules_init(&br); MergeStats bs; memset(&bs, 0, sizeof(bs));
        rules_add_line(&br, "||ads.example.com^", &bs);
        rules_add_line(&br, "||ads.example.com^$badfilter", &bs);
        CHECK(!rules_is_blocked(&br, "ads.example.com"));
        CHECK(!rules_is_blocked(&br, "x.ads.example.com"));
        /* badfilter before the rule also cancels it */
        rules_add_line(&br, "||tracker.example.net^$badfilter", &bs);
        rules_add_line(&br, "||tracker.example.net^", &bs);
        CHECK(!rules_is_blocked(&br, "tracker.example.net"));
        /* white badfilter removes whitelist entry */
        rules_add_line(&br, "||good.example.org^", &bs);
        rules_add_line(&br, "@@||good.example.org^", &bs);
        CHECK(!rules_is_blocked(&br, "good.example.org"));
        rules_add_line(&br, "@@||good.example.org^$badfilter", &bs);
        CHECK(rules_is_blocked(&br, "good.example.org"));
        /* audit samples: badfilter lines must not become blocks */
        rules_add_line(&br, "||pl.ua^$badfilter", &bs);
        rules_add_line(&br, "||wykop.pl^", &bs);
        rules_add_line(&br, "||wykop.pl^$badfilter", &bs);
        CHECK(!rules_is_blocked(&br, "www.pl.ua"));
        CHECK(!rules_is_blocked(&br, "wykop.pl"));
        CHECK(!rules_is_blocked(&br, "www.wykop.pl"));
        CHECK(bs.badfilter_removed >= 4);
        rules_free(&br);
    }
    /* ---- v1.2: $important priority white_imp>black_imp>white>black ---- */
    {
        Rules ir; rules_init(&ir);
        rules_add_line(&ir, "||a.example.com^", NULL);
        rules_add_line(&ir, "@@||a.example.com^", NULL);
        CHECK(!rules_is_blocked(&ir, "a.example.com"));       /* white > black */
        rules_add_line(&ir, "||a.example.com^$important", NULL);
        CHECK(rules_is_blocked(&ir, "a.example.com"));        /* black_imp > white */
        rules_add_line(&ir, "@@||a.example.com^$important", NULL);
        CHECK(!rules_is_blocked(&ir, "a.example.com"));       /* white_imp top */
        rules_add_line(&ir, "@@||a.example.com^$important,badfilter", NULL);
        CHECK(rules_is_blocked(&ir, "a.example.com"));        /* imp white removed */
        /* matched rule reporting */
        char m[256];
        CHECK(rules_match(&ir, "x.a.example.com", m, sizeof(m)) == 1 &&
              strcmp(m, "a.example.com") == 0);
        CHECK(rules_match(&ir, "nothing.example.org", m, sizeof(m)) == 0 && m[0] == 0);
        /* minimize + write/read roundtrip keeps important */
        Rules im; MergeStats is; memset(&is, 0, sizeof(is));
        rules_minimize(&ir, &im, &is);
        CHECK(rules_write_file(&im, "/tmp/yh_test_imp_rules.txt") == 0);
        CHECK(file_contains("/tmp/yh_test_imp_rules.txt", "||a.example.com^$important"));
        Rules ir2; rules_init(&ir2);
        CHECK(rules_load_file(&ir2, "/tmp/yh_test_imp_rules.txt", NULL) == 0);
        CHECK(rules_is_blocked(&ir2, "a.example.com"));
        rules_free(&ir); rules_free(&im); rules_free(&ir2);
    }
    /* ---- v1.2: unknown modifiers skip whole line, never mis-block ---- */
    {
        Rules ur; rules_init(&ur); MergeStats us; memset(&us, 0, sizeof(us));
        rules_add_line(&ur, "||ads.example.com^$third-party", &us);
        rules_add_line(&ur, "||tracker.example.com^$dnstype=A", &us);
        rules_add_line(&ur, "@@||safe.example.com^$client=192.168.1.1", &us);
        rules_add_line(&ur, "||real.example.com^$important", &us);
        CHECK(!rules_is_blocked(&ur, "ads.example.com"));
        CHECK(!rules_is_blocked(&ur, "tracker.example.com"));
        CHECK(rules_is_blocked(&ur, "real.example.com"));
        CHECK(us.unknown_modifier == 3);
        rules_free(&ur);
    }
    /* ---- v1.2: shared-platform parent exemption ---- */
    {
        Rules sr; rules_init(&sr); MergeStats ss; memset(&ss, 0, sizeof(ss));
        rules_add_line(&sr, "||github.io^", &ss);
        rules_add_line(&sr, "blogspot.com", &ss);
        rules_add_line(&sr, "0.0.0.0 wordpress.com", &ss);
        rules_add_line(&sr, "||ads.github.io^", &ss);   /* specific sub kept */
        rules_add_line(&sr, "||co.uk^", &ss);
        CHECK(!rules_is_blocked(&sr, "someuser.github.io"));
        CHECK(!rules_is_blocked(&sr, "blog.blogspot.com"));
        CHECK(!rules_is_blocked(&sr, "site.wordpress.com"));
        CHECK(rules_is_blocked(&sr, "ads.github.io"));
        CHECK(rules_is_blocked(&sr, "x.ads.github.io"));
        CHECK(!rules_is_blocked(&sr, "example.co.uk"));
        CHECK(ss.shared_exempt == 4);
        char m[256];
        CHECK(rules_match(&sr, "x.ads.github.io", m, sizeof(m)) == 1 &&
              strcmp(m, "ads.github.io") == 0);
        rules_free(&sr);
    }
    /* ---- v1.2: forge-failure / tcp-strict verdict policy ---- */
    CHECK(verdict_for_blocked(1, 1) == NF_DROP);
    CHECK(verdict_for_blocked(1, 0) == NF_DROP);    /* v3.6 forge failed: still drop */
    CHECK(verdict_for_blocked(0, 0) == NF_DROP);    /* TCP complete block */
    CHECK(verdict_for_tcp_incomplete(0) == NF_ACCEPT);
    CHECK(verdict_for_tcp_incomplete(1) == NF_DROP);
    /* ---- v1.2: verdict send failure retried once then counted ---- */
    {
        Daemon vd; memset(&vd, 0, sizeof(vd));
        vd.nl_sock = -1; vd.bound_queue = 42137;
        config_defaults(&vd.cfg); vd.cfg.queue_num = 9999; /* stale config */
        CHECK(nfq_verdict(&vd, 42, NF_ACCEPT) == -1);
        CHECK(vd.stat_verdict_errors == 1);
    }
    /* ---- v1.2: all nlmsgs in one buffer are processed ---- */
    {
        Daemon nd; memset(&nd, 0, sizeof(nd));
        nd.nl_sock = -1; nd.raw4 = nd.raw6 = nd.raw6tcp = -1; nd.bound_queue = 42137;
        config_defaults(&nd.cfg); rules_init(&nd.rules);
        uint8_t buf[2048]; size_t off = 0;
        for (int k = 0; k < 2; k++) {
            size_t start = off;
            struct nlmsghdr *nlh = (struct nlmsghdr *)(buf + off);
            memset(nlh, 0, sizeof(*nlh) + sizeof(struct nfgenmsg));
            nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
            off += sizeof(*nlh) + sizeof(struct nfgenmsg);
            struct nfqnl_msg_packet_hdr ph; memset(&ph, 0, sizeof(ph));
            ph.packet_id = htonl(100 + k);
            nl_add_attr(buf, sizeof(buf), &off, NFQA_PACKET_HDR, &ph, sizeof(ph));
            uint8_t payload[4] = {0x45, 0, 0, 0}; /* unparseable IP */
            nl_add_attr(buf, sizeof(buf), &off, NFQA_PAYLOAD, payload, sizeof(payload));
            nlh->nlmsg_len = off - start;
            off = start + ((nlh->nlmsg_len + 3) & ~3u);
        }
        CHECK(process_nl_buffer(&nd, buf, off) == 2);
        CHECK(nd.stat_verdict_errors == 2); /* both got a verdict attempt */
        rules_free(&nd.rules);
    }
    /* ---- v1.2: rules file size / line length caps ---- */
    {
        FILE *f = fopen("/tmp/yh_test_longline.txt", "w");
        fputs("valid.example.com\n", f);
        for (int i = 0; i < 3000; i++) fputc('a', f);
        fputs(".example.com\nsecond.example.com\n", f);
        fclose(f);
        Rules lr; rules_init(&lr); MergeStats ls; memset(&ls, 0, sizeof(ls));
        CHECK(rules_load_file(&lr, "/tmp/yh_test_longline.txt", &ls) == 0);
        CHECK(ls.oversized_lines == 1);
        CHECK(rules_is_blocked(&lr, "valid.example.com"));
        CHECK(rules_is_blocked(&lr, "second.example.com"));
        rules_free(&lr);
        /* >32MB file refused wholesale */
        f = fopen("/tmp/yh_test_huge.txt", "w");
        CHECK(ftruncate(fileno(f), (off_t)RULES_FILE_MAX + 1) == 0);
        fclose(f);
        Rules hr; rules_init(&hr);
        CHECK(rules_load_file(&hr, "/tmp/yh_test_huge.txt", NULL) == -2);
        CHECK(rules_black_count(&hr) == 0);
        rules_free(&hr);
        unlink("/tmp/yh_test_huge.txt");
    }
    /* ---- v1.2: log rotation keeps 2 copies ---- */
    {
        write_text("/tmp/yh_test_dns.log", "current\n");
        write_text("/tmp/yh_test_dns.log.1", "older\n");
        write_text("/tmp/yh_test_dns.log.2", "oldest\n");
        CHECK(log_rotate("/tmp/yh_test_dns.log") == 0);
        CHECK(file_contains("/tmp/yh_test_dns.log.1", "current"));
        CHECK(file_contains("/tmp/yh_test_dns.log.2", "older"));
        CHECK(access("/tmp/yh_test_dns.log", F_OK) != 0);
    }
    /* ---- v1.2: cache evicts per-slot, never whole-table clear ---- */
    {
        Cache cc; memset(&cc, 0, sizeof(cc));
        cache_put_ex(&cc, "marker.example.com", 1, "example.com");
        size_t marker_slot = fnv1a("marker.example.com") & (CACHE_CAP - 1);
        int inserted = 0;
        for (int i = 0; inserted < 7000; i++) {
            char name[64];
            snprintf(name, sizeof(name), "r%d.example.net", i);
            if ((fnv1a(name) & (CACHE_CAP - 1)) == marker_slot) continue;
            cache_put(&cc, name, 1);
            inserted++;
        }
        int bb; char mm[256];
        CHECK(cache_get_ex(&cc, "marker.example.com", &bb, mm, sizeof(mm)) &&
              bb == 1 && strcmp(mm, "example.com") == 0);
        CHECK(cc.count <= CACHE_CAP);
        cache_clear(&cc);
    }
    /* ---- v1.2: DNS response TTL/qclass/NODATA/EDNS/CD ---- */
    {
        uint8_t qq[512], rr[512];
        size_t ql = build_query(qq, "ads.example.com", 1);
        size_t rl = dns_build_response(qq, ql, 1, 0, rr, sizeof(rr));
        /* answer TTL bytes: qend+2(name)+2(type)+2(class) .. +4 */
        size_t qe; char qn[256]; uint16_t t2, c2;
        CHECK(dns_parse_question(qq, ql, qn, sizeof(qn), &t2, &c2, &qe));
        CHECK(rr[qe + 6] == 0 && rr[qe + 7] == 0 && rr[qe + 8] == 0 && rr[qe + 9] == 10);
        /* qclass preserved (CH=3) */
        qq[qe - 1] = 3;
        rl = dns_build_response(qq, ql, 1, 0, rr, sizeof(rr));
        CHECK(rr[qe + 4] == 0 && rr[qe + 5] == 3);
        qq[qe - 1] = 1;
        /* HTTPS(65)/SVCB(64): NODATA even in nxdomain mode */
        ql = build_query(qq, "ads.example.com", 65);
        rl = dns_build_response(qq, ql, 65, 1, rr, sizeof(rr));
        CHECK((rr[3] & 0x0f) == 0 && rr[7] == 0);
        ql = build_query(qq, "ads.example.com", 64);
        rl = dns_build_response(qq, ql, 64, 0, rr, sizeof(rr));
        CHECK((rr[3] & 0x0f) == 0 && rr[7] == 0);
        /* EDNS OPT echoed, CD preserved */
        ql = build_query(qq, "ads.example.com", 1);
        qq[3] |= 0x10;                 /* CD bit */
        qq[11] = 1;                    /* arcount=1 */
        uint8_t opt[11] = {0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0}; /* 1232, DO=1 */
        memcpy(qq + ql, opt, 11); ql += 11;
        rl = dns_build_response(qq, ql, 1, 0, rr, sizeof(rr));
        CHECK(rr[11] == 1);            /* arcount */
        CHECK(rr[3] & 0x10);           /* CD preserved */
        CHECK(rr[rl - 11] == 0 && rr[rl - 9] == 41);
        CHECK(((rr[rl - 8] << 8) | rr[rl - 7]) == 1232);
        CHECK(rr[rl - 3] == 0);        /* DO cleared */
    }
    /* ---- v1.2: Ed25519 verification (RFC 8032 + openssl vector) ---- */
    {
        uint8_t pub[32], sig[64];
        unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub);
        unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig);
        CHECK(ed25519_verify(pub, (const uint8_t *)"", 0, sig) == 1);
        CHECK(ed25519_verify(pub, (const uint8_t *)"x", 1, sig) == 0);
        sig[10] ^= 1;
        CHECK(ed25519_verify(pub, (const uint8_t *)"", 0, sig) == 0);
        /* signature made by openssl with a throwaway test key
         * (private key never enters the repo; pub+sig are vectors) */
        unhex("44ae3f2cc597bc29a18b727f61f30157352f3ec9d77902687bbb4052cf9c5daa", pub);
        unhex("99e5bf2dda8050713d1d8b3832ede67089f5a252051bc39954099e3f3c5940b1"
              "52b6f967919137dc73b265e73eb758b928ab018543659ec6c7cf583beed02800", sig);
        const char *manifest = "{\"version\":\"1.2\",\"black\":237301}\n";
        CHECK(ed25519_verify(pub, (const uint8_t *)manifest, strlen(manifest), sig) == 1);
        CHECK(ed25519_verify(pub, (const uint8_t *)"{\"version\":\"9.9\"}\n", 18, sig) == 0);
        /* base64 signature-file format roundtrip */
        uint8_t decoded[64]; size_t dlen = 0;
        CHECK(base64_decode("meW/LdqAUHE9HYs4Mu3mcIn1olIFG8OZVAmePzxZQLFStvlnkZE33HOyZec+"
                            "t1i5KKsBhUNlnsbHz1g77tAoAA==\n",
                            decoded, sizeof(decoded), &dlen) &&
              dlen == 64 && memcmp(decoded, sig, 64) == 0);
        CHECK(!base64_decode("!!!not-base64!!!", decoded, sizeof(decoded), &dlen));
        /* verify-manifest with wrong key / garbage sig must fail */
        write_text("/tmp/yh_test_manifest.json", manifest);
        write_text("/tmp/yh_test_sig.b64",
                   "meW/LdqAUHE9HYs4Mu3mcIn1olIFG8OZVAmePzxZQLFStvlnkZE33HOyZec+"
                   "t1i5KKsBhUNlnsbHz1g77tAoAA==\n");
        CHECK(verify_manifest_files("/tmp/yh_test_manifest.json",
                                    "/tmp/yh_test_sig.b64") != 0); /* not prod key */
        write_text("/tmp/yh_test_sig.b64", "garbage\n");
        CHECK(verify_manifest_files("/tmp/yh_test_manifest.json",
                                    "/tmp/yh_test_sig.b64") != 0);
        CHECK(verify_manifest_files("/tmp/yh_no_such_file", "/tmp/yh_test_sig.b64") != 0);
    }
    /* ---- v1.2: state restore/persist + top + new fields ---- */
    {
        mkdir("/tmp/yh_state_test", 0755);
        write_text("/tmp/yh_state_test/runtime.state",
                   "pid=1\nqueries=100\nblocked=40\nallowed=60\nerrors=2\n"
                   "enobufs=3\nverdict_errors=1\n"
                   "top=ads.example.com:30,tracker.example.net:10\n");
        Daemon sd; memset(&sd, 0, sizeof(sd));
        snprintf(sd.data_dir, sizeof(sd.data_dir), "/tmp/yh_state_test");
        sd.raw4 = sd.raw6 = sd.raw6tcp = sd.nl_sock = -1;
        config_defaults(&sd.cfg);
        sd.cfg.block_dot = 1; sd.cfg.tcp_strict = 1;
        rules_init(&sd.rules);
        daemon_restore_stats(&sd);
        CHECK(sd.stat_queries == 100 && sd.stat_blocked == 40 &&
              sd.stat_enobufs == 3 && sd.stat_verdict_errors == 1);
        CHECK(top_count_of(&sd.top, "ads.example.com") == 30);
        top_add(&sd.top, "tracker.example.net", 25);
        char topbuf[1024];
        top_format(&sd.top, topbuf, sizeof(topbuf));
        CHECK(strcmp(topbuf, "tracker.example.net:35,ads.example.com:30") == 0);
        sd.load_error = 1;
        daemon_write_state(&sd);
        CHECK(file_contains("/tmp/yh_state_test/runtime.state", "forge_ok=0"));
        CHECK(file_contains("/tmp/yh_state_test/runtime.state", "load_error=1"));
        CHECK(file_contains("/tmp/yh_state_test/runtime.state", "block_dot=1"));
        CHECK(file_contains("/tmp/yh_state_test/runtime.state", "tcp_strict=1"));
        CHECK(file_contains("/tmp/yh_state_test/runtime.state", "enobufs=3"));
        CHECK(file_contains("/tmp/yh_state_test/runtime.state",
                            "top=tracker.example.net:35,ads.example.com:30"));
        rules_free(&sd.rules);
    }

    /* ---- v1.3: simulated blocked queries -> counters/top consistency ---- */
    {
        mkdir("/tmp/yh_top_test", 0755);
        write_text("/tmp/yh_top_test/rules.txt",
                   "ads.example.com\ntracker.example.net\n");
        write_text("/tmp/yh_top_test/custom_rules.txt", "# none\n");
        write_text("/tmp/yh_top_test/config.conf", "scope=global\nprofile=light\n");
        Daemon td; memset(&td, 0, sizeof(td));
        snprintf(td.data_dir, sizeof(td.data_dir), "/tmp/yh_top_test");
        td.raw4 = td.raw6 = td.raw6tcp = td.nl_sock = -1;
        config_defaults(&td.cfg);
        rules_init(&td.rules);
        MergeStats mst; memset(&mst, 0, sizeof(mst));
        rules_load_file(&td.rules, "/tmp/yh_top_test/rules.txt", &mst);
        /* craft IPv4/TCP DNS packets (complete segment -> DROP counts) */
        const char *names[] = {"ads.example.com", "x.ads.example.com",
                               "ads.example.com", "tracker.example.net",
                               "good.example.org"};
        for (int i = 0; i < 5; i++) {
            uint8_t q[512]; size_t ql = build_query(q, names[i], 1);
            uint8_t pkt[2048]; memset(pkt, 0, sizeof(pkt));
            size_t total = 20 + 20 + 2 + ql;
            pkt[0] = 0x45; pkt[2] = total >> 8; pkt[3] = total & 0xff;
            pkt[8] = 64; pkt[9] = IPPROTO_TCP;
            pkt[12] = 10; pkt[15] = 2; pkt[16] = 8; pkt[17] = 8; pkt[18] = 8; pkt[19] = 8;
            uint8_t *tcp = pkt + 20;
            tcp[0] = 12345 >> 8; tcp[1] = 12345 & 0xff;
            tcp[2] = 0; tcp[3] = 53; tcp[12] = 5 << 4;
            tcp[20] = ql >> 8; tcp[21] = ql & 0xff;
            memcpy(tcp + 22, q, ql);
            handle_packet(&td, i + 1, pkt, total, 0, 0);
        }
        CHECK(td.stat_queries == 5);
        CHECK(td.stat_blocked == 4 && td.stat_allowed == 1);
        CHECK(td.stat_queries == td.stat_blocked + td.stat_allowed);
        CHECK(top_count_of(&td.top, "ads.example.com") == 3);
        CHECK(top_count_of(&td.top, "tracker.example.net") == 1);
        char topbuf2[1024]; top_format(&td.top, topbuf2, sizeof(topbuf2));
        CHECK(strcmp(topbuf2, "ads.example.com:3,tracker.example.net:1") == 0);
        /* persist + restore (restart keeps counters/top) */
        daemon_write_state(&td);
        Daemon td2; memset(&td2, 0, sizeof(td2));
        snprintf(td2.data_dir, sizeof(td2.data_dir), "/tmp/yh_top_test");
        td2.raw4 = td2.raw6 = td2.raw6tcp = td2.nl_sock = -1;
        config_defaults(&td2.cfg); rules_init(&td2.rules);
        daemon_restore_stats(&td2);
        CHECK(td2.stat_queries == 5 && td2.stat_blocked == 4);
        CHECK(top_count_of(&td2.top, "ads.example.com") == 3);
        rules_free(&td.rules); rules_free(&td2.rules);
    }
    /* ---- v1.2: reload with empty/broken rules keeps old set ---- */
    {
        mkdir("/tmp/yh_reload_test", 0755);
        write_text("/tmp/yh_reload_test/config.conf",
                   "scope=global\nprofile=light\nqueue=2222\nwechat_ad=0\n");
        write_text("/tmp/yh_reload_test/rules_light.txt",
                   "ads.example.com\ntracker.example.net\n");
        write_text("/tmp/yh_reload_test/custom_rules.txt", "# none\n");
        Daemon rd; memset(&rd, 0, sizeof(rd));
        snprintf(rd.data_dir, sizeof(rd.data_dir), "/tmp/yh_reload_test");
        rd.raw4 = rd.raw6 = rd.raw6tcp = rd.nl_sock = -1;
        rd.bound_queue = 1111;
        rules_init(&rd.rules);
        CHECK(daemon_load_all(&rd) == 0);
        /* 2 条规则 + v2.9 DoH 清单（block_doh 默认开） */
        CHECK(rules_black_count(&rd.rules) ==
              2 + sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS) + sizeof(BUILTIN_BLACK)/sizeof(*BUILTIN_BLACK));
        CHECK(rd.cfg.queue_num == 1111);      /* queue change ignored */
        CHECK(rd.load_error == 0);
        write_text("/tmp/yh_reload_test/rules_light.txt", "");  /* truncated */
        CHECK(daemon_load_all(&rd) == -1);
        CHECK(rd.load_error == 1);
        CHECK(rules_black_count(&rd.rules) ==
              2 + sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS) + sizeof(BUILTIN_BLACK)/sizeof(*BUILTIN_BLACK)); /* old kept */
        CHECK(rules_is_blocked(&rd.rules, "ads.example.com"));
        unlink("/tmp/yh_reload_test/rules_light.txt");
        unlink("/tmp/yh_reload_test/rules.txt");
        unlink("/tmp/yh_reload_test/rules_full.txt");
        CHECK(daemon_load_all(&rd) == -1);
        CHECK(rules_is_blocked(&rd.rules, "tracker.example.net"));
        rules_free(&rd.rules);
    }
    /* ---- v1.6: 公众号去广告加强域名 + 文章域名不误杀 ---- */
    {
        Rules wr; rules_init(&wr);
        /* v3.12: cloud/custom plain whitelist must not override mp-ad */
        rules_add_line(&wr, "@@weixin.qq.com\n", NULL);
        rules_add_line(&wr, "@@qq.com\n", NULL);
        rules_add_mp_ad(&wr);
        CHECK(rules_is_blocked(&wr, "gdt.qq.com"));
        CHECK(rules_is_blocked(&wr, "pgdt.gtimg.cn"));
        CHECK(rules_is_blocked(&wr, "adsmind.gdtimg.com"));
        CHECK(rules_is_blocked(&wr, "ad.weixin.qq.com"));
        CHECK(rules_is_blocked(&wr, "wxa.wxs.qq.com"));
        CHECK(rules_is_blocked(&wr, "pgdt.ugdtimg.com"));
        CHECK(rules_is_blocked(&wr, "wxsnsad.tc.qq.com"));
        CHECK(!rules_is_blocked(&wr, "mp.weixin.qq.com"));
        CHECK(!rules_is_blocked(&wr, "res.wx.qq.com"));
        rules_free(&wr);
    }
    /* ---- v1.9 SIGSEGV: netlink 未对齐尾消息不得下溢越界 ---- */
    {
        Daemon nd; memset(&nd, 0, sizeof(nd));
        nd.nl_sock = -1; nd.raw4 = nd.raw6 = nd.raw6tcp = -1; nd.bound_queue = 42137;
        config_defaults(&nd.cfg); rules_init(&nd.rules);
        /* nlmsg_len=21（未对齐）贴缓冲尾：旧 NLMSG_NEXT 使
         * size_t remaining 下溢，下一轮越界读 -> SIGSEGV */
        uint8_t *buf = malloc(21);
        memset(buf, 0, 21);
        struct nlmsghdr h; memset(&h, 0, sizeof(h));
        h.nlmsg_len = 21;
        h.nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        memcpy(buf, &h, sizeof(h));
        CHECK(process_nl_buffer(&nd, buf, 21) == 0);
        free(buf);
        /* 截断属性 / 超大 nlmsg_len / 零长度一律安全返回 */
        uint8_t buf2[64]; memset(buf2, 0xff, sizeof(buf2));
        CHECK(process_nl_buffer(&nd, buf2, sizeof(buf2)) == 0);
        CHECK(process_nl_buffer(&nd, buf2, 3) == 0);
        CHECK(process_nl_buffer(&nd, NULL, 0) == 0);
        rules_free(&nd.rules);
    }
    /* ---- v1.9: top_format 小缓冲不得溢出 ---- */
    {
        TopTable tt; memset(&tt, 0, sizeof(tt));
        char dom[128];
        for (int i = 0; i < 20; i++) {
            snprintf(dom, sizeof(dom), "very-long-ad-domain-%d.example.com", i);
            top_add(&tt, dom, 100 - i);
        }
        char small[32]; top_format(&tt, small, sizeof(small));
        CHECK(strlen(small) < sizeof(small));
        char tiny[1]; top_format(&tt, tiny, sizeof(tiny));
        CHECK(tiny[0] == 0);
    }
    /* ================= v3.1 audit fixes ================= */
    CHECK(strcmp(ML_VERSION, "3.1") == 0);
    /* ---- P1-1: TCP zero-payload control segments always pass,
     * strict mode included; P2: pipelined second query judged ---- */
    {
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_tcp");
        d.cfg.tcp_strict = 1;
        rules_add_line(&d.rules, "ads.example.com", NULL);
        uint8_t pkt[2048];
        const uint8_t ctrl_flags[] = {0x02, 0x10, 0x11, 0x04, 0x12}; /* SYN ACK FIN+ACK RST SYN+ACK */
        for (size_t i = 0; i < sizeof(ctrl_flags); i++) {
            size_t pl = build_tcp_packet(pkt, NULL, 0, ctrl_flags[i], 100, 200);
            handle_packet(&d, 1, pkt, pl, 0, 0);
        }
        CHECK(d.stat_queries == 0 && d.stat_blocked == 0 && d.stat_allowed == 0);
        /* pipelined: allowed + blocked in one segment -> both counted, blocked wins */
        uint8_t seg[1024]; size_t off = 0;
        uint8_t q1[512], q2[512];
        size_t l1 = build_query(q1, "good.example.org", 1);
        size_t l2 = build_query(q2, "ads.example.com", 1);
        seg[off++] = l1 >> 8; seg[off++] = l1 & 0xff; memcpy(seg + off, q1, l1); off += l1;
        seg[off++] = l2 >> 8; seg[off++] = l2 & 0xff; memcpy(seg + off, q2, l2); off += l2;
        size_t pl = build_tcp_packet(pkt, seg, off, 0x18, 1000, 2000);
        handle_packet(&d, 2, pkt, pl, 0, 0);
        CHECK(d.stat_queries == 2 && d.stat_blocked == 1 && d.stat_allowed == 1);
        CHECK(top_count_of(&d.top, "ads.example.com") == 1);
        /* blocked first + allowed second: still judged both */
        off = 0;
        seg[off++] = l2 >> 8; seg[off++] = l2 & 0xff; memcpy(seg + off, q2, l2); off += l2;
        seg[off++] = l1 >> 8; seg[off++] = l1 & 0xff; memcpy(seg + off, q1, l1); off += l1;
        pl = build_tcp_packet(pkt, seg, off, 0x18, 1000, 2000);
        handle_packet(&d, 3, pkt, pl, 0, 0);
        CHECK(d.stat_queries == 4 && d.stat_blocked == 2 && d.stat_allowed == 2);
        /* allowed + incomplete tail under strict: counted allowed only */
        off = 0;
        seg[off++] = l1 >> 8; seg[off++] = l1 & 0xff; memcpy(seg + off, q1, l1); off += l1;
        seg[off++] = 0; seg[off++] = 100; seg[off++] = 1; seg[off++] = 2;
        pl = build_tcp_packet(pkt, seg, off, 0x18, 1000, 2000);
        handle_packet(&d, 4, pkt, pl, 0, 0);
        CHECK(d.stat_queries == 5 && d.stat_blocked == 2 && d.stat_allowed == 3);
        rules_free(&d.rules);
    }
    /* ---- P2: forged TCP RST construction + checksums ---- */
    {
        uint8_t q[512]; size_t ql = build_query(q, "ads.example.com", 1);
        uint8_t seg[600]; seg[0] = ql >> 8; seg[1] = ql & 0xff;
        memcpy(seg + 2, q, ql);
        uint8_t pkt[2048];
        size_t pl = build_tcp_packet(pkt, seg, ql + 2, 0x18, 0x01020304, 0x11223344);
        PacketInfo pi;
        CHECK(packet_parse(pkt, pl, &pi));
        CHECK(pi.tcp_flags == 0x18 && pi.tcp_seq == 0x01020304 && pi.tcp_ack == 0x11223344);
        uint8_t rst[64];
        CHECK(build_ipv4_tcp_rst(&pi, rst, sizeof(rst)) == 40);
        CHECK(rst[9] == IPPROTO_TCP && rst[20 + 13] == 0x04); /* RST */
        CHECK(rst[20] == 0 && rst[21] == 53);                 /* sport=53 */
        CHECK(((rst[22] << 8) | rst[23]) == 12345);           /* dport=app */
        uint32_t rseq = ((uint32_t)rst[24] << 24) | ((uint32_t)rst[25] << 16) |
                        ((uint32_t)rst[26] << 8) | rst[27];
        CHECK(rseq == 0x11223344);                            /* seq = peer ACK */
        CHECK(ip_checksum(rst, 20) == 0);
        struct in_addr sa, da;
        memcpy(&sa, rst + 12, 4); memcpy(&da, rst + 16, 4);
        CHECK(tcp_checksum_v4(sa.s_addr, da.s_addr, rst + 20, 20) == 0);
        /* IPv6 RST segment */
        PacketInfo pi6; memset(&pi6, 0, sizeof(pi6));
        pi6.version = 6; pi6.proto = IPPROTO_TCP;
        pi6.sport = 12345; pi6.dport = 53; pi6.tcp_ack = 0xdeadbeef;
        inet_pton(AF_INET6, "fe80::2", &pi6.src6);
        inet_pton(AF_INET6, "fe80::1", &pi6.dst6);
        uint8_t rst6[32];
        CHECK(build_tcp_rst_v6(&pi6, rst6, sizeof(rst6)) == 20);
        CHECK(rst6[13] == 0x04);
        CHECK(tcp_checksum_v6(&pi6.dst6, &pi6.src6, rst6, 20) == 0);
    }
    /* ---- P1-2: IPv6 link-local scope selection ---- */
    {
        struct in6_addr a;
        inet_pton(AF_INET6, "fe80::1", &a); CHECK(is_link_local6(&a));
        inet_pton(AF_INET6, "febf::1", &a); CHECK(is_link_local6(&a));
        inet_pton(AF_INET6, "fec0::1", &a); CHECK(!is_link_local6(&a));
        inet_pton(AF_INET6, "2400:3200::1", &a); CHECK(!is_link_local6(&a));
        PacketInfo pi; memset(&pi, 0, sizeof(pi)); pi.version = 6;
        inet_pton(AF_INET6, "fe80::2", &pi.src6);
        inet_pton(AF_INET6, "fe80::1", &pi.dst6);
        CHECK(forge_scope_ifindex(&pi, 0, 7) == 7);  /* OUTPUT: outdev */
        CHECK(forge_scope_ifindex(&pi, 5, 0) == 5);  /* INPUT: indev */
        CHECK(forge_scope_ifindex(&pi, 5, 7) == 7);
        CHECK(forge_scope_ifindex(&pi, 0, 0) == 0);
        inet_pton(AF_INET6, "2400:3200::2", &pi.src6);
        inet_pton(AF_INET6, "2400:3200::1", &pi.dst6);
        CHECK(forge_scope_ifindex(&pi, 5, 7) == 0);  /* global: no scope */
        pi.version = 4;
        CHECK(forge_scope_ifindex(&pi, 5, 7) == 0);
    }
    /* ---- P1-3: UID appId matching (work profile / dual app) ---- */
    {
        UidList allow = {0}, block = {0};
        uidlist_add(&allow, 10123); uidlist_add(&block, 10456);
        CHECK(uidlist_contains(&allow, 10123));
        CHECK(uidlist_contains(&allow, 1010123));   /* user 10 clone */
        CHECK(uidlist_contains(&allow, 110123));    /* user 1 clone */
        CHECK(!uidlist_contains(&allow, 10124));
        CHECK(!uidlist_contains(&allow, 110124));
        Config g; config_defaults(&g);
        CHECK(!should_intercept(&g, &allow, &block, 1010123, 1)); /* clone exempt */
        CHECK(should_intercept(&g, &allow, &block, 1010456, 1));
        g.scope_apps = 1;
        CHECK(should_intercept(&g, &allow, &block, 1010456, 1));  /* clone blocked */
        CHECK(!should_intercept(&g, &allow, &block, 1010123, 1));
        /* symmetric: listed full clone UID covers primary */
        UidList clone = {0}; uidlist_add(&clone, 1010789);
        CHECK(uidlist_contains(&clone, 10789));
        free(allow.v); free(block.v); free(clone.v);
    }
    /* ---- P1-12: $important white is the highest priority ---- */
    {
        Rules r; rules_init(&r);
        rules_add_line(&r, "||example.com^$important", NULL);        /* black_imp parent */
        rules_add_line(&r, "@@||safe.example.com^$important", NULL); /* white_imp child */
        rules_add_line(&r, "@@||plain.example.com^", NULL);          /* normal white */
        CHECK(rules_is_blocked(&r, "ads.example.com"));
        CHECK(!rules_is_blocked(&r, "safe.example.com"));      /* white_imp > black_imp */
        CHECK(!rules_is_blocked(&r, "x.safe.example.com"));
        CHECK(rules_is_blocked(&r, "plain.example.com"));      /* black_imp > normal white */
        /* minimize must keep white_imp and drop what it covers */
        Rules m; MergeStats ms; memset(&ms, 0, sizeof(ms));
        rules_minimize(&r, &m, &ms);
        CHECK(!rules_is_blocked(&m, "safe.example.com"));
        CHECK(rules_is_blocked(&m, "ads.example.com"));
        CHECK(m.white_imp.count == 1);
        rules_free(&r); rules_free(&m);
    }
    /* ---- P1-15: backup manifest key slot ---- */
    {
        uint8_t pub[32], sig[64], zero[32] = {0};
        unhex("44ae3f2cc597bc29a18b727f61f30157352f3ec9d77902687bbb4052cf9c5daa", pub);
        unhex("99e5bf2dda8050713d1d8b3832ede67089f5a252051bc39954099e3f3c5940b1"
              "52b6f967919137dc73b265e73eb758b928ab018543659ec6c7cf583beed02800", sig);
        const char *manifest = "{\"version\":\"1.2\",\"black\":237301}\n";
        CHECK(manifest_pubkey_is_set(pub) == 1);
        CHECK(manifest_pubkey_is_set(zero) == 0);
        /* current shipped state: backup slot is the all-zero placeholder */
        CHECK(manifest_pubkey_is_set(MANIFEST_PUBKEY_BACKUP) == 0);
        CHECK(manifest_pubkey_is_set(MANIFEST_PUBKEY) == 1);
        /* either key validates */
        CHECK(verify_manifest_signature((const uint8_t *)manifest, strlen(manifest), sig, pub, zero) == 1);
        CHECK(verify_manifest_signature((const uint8_t *)manifest, strlen(manifest), sig, zero, pub) == 1);
        /* zero slots never validate anything */
        CHECK(verify_manifest_signature((const uint8_t *)manifest, strlen(manifest), sig, zero, zero) == 0);
        uint8_t garbage[64] = {0};
        CHECK(verify_manifest_signature((const uint8_t *)manifest, strlen(manifest), garbage, zero, zero) == 0);
        CHECK(verify_manifest_signature((const uint8_t *)"tampered", 8, sig, zero, pub) == 0);
    }
    /* ---- P2: rule parsing ^path / extra token / wildcard skip ---- */
    {
        Rules r; rules_init(&r); MergeStats st; memset(&st, 0, sizeof(st));
        rules_add_line(&r, "||example.com^/ads", &st);       /* path rule: skip */
        rules_add_line(&r, "||example.org^banner", &st);     /* ^ + junk: skip */
        rules_add_line(&r, "||ok.example.net^$important", &st);
        rules_add_line(&r, "extra.example.com some-token", &st); /* extra token: skip */
        rules_add_line(&r, "plain.example.com # comment", &st);  /* comment ok */
        rules_add_line(&r, "*-ad.example.com", &st);         /* wildcard: skip */
        rules_add_line(&r, "@@*.safe.example.com", &st);
        rules_add_line(&r, "0.0.0.0 *-tracker.example.net real.example.net", &st);
        CHECK(!rules_is_blocked(&r, "example.com"));
        CHECK(!rules_is_blocked(&r, "www.example.com"));
        CHECK(!rules_is_blocked(&r, "example.org"));
        CHECK(rules_is_blocked(&r, "ok.example.net"));
        CHECK(!rules_is_blocked(&r, "extra.example.com"));
        CHECK(rules_is_blocked(&r, "plain.example.com"));
        CHECK(rules_is_blocked(&r, "real.example.net"));
        CHECK(rules_black_count(&r) == 3); /* ok + plain + real, wildcards not counted */
        CHECK(st.skipped == 4); /* extra-token + 2 wildcard + hosts wildcard */
        CHECK(st.invalid == 2); /* ^/path and ^junk */
        rules_free(&r);
    }
    /* ---- P2: non-standard DNS passes uncounted (fail-open) ---- */
    {
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_dns");
        rules_add_line(&d.rules, "ads.example.com", NULL);
        uint8_t q[512], pkt[2048];
        /* opcode=1 */
        size_t ql = build_query(q, "ads.example.com", 1); q[2] |= 0x08;
        CHECK(!dns_query_is_standard(q, ql, 1));
        handle_packet(&d, 1, pkt, build_udp_packet(pkt, q, ql), 0, 0);
        /* TC set */
        ql = build_query(q, "ads.example.com", 1); q[2] |= 0x02;
        CHECK(!dns_query_is_standard(q, ql, 1));
        handle_packet(&d, 2, pkt, build_udp_packet(pkt, q, ql), 0, 0);
        /* qdcount=2 */
        ql = build_query(q, "ads.example.com", 1); q[5] = 2;
        CHECK(!dns_query_is_standard(q, ql, 1));
        handle_packet(&d, 3, pkt, build_udp_packet(pkt, q, ql), 0, 0);
        /* qclass=CH(3) */
        ql = build_query(q, "ads.example.com", 1); q[ql - 1] = 3;
        CHECK(!dns_query_is_standard(q, ql, 3));
        handle_packet(&d, 4, pkt, build_udp_packet(pkt, q, ql), 0, 0);
        CHECK(d.stat_queries == 0 && d.stat_blocked == 0 && d.stat_allowed == 0);
        /* standard query still judged (v3.6 forge fails: raw=-1, still blocked) */
        ql = build_query(q, "ads.example.com", 1);
        CHECK(dns_query_is_standard(q, ql, 1));
        handle_packet(&d, 5, pkt, build_udp_packet(pkt, q, ql), 0, 0);
        CHECK(d.stat_queries == 1 && d.stat_allowed == 0 && d.stat_blocked == 1);
        rules_free(&d.rules);
    }
    /* ---- P2: qname log sanitization + forge-fail logs BLOCK ---- */
    {
        char safe[256];
        sanitize_log_domain("evil\n123 BLOCK fake.example.com", safe, sizeof(safe));
        CHECK(strchr(safe, '\n') == NULL && strchr(safe, ' ') == NULL);
        CHECK(strcmp(safe, "evil?123?BLOCK?fake.example.com") == 0);
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_log");
        rules_add_line(&d.rules, "ads.example.com", NULL);
        snprintf(d.log_path, sizeof(d.log_path), "/tmp/yh_v31_dns.log");
        d.logf = fopen(d.log_path, "w");
        CHECK(d.logf != NULL);
        uint8_t q[512], pkt[2048];
        size_t ql = build_query(q, "ads.example.com", 1);
        handle_packet(&d, 1, pkt, build_udp_packet(pkt, q, ql), 10123, 1);
        daemon_log(&d, "evil\n999 BLOCK forged.example.com", 1, 1000);
        fclose(d.logf); d.logf = NULL;
        CHECK(file_contains("/tmp/yh_v31_dns.log", "BLOCK ads.example.com"));
        CHECK(!file_contains("/tmp/yh_v31_dns.log", "ALLOW ads.example.com"));
        CHECK(!file_contains("/tmp/yh_v31_dns.log", "\n999 BLOCK"));
        CHECK(file_contains("/tmp/yh_v31_dns.log", "evil?999?BLOCK?forged.example.com"));
        rules_free(&d.rules);
    }
    /* ---- P2: malformed nlmsg salvaged with ACCEPT verdict ---- */
    {
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_nl");
        rules_add_line(&d.rules, "ads.example.com", NULL);
        uint8_t q[512]; size_t ql = build_query(q, "ads.example.com", 1);
        uint8_t pkt[2048]; size_t pl = build_udp_packet(pkt, q, ql);
        /* corrupt nlmsg_len: packet_id still salvaged, payload not judged */
        uint8_t buf[2048]; memset(buf, 0, sizeof(buf));
        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
        nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        size_t off = sizeof(*nlh) + sizeof(struct nfgenmsg);
        struct nfqnl_msg_packet_hdr ph; memset(&ph, 0, sizeof(ph));
        ph.packet_id = htonl(777);
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PACKET_HDR, &ph, sizeof(ph));
        uint32_t indev = htonl(7);
        nl_add_attr(buf, sizeof(buf), &off, ML_NFQA_IFINDEX_OUTDEV, &indev, 4);
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PAYLOAD, pkt, pl);
        nlh->nlmsg_len = 9999; /* corrupt */
        long ve = d.stat_verdict_errors;
        CHECK(process_nl_buffer(&d, buf, off) == 1);
        CHECK(d.stat_verdict_errors == ve + 1); /* ACCEPT verdict attempted */
        CHECK(d.stat_queries == 0);             /* not judged */
        /* corrupt attr length after packet hdr: same salvage */
        memset(buf, 0, sizeof(buf));
        nlh = (struct nlmsghdr *)buf;
        nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        off = sizeof(*nlh) + sizeof(struct nfgenmsg);
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PACKET_HDR, &ph, sizeof(ph));
        size_t bad_attr = off;
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PAYLOAD, pkt, pl);
        struct nlattr ba; memcpy(&ba, buf + bad_attr, sizeof(ba));
        ba.nla_len = 60000; memcpy(buf + bad_attr, &ba, sizeof(ba));
        nlh->nlmsg_len = off;
        ve = d.stat_verdict_errors;
        CHECK(process_nl_buffer(&d, buf, off) == 1);
        CHECK(d.stat_verdict_errors == ve + 1);
        CHECK(d.stat_queries == 0);
        /* well-formed message with ifindex attrs is judged normally */
        memset(buf, 0, sizeof(buf));
        nlh = (struct nlmsghdr *)buf;
        nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        off = sizeof(*nlh) + sizeof(struct nfgenmsg);
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PACKET_HDR, &ph, sizeof(ph));
        nl_add_attr(buf, sizeof(buf), &off, ML_NFQA_IFINDEX_INDEV, &indev, 4);
        nl_add_attr(buf, sizeof(buf), &off, ML_NFQA_IFINDEX_OUTDEV, &indev, 4);
        nl_add_attr(buf, sizeof(buf), &off, NFQA_PAYLOAD, pkt, pl);
        nlh->nlmsg_len = off;
        CHECK(process_nl_buffer(&d, buf, off) == 1);
        CHECK(d.stat_queries == 1); /* judged (forge fail -> allowed) */
        rules_free(&d.rules);
    }
    /* ---- P2: verdict failure streak flags socket rebuild ---- */
    {
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_verdict");
        for (int i = 0; i < VERDICT_FAIL_REBUILD; i++)
            CHECK(nfq_verdict(&d, 42, NF_ACCEPT) == -1);
        CHECK(d.nl_broken == 1);
        CHECK(d.stat_verdict_errors == VERDICT_FAIL_REBUILD);
        rules_free(&d.rules);
    }
    /* ---- P2: reload unchanged keeps cache; changed reloads ---- */
    {
        mkdir("/tmp/yh_v31_reload", 0755);
        write_text("/tmp/yh_v31_reload/config.conf", "scope=global\nprofile=light\n");
        write_text("/tmp/yh_v31_reload/rules_light.txt", "ads.example.com\n");
        write_text("/tmp/yh_v31_reload/custom_rules.txt", "# none\n");
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_reload");
        CHECK(daemon_load_all(&d) == 0);
        CHECK(rules_is_blocked(&d.rules, "ads.example.com"));
        cache_put_ex(&d.cache, "marker.example.com", 1, "example.com");
        CHECK(daemon_load_all(&d) == 0); /* unchanged fingerprint */
        int b; char m[256];
        CHECK(cache_get_ex(&d.cache, "marker.example.com", &b, m, sizeof(m)) && b == 1);
        write_text("/tmp/yh_v31_reload/rules_light.txt",
                   "ads.example.com\nnewtracker.example.net\n");
        CHECK(daemon_load_all(&d) == 0); /* changed: real reload */
        CHECK(!cache_get_ex(&d.cache, "marker.example.com", &b, m, sizeof(m)));
        CHECK(rules_is_blocked(&d.rules, "newtracker.example.net"));
        /* state file carries new version + crash_count, written w/o fsync path */
        CHECK(file_contains("/tmp/yh_v31_reload/runtime.state", "version=3.1"));
        CHECK(file_contains("/tmp/yh_v31_reload/runtime.state", "crash_count="));
        cache_clear(&d.cache);
        rules_free(&d.rules);
    }
    /* ---- P2: Top probe cap + table bound ---- */
    {
        CHECK(TOP_PROBE_MAX == 64 && TOP_PROBE_MAX < TOP_CAP);
        TopTable tt; memset(&tt, 0, sizeof(tt));
        char dom[128];
        for (int i = 0; i < 6000; i++) {
            snprintf(dom, sizeof(dom), "ad%d.example.com", i);
            top_add(&tt, dom, 1);
        }
        size_t entries = 0;
        for (size_t i = 0; i < TOP_CAP; i++) if (tt.e[i].domain) entries++;
        CHECK(entries <= TOP_CAP);
        top_add(&tt, "brand-new.example.com", 1); /* full table: dropped, no hang */
        entries = 0;
        for (size_t i = 0; i < TOP_CAP; i++) if (tt.e[i].domain) entries++;
        CHECK(entries <= TOP_CAP);
    }
    /* ---- P2: rules write failure leaves target untouched ---- */
    {
        Rules r; rules_init(&r);
        rules_add_line(&r, "ads.example.com", NULL);
        CHECK(rules_write_file(&r, "/tmp/yh_no_such_dir_v31/rules.txt") == -1);
        mkdir("/tmp/yh_v31_write_dir", 0755);
        CHECK(rules_write_file(&r, "/tmp/yh_v31_write_dir") == -1);
        struct stat sb;
        CHECK(stat("/tmp/yh_v31_write_dir", &sb) == 0 && S_ISDIR(sb.st_mode));
        CHECK(rules_write_file(&r, "/tmp/yh_v31_rules_out.txt") == 0);
        CHECK(file_contains("/tmp/yh_v31_rules_out.txt", "ads.example.com"));
        rules_free(&r);
    }
    /* ---- P2: bounded line reader boundary ---- */
    {
        FILE *f = fopen("/tmp/yh_v31_lines.txt", "w");
        fputc('#', f); for (int i = 0; i < 2046; i++) fputc('a', f); fputc('\n', f); /* 2048 total: ok */
        fputc('#', f); for (int i = 0; i < 2047; i++) fputc('a', f); fputc('\n', f); /* 2049 total: oversized */
        fputs("valid.example.com\n", f);
        fclose(f);
        Rules r; rules_init(&r); MergeStats st; memset(&st, 0, sizeof(st));
        CHECK(rules_load_file(&r, "/tmp/yh_v31_lines.txt", &st) == 0);
        CHECK(st.input_lines == 3 && st.oversized_lines == 1);
        CHECK(rules_is_blocked(&r, "valid.example.com"));
        rules_free(&r);
    }
    /* ---- P2: raw socket retry throttling ---- */
    {
        Daemon d; daemon_init_test(&d, "/tmp/yh_v31_raw");
        d.last_raw_retry = 0;
        maybe_reopen_raw(&d, 100000);
        CHECK(d.last_raw_retry == 100000);
        if (d.raw4 >= 0) { close(d.raw4); d.raw4 = -1; }
        if (d.raw6 >= 0) { close(d.raw6); d.raw6 = -1; }
        if (d.raw6tcp >= 0) { close(d.raw6tcp); d.raw6tcp = -1; }
        maybe_reopen_raw(&d, 100003); /* inside 5s window: no retry */
        CHECK(d.last_raw_retry == 100000);
        maybe_reopen_raw(&d, 100006); /* window passed: retry */
        CHECK(d.last_raw_retry == 100006);
        if (d.raw4 >= 0) close(d.raw4);
        if (d.raw6 >= 0) close(d.raw6);
        if (d.raw6tcp >= 0) close(d.raw6tcp);
        rules_free(&d.rules);
    }
    /* ---- P2: DoH list Quad9 additions ---- */
    {
        Rules r; rules_init(&r); rules_add_doh(&r);
        CHECK(rules_is_blocked(&r, "dns9.quad9.net"));
        CHECK(rules_is_blocked(&r, "dns10.quad9.net"));
        CHECK(rules_is_blocked(&r, "dns12.quad9.net"));
        CHECK(!rules_is_blocked(&r, "quad9.net"));
        rules_free(&r);
    }
    /* ---- P2: crash counter persistence ---- */
    {
        mkdir("/tmp/yh_v31_crash", 0755);
        unlink("/tmp/yh_v31_crash/crash.count");
        CHECK(read_crash_count_file("/tmp/yh_v31_crash/crash.count") == 0);
        CHECK(bump_crash_count_file("/tmp/yh_v31_crash/crash.count") == 1);
        CHECK(bump_crash_count_file("/tmp/yh_v31_crash/crash.count") == 2);
        CHECK(read_crash_count_file("/tmp/yh_v31_crash/crash.count") == 2);
        snprintf(g_data_dir, sizeof(g_data_dir), "/tmp/yh_v31_crash");
        write_engine_exit("signal-stop", SIGTERM); /* normal exit: no bump */
        CHECK(read_crash_count_file("/tmp/yh_v31_crash/crash.count") == 2);
        write_engine_exit("crash", SIGSEGV);
        CHECK(read_crash_count_file("/tmp/yh_v31_crash/crash.count") == 3);
        CHECK(file_contains("/tmp/yh_v31_crash/engine.exit", "crash_count=3"));
    }
    /* ---- P2: log_rotate failure keeps true byte count ---- */
    {
        char dir[] = "/tmp/yh_v31_logrot_XXXXXX";
        CHECK(mkdtemp(dir) != NULL);
        char sub[700];
        snprintf(sub, sizeof(sub), "%s/dns.log.1", dir); mkdir(sub, 0755);
        snprintf(sub, sizeof(sub), "%s/dns.log.2", dir); mkdir(sub, 0755);
        snprintf(sub, sizeof(sub), "%s/dns.log.1/keep", dir); write_text(sub, "x");
        snprintf(sub, sizeof(sub), "%s/dns.log.2/keep", dir); write_text(sub, "x");
        snprintf(sub, sizeof(sub), "%s/dns.log", dir);
        { FILE *lf = fopen(sub, "w");
          for (long i = 0; i < (long)LOG_FILE_MAX; i++) fputc('x', lf);
          fclose(lf); }
        Daemon d; daemon_init_test(&d, dir);
        snprintf(d.log_path, sizeof(d.log_path), "%s/dns.log", dir);
        d.logf = fopen(d.log_path, "a");
        CHECK(d.logf != NULL);
        d.log_bytes = LOG_FILE_MAX;
        d.log_rotate_next = 0;
        daemon_log(&d, "ads.example.com", 1, 1000);
        CHECK(d.log_bytes >= (long)LOG_FILE_MAX);      /* not falsely reset */
        CHECK(d.log_rotate_next > (long)LOG_FILE_MAX); /* retry deferred */
        fclose(d.logf); d.logf = NULL;
        rules_free(&d.rules);
    }
    /* ================= v3.3 deep purification ================= */
    /* ---- deep_mode config: default off, explicit on/off ---- */
    {
        Config dc; config_defaults(&dc);
        CHECK(dc.deep_mode == 0);
        write_text("/tmp/yh_deep_config.conf", "deep_mode=1\n");
        CHECK(config_load(&dc, "/tmp/yh_deep_config.conf") == 0);
        CHECK(dc.deep_mode == 1);
        write_text("/tmp/yh_deep_config.conf", "deep_mode=0\n");
        CHECK(config_load(&dc, "/tmp/yh_deep_config.conf") == 0);
        CHECK(dc.deep_mode == 0);
        CHECK(config_load(&dc, "/tmp/yh_no_such_config.conf") == -1);
        CHECK(dc.deep_mode == 0);
        char safe[64];
        sanitize_log_domain("2606:4700:4700::1111", safe, sizeof(safe));
        CHECK(strcmp(safe, "2606:4700:4700::1111") == 0);
    }
    /* ---- TLS SNI parsing: normal / none / ECH / truncated / malformed ---- */
    {
        uint8_t hello[2048]; char sni[256];
        size_t hl = build_client_hello(hello, "Ads.Example.COM.", 0);
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == 1);
        CHECK(strcmp(sni, "ads.example.com") == 0);
        hl = build_client_hello(hello, NULL, 0);
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == 0 && sni[0] == 0);
        hl = build_client_hello(hello, "ads.example.com", 1); /* ECH cover SNI */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == 0 && sni[0] == 0);
        hl = build_client_hello(hello, "ads.example.com", 0);
        CHECK(tls_parse_sni(hello, hl - 5, sni, sizeof(sni)) == -1); /* truncated */
        CHECK(tls_parse_sni(hello, 10, sni, sizeof(sni)) == -1);
        CHECK(tls_parse_sni(hello, 0, sni, sizeof(sni)) == -1);
        CHECK(tls_parse_sni(NULL, 0, sni, sizeof(sni)) == -1);
        hello[0] = 23; /* not a handshake record */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == -1);
        hl = build_client_hello(hello, "ads.example.com", 0);
        hello[5] = 2; /* not ClientHello */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == -1);
        hl = build_client_hello(hello, "ads.example.com", 0);
        hello[3] = 0xff; hello[4] = 0xff; /* record length beyond segment */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == -1);
        hl = build_client_hello(hello, "localhost", 0); /* single label */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == -1);
        hl = build_client_hello(hello, "1.2.3.4", 0);   /* IP literal */
        CHECK(tls_parse_sni(hello, hl, sni, sizeof(sni)) == -1);
        uint8_t junk[64]; memset(junk, 0xAB, sizeof(junk));
        CHECK(tls_parse_sni(junk, sizeof(junk), sni, sizeof(sni)) == -1);
    }
    /* ---- SNI decision against rules incl. mp/DoH built-ins ---- */
    {
        Rules r; rules_init(&r);
        rules_add_line(&r, "ads.example.com", NULL);
        rules_add_mp_ad(&r);
        rules_add_doh(&r);
        uint8_t hello[2048]; char sni[256], matched[256];
        size_t hl = build_client_hello(hello, "x.ads.example.com", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 1);
        CHECK(strcmp(sni, "x.ads.example.com") == 0);
        CHECK(strcmp(matched, "ads.example.com") == 0);
        hl = build_client_hello(hello, "dns.google", 0); /* DoH built-in */
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 1);
        CHECK(strcmp(matched, "dns.google") == 0);
        hl = build_client_hello(hello, "gdt.qq.com", 0); /* mp built-in */
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 1);
        hl = build_client_hello(hello, "good.example.org", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        hl = build_client_hello(hello, "ads.example.com", 1); /* ECH: pass */
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        hl = build_client_hello(hello, NULL, 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        rules_add_line(&r, "@@safe.ads.example.com", NULL);
        hl = build_client_hello(hello, "safe.ads.example.com", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        /* v3.47 深度只封广告专用门：共用主域名哪怕规则误含
           父域也不封，广告专用域名照常封 */
        rules_add_line(&r, "weixin.qq.com", NULL);
        rules_add_line(&r, "coolapk.com", NULL);
        CHECK(deep_shared_main("mp.weixin.qq.com") == 1);
        CHECK(deep_shared_main("api.coolapk.com") == 1);
        CHECK(deep_shared_main("gdt.qq.com") == 0);
        hl = build_client_hello(hello, "mp.weixin.qq.com", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        hl = build_client_hello(hello, "api.coolapk.com", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 0);
        hl = build_client_hello(hello, "ad.weixin.qq.com", 0);
        CHECK(deep_sni_blocked(&r, hello, hl, sni, sizeof(sni),
                               matched, sizeof(matched)) == 1);
        rules_free(&r);
    }
    /* ---- DoH IP table: v4/v6 hits and non-hits ---- */
    {
        CHECK(sizeof(DOH_IPS_V4) / sizeof(*DOH_IPS_V4) == 14);
        CHECK(sizeof(DOH_IPS_V6) / sizeof(*DOH_IPS_V6) == 8);
        for (size_t i = 0; i < sizeof(DOH_IPS_V4) / sizeof(*DOH_IPS_V4); i++) {
            PacketInfo pi; memset(&pi, 0, sizeof(pi));
            pi.version = 4; pi.dport = 443;
            inet_pton(AF_INET, DOH_IPS_V4[i], &pi.dst4);
            CHECK(doh_ip_match(&pi) == 1);
        }
        for (size_t i = 0; i < sizeof(DOH_IPS_V6) / sizeof(*DOH_IPS_V6); i++) {
            PacketInfo pi; memset(&pi, 0, sizeof(pi));
            pi.version = 6; pi.dport = 443;
            inet_pton(AF_INET6, DOH_IPS_V6[i], &pi.dst6);
            CHECK(doh_ip_match(&pi) == 1);
        }
        const char *miss4[] = {"8.8.8.9", "1.1.1.2", "9.9.9.10",
                               "223.5.5.6", "10.0.0.2", "93.184.216.34"};
        for (size_t i = 0; i < sizeof(miss4) / sizeof(*miss4); i++) {
            PacketInfo pi; memset(&pi, 0, sizeof(pi));
            pi.version = 4;
            inet_pton(AF_INET, miss4[i], &pi.dst4);
            CHECK(doh_ip_match(&pi) == 0);
        }
        const char *miss6[] = {"2606:4700:4700::1112",
                               "2001:4860:4860::8889", "fe80::1",
                               "2a10:50c0::ad3:ff"};
        for (size_t i = 0; i < sizeof(miss6) / sizeof(*miss6); i++) {
            PacketInfo pi; memset(&pi, 0, sizeof(pi));
            pi.version = 6;
            inet_pton(AF_INET6, miss6[i], &pi.dst6);
            CHECK(doh_ip_match(&pi) == 0);
        }
        PacketInfo pi; memset(&pi, 0, sizeof(pi));
        pi.version = 4; /* DoH IP as source only: not a match */
        inet_pton(AF_INET, "8.8.8.8", &pi.src4);
        inet_pton(AF_INET, "10.0.0.2", &pi.dst4);
        CHECK(doh_ip_match(&pi) == 0);
        CHECK(doh_ip_match(NULL) == 0);
        pi.version = 0;
        CHECK(doh_ip_match(&pi) == 0);
    }
    /* ---- CNAME target extraction: simple / multi-hop / compression /
     *      pointer loop / truncated / not-a-response ---- */
    {
        uint8_t resp[2048]; DnsCnameInfo info;
        size_t rl = build_cname_response(resp, "www.good.example.com",
                                         "ads.example.com");
        CHECK(dns_response_cname_targets(resp, rl, &info) == 1);
        CHECK(strcmp(info.qname, "www.good.example.com") == 0);
        CHECK(strcmp(info.targets[0], "ads.example.com") == 0);
        /* multi-hop: q -> ads.example.com -> x.<ptr to ads.example.com> */
        memset(resp, 0, sizeof(resp));
        resp[2] = 0x81; resp[3] = 0x80; resp[5] = 1; resp[7] = 2;
        size_t pos = encode_dns_name(resp, 12, "www.good.example.com");
        resp[pos++] = 0; resp[pos++] = 1; resp[pos++] = 0; resp[pos++] = 1;
        resp[pos++] = 0xC0; resp[pos++] = 0x0C;
        resp[pos++] = 0; resp[pos++] = 5; resp[pos++] = 0; resp[pos++] = 1;
        resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 60;
        size_t rdlen_at = pos; pos += 2;
        size_t target1_at = pos;
        pos = encode_dns_name(resp, pos, "ads.example.com");
        resp[rdlen_at] = (pos - target1_at) >> 8;
        resp[rdlen_at + 1] = (pos - target1_at) & 0xff;
        resp[pos++] = 0xC0 | (target1_at >> 8); resp[pos++] = target1_at & 0xff;
        resp[pos++] = 0; resp[pos++] = 5; resp[pos++] = 0; resp[pos++] = 1;
        resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 60;
        resp[pos++] = 0; resp[pos++] = 4;                 /* rdlen */
        resp[pos++] = 1; resp[pos++] = 'x';               /* label + pointer */
        resp[pos++] = 0xC0 | (target1_at >> 8); resp[pos++] = target1_at & 0xff;
        CHECK(dns_response_cname_targets(resp, pos, &info) == 2);
        CHECK(strcmp(info.targets[0], "ads.example.com") == 0);
        CHECK(strcmp(info.targets[1], "x.ads.example.com") == 0);
        /* pointer loop in CNAME rdata */
        memset(resp, 0, sizeof(resp));
        resp[2] = 0x81; resp[3] = 0x80; resp[5] = 1; resp[7] = 1;
        pos = encode_dns_name(resp, 12, "a.example.com");
        resp[pos++] = 0; resp[pos++] = 1; resp[pos++] = 0; resp[pos++] = 1;
        resp[pos++] = 0xC0; resp[pos++] = 0x0C;
        resp[pos++] = 0; resp[pos++] = 5; resp[pos++] = 0; resp[pos++] = 1;
        resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 60;
        resp[pos++] = 0; resp[pos++] = 2;
        resp[pos] = 0xC0 | (pos >> 8); resp[pos + 1] = pos & 0xff; pos += 2; /* self ptr */
        CHECK(dns_response_cname_targets(resp, pos, &info) == -1);
        /* truncated answer */
        rl = build_cname_response(resp, "www.good.example.com",
                                  "ads.example.com");
        CHECK(dns_response_cname_targets(resp, rl - 3, &info) == -1);
        CHECK(dns_response_cname_targets(resp, 11, &info) == -1);
        /* query, not response */
        uint8_t q[512]; size_t ql = build_query(q, "ads.example.com", 1);
        CHECK(dns_response_cname_targets(q, ql, &info) == -1);
        /* A record only: no CNAME targets */
        rl = build_cname_response(resp, "www.good.example.com",
                                  "ads.example.com");
        char qn[256]; uint16_t qt2, qc2; size_t qend2;
        CHECK(dns_parse_question(resp, rl, qn, sizeof(qn), &qt2, &qc2, &qend2) == 0); /* QR set */
        size_t ans_at = 12 + 22 + 4; /* www.good.example.com wire = 22 */
        resp[ans_at + 3] = 1;        /* type CNAME -> A */
        CHECK(dns_response_cname_targets(resp, rl, &info) == 0);
        /* rdlen beyond message */
        rl = build_cname_response(resp, "www.good.example.com",
                                  "ads.example.com");
        resp[ans_at + 10] = 0xff; resp[ans_at + 11] = 0xff;
        CHECK(dns_response_cname_targets(resp, rl, &info) == -1);
        /* reserved label type in target */
        rl = build_cname_response(resp, "www.good.example.com",
                                  "ads.example.com");
        resp[ans_at + 12] = 0x40;
        CHECK(dns_response_cname_targets(resp, rl, &info) == -1);
    }
    /* ---- CNAME decision: blocked target / whitelisted qname / clean ---- */
    {
        Rules r; rules_init(&r);
        rules_add_line(&r, "ads.example.com", NULL);
        rules_add_line(&r, "@@good.example.com", NULL);
        uint8_t resp[2048]; char target[256], matched[256];
        size_t rl = build_cname_response(resp, "other.example.org",
                                         "ads.example.com");
        CHECK(deep_cname_blocked(&r, resp, rl, target, sizeof(target),
                                 matched, sizeof(matched)) == 1);
        CHECK(strcmp(target, "ads.example.com") == 0);
        CHECK(strcmp(matched, "ads.example.com") == 0);
        rl = build_cname_response(resp, "good.example.com",
                                  "ads.example.com");
        CHECK(deep_cname_blocked(&r, resp, rl, target, sizeof(target),
                                 matched, sizeof(matched)) == 0); /* qname white */
        rl = build_cname_response(resp, "sub.good.example.com",
                                  "x.ads.example.com");
        CHECK(deep_cname_blocked(&r, resp, rl, target, sizeof(target),
                                 matched, sizeof(matched)) == 0);
        rl = build_cname_response(resp, "other.example.org",
                                  "cdn.example.net");
        CHECK(deep_cname_blocked(&r, resp, rl, target, sizeof(target),
                                 matched, sizeof(matched)) == 0);
        rules_add_line(&r, "@@safe.ads.example.com", NULL);
        rl = build_cname_response(resp, "other.example.org",
                                  "safe.ads.example.com");
        CHECK(deep_cname_blocked(&r, resp, rl, target, sizeof(target),
                                 matched, sizeof(matched)) == 0);
        rl = build_cname_response(resp, "other.example.org",
                                  "ads.example.com");
        CHECK(deep_cname_blocked(&r, resp, rl - 5, target, sizeof(target),
                                 matched, sizeof(matched)) == 0); /* malformed */
        rules_free(&r);
    }
    /* ---- deep packet path: counters, UID gate, deep off = inert ---- */
    {
        mkdir("/tmp/yh_deep_test", 0755);
        Daemon d; daemon_init_test(&d, "/tmp/yh_deep_test");
        rules_add_line(&d.rules, "ads.example.com", NULL);
        rules_add_doh(&d.rules);
        d.cfg.deep_mode = 1;
        uidlist_add(&d.deep_uids, 10123);
        snprintf(d.log_path, sizeof(d.log_path), "/tmp/yh_deep_test/dns.log");
        d.logf = fopen(d.log_path, "w");
        CHECK(d.logf != NULL);
        uint8_t hello[2048], pkt[2048], resp[2048];
        size_t hl = build_client_hello(hello, "x.ads.example.com", 0);
        size_t pl = build_tcp_packet_ports(pkt, "10.0.0.2", "93.184.216.34",
                                           12345, 443, hello, hl, 0x18);
        handle_packet(&d, 1, pkt, pl, 10123, 1);          /* deep app */
        CHECK(d.stat_sni_blocked == 1 && d.stat_deep_blocked == 1);
        CHECK(top_count_of(&d.top, "ads.example.com") == 1);
        handle_packet(&d, 2, pkt, pl, 10456, 1);          /* not deep-listed */
        CHECK(d.stat_sni_blocked == 1 && d.stat_deep_blocked == 1);
        handle_packet(&d, 3, pkt, pl, 0, 0);              /* ctl-selected */
        CHECK(d.stat_sni_blocked == 2 && d.stat_deep_blocked == 2);
        hl = build_client_hello(hello, "good.example.org", 0);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "93.184.216.34",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 4, pkt, pl, 10123, 1);
        CHECK(d.stat_deep_blocked == 2);
        /* DoH IP: bare SYN (no payload, no ACK -> DROP, no RST) */
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "1.1.1.1",
                                    12345, 443, NULL, 0, 0x02);
        handle_packet(&d, 5, pkt, pl, 10123, 1);
        CHECK(d.stat_doh_ip_blocked == 1 && d.stat_deep_blocked == 3);
        /* clean SNI to a DoH IP still counts as DoH-IP */
        hl = build_client_hello(hello, "good.example.org", 0);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "8.8.8.8",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 6, pkt, pl, 10123, 1);
        CHECK(d.stat_doh_ip_blocked == 2 && d.stat_sni_blocked == 2);
        /* named DoH hello counts as SNI, not DoH-IP */
        hl = build_client_hello(hello, "dns.google", 0);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "8.8.8.8",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 7, pkt, pl, 10123, 1);
        CHECK(d.stat_sni_blocked == 3 && d.stat_doh_ip_blocked == 2);
        CHECK(d.stat_deep_blocked == 5);
        /* ECH hello: pass on a normal IP, DoH-IP block on a DoH IP */
        hl = build_client_hello(hello, "ads.example.com", 1);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "93.184.216.34",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 8, pkt, pl, 10123, 1);
        CHECK(d.stat_deep_blocked == 5);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "1.0.0.1",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 9, pkt, pl, 10123, 1);
        CHECK(d.stat_doh_ip_blocked == 3 && d.stat_deep_blocked == 6);
        /* CNAME response over UDP sport 53 */
        size_t rl = build_cname_response(resp, "other.example.org",
                                         "ads.example.com");
        pl = build_udp_response_packet(pkt, resp, rl);
        handle_packet(&d, 10, pkt, pl, 0, 0);
        CHECK(d.stat_cname_blocked == 1 && d.stat_deep_blocked == 7);
        CHECK(top_count_of(&d.top, "ads.example.com") == 3);
        /* CNAME response over TCP sport 53 (length-prefixed) */
        uint8_t seg[600];
        seg[0] = rl >> 8; seg[1] = rl & 0xff; memcpy(seg + 2, resp, rl);
        pl = build_tcp_packet_ports(pkt, "8.8.8.8", "10.0.0.2",
                                    53, 12345, seg, rl + 2, 0x18);
        handle_packet(&d, 11, pkt, pl, 0, 0);
        CHECK(d.stat_cname_blocked == 2 && d.stat_deep_blocked == 8);
        /* malformed response: pass, uncounted */
        pl = build_udp_response_packet(pkt, resp, rl - 5);
        handle_packet(&d, 12, pkt, pl, 0, 0);
        CHECK(d.stat_cname_blocked == 2 && d.stat_deep_blocked == 8);
        /* deep off: every deep packet accepted, nothing counted */
        d.cfg.deep_mode = 0;
        hl = build_client_hello(hello, "x.ads.example.com", 0);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "93.184.216.34",
                                    12345, 443, hello, hl, 0x18);
        handle_packet(&d, 13, pkt, pl, 10123, 1);
        pl = build_tcp_packet_ports(pkt, "10.0.0.2", "1.1.1.1",
                                    12345, 443, NULL, 0, 0x02);
        handle_packet(&d, 14, pkt, pl, 10123, 1);
        pl = build_udp_response_packet(pkt, resp, rl);
        handle_packet(&d, 15, pkt, pl, 0, 0);
        CHECK(d.stat_deep_blocked == 8 && d.stat_sni_blocked == 3 &&
              d.stat_cname_blocked == 2 && d.stat_doh_ip_blocked == 3);
        /* deep traffic never pollutes the DNS query counters */
        CHECK(d.stat_queries == 0 && d.stat_blocked == 0 &&
              d.stat_allowed == 0);
        fclose(d.logf); d.logf = NULL;
        CHECK(file_contains("/tmp/yh_deep_test/dns.log",
                            "BLOCK x.ads.example.com"));
        CHECK(file_contains("/tmp/yh_deep_test/dns.log", "BLOCK 1.1.1.1"));
        CHECK(file_contains("/tmp/yh_deep_test/dns.log",
                            "BLOCK ads.example.com"));
        /* state persist + restore of the deep counters */
        d.cfg.deep_mode = 1;
        daemon_write_state(&d);
        CHECK(file_contains("/tmp/yh_deep_test/runtime.state", "deep_mode=1"));
        CHECK(file_contains("/tmp/yh_deep_test/runtime.state", "deep_blocked=8"));
        CHECK(file_contains("/tmp/yh_deep_test/runtime.state", "sni_blocked=3"));
        CHECK(file_contains("/tmp/yh_deep_test/runtime.state", "cname_blocked=2"));
        CHECK(file_contains("/tmp/yh_deep_test/runtime.state", "doh_ip_blocked=3"));
        Daemon d2; daemon_init_test(&d2, "/tmp/yh_deep_test");
        daemon_restore_stats(&d2);
        CHECK(d2.stat_deep_blocked == 8 && d2.stat_sni_blocked == 3 &&
              d2.stat_cname_blocked == 2 && d2.stat_doh_ip_blocked == 3);
        CHECK(d2.cfg.deep_mode == 0); /* config governs, never restored */
        rules_free(&d2.rules);
        free(d.deep_uids.v);
        rules_free(&d.rules);
    }
    /* ---- daemon_load_all: deep_apps.txt + deep_mode reload ---- */
    {
        mkdir("/tmp/yh_deep_load", 0755);
        write_text("/tmp/yh_deep_load/config.conf",
                   "scope=global\nprofile=light\ndeep_mode=1\n");
        write_text("/tmp/yh_deep_load/rules_light.txt", "ads.example.com\n");
        write_text("/tmp/yh_deep_load/custom_rules.txt", "# none\n");
        write_text("/tmp/yh_deep_load/deep_apps.txt", "10123\n# comment\n");
        Daemon d; daemon_init_test(&d, "/tmp/yh_deep_load");
        CHECK(daemon_load_all(&d) == 0);
        CHECK(d.cfg.deep_mode == 1);
        CHECK(uidlist_contains(&d.deep_uids, 10123));
        CHECK(uidlist_contains(&d.deep_uids, 1010123)); /* dual-app clone */
        CHECK(!uidlist_contains(&d.deep_uids, 10456));
        CHECK(file_contains("/tmp/yh_deep_load/runtime.state", "deep_mode=1"));
        CHECK(file_contains("/tmp/yh_deep_load/runtime.state", "deep_blocked=0"));
        write_text("/tmp/yh_deep_load/config.conf",
                   "scope=global\nprofile=light\ndeep_mode=0\n");
        write_text("/tmp/yh_deep_load/deep_apps.txt", "");
        CHECK(daemon_load_all(&d) == 0);
        CHECK(d.cfg.deep_mode == 0);
        CHECK(!uidlist_contains(&d.deep_uids, 10123));
        CHECK(file_contains("/tmp/yh_deep_load/runtime.state", "deep_mode=0"));
        free(d.allow_uids.v); free(d.block_uids.v); free(d.deep_uids.v);
        cache_clear(&d.cache);
        rules_free(&d.rules);
    }
    /* ---- v3.3 SIGTERM 来源鉴别判定 ---- */
    {
        int uc; long uf;
        /* 前台不鉴别；init/内核发送放行（关机） */
        uc = 0; uf = 0;
        CHECK(term_stop_authorized(0, 4242, 0, 0, 0, 1000, &uc, &uf) == 1);
        CHECK(term_stop_authorized(1, 1, 0, 0, 0, 1000, &uc, &uf) == 1);
        CHECK(term_stop_authorized(1, 0, 0, 0, 0, 1000, &uc, &uf) == 1);
        /* ctl stop 三条授权路径各自放行 */
        CHECK(term_stop_authorized(1, 4242, 1, 0, 0, 1000, &uc, &uf) == 1);
        CHECK(term_stop_authorized(1, 4242, 0, 1, 0, 1000, &uc, &uf) == 1);
        CHECK(term_stop_authorized(1, 4242, 0, 0, 1, 1000, &uc, &uf) == 1);
        /* 未授权：120 秒内前两次忽略、第 3 次放行（坚持停止） */
        uc = 0; uf = 0;
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 1000, &uc, &uf) == 0);
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 1030, &uc, &uf) == 0);
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 1060, &uc, &uf) == 1);
        /* 周期性误杀（间隔 >120 秒）永远凑不满，窗口过期重计 */
        uc = 0; uf = 0;
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 1000, &uc, &uf) == 0);
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 2080, &uc, &uf) == 0);
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 3160, &uc, &uf) == 0);
        CHECK(uc == 1);
        /* 时钟回拨不误放行 */
        uc = 2; uf = 5000;
        CHECK(term_stop_authorized(1, 4242, 0, 0, 0, 4000, &uc, &uf) == 0);
        CHECK(uc == 1);
    }
    /* ---- v3.3 停止标记 / desired 解析（handler 读文件路径） ---- */
    {
        mkdir("/tmp/yh_term_test", 0755);
        snprintf(g_desired_path, sizeof(g_desired_path),
                 "/tmp/yh_term_test/.engine_desired");
        snprintf(g_stop_marker_path, sizeof(g_stop_marker_path),
                 "/tmp/yh_term_test/.stop_requested");
        write_text(g_desired_path, "on\n");
        CHECK(sig_desired_is_off() == 0);
        write_text(g_desired_path, "off\n");
        CHECK(sig_desired_is_off() == 1);
        write_text(g_desired_path, "offline\n");
        CHECK(sig_desired_is_off() == 0);
        char marker[128];
        long now = 1700000000L;
        /* 标记三要素全对才匹配：发送者/目标/新鲜度 */
        snprintf(marker, sizeof(marker), "4242 %ld %ld\n", now, (long)getpid());
        write_text(g_stop_marker_path, marker);
        CHECK(sig_stop_marker_matches(4242, now + 10) == 1);
        CHECK(sig_stop_marker_matches(9999, now + 10) == 0);
        CHECK(sig_stop_marker_matches(4242, now + 121) == 0);
        CHECK(sig_stop_marker_matches(4242, now - 5) == 0);
        snprintf(marker, sizeof(marker), "4242 %ld 999999\n", now);
        write_text(g_stop_marker_path, marker);
        CHECK(sig_stop_marker_matches(4242, now + 10) == 0);
        write_text(g_stop_marker_path, "garbage\n");
        CHECK(sig_stop_marker_matches(4242, now + 10) == 0);
        unlink(g_stop_marker_path);
        CHECK(sig_stop_marker_matches(4242, now + 10) == 0);
        /* disable/remove 存在放行 */
        snprintf(g_disable_path, sizeof(g_disable_path),
                 "/tmp/yh_term_test/disable");
        snprintf(g_remove_path, sizeof(g_remove_path),
                 "/tmp/yh_term_test/remove");
        unlink(g_disable_path); unlink(g_remove_path);
        CHECK(sig_module_disabled() == 0);
        write_text(g_disable_path, "");
        CHECK(sig_module_disabled() == 1);
        unlink(g_disable_path);
        write_text(g_remove_path, "");
        CHECK(sig_module_disabled() == 1);
        unlink(g_remove_path);
    }
    printf("ALL %d CHECKS PASSED\n", passed);
    return 0;
}
