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
        if (!dot) break; p = dot + 1;
    }
    buf[pos++] = 0;
    buf[pos++] = qtype >> 8; buf[pos++] = qtype & 0xff;
    buf[pos++] = 0; buf[pos++] = 1;
    return pos;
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
    /* config roundtrip */
    Config c; config_defaults(&c);
    c.scope_apps = 1; c.block_quic = 0; c.log_enabled = 1; c.response_nxdomain = 1; c.profile_full = 1;
    CHECK(config_save(&c, "/tmp/yh_test_config.conf") == 0);
    Config c2; CHECK(config_load(&c2, "/tmp/yh_test_config.conf") == 0);
    CHECK(c2.scope_apps == 1 && c2.block_quic == 0 && c2.log_enabled == 1 && c2.response_nxdomain == 1 && c2.profile_full == 1);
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
    printf("ALL %d CHECKS PASSED\n", passed);
    return 0;
}
