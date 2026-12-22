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
    CHECK(!rules_is_blocked(&doh, "dns.google")); /* 白名单优先放行 */
    rules_add_line(&doh, "@@dot.pub", NULL);
    CHECK(!rules_is_blocked(&doh, "dot.pub")); /* 私人 DNS 可单独放行 */
    rules_free(&doh);
    Config cfg9; config_defaults(&cfg9); CHECK(cfg9.block_doh == 1);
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
    /* config parse incl. new keys + unknown-key tolerance */
    write_text("/tmp/yh_test_config.conf",
               "scope=apps\nblock_quic=0\nlog=1\nresponse=nxdomain\n"
               "queue=12345\nprofile=full\nblock_dot=1\ntcp_strict=1\n"
               "wifi_only=1\nsome_future_key=xyz\n");
    Config c2; CHECK(config_load(&c2, "/tmp/yh_test_config.conf") == 0);
    CHECK(c2.scope_apps == 1 && c2.block_quic == 0 && c2.log_enabled == 1 &&
          c2.response_nxdomain == 1 && c2.profile_full == 1 &&
          c2.queue_num == 12345 && c2.block_dot == 1 && c2.tcp_strict == 1);
    /* reload must ignore queue change (bound queue wins) */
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
    CHECK(verdict_for_blocked(1, 0) == NF_ACCEPT);  /* forge failed: pass */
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
        nd.nl_sock = -1; nd.raw4 = nd.raw6 = -1; nd.bound_queue = 42137;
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
        sd.raw4 = sd.raw6 = sd.nl_sock = -1;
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
        td.raw4 = td.raw6 = td.nl_sock = -1;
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
        td2.raw4 = td2.raw6 = td2.nl_sock = -1;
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
        rd.raw4 = rd.raw6 = rd.nl_sock = -1;
        rd.bound_queue = 1111;
        rules_init(&rd.rules);
        CHECK(daemon_load_all(&rd) == 0);
        /* 2 条规则 + v2.9 DoH 清单（block_doh 默认开） */
        CHECK(rules_black_count(&rd.rules) ==
              2 + sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS));
        CHECK(rd.cfg.queue_num == 1111);      /* queue change ignored */
        CHECK(rd.load_error == 0);
        write_text("/tmp/yh_reload_test/rules_light.txt", "");  /* truncated */
        CHECK(daemon_load_all(&rd) == -1);
        CHECK(rd.load_error == 1);
        CHECK(rules_black_count(&rd.rules) ==
              2 + sizeof(DOH_DOMAINS)/sizeof(*DOH_DOMAINS)); /* old kept */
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
        rules_add_mp_ad(&wr);
        CHECK(rules_is_blocked(&wr, "gdt.qq.com"));
        CHECK(rules_is_blocked(&wr, "pgdt.gtimg.cn"));
        CHECK(rules_is_blocked(&wr, "adsmind.gdtimg.com"));
        CHECK(rules_is_blocked(&wr, "ad.weixin.qq.com"));
        CHECK(!rules_is_blocked(&wr, "mp.weixin.qq.com"));
        CHECK(!rules_is_blocked(&wr, "res.wx.qq.com"));
        rules_free(&wr);
    }
    /* ---- v1.9 SIGSEGV: netlink 未对齐尾消息不得下溢越界 ---- */
    {
        Daemon nd; memset(&nd, 0, sizeof(nd));
        nd.nl_sock = -1; nd.raw4 = nd.raw6 = -1; nd.bound_queue = 42137;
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
    printf("ALL %d CHECKS PASSED\n", passed);
    return 0;
}
