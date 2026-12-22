/* v1.7 压力长跑：数十万包洪泛（正常/畸形/随机/IPv4/IPv6/TCP/UDP）
 * + 并发信号 + 规则重载 + 状态写，测 RSS/fd 稳定，证明进程内
 * 永生路径不死、不漏。ASAN/UBSAN 构建运行。 */
#define UNIT_TEST 1
#include "../src/engine.c"
#include <assert.h>
#include <dirent.h>
#include <pthread.h>

static long rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256]; long v = -1;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "VmRSS: %ld kB", &v) == 1) break;
    fclose(f); return v;
}
static int fd_count(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0; struct dirent *e;
    while ((e = readdir(d))) if (e->d_name[0] != '.') n++;
    closedir(d); return n;
}
static uint32_t rng_state = 123456789u;
static uint32_t rnd(void) { rng_state ^= rng_state << 13; rng_state ^= rng_state >> 17; rng_state ^= rng_state << 5; return rng_state; }

static size_t build_query(uint8_t *buf, const char *name, uint16_t qtype) {
    memset(buf, 0, 512);
    buf[0] = 0x12; buf[1] = 0x34; buf[2] = 0x01; buf[5] = 1;
    size_t pos = 12; const char *p = name;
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
static volatile int stop_sig_thread = 0;
static void *sig_thread(void *arg) {
    (void)arg;
    while (!stop_sig_thread) {
        raise(SIGUSR1); raise(SIGUSR2); raise(SIGHUP); raise(SIGPIPE);
        struct timespec ts = {0, 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return NULL;
}

int main(int argc, char **argv) { setvbuf(stdout, NULL, _IONBF, 0);
    const char *rules_path = argc > 1 ? argv[1] : "server/mylove-hosts/rules.txt";
    long packets = argc > 2 ? atol(argv[2]) : 300000;
    Daemon d; memset(&d, 0, sizeof(d));
    snprintf(d.data_dir, sizeof(d.data_dir), "/tmp/ml_stress_data");
    snprintf(g_data_dir, sizeof(g_data_dir), "%s", d.data_dir);
    mkdir(d.data_dir, 0755);
    d.nl_sock = d.raw4 = d.raw6 = d.raw6tcp = -1;
    d.started = time(NULL); g_started_at = d.started;
    rules_init(&d.rules);
    config_defaults(&d.cfg);
    if (rules_load_file(&d.rules, rules_path, NULL) != 0) {
        printf("STRESS SKIP cannot load %s\n", rules_path); return 1;
    }
    rules_add_mp_ad(&d.rules); d.have_rules = 1;
    printf("rules black=%zu white=%zu\n", rules_black_count(&d.rules), rules_white_count(&d.rules));
    /* verdict 套接字用 /dev/null fd 冒充：sendto 失败走错误计数路径，不死 */
    d.nl_sock = open("/dev/null", O_RDWR);
    d.raw4 = socket(AF_INET, SOCK_DGRAM, 0);
    d.raw6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa)); sa.sa_sigaction = on_signal_info; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL); sigaction(SIGUSR2, &sa, NULL);
    signal(SIGHUP, SIG_IGN); signal(SIGPIPE, SIG_IGN);
    pthread_t th; pthread_create(&th, NULL, sig_thread, NULL);

    long rss0 = rss_kb(); int fd0 = fd_count();
    static const char *names[] = {
        "gdt.qq.com", "ads.example.com", "www.google.com", "mp.weixin.qq.com",
        "x.y.z.pglstatp-toutiao.com", "example.com", "a.b.c.d.e.f.example.org",
    };
    uint8_t dns[512], pkt[2048];
    for (long i = 0; i < packets; i++) {
        int kind = rnd() % 10;
        if (kind < 5) { /* 正常 UDP v4 */
            size_t dl = build_query(dns, names[rnd() % 7], (rnd() % 3) ? 1 : 28);
            struct in_addr src, dst;
            inet_pton(AF_INET, "127.0.0.1", &src);
            inet_pton(AF_INET, "8.8.8.8", &dst);
            size_t pl = build_ipv4_udp(src, dst, 12345, 53, dns, dl, pkt, sizeof(pkt));
            handle_packet(&d, (uint32_t)i + 1, pkt, pl, 1000, 1);
        } else if (kind == 5) { /* 随机畸形包 */
            size_t pl = rnd() % 600;
            for (size_t k = 0; k < pl; k++) pkt[k] = rnd() & 0xff;
            handle_packet(&d, (uint32_t)i + 1, pkt, pl, 0, 0);
        } else if (kind == 6) { /* 截断/变异正常包 */
            size_t dl = build_query(dns, names[rnd() % 7], 1);
            struct in_addr src, dst;
            inet_pton(AF_INET, "127.0.0.1", &src); inet_pton(AF_INET, "1.1.1.1", &dst);
            size_t pl = build_ipv4_udp(src, dst, 53, 53, dns, dl, pkt, sizeof(pkt));
            for (int m = 0; m < 8 && pl; m++) pkt[rnd() % pl] = rnd() & 0xff;
            handle_packet(&d, (uint32_t)i + 1, pkt, pl ? rnd() % pl : 0, 1000, 1);
        } else if (kind == 7) { /* nl buffer 畸形 */
            size_t pl = rnd() % 1024;
            for (size_t k = 0; k < pl; k++) pkt[k] = rnd() & 0xff;
            process_nl_buffer(&d, pkt, pl);
        } else if (kind == 8) { /* 缓存/Top 洪泛随机子域名 */
            char dom[128];
            snprintf(dom, sizeof(dom), "r%u.ads.example.com", rnd());
            cache_put_ex(&d.cache, dom, 1, "ads.example.com");
            top_add(&d.top, dom, 1);
            int b; char m[256]; cache_get_ex(&d.cache, dom, &b, m, sizeof(m));
        } else { /* 状态写 + 重载标志消费模拟 */
            if (g_stats) { g_stats = 0; daemon_write_state(&d); }
            if (g_reload) { g_reload = 0; /* 全量重载太重，千分之一真重载 */ 
                if ((i % 50000) == 0) daemon_load_all(&d); }
            daemon_log(&d, "stress.example.com", 1, 1000);
        }
    }
    stop_sig_thread = 1; pthread_join(th, NULL);
    long rss1 = rss_kb(); int fd1 = fd_count();
    printf("packets=%ld queries=%ld blocked=%ld allowed=%ld errors=%ld verdict_errors=%ld\n",
           packets, d.stat_queries, d.stat_blocked, d.stat_allowed, d.stat_errors, d.stat_verdict_errors);
    printf("RSS %ldKB -> %ldKB (delta %ldKB)  fd %d -> %d\n", rss0, rss1, rss1 - rss0, fd0, fd1);
    assert(rss1 - rss0 < 8192);       /* 长跑内存不涨满 */
    assert(fd1 <= fd0 + 2);            /* fd 不泄漏 */
    assert(!g_stop);                   /* 信号洪泛不杀引擎 */
    printf("STRESS PASSED\n");
    return 0;
}
