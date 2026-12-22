/* ed25519_verify.c - Ed25519 verification (RFC 8032) + SHA-512 (FIPS 180-4).
 * Written for My Love; public domain / 0BSD, see LICENSE in this directory.
 * Field arithmetic: radix-2^51 limbs modulo 2^255-19, __int128 products.
 * Verify-only with public inputs; not constant-time. */
#include "ed25519_verify.h"
#include <string.h>

/* ---------------- SHA-512 ---------------- */
typedef struct {
    uint64_t h[8];
    uint64_t len;          /* total bytes fed */
    uint8_t buf[128];
    size_t buflen;
} Sha512;

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL,
};
#define ROR64(x,n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(Sha512 *s, const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | p[i * 8 + j];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i-15],1) ^ ROR64(w[i-15],8) ^ (w[i-15] >> 7);
        uint64_t s1 = ROR64(w[i-2],19) ^ ROR64(w[i-2],61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],
             e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ROR64(e,14) ^ ROR64(e,18) ^ ROR64(e,41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + SHA512_K[i] + w[i];
        uint64_t S0 = ROR64(a,28) ^ ROR64(a,34) ^ ROR64(a,39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}
static void sha512_init(Sha512 *s) {
    static const uint64_t H0[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL,
    };
    memcpy(s->h, H0, sizeof(H0));
    s->len = 0; s->buflen = 0;
}
static void sha512_update(Sha512 *s, const uint8_t *p, size_t n) {
    s->len += n;
    while (n > 0) {
        size_t take = 128 - s->buflen;
        if (take > n) take = n;
        memcpy(s->buf + s->buflen, p, take);
        s->buflen += take; p += take; n -= take;
        if (s->buflen == 128) { sha512_block(s, s->buf); s->buflen = 0; }
    }
}
static void sha512_final(Sha512 *s, uint8_t out[64]) {
    uint64_t bits = s->len * 8;
    uint8_t pad = 0x80;
    sha512_update(s, &pad, 1);
    /* note: len now includes pad; use saved bits for the length field */
    uint8_t zero = 0;
    while (s->buflen != 112) sha512_update(s, &zero, 1);
    uint8_t lenbuf[16];
    memset(lenbuf, 0, sizeof(lenbuf));
    for (int i = 0; i < 8; i++) lenbuf[15 - i] = (bits >> (8 * i)) & 0xff;
    /* feed length without touching s->len semantics further */
    for (int i = 0; i < 16; i++) {
        s->buf[s->buflen++] = lenbuf[i];
        if (s->buflen == 128) { sha512_block(s, s->buf); s->buflen = 0; }
    }
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (s->h[i] >> (56 - 8 * j)) & 0xff;
}

/* ---------------- field mod 2^255-19, radix 2^51 ---------------- */
typedef struct { int64_t v[5]; } Fe;
#define FE_MASK ((int64_t)((1ULL << 51) - 1))

static void fe_carry(Fe *h) {
    for (int i = 0; i < 4; i++) {
        int64_t c = h->v[i] >> 51;
        h->v[i] &= FE_MASK;
        h->v[i + 1] += c;
    }
    int64_t c = h->v[4] >> 51;
    h->v[4] &= FE_MASK;
    h->v[0] += c * 19;
    c = h->v[0] >> 51;
    h->v[0] &= FE_MASK;
    h->v[1] += c;
}
static void fe_zero(Fe *h) { memset(h, 0, sizeof(*h)); }
static void fe_one(Fe *h) { fe_zero(h); h->v[0] = 1; }
static void fe_add(Fe *h, const Fe *a, const Fe *b) {
    for (int i = 0; i < 5; i++) h->v[i] = a->v[i] + b->v[i];
    fe_carry(h);
}
static void fe_sub(Fe *h, const Fe *a, const Fe *b) {
    /* add 2p (limbs: 2*(2^51-19), then 2*(2^51-1)) to stay non-negative */
    h->v[0] = a->v[0] - b->v[0] + ((int64_t)1 << 52) - 38;
    for (int i = 1; i < 5; i++)
        h->v[i] = a->v[i] - b->v[i] + ((int64_t)1 << 52) - 2;
    fe_carry(h);
}
static void fe_neg(Fe *h, const Fe *a) { Fe z; fe_zero(&z); fe_sub(h, &z, a); }
static void fe_mul(Fe *h, const Fe *a, const Fe *b) {
    unsigned __int128 s[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 5; j++) {
            unsigned __int128 prod =
                (unsigned __int128)(uint64_t)a->v[i] * (uint64_t)b->v[j];
            if (i + j < 5) s[i + j] += prod;
            else s[i + j - 5] += prod * 19;
        }
    for (int i = 0; i < 4; i++) {
        unsigned __int128 c = s[i] >> 51;
        s[i] &= (unsigned __int128)FE_MASK;
        s[i + 1] += c;
    }
    unsigned __int128 c = s[4] >> 51;
    s[4] &= (unsigned __int128)FE_MASK;
    s[0] += c * 19;
    c = s[0] >> 51;
    s[0] &= (unsigned __int128)FE_MASK;
    s[1] += c;
    for (int i = 0; i < 5; i++) h->v[i] = (int64_t)s[i];
}
static void fe_sq(Fe *h, const Fe *a) { fe_mul(h, a, a); }
static void fe_pow(Fe *h, const Fe *a, const uint8_t exp_le[32]) {
    Fe r; fe_one(&r);
    for (int bit = 254; bit >= 0; bit--) {
        fe_sq(&r, &r);
        if ((exp_le[bit / 8] >> (bit % 8)) & 1) fe_mul(&r, &r, a);
    }
    *h = r;
}
static const uint8_t EXP_P_MINUS_2[32] = { /* p-2 */
    0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f };
static const uint8_t EXP_P1_4[32] = { /* (p-1)/4 */
    0xfb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x1f };
static const uint8_t EXP_P3_8[32] = { /* (p+3)/8 */
    0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f };
static void fe_inv(Fe *h, const Fe *a) { fe_pow(h, a, EXP_P_MINUS_2); }
static void fe_fromint(Fe *h, int64_t x) {
    fe_zero(h);
    if (x >= 0) h->v[0] = x;
    else { Fe t; fe_zero(&t); t.v[0] = -x; fe_neg(h, &t); }
}
static void fe_tobytes(uint8_t out[32], const Fe *a) {
    Fe h = *a;
    fe_carry(&h); fe_carry(&h);
    /* conditional subtract p */
    int64_t t[5];
    t[0] = h.v[0] - (FE_MASK - 18);           /* p limb0 = 2^51-19 */
    for (int i = 1; i < 5; i++) t[i] = h.v[i] - FE_MASK;
    for (int i = 0; i < 4; i++)
        if (t[i] < 0) { t[i] += (int64_t)1 << 51; t[i + 1] -= 1; }
    if (t[4] >= 0) for (int i = 0; i < 5; i++) h.v[i] = t[i];
    uint64_t acc = 0; int accbits = 0, oi = 0;
    for (int i = 0; i < 5; i++) {
        acc |= (uint64_t)h.v[i] << accbits;
        accbits += 51;
        while (accbits >= 8) {
            out[oi++] = acc & 0xff;
            acc >>= 8; accbits -= 8;
        }
    }
    if (oi < 32) out[oi] = acc & 0xff;
}
static void fe_frombytes(Fe *h, const uint8_t in[32]) {
    uint8_t buf[32];
    memcpy(buf, in, 32);
    buf[31] &= 0x7f;
    uint64_t acc = 0; int accbits = 0, ii = 0;
    for (int i = 0; i < 5; i++) {
        while (accbits < 51 && ii < 32) {
            acc |= (uint64_t)buf[ii++] << accbits;
            accbits += 8;
        }
        h->v[i] = (int64_t)(acc & (uint64_t)FE_MASK);
        acc >>= 51; accbits -= 51;
    }
    fe_carry(h);
}
static int fe_isnegative(const Fe *a) {
    uint8_t b[32]; fe_tobytes(b, a); return b[0] & 1;
}
static int fe_equal(const Fe *a, const Fe *b) {
    uint8_t x[32], y[32];
    fe_tobytes(x, a); fe_tobytes(y, b);
    return memcmp(x, y, 32) == 0;
}
static int fe_iszero(const Fe *a) {
    uint8_t x[32]; fe_tobytes(x, a);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= x[i];
    return acc == 0;
}

/* ---------------- points (extended coordinates) ---------------- */
typedef struct { Fe X, Y, Z, T; } Ge;
static Fe g_d, g_d2, g_I; /* set by ed25519_verify before use */

static void ge_identity(Ge *p) {
    fe_zero(&p->X); fe_one(&p->Y); fe_one(&p->Z); fe_zero(&p->T);
}
static void ge_add(Ge *r, const Ge *p, const Ge *q) {
    Fe A, B, C, D, E, F, G, H, t1, t2;
    fe_sub(&t1, &p->Y, &p->X); fe_sub(&t2, &q->Y, &q->X); fe_mul(&A, &t1, &t2);
    fe_add(&t1, &p->Y, &p->X); fe_add(&t2, &q->Y, &q->X); fe_mul(&B, &t1, &t2);
    fe_mul(&t1, &p->T, &q->T); fe_mul(&C, &t1, &g_d2);
    fe_mul(&t1, &p->Z, &q->Z); fe_add(&D, &t1, &t1);
    fe_sub(&E, &B, &A); fe_sub(&F, &D, &C); fe_add(&G, &D, &C); fe_add(&H, &B, &A);
    fe_mul(&r->X, &E, &F); fe_mul(&r->Y, &G, &H);
    fe_mul(&r->T, &E, &H); fe_mul(&r->Z, &F, &G);
}
static void ge_dbl(Ge *r, const Ge *p) {
    Fe A, B, C, D, E, F, G, H, t;
    fe_sq(&A, &p->X);
    fe_sq(&B, &p->Y);
    fe_sq(&t, &p->Z); fe_add(&C, &t, &t);
    fe_neg(&D, &A);
    fe_add(&t, &p->X, &p->Y); fe_sq(&E, &t); fe_sub(&E, &E, &A); fe_sub(&E, &E, &B);
    fe_add(&G, &D, &B);
    fe_sub(&F, &G, &C);
    fe_sub(&H, &D, &B);
    fe_mul(&r->X, &E, &F); fe_mul(&r->Y, &G, &H);
    fe_mul(&r->T, &E, &H); fe_mul(&r->Z, &F, &G);
}
static void ge_scalarmult(Ge *r, const Ge *p, const uint8_t scalar_le[32]) {
    Ge acc; ge_identity(&acc);
    for (int bit = 255; bit >= 0; bit--) {
        ge_dbl(&acc, &acc);
        if ((scalar_le[bit / 8] >> (bit % 8)) & 1) ge_add(&acc, &acc, p);
    }
    *r = acc;
}
/* Decode compressed point; reject non-canonical y and bad x. */
static int ge_decode(Ge *p, const uint8_t in[32]) {
    Fe y; fe_frombytes(&y, in);
    uint8_t canon[32]; fe_tobytes(canon, &y);
    uint8_t masked[32]; memcpy(masked, in, 32); masked[31] &= 0x7f;
    if (memcmp(canon, masked, 32) != 0) return 0; /* y >= p */
    int sign = in[31] >> 7;
    Fe y2, u, v, w, x, x2, one;
    fe_one(&one);
    fe_sq(&y2, &y);
    fe_sub(&u, &y2, &one);                 /* u = y^2 - 1 */
    fe_mul(&v, &y2, &g_d); fe_add(&v, &v, &one); /* v = d*y^2 + 1 */
    fe_inv(&w, &v); fe_mul(&w, &u, &w);    /* w = u/v */
    fe_pow(&x, &w, EXP_P3_8);
    fe_sq(&x2, &x);
    if (!fe_equal(&x2, &w)) {
        fe_mul(&x, &x, &g_I);
        fe_sq(&x2, &x);
        if (!fe_equal(&x2, &w)) return 0;
    }
    if (fe_iszero(&x) && sign) return 0;
    if (fe_isnegative(&x) != sign) fe_neg(&x, &x);
    p->X = x; p->Y = y; fe_one(&p->Z); fe_mul(&p->T, &x, &y);
    return 1;
}
static int ge_equal(const Ge *p, const Ge *q) {
    Fe a, b;
    fe_mul(&a, &p->X, &q->Z); fe_mul(&b, &q->X, &p->Z);
    if (!fe_equal(&a, &b)) return 0;
    fe_mul(&a, &p->Y, &q->Z); fe_mul(&b, &q->Y, &p->Z);
    return fe_equal(&a, &b);
}

/* ---------------- scalar helpers ---------------- */
static const uint8_t GROUP_L[32] = { /* 2^252 + 27742317777372353535851937790883648493 */
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10 };
static int scalar_lt_l(const uint8_t s[32]) {
    for (int i = 31; i >= 0; i--) {
        if (s[i] != GROUP_L[i]) return s[i] < GROUP_L[i];
    }
    return 0; /* equal is not < */
}
static void reduce_mod_l(uint8_t out[32], const uint8_t in[64]) {
    uint8_t rem[32];
    memset(rem, 0, sizeof(rem));
    for (int bit = 511; bit >= 0; bit--) {
        int carry = (in[bit / 8] >> (bit % 8)) & 1;
        for (int i = 0; i < 32; i++) {
            int nc = rem[i] >> 7;
            rem[i] = (uint8_t)((rem[i] << 1) | carry);
            carry = nc;
        }
        if (!scalar_lt_l(rem)) {
            int borrow = 0;
            for (int i = 0; i < 32; i++) {
                int v = rem[i] - GROUP_L[i] - borrow;
                rem[i] = (uint8_t)v;
                borrow = v < 0;
            }
        }
    }
    memcpy(out, rem, 32);
}

int ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len,
                   const uint8_t sig[64]) {
    if (!pub || !sig || (!msg && len > 0)) return 0;
    if (!scalar_lt_l(sig + 32)) return 0;   /* S must be in [0, L) */
    /* curve constants from spec: d = -121665/121666, I = sqrt(-1) */
    Fe num, den, two;
    fe_fromint(&num, -121665);
    fe_fromint(&den, 121666);
    fe_inv(&den, &den);
    fe_mul(&g_d, &num, &den);
    fe_add(&g_d2, &g_d, &g_d);
    fe_fromint(&two, 2);
    fe_pow(&g_I, &two, EXP_P1_4);

    Ge A, R, B;
    if (!ge_decode(&A, pub)) return 0;
    if (!ge_decode(&R, sig)) return 0;
    static const uint8_t basepoint[32] = {
        0x58,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
        0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66 };
    if (!ge_decode(&B, basepoint)) return 0;

    Sha512 s; sha512_init(&s);
    sha512_update(&s, sig, 32);
    sha512_update(&s, pub, 32);
    if (len) sha512_update(&s, msg, len);
    uint8_t hash[64]; sha512_final(&s, hash);
    uint8_t k[32]; reduce_mod_l(k, hash);

    Ge lhs, ka, rhs;
    ge_scalarmult(&lhs, &B, sig + 32);      /* [S]B */
    ge_scalarmult(&ka, &A, k);              /* [k]A */
    ge_add(&rhs, &R, &ka);                  /* R + [k]A */
    return ge_equal(&lhs, &rhs);
}
