/* core/rnd_pool.c -- ChaCha20 (RFC 8439) fast-key-erasure generator. */
#include "rnd_pool.h"

#define RND_M32(x)    ((x) & 0xFFFFFFFFUL)
#define RND_ROTL(x,n) RND_M32(((x) << (n)) | (RND_M32(x) >> (32 - (n))))

#define RND_QR(a,b,c,d)                                             \
    a = RND_M32(a + b); d ^= a; d = RND_ROTL(d, 16);                \
    c = RND_M32(c + d); b ^= c; b = RND_ROTL(b, 12);                \
    a = RND_M32(a + b); d ^= a; d = RND_ROTL(d, 8);                 \
    c = RND_M32(c + d); b ^= c; b = RND_ROTL(b, 7)

static void rnd_wipe(void *v, size_t n)
{
    volatile unsigned char *p = (volatile unsigned char *)v;

    while (n--)
        *p++ = 0;
}

void rnd_chacha20_block(const rnd_u32 key[8], rnd_u32 counter,
                        const rnd_u32 nonce[3], unsigned char out[64])
{
    rnd_u32 in[16], x[16];
    int i;

    in[0] = 0x61707865UL;  in[1] = 0x3320646eUL;
    in[2] = 0x79622d32UL;  in[3] = 0x6b206574UL;
    for (i = 0; i < 8; i++)
        in[4 + i] = RND_M32(key[i]);
    in[12] = RND_M32(counter);
    in[13] = RND_M32(nonce[0]);
    in[14] = RND_M32(nonce[1]);
    in[15] = RND_M32(nonce[2]);

    for (i = 0; i < 16; i++)
        x[i] = in[i];
    for (i = 0; i < 10; i++) {
        RND_QR(x[0], x[4], x[ 8], x[12]);
        RND_QR(x[1], x[5], x[ 9], x[13]);
        RND_QR(x[2], x[6], x[10], x[14]);
        RND_QR(x[3], x[7], x[11], x[15]);
        RND_QR(x[0], x[5], x[10], x[15]);
        RND_QR(x[1], x[6], x[11], x[12]);
        RND_QR(x[2], x[7], x[ 8], x[13]);
        RND_QR(x[3], x[4], x[ 9], x[14]);
    }
    for (i = 0; i < 16; i++) {
        rnd_u32 v = RND_M32(x[i] + in[i]);
        out[4 * i + 0] = (unsigned char)(v);
        out[4 * i + 1] = (unsigned char)(v >> 8);
        out[4 * i + 2] = (unsigned char)(v >> 16);
        out[4 * i + 3] = (unsigned char)(v >> 24);
    }
    rnd_wipe(x, sizeof(x));
    rnd_wipe(in, sizeof(in));
}

static rnd_u32 rnd_le32(const unsigned char *b)
{
    return (rnd_u32)b[0] | ((rnd_u32)b[1] << 8) |
           ((rnd_u32)b[2] << 16) | ((rnd_u32)b[3] << 24);
}

static void rnd_next_nonce(struct rnd_pool *p)
{
    p->nonce[0] = RND_M32(p->nonce[0] + 1);
    if (p->nonce[0] == 0)
        p->nonce[1] = RND_M32(p->nonce[1] + 1);
}

/* Replace the key with fresh keystream; the old key is unrecoverable. */
static void rnd_ratchet(struct rnd_pool *p)
{
    unsigned char blk[64];
    int i;

    rnd_chacha20_block(p->key, 0xFFFFFFFFUL, p->nonce, blk);
    rnd_next_nonce(p);
    for (i = 0; i < 8; i++)
        p->key[i] = rnd_le32(blk + 4 * i);
    rnd_wipe(blk, sizeof(blk));
}

void rnd_pool_init(struct rnd_pool *p)
{
    int i;

    for (i = 0; i < 8; i++)
        p->key[i] = 0;
    p->nonce[0] = 0;
    p->nonce[1] = 0;
    p->nonce[2] = 0x52414E44UL;     /* "RAND": domain separation only */
    p->seeded = 0;
}

void rnd_pool_mix(struct rnd_pool *p, const void *data, size_t len)
{
    const unsigned char *s = (const unsigned char *)data;
    size_t i;

    /* Absorb 32 bytes at a time, ratcheting between chunks so long
     * inputs are not just XOR-folded onto each other. */
    while (len) {
        size_t n = len > 32 ? 32 : len;

        for (i = 0; i < n; i++)
            p->key[i >> 2] ^= (rnd_u32)s[i] << (8 * (i & 3));
        rnd_ratchet(p);
        s += n;
        len -= n;
    }
    p->seeded++;
}

void rnd_pool_generate(struct rnd_pool *p, void *out, size_t len)
{
    unsigned char *d = (unsigned char *)out;
    unsigned char blk[64];
    rnd_u32 ctr = 0;
    size_t i, n;

    while (len) {
        rnd_chacha20_block(p->key, ctr++, p->nonce, blk);
        n = len > 64 ? 64 : len;
        for (i = 0; i < n; i++)
            d[i] = blk[i];
        d += n;
        len -= n;
        if (ctr == 0xFFFFFFFFUL) {      /* reserved for the ratchet */
            rnd_next_nonce(p);
            ctr = 0;
        }
    }
    rnd_wipe(blk, sizeof(blk));
    rnd_next_nonce(p);
    rnd_ratchet(p);
}
