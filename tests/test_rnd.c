/* tests/test_rnd.c -- host checks for core/rnd_pool.c. */
#include <stdio.h>
#include <string.h>
#include "rnd_pool.h"

static int fails;

#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } \
                           else printf("ok:   %s\n", msg); } while (0)

int main(void)
{
    /* RFC 8439 section 2.3.2 test vector */
    static const unsigned char expect[64] = {
        0x10,0xf1,0xe7,0xe4,0xd1,0x3b,0x59,0x15,0x50,0x0f,0xdd,0x1f,0xa3,0x20,0x71,0xc4,
        0xc7,0xd1,0xf4,0xc7,0x33,0xc0,0x68,0x03,0x04,0x22,0xaa,0x9a,0xc3,0xd4,0x6c,0x4e,
        0xd2,0x82,0x64,0x46,0x07,0x9f,0xaa,0x09,0x14,0xc2,0xd7,0x05,0xd9,0x8b,0x02,0xa2,
        0xb5,0x12,0x9c,0xd1,0xde,0x16,0x4e,0xb9,0xcb,0xd0,0x83,0xe8,0xa2,0x50,0x3c,0x4e };
    rnd_u32 key[8], nonce[3];
    unsigned char out[64], a[300], b[300];
    struct rnd_pool p1, p2;
    int i, ones;

    for (i = 0; i < 8; i++)
        key[i] = (rnd_u32)(4 * i) | ((rnd_u32)(4 * i + 1) << 8) |
                 ((rnd_u32)(4 * i + 2) << 16) | ((rnd_u32)(4 * i + 3) << 24);
    nonce[0] = 0x09000000UL; nonce[1] = 0x4a000000UL; nonce[2] = 0;
    rnd_chacha20_block(key, 1, nonce, out);
    CHECK(memcmp(out, expect, 64) == 0, "RFC 8439 2.3.2 block vector");

    rnd_pool_init(&p1); rnd_pool_init(&p2);
    rnd_pool_mix(&p1, "seed-A", 6); rnd_pool_mix(&p2, "seed-A", 6);
    rnd_pool_generate(&p1, a, sizeof a); rnd_pool_generate(&p2, b, sizeof b);
    CHECK(memcmp(a, b, sizeof a) == 0, "deterministic for identical seed");

    rnd_pool_generate(&p1, b, sizeof b);
    CHECK(memcmp(a, b, sizeof a) != 0, "successive requests differ");

    rnd_pool_init(&p2); rnd_pool_mix(&p2, "seed-B", 6);
    rnd_pool_generate(&p2, b, sizeof b);
    rnd_pool_init(&p1); rnd_pool_mix(&p1, "seed-A", 6);
    rnd_pool_generate(&p1, a, sizeof a);
    CHECK(memcmp(a, b, sizeof a) != 0, "different seed -> different output");

    ones = 0;
    for (i = 0; i < (int)sizeof a; i++) {
        unsigned v = a[i];
        while (v) { ones += v & 1; v >>= 1; }
    }
    CHECK(ones > 1100 && ones < 1300, "bit balance plausible (300 bytes)");

    /* odd lengths and 1-byte reads */
    rnd_pool_generate(&p1, a, 1);
    rnd_pool_generate(&p1, a, 65);
    CHECK(p1.seeded == 1, "mix count tracked");

    printf(fails ? "FAILED (%d)\n" : "all tests passed\n", fails);
    return fails != 0;
}
