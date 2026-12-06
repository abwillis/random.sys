/* include/rnd_pool.h -- ChaCha20 fast-key-erasure generator for RANDOM$.
 *
 * Portable C (host-testable).  The caller serialises access: the OS/2
 * strategy layer wraps every call in a KEE spinlock.
 */
#ifndef RND_POOL_H
#define RND_POOL_H

/* Ring-0 builds force-include Dev32lib.h (-fi=Dev32lib.h), which already
 * defines size_t and offsetof.  <stddef.h> would resolve to the MiniDDK
 * base\h copy (it precedes the Watcom headers on the include path) and
 * redefine both, so it is only pulled in for host builds. */
#ifndef RND_RING0
#include <stddef.h>
#endif

typedef unsigned long rnd_u32;      /* 32 bits on wcc386 and ILP32/LLP64;
                                     * masked where it matters on LP64 hosts */

/* RFC 8439 ChaCha20 block: key[8], 32-bit block counter, nonce[3]. */
void rnd_chacha20_block(const rnd_u32 key[8], rnd_u32 counter,
                        const rnd_u32 nonce[3], unsigned char out[64]);

struct rnd_pool {
    rnd_u32 key[8];
    rnd_u32 nonce[3];       /* nonce[0..1] = 64-bit request counter */
    unsigned long seeded;   /* number of rnd_pool_mix() calls */
};

void rnd_pool_init(struct rnd_pool *p);

/* XOR caller data into the key, then ratchet.  No entropy is credited. */
void rnd_pool_mix(struct rnd_pool *p, const void *data, size_t len);

/* Fill out[0..len).  Rekeys from the keystream afterwards (fast key
 * erasure), so a later state compromise cannot recover earlier output. */
void rnd_pool_generate(struct rnd_pool *p, void *out, size_t len);

#endif /* RND_POOL_H */
