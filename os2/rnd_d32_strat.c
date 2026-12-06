/* os2/rnd_d32_strat.c -- Drv32 strategy for the RANDOM$ / URANDOM$ device.
 *
 * Character device.  READ returns ChaCha20 output (core/rnd_pool.c), never
 * blocks, and is reseeded on every request from RDTSC and, when the CPU has
 * it, RDRAND.  The initial seed also uses RDSEED and TSC jitter.  WRITE mixes
 * the caller's bytes into the key (no entropy is credited), so a saved seed
 * file can be fed back at boot.
 *
 * Build with -dRND_URANDOM for a second binary named URANDOM$.  Both
 * behave identically, as /dev/random and /dev/urandom do on Linux >= 5.6.
 *
 * Pattern: os2/iwm_d32_strat.c (same Drv32 kit and REQPACKET layout).
 */
#include "Dev32lib.h"
#include "rnd_pool.h"

#ifdef RND_URANDOM
char cDevName[] = "URANDOM$";
#else
char cDevName[] = "RANDOM$";
#endif

/* One transfer never crosses a 4 KB page: the request carries a physical
 * address, and physical contiguity beyond the first page is not assumed.
 * A short count is a legal character-device result; callers loop. */
#define RND_PAGE        0x1000UL

static struct rnd_pool g_pool;
static SpinLock_t g_lock;
static int g_ready;
static int g_has_tsc, g_has_rdrand, g_has_rdseed;

/* ---- CPU entropy sources (32-bit ring 0, wcc386 aux pragmas) ---------- */

static unsigned long hw_has_cpuid(void);
#pragma aux hw_has_cpuid = \
    "pushfd"                \
    "pop  eax"              \
    "mov  ecx, eax"         \
    "xor  eax, 200000h"     \
    "push eax"              \
    "popfd"                 \
    "pushfd"                \
    "pop  eax"              \
    "push ecx"              \
    "popfd"                 \
    "xor  eax, ecx"         \
    "and  eax, 200000h"     \
    value [eax] modify exact [eax ecx];

static void hw_cpuid(unsigned long leaf, unsigned long sub, unsigned long *r);
#pragma aux hw_cpuid =      \
    "cpuid"                 \
    "mov [edi], eax"        \
    "mov [edi+4], ebx"      \
    "mov [edi+8], ecx"      \
    "mov [edi+12], edx"     \
    parm [eax] [ecx] [edi] modify exact [eax ebx ecx edx];

/* RDTSC, folded to 32 bits (high ^ low). */
static unsigned long hw_rdtsc(void);
#pragma aux hw_rdtsc =      \
    0x0F 0x31               /* rdtsc          */ \
    0x31 0xD0               /* xor eax, edx   */ \
    value [eax] modify exact [eax edx];

/* Returns 1 and stores *out on success (CF=1), 0 on failure. */
static unsigned long hw_rdrand(unsigned long *out);
#pragma aux hw_rdrand =     \
    0x0F 0xC7 0xF0          /* rdrand eax     */ \
    0x89 0x01               /* mov [ecx], eax */ \
    0x0F 0x92 0xC0          /* setc al        */ \
    0x0F 0xB6 0xC0          /* movzx eax, al  */ \
    parm [ecx] value [eax] modify exact [eax];

static unsigned long hw_rdseed(unsigned long *out);
#pragma aux hw_rdseed =     \
    0x0F 0xC7 0xF8          /* rdseed eax     */ \
    0x89 0x01               /* mov [ecx], eax */ \
    0x0F 0x92 0xC0          /* setc al        */ \
    0x0F 0xB6 0xC0          /* movzx eax, al  */ \
    parm [ecx] value [eax] modify exact [eax];

static void rnd_detect_cpu(void)
{
    unsigned long r[4];
    unsigned long maxleaf;

    if (!hw_has_cpuid())
        return;
    hw_cpuid(0, 0, r);
    maxleaf = r[0];
    if (maxleaf >= 1) {
        hw_cpuid(1, 0, r);
        g_has_tsc = (r[3] >> 4) & 1;        /* EDX bit 4  */
        g_has_rdrand = (r[2] >> 30) & 1;    /* ECX bit 30 */
    }
    if (maxleaf >= 7) {
        hw_cpuid(7, 0, r);
        g_has_rdseed = (r[1] >> 18) & 1;    /* EBX bit 18 */
    }
}

static int rnd_hw_word(unsigned long *w, int use_seed)
{
    int tries;

    for (tries = 0; tries < 10; tries++) {
        if (use_seed && g_has_rdseed) {
            if (hw_rdseed(w))
                return 1;
        } else if (g_has_rdrand) {
            if (hw_rdrand(w))
                return 1;
        } else {
            return 0;
        }
    }
    return 0;
}

static unsigned long rnd_tsc(void)
{
    static unsigned long fallback;

    return g_has_tsc ? hw_rdtsc() : ++fallback;
}

/* Collect a small per-request sample: TSC plus up to two RDRAND words. */
static unsigned int rnd_sample(unsigned long *buf)
{
    unsigned int n = 0;

    buf[n++] = rnd_tsc();
    if (rnd_hw_word(&buf[n], 0))
        n++;
    if (rnd_hw_word(&buf[n], 0))
        n++;
    return n;
}

static void rnd_initial_seed(const char *args)
{
    unsigned long buf[64];
    unsigned long spin;
    unsigned int i, n, hw = 0;

    rnd_pool_init(&g_pool);

    /* TSC jitter: timing of a data-dependent loop. Weak on its own. */
    for (i = 0; i < 32; i++) {
        unsigned long t0 = rnd_tsc();
        for (spin = 0; spin < (t0 & 0xFF) + 64; spin++)
            t0 ^= spin * 0x9E3779B1UL;
        buf[i] = rnd_tsc() ^ t0;
    }
    rnd_pool_mix(&g_pool, buf, 32 * sizeof(buf[0]));

    n = 0;
    for (i = 0; i < 16; i++)
        if (rnd_hw_word(&buf[n], 1) || rnd_hw_word(&buf[n], 0))
            n++;
    hw = n;
    if (n)
        rnd_pool_mix(&g_pool, buf, n * sizeof(buf[0]));

    if (args && *args) {
        for (n = 0; args[n] && n < 128; n++)
            ;
        rnd_pool_mix(&g_pool, args, n);
    }

    for (i = 0; i < sizeof(buf) / sizeof(buf[0]); i++)
        buf[i] = 0;

    dprintf(0, "rnd: %s ready, tsc=%d rdrand=%d rdseed=%d hwwords=%u\n",
            cDevName, g_has_tsc, g_has_rdrand, g_has_rdseed, hw);
    if (!g_has_rdrand && !g_has_rdseed)
        dprintf(0, "rnd: no RDRAND/RDSEED; seed from TSC only - "
                   "feed a seed file by writing to the device at boot\n");
}

/* ---- strategy commands ------------------------------------------------- */

static USHORT rnd_clip(ULONG addr, USHORT count)
{
    ULONG room = RND_PAGE - (addr & (RND_PAGE - 1));

    return (USHORT)(count > room ? room : count);
}

static void StratInit(REQPACKET *prp)
{
    UtSetDriverName(cDevName);
    D32g_DbgLevel = 2;
    D32g_DbgFlags |= D32DBGF_TIMESTAMP;

    rnd_detect_cpu();
    KernAllocSpinLock(&g_lock);
    rnd_initial_seed(Far16ToFlat(prp->init_in.szArgs));
    g_ready = 1;
    prp->usStatus = RPDONE;
}

static void StratRead(REQPACKET *prp)
{
    unsigned long sample[3];
    unsigned int ns;
    USHORT count;
    void *lin;

    count = prp->io.usCount;
    if (count == 0 || !g_ready) {
        prp->io.usCount = 0;
        return;
    }
    count = rnd_clip(prp->io.ulAddress, count);
    if (Dev32Help_PhysToLin(prp->io.ulAddress, count, &lin)) {
        prp->io.usCount = 0;
        prp->usStatus |= RPERR_GENERAL;
        return;
    }

    ns = rnd_sample(sample);            /* outside the lock: RDRAND retries */

    KernAcquireSpinLock(&g_lock);
    rnd_pool_mix(&g_pool, sample, ns * sizeof(sample[0]));
    rnd_pool_generate(&g_pool, lin, count);
    KernReleaseSpinLock(&g_lock);

    sample[0] = sample[1] = sample[2] = 0;
    prp->io.usCount = count;
}

static void StratWrite(REQPACKET *prp)
{
    USHORT count;
    void *lin;

    count = prp->io.usCount;
    if (count == 0 || !g_ready) {
        prp->io.usCount = 0;
        return;
    }
    count = rnd_clip(prp->io.ulAddress, count);
    if (Dev32Help_PhysToLin(prp->io.ulAddress, count, &lin)) {
        prp->io.usCount = 0;
        prp->usStatus |= RPERR_GENERAL;
        return;
    }

    KernAcquireSpinLock(&g_lock);
    rnd_pool_mix(&g_pool, lin, count);
    KernReleaseSpinLock(&g_lock);

    prp->io.usCount = count;
}

void StrategyHandler(REQPACKET *prp)
{
    prp->usStatus = RPDONE;

    switch (prp->bCommand) {
    case STRATEGY_INIT:
        StratInit(prp);
        break;
    case STRATEGY_READ:
        StratRead(prp);
        break;
    case STRATEGY_WRITE:
    case STRATEGY_WRITEVERIFY:
        StratWrite(prp);
        break;
    case STRATEGY_NDR:
        prp->peek.bData = 0;            /* data is always available */
        break;
    case STRATEGY_OPEN:
    case STRATEGY_CLOSE:
    case STRATEGY_INPUTSTATUS:          /* RPDONE without RPBUSY: ready */
    case STRATEGY_FLUSHINPUT:
    case STRATEGY_OUTPUTSTATUS:
    case STRATEGY_FLUSHOUTPUT:
    case STRATEGY_DEINSTALL:
    case STRATEGY_INITCOMPLETE:
    case STRATEGY_SAVERESTORE:
    case STRATEGY_SHUTDOWN:
        break;
    default:
        prp->usStatus = RPDONE | RPERR | RPERR_BADCOMMAND;
        break;
    }
}

