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
 * One binary can also answer to several names.  At the first INIT the
 * driver appends extra device headers to the file's header chain (a
 * character driver may hold one header per device: PDD Reference,
 * "Pointer to Next Device Header").  All headers share the Strategy entry
 * and therefore the one pool.  This is OFF unless /MULTI is on the
 * DEVICE= line (a boot hang was seen with it unconditionally on).  With
 * /MULTI the other $-name is added; /MULTI /PLAIN also adds RANDOM and
 * URANDOM, which then shadow any extension-less file or directory of that
 * name in every path.  Whether the kernel follows a chain extended during
 * the first INIT is not established; the "INIT n" log lines show it.
 *
 * /NOJIT skips the INIT-time CPUID jitter collector (for bisecting).
 *
 * Entropy, beyond the sources above: CPUID-timing jitter at INIT, and the
 * TSC of every Strategy call folded into a small buffer that the next READ
 * mixes in.  RDSEED is drawn on every 16th READ when present.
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

#define RND_ROTL32(x,n) ((((x) << (n)) | ((x) >> (32 - (n)))) & 0xFFFFFFFFUL)

/* INIT-time jitter collector: CPUID timing samples, folded into 16 words. */
#define RND_JITTER_SAMPLES  1024

/* Extra device headers appended to the Drv32 Header at the first INIT.
 * The storage is in os2/rnd_xhdr.asm, inside _HEADER16, so that every
 * header stays below _Data16End and inside the 16-bit data selector's
 * reach (RANDOM.map: Header 0001:0000, _Data16End 0001:0024, while _BSS
 * starts at 0001:02FC).  Keep these two in step with rnd_xhdr.asm. */
#define RND_XHDR_MAX    3
#define RND_XHDR_SIZE   0x20

static struct rnd_pool g_pool;
static SpinLock_t g_lock;
static int g_ready;
static int g_has_cpuid, g_has_tsc, g_has_rdrand, g_has_rdseed;
static unsigned int g_init_count;
static int g_no_jitter;

extern unsigned char RndXHdr[RND_XHDR_MAX * RND_XHDR_SIZE];
#pragma aux RndXHdr "*";
extern char _Data16End[];
#pragma aux _Data16End "*";

/* Compile-time check: a header must fit its rnd_xhdr.asm slot. */
typedef char rnd_xhdr_fits[(sizeof(DEV_HEADER) <= RND_XHDR_SIZE) ? 1 : -1];

static unsigned int g_xhdr_count;

/* Strategy-call timing fold: written on every request, mixed on READ. */
static unsigned long g_evfold[8];
static unsigned long g_evcount, g_evmixed;
static unsigned long g_reads;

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

/* RDTSC, low 32 bits only: for short deltas, where folding would mix the
 * slowly changing high half into the difference. */
static unsigned long hw_rdtsc_lo(void);
#pragma aux hw_rdtsc_lo =   \
    0x0F 0x31               /* rdtsc          */ \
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
    g_has_cpuid = 1;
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

/* Collect a small per-request sample: TSC plus up to two RDRAND words.
 * Every 16th call the second word comes from RDSEED (falls back to RDRAND
 * when RDSEED is absent or keeps failing). */
static unsigned int rnd_sample(unsigned long *buf, int want_seed)
{
    unsigned int n = 0;

    buf[n++] = rnd_tsc();
    if (rnd_hw_word(&buf[n], 0))
        n++;
    if ((want_seed && rnd_hw_word(&buf[n], 1)) || rnd_hw_word(&buf[n], 0))
        n++;
    return n;
}

/* Record the timing of one Strategy call.  No lock: the kernel serialises
 * 16-bit Strategy entries, and a lost or torn update can only add noise. */
static void rnd_note_event(unsigned int tag)
{
    unsigned long t = g_has_tsc ? hw_rdtsc_lo() : g_evcount;
    unsigned int s = (unsigned int)(g_evcount & 7);

    g_evfold[s] = RND_ROTL32(g_evfold[s], 7) ^ t ^ ((unsigned long)tag << 24);
    g_evcount++;
}

/* CPUID-timing jitter (the jitterentropy idea, small scale).  CPUID is
 * serialising and its latency varies with microcode, cache and, under a
 * hypervisor, the VM exit it causes.  Second differences of the TSC are
 * folded into 16 words; no entropy is credited, so a quiet CPU only makes
 * this contribute less. */
static void rnd_jitter_collect(void)
{
    unsigned long fold[16];
    unsigned long r[4];
    unsigned long prev, now, d, prevd = 0;
    unsigned int i;

    if (!g_has_tsc || !g_has_cpuid)
        return;
    for (i = 0; i < 16; i++)
        fold[i] = 0;
    prev = hw_rdtsc_lo();
    for (i = 0; i < RND_JITTER_SAMPLES; i++) {
        hw_cpuid(0, 0, r);
        now = hw_rdtsc_lo();
        d = (now - prev) & 0xFFFFFFFFUL;
        prev = now;
        fold[i & 15] = RND_ROTL32(fold[i & 15], 5) ^ ((d - prevd) & 0xFFFFFFFFUL);
        prevd = d;
    }
    rnd_pool_mix(&g_pool, fold, sizeof(fold));
    for (i = 0; i < 16; i++)
        fold[i] = 0;
    r[0] = r[1] = r[2] = r[3] = 0;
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

    if (!g_no_jitter)
        rnd_jitter_collect();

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

/* ---- extra device names ----------------------------------------------- */

static int rnd_upper(int c)
{
    return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

/* Case-insensitive search for a switch such as "/PLAIN" on the DEVICE= line.
 * The switch must end at a blank or at the end of the line. */
static int rnd_has_arg(const char *args, const char *sw)
{
    const char *p, *q, *a;

    if (!args)
        return 0;
    for (p = args; *p; p++) {
        for (a = p, q = sw; *q && rnd_upper(*a) == *q; a++, q++)
            ;
        if (!*q && (*a == 0 || *a == ' ' || *a == '\t'))
            return 1;
    }
    return 0;
}

static int rnd_same_name(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/* Append extra headers to the file's chain, after Drv32's Header.  The
 * kernel finds each next header as SDevProtDS:offset, so every extra header
 * must lie in the same object as Header (object 1, Header at offset 0).
 * FlatToFar16 gives the selector:offset; anything else is refused and the
 * driver keeps its single name.  Each header is filled completely before
 * the previous one is pointed at it.  Returns the number appended. */
static unsigned int rnd_link_headers(int plain)
{
    static const char *const names[4] = {
        "RANDOM$", "URANDOM$", "RANDOM", "URANDOM"
    };
    DEV_HEADER *prev = &Header;
    ULONG hdr16, x16, end16;
    unsigned int i, k, n = 0;

    hdr16 = CastFar16ToULONG(FlatToFar16(&Header));
    end16 = CastFar16ToULONG(FlatToFar16(_Data16End));
    if ((hdr16 & 0xFFFFUL) != 0 || (end16 >> 16) != (hdr16 >> 16)) {
        dprintf(0, "rnd: Header at %08x, _Data16End at %08x; "
                   "no extra names\n", hdr16, end16);
        return 0;
    }

    for (i = 0; i < 4 && n < RND_XHDR_MAX; i++) {
        DEV_HEADER *h = (DEV_HEADER *)&RndXHdr[n * RND_XHDR_SIZE];
        const unsigned char *src = (const unsigned char *)&Header;
        unsigned char *dst = (unsigned char *)h;

        if (rnd_same_name(names[i], cDevName))
            continue;
        if (i >= 2 && !plain)
            break;

        x16 = CastFar16ToULONG(FlatToFar16(h));
        if ((x16 >> 16) != (hdr16 >> 16) ||
            (x16 & 0xFFFFUL) + sizeof(DEV_HEADER) > (end16 & 0xFFFFUL)) {
            dprintf(0, "rnd: extra header %08x outside %08x..%08x; "
                       "%u extra names\n", x16, hdr16, end16, n);
            break;
        }

        for (k = 0; k < sizeof(DEV_HEADER); k++)
            dst[k] = src[k];
        for (k = 0; k < DEVNAME_SIZE; k++)
            h->abName[k] = ' ';
        for (k = 0; k < DEVNAME_SIZE && names[i][k]; k++)
            h->abName[k] = names[i][k];
        h->ulNextDD = ((ULONG)Header.usDevProtDS << 16) | 0xFFFFUL;

        prev->ulNextDD = ((ULONG)Header.usDevProtDS << 16) | (x16 & 0xFFFFUL);
        prev = h;
        n++;
        dprintf(0, "rnd: chained %s at %04x\n", names[i], x16 & 0xFFFFUL);
    }
    return n;
}

static void StratInit(REQPACKET *prp)
{
    const char *args;

    g_init_count++;
    if (g_ready) {
        /* Only reachable when /MULTI chained extra headers. */
        /* INIT for an appended header: the pool already exists. */
        dprintf(0, "rnd: INIT %u (extra header)\n", g_init_count);
        prp->usStatus = RPDONE;
        return;
    }

    UtSetDriverName(cDevName);
    D32g_DbgLevel = 2;
    D32g_DbgFlags |= D32DBGF_TIMESTAMP;

    args = Far16ToFlat(prp->init_in.szArgs);
    g_no_jitter = rnd_has_arg(args, "/NOJIT");
    rnd_detect_cpu();
    KernAllocSpinLock(&g_lock);
    rnd_initial_seed(args);
    if (rnd_has_arg(args, "/MULTI"))
        g_xhdr_count = rnd_link_headers(rnd_has_arg(args, "/PLAIN"));
    else
        g_xhdr_count = 0;
    dprintf(0, "rnd: INIT %u (%s), %u extra header(s) chained\n",
            g_init_count, cDevName, g_xhdr_count);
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

    /* outside the lock: RDRAND/RDSEED retries */
    ns = rnd_sample(sample, (g_reads++ & 15) == 0);

    KernAcquireSpinLock(&g_lock);
    if (g_evcount != g_evmixed) {
        rnd_pool_mix(&g_pool, g_evfold, sizeof(g_evfold));
        g_evmixed = g_evcount;
    }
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
    rnd_note_event(prp->bCommand);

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

