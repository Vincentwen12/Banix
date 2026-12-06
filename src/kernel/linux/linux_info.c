/*
 * Banix -- Linux ABI: time / information syscalls (phase 7, S2-14)
 *
 * Six handlers, all of them reversible and non-panicking: a bad user pointer
 * becomes -EFAULT, an unknown clock id becomes -EINVAL, and there is no path
 * from here to panic().
 *
 * Honest limitations, stated here rather than discovered later by a test:
 *   - There is NO wall clock.  CLOCK_REALTIME and CLOCK_MONOTONIC are both
 *     "time since boot", so `date` would print 1970 + uptime.  glibc and python
 *     only need "time moves forward and is consistent", which this satisfies.
 *   - nanosleep has a 1-tick (10 ms) resolution, is implemented by yielding
 *     until the deadline (Banix has no timer sleep queue for kernel threads),
 *     and never returns -EINTR: it does not look at pending signals and leaves
 *     *rem untouched.  Callers that need interruption handling must round-trip.
 *   - getrandom has NO entropy source: it is a TSC-seeded xorshift64 stream, so
 *     it is explicitly NOT cryptographically secure (see the comment below).
 */

#include <kernel/linux_info.h>

#include <stddef.h>
#include <stdint.h>

#include <kernel/io.h>          /* rdtsc() */
#include <kernel/kstring.h>     /* memcpy / memset */
#include <kernel/pmm.h>         /* pmm_stats() */
#include <kernel/sched.h>       /* sched_current / sched_thread_count / sched_yield */
#include <kernel/syscall_k.h>   /* copy_to_user / copy_from_user */
#include <kernel/timer.h>       /* timer_ticks / timer_ms / timer_hz */

/* ------------------------------------------------------------------ helpers */

/* ticks -> nanoseconds; hz == 0 means "timer not initialised yet" -> 0 ns. */
uint64_t linux_uptime_ns(void)
{
    const uint32_t hz = timer_hz();

    if (hz == 0)
        return 0;
    return timer_ticks() * (1000000000ull / (uint64_t)hz);
}

static void fill_timespec(struct linux_timespec *ts, uint64_t ns)
{
    ts->tv_sec = (int64_t)(ns / 1000000000ull);
    ts->tv_nsec = (int64_t)(ns % 1000000000ull);
}

/* ------------------------------------------------------------------ 228 */

long linux_sys_clock_gettime(uint64_t clockid, uint64_t tp,
                             uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct linux_timespec ts;
    (void)a3; (void)a4; (void)a5; (void)a6;

    if (tp == 0)
        return -LINUX_EFAULT;
    if (clockid != LINUX_CLOCK_REALTIME && clockid != LINUX_CLOCK_MONOTONIC)
        return -LINUX_EINVAL;               /* no other clock id is supported */

    fill_timespec(&ts, linux_uptime_ns());
    if (copy_to_user((void *)(uintptr_t)tp, &ts, sizeof ts) != 0)
        return -LINUX_EFAULT;
    return 0;
}

/* ------------------------------------------------------------------ 96 */

long linux_sys_gettimeofday(uint64_t tv, uint64_t tz,
                            uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct linux_timeval v;
    const uint64_t ns = linux_uptime_ns();
    (void)tz; (void)a3; (void)a4; (void)a5; (void)a6;

    /*
     * Linux allows tv == NULL only when it is the timezone that is wanted; glibc
     * always passes a real buffer, so refusing NULL is the safer behaviour for
     * an ABI that has no timezone support at all.  tz, if given, is ignored
     * (Linux reports "no timezone information" the same way).
     */
    if (tv == 0)
        return -LINUX_EFAULT;

    v.tv_sec = (int64_t)(ns / 1000000000ull);
    v.tv_usec = (int64_t)((ns % 1000000000ull) / 1000ull);
    if (copy_to_user((void *)(uintptr_t)tv, &v, sizeof v) != 0)
        return -LINUX_EFAULT;
    return 0;
}

/* ------------------------------------------------------------------ 35 */

long linux_sys_nanosleep(uint64_t req, uint64_t rem,
                         uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct linux_timespec r;
    uint64_t want_ms;
    uint64_t start;
    (void)rem; (void)a3; (void)a4; (void)a5; (void)a6;

    if (req == 0)
        return -LINUX_EFAULT;
    if (copy_from_user(&r, (const void *)(uintptr_t)req, sizeof r) != 0)
        return -LINUX_EFAULT;
    if (r.tv_sec < 0 || r.tv_nsec < 0 || r.tv_nsec >= 1000000000ll)
        return -LINUX_EINVAL;

    want_ms = (uint64_t)r.tv_sec * 1000ull + (uint64_t)r.tv_nsec / 1000000ull;
    if (want_ms == 0)
        return 0;                            /* sub-millisecond: nothing to do */

    start = timer_ms();
    /*
     * Yield until the deadline.  No signal check (documented above), and no
     * busy spin: sched_yield() hands the CPU to whoever is runnable, so a
     * 10 ms-granularity sleep costs no CPU time to the sleeper.
     */
    while ((timer_ms() - start) < want_ms)
        sched_yield();
    return 0;
}

/* ------------------------------------------------------------------ 63 */

/* copy at most 64 bytes into a 65-byte field, always NUL terminated */
static void put_uts_field(char *dst, const char *src)
{
    size_t i = 0;

    while (src[i] != '\0' && i < 64u) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

long linux_sys_uname(uint64_t buf,
                     uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct linux_utsname u;
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;

    if (buf == 0)
        return -LINUX_EFAULT;

    memset(&u, 0, sizeof u);
    /*
     * sysname MUST be "Linux": glibc checks it in uname() users (and some
     * configure scripts refuse to run otherwise).  machine must be "x86_64" for
     * the same reason.  release/version are free-form; they describe Banix.
     */
    put_uts_field(u.sysname, "Linux");
    put_uts_field(u.nodename, "banix");
    put_uts_field(u.release, "6.0.0-banix");
    put_uts_field(u.version, "#1 SMP Banix");
    put_uts_field(u.machine, "x86_64");
    put_uts_field(u.domainname, "(none)");

    if (copy_to_user((void *)(uintptr_t)buf, &u, sizeof u) != 0)
        return -LINUX_EFAULT;
    return 0;
}

/* ------------------------------------------------------------------ 318 */

/*
 * xorshift64* state.  Seeded from the TSC once; advanced on every call.
 *
 * *** NOT CRYPTOGRAPHICALLY SECURE ***  Banix has no entropy source: no RDRAND,
 * no interrupt-timing pool, and no /dev/random backing.  This stream is fine for
 * ASLR seeds, hash-table salts and test data (which is all the dynamic loader
 * and python's startup want) but it is fully predictable from the boot TSC.
 * Anything that needs real randomness must not use this, and the comment is here
 * so that fact cannot be missed later.
 */
static uint64_t g_rand_state;
static int      g_rand_seeded;

static uint64_t xorshift64star(void)
{
    uint64_t x = g_rand_state;

    if (!g_rand_seeded) {
        /* TSC via inline asm -- this repo has no rdtsc() helper, so do NOT call
         * one. Mixed with the tick counter: distinct across boots, NOT secret. */
        uint32_t lo = 0, hi = 0;

        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        g_rand_state = (((uint64_t)hi << 32) | (uint64_t)lo)
                       ^ (timer_ticks() << 17) ^ 0x9E3779B97F4A7C15ull;
        if (g_rand_state == 0)
            g_rand_state = 0x2545F4914F6CDD1Dull;
        g_rand_seeded = 1;
        x = g_rand_state;
    }

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rand_state = x;
    return x * 0x2545F4914F6CDD1Dull;
}

long linux_sys_getrandom(uint64_t buf, uint64_t buflen, uint64_t flags,
                         uint64_t a4, uint64_t a5, uint64_t a6)
{
    uint8_t  chunk[64];
    uint8_t *dst = (uint8_t *)(uintptr_t)buf;
    uint64_t left = buflen;
    (void)a4; (void)a5; (void)a6;
    (void)flags;                             /* GRND_* accepted and ignored */

    if (buflen == 0)
        return 0;
    if (buf == 0)
        return -LINUX_EFAULT;

    while (left > 0) {
        size_t n = (left > sizeof chunk) ? sizeof chunk : (size_t)left;
        uint64_t v = xorshift64star();

        for (size_t i = 0; i < n; i++) {
            chunk[i] = (uint8_t)(v & 0xFFu);
            v >>= 8;
            if ((i & 7u) == 7u)
                v = xorshift64star();
        }
        if (copy_to_user(dst, chunk, n) != 0)
            return -LINUX_EFAULT;
        dst += n;
        left -= n;
    }
    return (long)buflen;                     /* Linux returns the byte count */
}

/* ------------------------------------------------------------------ 99 */

long linux_sys_sysinfo(uint64_t buf,
                       uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct pmm_stats st;
    struct linux_sysinfo si;
    uint32_t procs;
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;

    if (buf == 0)
        return -LINUX_EFAULT;

    memset(&si, 0, sizeof si);
    pmm_stats(&st);

    si.uptime = (int64_t)(timer_ms() / 1000ull);
    si.loads[0] = si.loads[1] = si.loads[2] = 0;      /* no load accounting */
    si.totalram = st.total_pages * 4096ull;
    si.freeram = st.free_pages * 4096ull;
    si.sharedram = 0;                                 /* no shm accounting */
    si.bufferram = 0;
    si.totalswap = 0;                                 /* no swap, honestly 0 */
    si.freeswap = 0;

    procs = sched_thread_count();
    si.procs = (procs > 0xFFFFu) ? 0xFFFFu : (uint16_t)procs;
    si.totalhigh = 0;
    si.freehigh = 0;
    si.mem_unit = 1;                                  /* values above are bytes */

    if (copy_to_user((void *)(uintptr_t)buf, &si, sizeof si) != 0)
        return -LINUX_EFAULT;
    return 0;
}
