/*
 * Banix -- Linux ABI: time / information syscalls (phase 7, S2-14)
 *
 * This header is deliberately NARROW: it declares the six handlers of the Linux
 * x86-64 "information" group plus the exact on-the-wire struct layouts, so the
 * ABI mapping layer (include/banix/abi.h, not written yet) can register them by
 * Linux number without knowing anything about Banix internals:
 *
 *     clock_gettime(228)  gettimeofday(96)  nanosleep(35)
 *     uname(63)           getrandom(318)    sysinfo(99)
 *
 * HANDLER SHAPE: every handler takes the raw six ABI arguments (uint64_t) and
 * returns a `long`: >= 0 on success, a NEGATIVE Linux errno on failure.  That is
 * the same shape the native Banix handlers use (see src/kernel/exec/proc.c's
 * sys_spawn), so registering them is a one-liner in the dispatcher.
 *
 * ============================ READ THIS BEFORE RETURNING AN ERROR ============================
 * Linux errno numbers are NOT Banix's BANIX_E* numbers.  Measured in this tree:
 *
 *     errno        Linux x86-64     Banix (include/banix/error.h)
 *     EFAULT            14                8
 *     EINVAL            22                5
 *     ENOSYS            38               10
 *
 * The values below are the LINUX ones (that is what a Linux binary compares
 * against), and they are spelled with a LINUX_ prefix precisely so nobody
 * "helpfully" swaps them for BANIX_*.  Mixing the two silently turns -EFAULT
 * into -EBADF and -ENOSYS into -ECHILD; the compiler will not warn.
 * =============================================================================================
 */

#ifndef BANIX_KERNEL_LINUX_INFO_H
#define BANIX_KERNEL_LINUX_INFO_H

#include <stdint.h>

/*
 * Linux errno 常量**不在本头定义** —— 唯一来源是 include/banix/linux.h (L1b 收口)。
 * 本头曾经自带一份 (1/11/14/22/34/38/110), 与 linux_task.h 的 `11u` 和 banix/linux.h 的
 * `14u/22u/38u` 同时存在 ⇒ 硬化集 (-Werror) 因重复定义直接编不过, 而且同一个常量有
 * 两个来源。现在只 include, 不再定义。
 */
#include <banix/linux.h>

/* -------- structs: byte-exact Linux x86-64 layouts --------
 * Every one is asserted at compile time, so a layout regression is a build
 * error instead of a silently mis-filled struct.
 */

/* 6 x 65 bytes, no padding: sysname/nodename/release/version/machine/domainname */
struct linux_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};
_Static_assert(sizeof(struct linux_utsname) == 390, "struct utsname must be 390 bytes");

struct linux_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
_Static_assert(sizeof(struct linux_timespec) == 16, "timespec must be 16 bytes");

struct linux_timeval {
    int64_t tv_sec;
    int64_t tv_usec;
};
_Static_assert(sizeof(struct linux_timeval) == 16, "timeval must be 16 bytes");

/*
 * struct sysinfo: 112 bytes on x86-64 (the last field of the kernel struct is a
 * zero-length tail pad; the 4 bytes at 0x54 are the natural alignment padding
 * before totalhigh, made explicit here so the offsets below are not a guess).
 */
struct linux_sysinfo {
    int64_t  uptime;        /* 0x00 seconds since boot */
    uint64_t loads[3];      /* 0x08 1/5/15 minute load average */
    uint64_t totalram;      /* 0x20 bytes (mem_unit == 1) */
    uint64_t freeram;       /* 0x28 */
    uint64_t sharedram;     /* 0x30 */
    uint64_t bufferram;     /* 0x38 */
    uint64_t totalswap;     /* 0x40 */
    uint64_t freeswap;      /* 0x48 */
    uint16_t procs;         /* 0x50 */
    uint16_t pad;           /* 0x52 */
    uint32_t pad2;          /* 0x54 (alignment) */
    uint64_t totalhigh;     /* 0x58 */
    uint64_t freehigh;      /* 0x60 */
    uint32_t mem_unit;      /* 0x68 = 1 (the values above are already in bytes) */
    uint32_t pad3;          /* 0x6C */
};
_Static_assert(sizeof(struct linux_sysinfo) == 112, "struct sysinfo must be 112 bytes");

/* clock ids accepted by clock_gettime (others -> -EINVAL) */
#define LINUX_CLOCK_REALTIME  0
#define LINUX_CLOCK_MONOTONIC 1

/* getrandom flags: accepted and ignored (no entropy source exists here) */
#define LINUX_GRND_NONBLOCK 0x0001u
#define LINUX_GRND_RANDOM   0x0002u

/*
 * Handlers (six raw ABI args, negative Linux errno on failure).
 * User pointers are validated with copy_to_user/copy_from_user, so a bad
 * pointer yields -EFAULT and never a kernel fault.
 */
long linux_sys_clock_gettime(uint64_t clockid, uint64_t tp,
                             uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);
long linux_sys_gettimeofday(uint64_t tv, uint64_t tz,
                            uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);
long linux_sys_nanosleep(uint64_t req, uint64_t rem,
                         uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);
long linux_sys_uname(uint64_t buf,
                     uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);
long linux_sys_getrandom(uint64_t buf, uint64_t buflen, uint64_t flags,
                         uint64_t a4, uint64_t a5, uint64_t a6);
long linux_sys_sysinfo(uint64_t buf,
                       uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);

/*
 * TICK UNIT (asked for explicitly, and it is load-bearing for every value here):
 *
 *   kmain.c calls timer_init(100)  =>  timer_hz() == 100  =>  1 tick = 10 ms
 *                                                        =>  1 tick = 10,000,000 ns
 *
 * All conversions below go through timer_hz() at run time rather than baking in
 * 100, so a future HZ change cannot make the clock silently wrong (it would only
 * change the resolution).  timer_ms() is the tick count scaled by the driver, so
 * milliseconds are exact at HZ=100; the nanosecond remainder is therefore always
 * a multiple of 10,000,000 ns at the current HZ.
 */
#define LINUX_TICK_NS_AT_HZ100 10000000ull

/* uptime in nanoseconds, derived from the tick counter (0 before timer_init). */
uint64_t linux_uptime_ns(void);

#endif /* BANIX_KERNEL_LINUX_INFO_H */
