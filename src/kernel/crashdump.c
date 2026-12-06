/*
 * Banix — 崩溃转储 (阶段 2)
 *
 * 三条铁律见 include/kernel/crashdump.h: 不分配内存 / 不取锁 / 不依赖堆。
 * 本文件里没有任何分配、没有自旋锁、也没有对 kprintf 的调用;
 * 所有输出都经 panic_raw_puts() -> serial_write() (轮询, 无锁, 绕过 sink 列表)。
 *
 * 转储顺序 (验收脚本可能按此解析, 不要随意调换):
 *   === BANIX CRASH DUMP v1 ===
 *   reason: <原因字符串>
 *   vector: <向量> (<名字>) error=<错误码>        [或: 无异常帧]
 *   15 个通用寄存器 (rax..r15, 由 struct regs 逐个打)
 *   rip=.. cs=.. rflags=..                       (来自 struct regs)
 *   rsp=.. rbp=..                                (现场读: mov %%rsp / mov %%rbp)
 *   frame=.. size=.. fault_rsp=..                (推导: frame+sizeof(struct regs), 仅 ring0)
 *   cr0=.. cr2=.. cr3=.. cr4=.. efer=..
 *   backtrace: rbp chain ...                     (最多 32 帧, 每一步解引用前校验)
 *   pmm: ...  / heap: ...
 *   === END CRASH DUMP ===
 */

#include <kernel/crashdump.h>
#include <kernel/isr.h>
#include <kernel/io.h>
#include <kernel/serial.h>
#include <kernel/bootinfo.h>

#include <stddef.h>
#include <stdint.h>

/*
 * 链接期由 mm/paging.c 提供。这里刻意只做前置声明 (没有 paging.h 可依赖),
 * 并加 weak: mm/paging.c 还没落地时也不会让 --no-undefined 链接失败;
 * 真实现一旦出现会自动取代它。只有 crashdump_set_paging_ready() 之后才会调用。
 */
extern uint64_t paging_translate(uint64_t virt) __attribute__((weak));

/* linker.ld 提供的内核镜像虚拟跨度 (__kernel_start..__kernel_end),
   用于校验帧指针是否落在内核映像/栈所在的可信区域内。纯符号地址, 无副作用。 */
extern const char __kernel_start[];
extern const char __kernel_end[];

/* 无锁发布的快照 (见 crashdump.h 的 magic cookie 协议) */
volatile struct crashdump_snapshot g_crashdump_snapshot;

static volatile int g_paging_ready;
static volatile int g_in_dump;

/* 阶段 1 契约: struct regs 必须与 isr.S 的压栈严格对应。本文件用它推导 fault_rsp。 */
_Static_assert(sizeof(struct regs) == 20 * sizeof(uint64_t),
               "struct regs 必须与 isr.S 的压栈顺序一致 (20 个 qword)");

/* ------------------------------------------------------------------ 初始化 */

void crashdump_init(void)
{
    g_paging_ready = 0;
    g_in_dump = 0;

    /* .bss 本来已清零, 这里显式标注"快照不可信", 免得引导早期的意外崩溃
       把一片零读成"pmm: total=0 free=0"这种看似成功的输出。 */
    g_crashdump_snapshot.magic = 0;
    g_crashdump_snapshot.pmm_total_pages = 0;
    g_crashdump_snapshot.pmm_free_pages = 0;
    g_crashdump_snapshot.heap_used_bytes = 0;
    g_crashdump_snapshot.heap_free_bytes = 0;
    g_crashdump_snapshot.heap_alloc_count = 0;
}

void crashdump_set_paging_ready(void)
{
    g_paging_ready = 1;
}

int crashdump_paging_ready(void)
{
    return g_paging_ready;
}

/* ------------------------------------------------------------------ 无锁原始输出 */

void panic_raw_puts(const char *s)
{
    if (s == NULL)
        return;

    size_t n = 0;
    while (s[n] != '\0')
        n++;
    serial_write(s, n);   /* 轮询 LSB, 无锁, 不经过 console sink 列表 */
}

/* ------------------------------------------------------------------ 栈行缓冲
 * 固定 192 字节的栈缓冲, 超长截断。不用 kvprintf, 也就没有任何格式化依赖。
 */

#define RB_CAP 192u

struct rb {
    char   b[RB_CAP];
    size_t n;
};

static void rb_reset(struct rb *rb)
{
    rb->n = 0;
}

static void rb_ch(struct rb *rb, char c)
{
    if (rb->n + 1 < RB_CAP)   /* 始终给 NUL 留一个字节 */
        rb->b[rb->n++] = c;
}

static void rb_str(struct rb *rb, const char *s)
{
    if (s == NULL)
        s = "(null)";
    while (*s != '\0')
        rb_ch(rb, *s++);
}

/* 固定宽度十六进制, 带 0x 前缀; digits 限定 [1,16] */
static void rb_hex(struct rb *rb, uint64_t v, int digits)
{
    static const char d[] = "0123456789abcdef";

    if (digits < 1 || digits > 16)
        digits = 16;

    rb_str(rb, "0x");
    for (int i = digits - 1; i >= 0; i--)
        rb_ch(rb, d[(v >> (4 * i)) & 0xf]);
}

static void rb_dec(struct rb *rb, uint64_t v)
{
    char tmp[24];
    int n = 0;

    if (v == 0)
        tmp[n++] = '0';
    while (v != 0) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    while (n > 0)
        rb_ch(rb, tmp[--n]);
}

static void rb_flush(struct rb *rb)
{
    rb_ch(rb, '\n');
    rb->b[rb->n] = '\0';
    panic_raw_puts(rb->b);
    rb_reset(rb);
}

/* ------------------------------------------------------------------ 地址合法性
 * 回溯的防二次缺页判据, 全部在解引用之前检查 (见 bt_walk)。
 */

/* 高半区规范地址: bit47..63 必须全 1 */
#define CRASHDUMP_ADDR_KERNEL_BASE 0xffff800000000000ULL

/* HHDM 上界余量 (启发式): 覆盖映射范围, 又不至于吞掉整个高半区 */
#define CRASHDUMP_HHDM_SPAN (64ULL << 30)

/* 帧指针相对当前 rsp 的绝对上界。内核栈只有 64 KiB, 1 MiB 已经很宽松 */
#define CRASHDUMP_BT_MAX_SPAN (1ULL << 20)

/* 回溯帧数上限, 防止损坏的链把转储拖死 */
#define CRASHDUMP_BT_MAX_FRAMES 32

static int addr_is_canonical_high(uint64_t a)
{
    return a >= CRASHDUMP_ADDR_KERNEL_BASE;
}

static int addr_in_kernel_span(uint64_t a)
{
    uint64_t s = (uint64_t)(uintptr_t)__kernel_start;
    uint64_t e = (uint64_t)(uintptr_t)__kernel_end;

    return (e > s) && a >= s && a < e;
}

static int addr_in_hhdm(uint64_t a)
{
    /* HHDM 基址来自 bootinfo (纯 .bss 读, 无锁、无分配)。
       未采集到 HHDM 时返回 0: 此时合法性只靠"内核跨度"一条, 更保守, 不会误放行。 */
    if (!g_bootinfo.hhdm_available)
        return 0;

    uint64_t base = g_bootinfo.hhdm_offset;
    if (base == 0 || !addr_is_canonical_high(base))
        return 0;

    return a >= base && (a - base) < CRASHDUMP_HHDM_SPAN;
}

/* ------------------------------------------------------------------ 回溯 */

static void bt_bad(struct rb *rb, const char *why, uint64_t fp)
{
    rb_reset(rb);
    rb_str(rb, "backtrace: bad frame pointer (");
    rb_str(rb, why);
    rb_str(rb, ") fp=");
    rb_hex(rb, fp, 16);
    rb_flush(rb);
    rb_str(rb, "backtrace: stopped");
    rb_flush(rb);
}

static void bt_end(struct rb *rb, const char *why)
{
    rb_str(rb, "backtrace: ");
    rb_str(rb, why);
    rb_flush(rb);
    rb_str(rb, "backtrace: stopped");
    rb_flush(rb);
}

static void bt_walk(uint64_t start_rbp, uint64_t rsp_now)
{
    struct rb rb;
    rb_reset(&rb);

    rb_str(&rb, "backtrace: rbp chain start=");
    rb_hex(&rb, start_rbp, 16);
    rb_str(&rb, " max=");
    rb_dec(&rb, CRASHDUMP_BT_MAX_FRAMES);
    rb_str(&rb, " frames");
    rb_flush(&rb);

    uint64_t upper = rsp_now + CRASHDUMP_BT_MAX_SPAN;
    uint64_t prev = 0;
    uint64_t fp = start_rbp;

    for (int i = 0; i < CRASHDUMP_BT_MAX_FRAMES; i++) {
        const char *why = NULL;

        /* ---- 解引用 fp 之前的所有合法性检查 (防二次缺页) ---- */
        if (fp == 0) {
            bt_end(&rb, "chain end (saved rbp == 0)");
            return;
        }
        if (!addr_is_canonical_high(fp))
            why = "not canonical high-half";
        else if ((fp & 0xfULL) != 0)
            why = "not 16-byte aligned";
        else if (i > 0 && fp <= prev)
            why = "not monotonically increasing";
        else if (fp >= upper)
            why = "above rsp+1MiB upper bound";
        else if (!addr_in_kernel_span(fp) && !addr_in_hhdm(fp))
            why = "outside kernel span and HHDM";
        else if (g_paging_ready && paging_translate != NULL && paging_translate(fp) == 0)
            why = "not mapped per paging_translate()";

        if (why != NULL) {
            bt_bad(&rb, why, fp);
            return;
        }

        uint64_t saved = *(const uint64_t *)(uintptr_t)fp;
        uint64_t ret   = *(const uint64_t *)(uintptr_t)(fp + 8);

        rb_reset(&rb);
        rb_str(&rb, "  #");
        if (i < 10)
            rb_ch(&rb, '0');
        rb_dec(&rb, (uint64_t)i);
        rb_str(&rb, " rbp=");
        rb_hex(&rb, fp, 16);
        rb_str(&rb, " rip=");
        rb_hex(&rb, ret, 16);
        if (!addr_in_kernel_span(ret))
            rb_str(&rb, " (outside kernel image)");
        rb_flush(&rb);

        prev = fp;
        fp = saved;
    }

    bt_end(&rb, "frame limit reached");
}

/* ------------------------------------------------------------------ 通用寄存器 */

static const struct gpr_desc {
    const char *name;
    size_t      off;
} g_gprs[] = {
    { "rax", offsetof(struct regs, rax) },
    { "rbx", offsetof(struct regs, rbx) },
    { "rcx", offsetof(struct regs, rcx) },
    { "rdx", offsetof(struct regs, rdx) },
    { "rsi", offsetof(struct regs, rsi) },
    { "rdi", offsetof(struct regs, rdi) },
    { "rbp", offsetof(struct regs, rbp) },
    { "r8",  offsetof(struct regs, r8)  },
    { "r9",  offsetof(struct regs, r9)  },
    { "r10", offsetof(struct regs, r10) },
    { "r11", offsetof(struct regs, r11) },
    { "r12", offsetof(struct regs, r12) },
    { "r13", offsetof(struct regs, r13) },
    { "r14", offsetof(struct regs, r14) },
    { "r15", offsetof(struct regs, r15) },
};

_Static_assert(sizeof(g_gprs) / sizeof(g_gprs[0]) == 15,
               "必须逐个打印 15 个通用寄存器");

/* 从 struct regs 的内存布局读字段 (字段顺序与 isr.S 一致) */
static uint64_t gpr_read(const struct regs *r, size_t off)
{
    return *(const uint64_t *)(const void *)((const char *)r + off);
}

static void dump_regs(struct rb *rb, const struct regs *r)
{
    for (size_t i = 0; i < sizeof(g_gprs) / sizeof(g_gprs[0]); i++) {
        if (i % 5u == 0u)
            rb_reset(rb);

        rb_str(rb, g_gprs[i].name);
        rb_ch(rb, '=');
        rb_hex(rb, gpr_read(r, g_gprs[i].off), 16);

        if (i % 5u == 4u || i == 14u) {
            rb_flush(rb);
        } else {
            rb_ch(rb, ' ');
        }
    }
}

/* ------------------------------------------------------------------ 内存状态 */

static void dump_memory_state(struct rb *rb)
{
    uint64_t m1 = g_crashdump_snapshot.magic;
    uint64_t total = g_crashdump_snapshot.pmm_total_pages;
    uint64_t free_pages = g_crashdump_snapshot.pmm_free_pages;
    uint64_t m2 = g_crashdump_snapshot.magic;

    rb_reset(rb);

    /* cookie 完好 + 数值合理, 才认为 pmm 的计数可信。绝不调用任何分配器函数。 */
    if (m1 != CRASHDUMP_SNAPSHOT_MAGIC || m2 != m1) {
        rb_str(rb, "pmm: untrusted (no valid lock-free snapshot cookie)");
    } else if (total == 0 || free_pages > total) {
        rb_str(rb, "pmm: untrusted (implausible: total=");
        rb_dec(rb, total);
        rb_str(rb, " free=");
        rb_dec(rb, free_pages);
        rb_str(rb, ")");
    } else {
        rb_str(rb, "pmm: total=");
        rb_dec(rb, total);
        rb_str(rb, " free=");
        rb_dec(rb, free_pages);
        rb_str(rb, " used=");
        rb_dec(rb, total - free_pages);
        rb_str(rb, " (lock-free snapshot)");
    }
    rb_flush(rb);

#if CRASHDUMP_PRINT_HEAP
    /*
     * 仅在显式 -DCRASHDUMP_PRINT_HEAP=1 时编译。
     * 这里只读无锁快照, 不调用 kheap 的任何接口 (kheap_stats() 要加锁, 禁止调用)。
     */
    uint64_t h1 = g_crashdump_snapshot.magic;
    uint64_t used = g_crashdump_snapshot.heap_used_bytes;
    uint64_t freeb = g_crashdump_snapshot.heap_free_bytes;
    uint64_t allocs = g_crashdump_snapshot.heap_alloc_count;
    uint64_t h2 = g_crashdump_snapshot.magic;

    rb_reset(rb);
    if (h1 != CRASHDUMP_SNAPSHOT_MAGIC || h2 != h1) {
        rb_str(rb, "heap: untrusted (no valid lock-free snapshot cookie)");
    } else {
        rb_str(rb, "heap: used=");
        rb_dec(rb, used);
        rb_str(rb, " free=");
        rb_dec(rb, freeb);
        rb_str(rb, " allocs=");
        rb_dec(rb, allocs);
        rb_str(rb, " (lock-free snapshot)");
    }
    rb_flush(rb);
#else
    /*
     * 默认不打印堆状态, 理由:
     *   - 唯一现成的接口 kheap_stats() 要加锁;
     *   - 堆的账本本身就是崩溃时最可能被写坏的结构, 打出来的数字极可能误导;
     *   - pmm 的 total/free 只是一对计数器, 发布与读取的代价和风险都低得多。
     * 需要时用 -DCRASHDUMP_PRINT_HEAP=1 重编, 并让 kheap 调 crashdump_publish_heap()。
     */
    rb_str(rb, "heap: skipped (CRASHDUMP_PRINT_HEAP=0; no lock-free heap snapshot is trusted)");
    rb_flush(rb);
#endif
}

/* ------------------------------------------------------------------ 主转储 */

void crashdump_dump(const struct regs *r, const char *reason)
{
    /*
     * 重入保护: 如果转储自身引发了二次异常 (例如解引用到坏地址),
     * 这次嵌套的 dump 必须立刻放弃, 否则会一路递归把栈耗尽。
     */
    if (g_in_dump) {
        panic_raw_puts("crashdump: re-entry detected, aborted\n");
        return;
    }
    g_in_dump = 1;

    /*
     * 现场读 rsp/rbp。struct regs 刻意不含 rsp/ss (阶段 1 契约), 所以这里用
     * 内联汇编取当前值。本函数带 no-omit-frame-pointer, 因此 %%rbp 是有效的
     * 帧基址, 显式 panic (r == NULL) 时它就是回溯的起点。
     */
    uint64_t rsp_now, rbp_now;
    __asm__ volatile ("mov %%rsp, %0" : "=r"(rsp_now));
    __asm__ volatile ("mov %%rbp, %0" : "=r"(rbp_now));

    struct rb rb;
    rb_reset(&rb);

    rb_str(&rb, "=== BANIX CRASH DUMP v1 ===");
    rb_flush(&rb);

    rb_str(&rb, "reason: ");
    rb_str(&rb, (reason != NULL) ? reason : "(none)");
    rb_flush(&rb);

    if (r != NULL) {
        const char *name = isr_exception_name(r->vector);
        if (name == NULL)
            name = "unknown";

        rb_str(&rb, "vector: ");
        rb_hex(&rb, r->vector, 2);
        rb_str(&rb, " (");
        rb_str(&rb, name);
        rb_str(&rb, ") error=");
        rb_hex(&rb, r->error_code, 16);
        rb_flush(&rb);

        dump_regs(&rb, r);

        rb_str(&rb, "rip=");
        rb_hex(&rb, r->rip, 16);
        rb_str(&rb, " cs=");
        rb_hex(&rb, r->cs, 4);
        rb_str(&rb, " rflags=");
        rb_hex(&rb, r->rflags, 16);
        rb_flush(&rb);
    } else {
        rb_str(&rb, "vector: (none: explicit panic, no exception frame)");
        rb_flush(&rb);
        rb_str(&rb, "regs: (unavailable: no exception frame)");
        rb_flush(&rb);
    }

    /* 现场读的 rsp/rbp (转储自身的栈位置) */
    rb_str(&rb, "rsp=");
    rb_hex(&rb, rsp_now, 16);
    rb_str(&rb, " rbp=");
    rb_hex(&rb, rbp_now, 16);
    rb_str(&rb, " (onsite: mov rsp / mov rbp)");
    rb_flush(&rb);

    /*
     * ring0 异常不压 RSP/SS, 被中断那一刻的 RSP 正好是异常帧顶端:
     *     fault_rsp = (uintptr_t)r + sizeof(struct regs)
     * 这是推导值, 只对 (cs & 3) == 0 成立; 阶段 2 支持 ring3 后需重新审视。
     */
    if (r != NULL) {
        rb_str(&rb, "frame=");
        rb_hex(&rb, (uint64_t)(uintptr_t)r, 16);
        rb_str(&rb, " size=");
        rb_dec(&rb, (uint64_t)sizeof(struct regs));
        rb_str(&rb, " fault_rsp=");
        rb_hex(&rb, (uint64_t)(uintptr_t)r + (uint64_t)sizeof(struct regs), 16);
        rb_str(&rb, " (derived, ring0 only)");
        rb_flush(&rb);
    }

    /* 控制寄存器与 EFER (rdmsr 是特权指令, ring0 下安全) */
    rb_str(&rb, "cr0=");
    rb_hex(&rb, read_cr0(), 16);
    rb_str(&rb, " cr2=");
    rb_hex(&rb, read_cr2(), 16);
    rb_str(&rb, " cr3=");
    rb_hex(&rb, read_cr3(), 16);
    rb_str(&rb, " cr4=");
    rb_hex(&rb, read_cr4(), 16);
    rb_flush(&rb);

    rb_str(&rb, "efer=");
    rb_hex(&rb, rdmsr(MSR_IA32_EFER), 16);
    rb_str(&rb, " (MSR 0xc0000080)");
    rb_flush(&rb);

    /*
     * RBP 链回溯。有异常帧时从 r->rbp (出错现场自己的帧指针) 起走,
     * 这样打到的是崩溃时的调用链, 而不是转储自身的调用链;
     * 显式 panic (无异常帧) 时退回现场读到的 rbp。
     */
    bt_walk((r != NULL) ? r->rbp : rbp_now, rsp_now);

    dump_memory_state(&rb);

    rb_str(&rb, "=== END CRASH DUMP ===");
    rb_flush(&rb);

    /* 刻意不复位 g_in_dump: panic 不会返回, 之后再进来只可能是二次崩溃 */
}

/* ------------------------------------------------------------------ 无锁快照发布 */

void crashdump_publish_pmm(uint64_t total_pages, uint64_t free_pages)
{
    g_crashdump_snapshot.magic = 0;          /* 先作废 cookie, 再写字段 */
    g_crashdump_snapshot.pmm_total_pages = total_pages;
    g_crashdump_snapshot.pmm_free_pages = free_pages;
    g_crashdump_snapshot.magic = CRASHDUMP_SNAPSHOT_MAGIC;
}

void crashdump_publish_heap(uint64_t used_bytes, uint64_t free_bytes, uint64_t alloc_count)
{
    g_crashdump_snapshot.magic = 0;
    g_crashdump_snapshot.heap_used_bytes = used_bytes;
    g_crashdump_snapshot.heap_free_bytes = free_bytes;
    g_crashdump_snapshot.heap_alloc_count = alloc_count;
    g_crashdump_snapshot.magic = CRASHDUMP_SNAPSHOT_MAGIC;
}
