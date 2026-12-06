#include <kernel/panic.h>
#include <kernel/crashdump.h>
#include <kernel/isr.h>
#include <kernel/kprintf.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

static const struct regs *frame;

void panic_set_frame(const struct regs *r)
{
    frame = r;
}

static inline uint64_t read_cs(void)
{
    uint16_t v;
    __asm__ volatile ("mov %%cs, %0" : "=r"(v));
    return (uint64_t)v;
}

static inline uint64_t read_rflags(void)
{
    uint64_t v;
    __asm__ volatile ("pushfq; popq %0" : "=r"(v));
    return v;
}

static inline uint64_t read_rip(void)
{
    uint64_t v;
    /* 用本地标号取当前指令指针, 比 __builtin_return_address 更可靠 */
    __asm__ volatile ("leaq 1f(%%rip), %0\n\t1:" : "=r"(v));
    return v;
}

/*
 * 无锁变参输出包装。
 *
 * 为什么必须是 kvprintf 而不是 kprintf: kprintf 会取一把 irqsave 自旋锁 (在
 * kmain/console 侧安排)。panic 很可能正是在"某个把锁持有到死的地方"进入的 ——
 * 再取同一把锁就是永久自旋, 现场一个字都打不出来。kvprintf 无锁、用栈缓冲、
 * 可重入, 是 panic 路径上唯一允许的格式化输出。
 *
 * 门禁: nm -u panic.o / crashdump.o 里不得出现 kprintf / spin_lock* / kmalloc。
 * 本文件所有输出都经 kvprintf, 转储的输出则全部走 crashdump 的 panic_raw_puts。
 */
static void panic_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void panic_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    kvprintf(fmt, ap);
    va_end(ap);
}

/*
 * 转储的原因行: "panic at <file>:<line>"。
 *
 * 内核没有 vsnprintf, 没法把已格式化的 <msg> 取成字符串, 所以这里只拼定位信息;
 * 完整的 <msg> 已经在上面的格式契约行里原样打过了 (见 panic_at), 两者合起来
 * 足以自包含地定位问题。全部在栈缓冲里完成, 不分配、不加锁。
 */
#define PANIC_REASON_MAX 192

static void reason_puts(char *buf, size_t cap, size_t *len, const char *s)
{
    while (*s != '\0' && *len + 1 < cap)
        buf[(*len)++] = *s++;
}

static void reason_udec(char *buf, size_t cap, size_t *len, unsigned v)
{
    char tmp[12];
    int n = 0;

    if (v == 0)
        tmp[n++] = '0';
    while (v != 0) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    while (n > 0 && *len + 1 < cap)
        buf[(*len)++] = tmp[--n];
}

/*
 * 定义上带 no-omit-frame-pointer: -O2 下 GCC 默认省略帧指针, RBP 链会直接从
 * panic_at 断掉。这里只影响本函数的代码生成, 不改签名、不改格式契约。
 * (更彻底的做法是全局加 -fno-omit-frame-pointer, 那是 Lead 的决定。)
 */
__attribute__((optimize("no-omit-frame-pointer")))
void panic_at(const char *file, int line, const char *fmt, ...)
{
    __asm__ volatile ("cli");

    uint64_t rip, cs, rflags;
    if (frame != NULL) {
        rip = frame->rip;
        cs = frame->cs;
        rflags = frame->rflags;
    } else {
        rip = read_rip();
        cs = read_cs();
        rflags = read_rflags();
    }

    /* ---- 阶段 1 格式契约: 以下两行的形状不得改动 ---- */
    panic_printf("panic: ");
    va_list ap;
    va_start(ap, fmt);
    kvprintf(fmt, ap);
    va_end(ap);
    panic_printf(" at %s:%d\n", file, line);
    panic_printf("rip=0x%016lx cs=0x%04lx rflags=0x%016lx\n", rip, cs, rflags);

    /* ---- 阶段 2 追加: 崩溃转储 (不分配 / 不加锁 / 不依赖堆) ---- */
    char reason[PANIC_REASON_MAX];
    size_t len = 0;
    reason_puts(reason, sizeof(reason), &len, "panic at ");
    reason_puts(reason, sizeof(reason), &len, (file != NULL) ? file : "(unknown)");
    reason_puts(reason, sizeof(reason), &len, ":");
    reason_udec(reason, sizeof(reason), &len, (line > 0) ? (unsigned)line : 0u);
    reason[len] = '\0';

    crashdump_dump(frame, reason);

    for (;;)
        __asm__ volatile ("hlt");
}
