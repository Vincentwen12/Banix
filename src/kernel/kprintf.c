/*
 * Banix — 内核格式化输出 (kprintf / kvprintf)
 *
 * ============================ 支持的转换说明 (唯一真相) ============================
 *   %c  %s  %d  %i  %u  %x  %X  %o  %p  %%
 *
 * 可选修饰 (只这些):
 *   '-'            左对齐 (与 '0' 同时出现时 '0' 无效 —— 按标准语义)
 *   '0'            零填充 (只对数字有意义)
 *   宽度数字        最大 255, 超出按 255 截断 (超出部分静默忽略)
 *   'l' / 'll'     长整型 (对 %d/%i/%u/%x/%X/%o 有效)
 *   'z'            按 long 处理 (等于 'l'; 不是为了完备, 只是沿用既有行为)
 *
 * ======================= 不支持的说明: **保证后续参数不错位** =======================
 * 不支持的形态: 其它标志 ('+' / ' ' / '#')、精度 ('.'/'.*')、宽度 '*'
 *               (但会消费 '*' 对应的那个 int 参数)、其它长度修饰 ('h'/'hh'/'j'/'t'/'L')、
 *               以及**任何其它转换字符** (例如 %q %n %b)。
 *
 * 遇到它们时的行为 (顺序即契约):
 *   1. **消费它对应的参数** —— 这是最重要的一条: 至少消费一个 (宽度 '*'
 *      会先把 '*' 的 int 参数消费掉, 再消费转换本身的参数)。宁可打一条"我不认识
 *      这个说明"的行, 也**绝不能让后面整行偏移**;
 *   2. 把**整条说明的原文**留在行尾说明的引号里 (例如 `"%.3s"` / `"%q"`); **未知转换
 *      字符**还会在**行内原样回显** —— 两者都只为让人一眼看出格式串写错了。
 *      (小心: `%-16s` 现在属于**受支持**的形态, 见上面; 别拿它当"不支持"的例子。)
 *   3. 在**同一行行尾**追加一条限流的说明 (前 4 次; 见 KPRINTF_UNSUPPORTED_MAX)。
 *
 * 【为什么这条是硬要求】阶段 7 的验收现场出现过这样一行
 * (当时 `%-16s` 不被支持; 那个形态**现在支持了**, 这里引它是为了说明**当时**的后果):
 *     [fault] copy_from_user(%-16s) -> -2147332550 (want -8), bytes touched=-8 (want 0)
 *   `%-16s` 不被支持 ⇒ 原样回显 (还好), **但那个 %s 参数没被消费** ⇒ 之后所有
 *   %ld/%d 全部错位 ⇒ 打印出"把指针当负数"的垃圾值。后果是**这行看起来像功能失败**
 *   (want -8 后面跟着怪数字), 其实只是打印假象 —— 误导性日志比没有日志更糟:
 *   读的人会去查错的地方。所以"不错位"比"功能齐全"重要得多, 本文件**不为支持
 *   而支持**: 只保证不认识的说明不会污染后面的输出。
 *
 * 【限流】行尾说明最多追加 KPRINTF_UNSUPPORTED_MAX 次 (计数器是普通静态变量,
 *   即便在 ISR 里被并发递增最多也只是少打一条说明, 不影响任何正确性 —— 这里
 *   刻意不引入锁: kvprintf 必须保持无锁, 见下面 kprintf 的说明)。
 * ==============================================================================
 */

#include <kernel/kprintf.h>
#include <kernel/console.h>
#include <kernel/kstring.h>
#include <kernel/spinlock.h>

#include <stdint.h>

#define KPRINTF_BUF 1024

/* 行尾"不支持"说明的限流次数 (超过就只留原样回显, 不再追加说明) */
#define KPRINTF_UNSUPPORTED_MAX 4u

/* 行尾说明里回显的说明文本上限 (够放 "%016llx" 这类; 超出截断) */
#define KPRINTF_SPEC_ECHO_MAX 24u

/* 行尾"不支持"说明的限流计数 (普通静态变量; 理由见文件头的"限流"说明) */
static uint32_t g_unsupported_logged;

struct out {
    char   buf[KPRINTF_BUF];
    size_t len;
};

static void out_ch(struct out *o, char c)
{
    /* 超长时静默截断, 但始终为最终输出保留 NUL 结尾的位置 */
    if (o->len < KPRINTF_BUF - 1)
        o->buf[o->len++] = c;
}

static void out_str(struct out *o, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        out_ch(o, s[i]);
}

static void out_raw(struct out *o, const char *s)
{
    while (*s != '\0')
        out_ch(o, *s++);
}

/*
 * 输出一个整数。
 *   is_signed 为真时 sv 有效; 否则使用 uv。
 *   负号先输出; 然后按 width 补齐 (left 为真补在右边, 否则补在左边;
 *   zero_pad 只对数字的左侧填充有意义, 且 left 优先于 zero_pad)。
 */
static void out_number(struct out *o, int64_t sv, uint64_t uv, unsigned base,
                       int upper, int width, int zero_pad, int is_signed, int left)
{
    static const char lower[] = "0123456789abcdef";
    static const char upper_d[] = "0123456789ABCDEF";
    const char *digits = upper ? upper_d : lower;

    char tmp[24];
    int n = 0;
    int neg = 0;
    uint64_t v = uv;

    if (is_signed && sv < 0) {
        neg = 1;
        v = (uint64_t)(-(sv + 1)) + 1u;   /* 避免 INT64_MIN 取负溢出 */
    }

    if (v == 0)
        tmp[n++] = '0';
    while (v != 0) {
        tmp[n++] = digits[v % base];
        v /= base;
    }

    int total = n + neg;
    int pad = width - total;

    if (pad < 0)
        pad = 0;

    if (left) {
        if (neg)
            out_ch(o, '-');
        for (int i = n - 1; i >= 0; i--)
            out_ch(o, tmp[i]);
        for (int i = 0; i < pad; i++)
            out_ch(o, ' ');
    } else {
        char padc = (zero_pad && pad > 0) ? '0' : ' ';

        if (neg)
            out_ch(o, '-');
        for (int i = 0; i < pad; i++)
            out_ch(o, padc);
        for (int i = n - 1; i >= 0; i--)
            out_ch(o, tmp[i]);
    }
}

/* 把当前说明 (从 '%' 到转换字符, 或到串尾) 抄进行尾说明缓冲, 超长截断 */
static void spec_echo(char *dst, size_t cap, const char *spec_start, size_t spec_len)
{
    size_t i = 0;

    if (cap == 0)
        return;
    while (i + 1u < cap && i < spec_len) {
        dst[i] = spec_start[i];
        i++;
    }
    dst[i] = '\0';
}

void kvprintf(const char *fmt, va_list ap)
{
    struct out o;
    o.len = 0;

    int       unsupported = 0;                       /* 本行出现过不支持的说明 */
    char      first_spec[KPRINTF_SPEC_ECHO_MAX];     /* 第一条不支持的说明原文 */
    first_spec[0] = '\0';

    for (const char *p = fmt; *p != '\0'; p++) {
        if (*p != '%') {
            out_ch(&o, *p);
            continue;
        }

        const char *spec_start = p;                  /* 指向 '%' */
        p++;

        if (*p == '\0') {
            /*
             * 结尾孤立的 '%': 没有转换字符, 因此**没有参数可消费** ——
             * 这里消费参数反而会错位。原样回显 + 记一条说明, 然后结束。
             */
            out_ch(&o, '%');
            unsupported = 1;
            spec_echo(first_spec, sizeof first_spec, spec_start, 1u);
            break;
        }
        if (*p == '%') {
            out_ch(&o, '%');
            continue;
        }

        /* ---- 1) 标志 ---- */
        int left = 0, zero_pad = 0;
        int star_args = 0;

        for (;;) {
            if (*p == '-') { left = 1; p++; continue; }
            if (*p == '0') { zero_pad = 1; p++; continue; }
            if (*p == '+' || *p == ' ' || *p == '#') {
                unsupported = 1;                     /* 认识但忽略; 仍然继续解析 */
                p++;
                continue;
            }
            break;
        }

        /* ---- 2) 宽度: '*' (消费一个 int) 或数字 ---- */
        int width = 0;

        if (*p == '*') {
            star_args++;                             /* 参数在下面统一消费 */
            unsupported = 1;
            p++;
        } else {
            while (*p >= '0' && *p <= '9') {
                width = width * 10 + (*p - '0');
                if (width > 255)
                    width = 255;
                p++;
            }
        }

        /* ---- 3) 精度: 不支持, 但 '*' 的参数必须照样消费 ---- */
        if (*p == '.') {
            unsupported = 1;
            p++;
            if (*p == '*') {
                star_args++;
                p++;
            } else {
                while (*p >= '0' && *p <= '9')
                    p++;
            }
        }

        /* ---- 4) 长度修饰 ---- */
        int is_long = 0;

        if (p[0] == 'l' && p[1] == 'l') {
            is_long = 1;
            p += 2;
        } else if (p[0] == 'l') {
            is_long = 1;
            p++;
        } else if (p[0] == 'z') {
            is_long = 1;                             /* 沿用既有行为: z 当 long */
            p++;
        } else if (p[0] == 'h' || p[0] == 'j' || p[0] == 't' || p[0] == 'L') {
            const char mod = *p;

            unsupported = 1;
            p++;
            if (mod == 'h' && *p == 'h')
                p++;
        }

        /*
         * ---- 5) 先消费 '*' 对应的 int 参数 (顺序必须与 printf 一致) ----
         * 注意: 即使后面的转换字符不被支持, 这些参数也**必须**消费掉, 否则整行错位。
         */
        for (int i = 0; i < star_args; i++)
            (void)va_arg(ap, int);

        const char conv = *p;

        if (conv == '\0') {
            /* 说明写到串尾就断了 (例如 "%5"): 没有转换字符 => 没有参数可消费 */
            out_ch(&o, '%');
            for (const char *q = spec_start + 1; q < p; q++)
                out_ch(&o, *q);
            unsupported = 1;
            if (first_spec[0] == '\0')
                spec_echo(first_spec, sizeof first_spec, spec_start, (size_t)(p - spec_start));
            break;
        }

        /*
         * 只要这条说明有任何不被支持的部分 (标志/精度/长度修饰), 就把**整条说明原文**
         * 留给行尾说明 —— 让人一眼看出格式串写错在哪。注意这里必须覆盖"转换字符本身
         * 受支持、只是修饰不支持"的情形 (例如 %.3s / %+d): 只在 default 分支里记,
         * 那条说明就会显示成空的 "" (这个 bug 已在本任务的自测里被抓到过一次)。
         */
        if (unsupported && first_spec[0] == '\0')
            spec_echo(first_spec, sizeof first_spec, spec_start, (size_t)(p - spec_start) + 1u);

        switch (conv) {
        case 'c':
            out_ch(&o, (char)va_arg(ap, int));
            break;

        case 's': {
            const char *s = va_arg(ap, const char *);
            if (s == NULL)
                s = "(null)";
            const size_t n = strlen(s);
            const int    pad = width - (int)n;

            if (left) {
                out_str(&o, s, n);
                for (int i = 0; i < pad; i++)
                    out_ch(&o, ' ');
            } else {
                for (int i = 0; i < pad; i++)
                    out_ch(&o, ' ');
                out_str(&o, s, n);
            }
            break;
        }

        case 'd':
        case 'i': {
            int64_t v = is_long ? va_arg(ap, long long)
                                : (int64_t)va_arg(ap, int);
            out_number(&o, v, (uint64_t)v, 10, 0, width, zero_pad, 1, left);
            break;
        }

        case 'u': {
            uint64_t v = is_long ? va_arg(ap, unsigned long long)
                                 : (uint64_t)va_arg(ap, unsigned int);
            out_number(&o, 0, v, 10, 0, width, zero_pad, 0, left);
            break;
        }

        case 'x':
        case 'X': {
            uint64_t v = is_long ? va_arg(ap, unsigned long long)
                                 : (uint64_t)va_arg(ap, unsigned int);
            out_number(&o, 0, v, 16, (conv == 'X'), width, zero_pad, 0, left);
            break;
        }

        case 'o': {
            uint64_t v = is_long ? va_arg(ap, unsigned long long)
                                 : (uint64_t)va_arg(ap, unsigned int);
            out_number(&o, 0, v, 8, 0, width, zero_pad, 0, left);
            break;
        }

        case 'p': {
            uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
            out_ch(&o, '0');
            out_ch(&o, 'x');
            out_number(&o, 0, v, 16, 0, 16, 1, 0, 0);
            break;
        }

        default:
            /*
             * **不认识的转换字符** —— 关键一步: **消费一个参数**, 否则后面整行错位
             * (阶段 7 验收现场的 `%-16s` 就是这个后果)。按 long long 消费:
             * x86-64 SysV 的 varargs 每个槽至少 8 字节, 整型参数一律落在 GP 槽里,
             * 所以这样消费不会连带影响后面的整型/指针参数。
             */
            (void)va_arg(ap, long long);
            unsupported = 1;

            /* 原样回显整个说明, 便于在日志里看出写错的格式串 */
            out_str(&o, spec_start, (size_t)(p - spec_start) + 1u);
            if (first_spec[0] == '\0')
                spec_echo(first_spec, sizeof first_spec, spec_start, (size_t)(p - spec_start) + 1u);
            break;
        }
    }

    /*
     * 行尾追加一条**限流**的说明 (同一行, 所以不会把这一行切开 —— kvprintf 无锁,
     * 不能在这里嵌套调用 console_write)。前 KPRINTF_UNSUPPORTED_MAX 次带说明。
     */
    if (unsupported && g_unsupported_logged < KPRINTF_UNSUPPORTED_MAX) {
        g_unsupported_logged++;
        out_raw(&o, "  [kprintf: unsupported spec \"");
        out_raw(&o, first_spec);
        out_raw(&o, "\"; arg consumed so the rest stays aligned]");
    }

    o.buf[o.len] = '\0';
    console_write(o.buf, o.len);
}

/*
 * 整行输出的互斥锁 (见 kprintf 里的说明)。
 * 静态零初始化即可 (spinlock.h: 静态对象零值就是"未持有")。
 */
static spinlock_t g_kprintf_lock;

void kprintf(const char *fmt, ...)
{
    va_list ap;
    uint64_t flags;

    va_start(ap, fmt);

    /*
     * 为什么必须整行加锁 (阶段 3 新增):
     * 115200 8N1 下一个字节约 87 us, 一行十几个字节就是**毫秒级**。阶段 3 起有了
     * 时间片抢占, 定时器完全可能打断 console_write 的中途; 此时另一个线程调用
     * kprintf, 它的输出就会插进本行中间 —— 日志被切碎。实测症状形如
     * `t1: t2: run 4` / `run 2356`。
     * 这不只是"难看": 验收脚本是按**整行关键字** grep 的 (`selftest waitq: PASS`),
     * 一旦被切开就会变成假失败 —— 也就是说这个缺陷会直接破坏验收机制本身。
     *
     * 用 irqsave 而不是 spin_lock: 关中断期间不可能被抢占, 这一行才是真正原子的。
     * 反过来说, kvprintf() 保持**无锁**, 所以:
     *   - 中断上下文里的诊断输出必须用 kvprintf (arch 层的限流 irq_diag 就是这么做的),
     *     否则若此刻有线程正持有本锁(IF=0), 从 ISR 里再取就会自锁;
     *   - 崩溃转储 / panic 路径刻意不走这里: 它们用无锁的裸串口输出, 所以
     *     "panic 时有人正持有本锁"不会造成死锁。(crashdump.o / panic.o 的
     *     `nm -u` 门禁要求里面不得出现 kprintf / spin_lock*, 这一点保持不变。)
     */
    flags = spin_lock_irqsave(&g_kprintf_lock);
    kvprintf(fmt, ap);
    spin_unlock_irqrestore(&g_kprintf_lock, flags);

    va_end(ap);
}
