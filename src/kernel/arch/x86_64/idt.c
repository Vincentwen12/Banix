/*
 * Banix — IDT、CPU 异常与中断分发核心 (x86_64)
 *
 * 分工:
 *   isr.S   0-31 异常真实桩 + 0x20..0x4F 中断桩 (每桩压真实向量号) +
 *           0x50..0xFE 共享桩 + 0xFF spurious 门 + 公共入口 isr_common
 *   本文件  门表装配 (lidt)、处理函数表、分发 (isr_dispatch)、
 *           中断控制器决策 (irq_init) 与 irq_* 编程接口
 *   pic.c / apic.c / ioapic.c  只做寄存器级细节
 *
 * 为什么 irq_* 的实现在这里 (而不是单独的 irq.c):
 *   "处理函数表"与"分发"是同一件事的两面; 而且发 EOI 必须先知道向量来自哪条
 *   路径 (PIC 还是 APIC)。拆成两个文件只会多出一堆内部表的导出。
 *
 * 不变量 (改任何一边都要同步改另一边):
 *   isr_common 压完通用寄存器后, RSP 指向 struct regs 的第一个字段 r15; 见 isr.h。
 *   阶段 2 没有改 isr_common 的栈帧: 它的结尾本来就是"逆序 pop -> addq $16,%rsp
 *   -> iretq", 所以中断处理函数**正常返回**即可回到被打断的代码。
 */

#include <kernel/idt.h>

#include <banix/error.h>
#include <kernel/acpi.h>
#include <kernel/apic.h>
#include <kernel/bootinfo.h>
#include <kernel/gdt.h>
#include <kernel/io.h>
#include <kernel/ioapic.h>
#include <kernel/irq.h>
#include <kernel/isr.h>
#include <kernel/kprintf.h>
#include <kernel/panic.h>
#include <kernel/pic.h>
#include <kernel/sched.h>
#include <kernel/signal.h>       /* signal_send_current / BANIX_SIGSEGV: 用户态异常分流 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/*
 * 16 字节的 64 位中断门。字段顺序即内存布局:
 *   [0:2) offset[15:0]  [2:4) 段选择子  [4] IST  [5] type_attr
 *   [6:8) offset[31:16] [8:12) offset[63:32] [12:16) 保留 (必须为 0)
 */
struct idt_entry {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_middle;
    uint32_t offset_high;
    uint32_t reserved;
} __attribute__((packed));

/* lidt 的操作数: 2 字节 limit + 8 字节线性基址 */
struct idt_ptr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

/* 256 项, 16 字节对齐 (CPU 不强求, 但利于缓存行/调试器观察) */
static struct idt_entry g_idt[IDT_VECTOR_COUNT] __attribute__((aligned(16)));

/*
 * 向量 -> 处理函数 / 上下文。
 * 只在初始化阶段或主上下文 (注册时机) 写, 中断上下文只读; 单核下不需要锁。
 */
static irq_handler_t g_handler[IDT_VECTOR_COUNT];
static void         *g_handler_ctx[IDT_VECTOR_COUNT];

/*
 * "要完整寄存器现场"的向量处理函数 (0x80 系统调用)。优先于 g_handler[]:
 * 见 idt.h 的 idt_register_regs_handler()。同样只在初始化阶段写。
 */
static idt_regs_handler_t g_regs_handler[IDT_VECTOR_COUNT];

/* 0x80 兜底诊断的限流计数: 用户态可以反复 int $0x80, 不能把日志刷爆 */
static uint32_t g_syscall_unregistered_logged;

/* irq_init() 的结论: 1 = APIC+IOAPIC 路径, 0 = 8259 PIC 回退。 */
static int g_using_apic;

/* 无处理函数的中断线只记前几条, 免得 100 Hz 级别的杂散中断把日志刷爆。 */
static uint32_t g_unhandled_irq_logged;

/*
 * isr.S 导出的入口地址表 (isr_stub_table, 129 项, 索引 = 向量号) 的声明在 idt.h;
 * 这里只需要中断线那张表。
 */
extern const uint64_t irq_stub_table[IRQ_VECTOR_COUNT];

/* 共享桩 (0x50..0x7F / 0x81..0xFE) 与 spurious 专用门 (0xFF) */
extern void isr_unexpected(void);
extern void isr_spurious(void);

_Static_assert(sizeof(struct idt_entry) == IDT_ENTRY_SIZE, "IDT 门必须是 16 字节");
_Static_assert(sizeof(struct idt_ptr) == 10, "IDTR 操作数必须是 10 字节 (2+8)");

/*
 * 弱引用 mm/paging.c 的软件走表翻译 (crashdump.c 用的是同一招: 未链接 paging.o
 * 时解析为 NULL, 不会让 --no-undefined 失败)。
 *
 * 用途见 irq_init: 只有确认 LAPIC 的 MMIO 页确实已映射时才去碰它。PIC 回退路径
 * 阶段 2 之前完全不碰 MMIO, 不能让这次修复把"没有 tick"升级成 #PF panic。
 */
extern uint64_t paging_translate(uint64_t virt) __attribute__((weak));

static int mmio_is_mapped(uint64_t virt)
{
    if (paging_translate == NULL)
        return 0;          /* 链接期没有 paging: 视为"未知", 不碰 */

    return paging_translate(virt) != 0;
}


/*
 * 装一个门。type_attr 由调用方给: 内核门 0x8E (DPL0 中断门),
 * 0x80 系统调用门 0xEE (DPL3 中断门) —— 为什么必须是中断门见 idt.h。
 */
static void idt_set_gate(uint64_t vector, uint64_t handler, uint8_t ist, uint8_t type_attr)
{
    g_idt[vector].offset_low    = (uint16_t)(handler & 0xffffu);
    g_idt[vector].selector      = (uint16_t)GDT_KERNEL_CODE_SELECTOR;
    g_idt[vector].ist           = (uint8_t)(ist & 0x07u);
    g_idt[vector].type_attr     = type_attr;
    g_idt[vector].offset_middle = (uint16_t)((handler >> 16) & 0xffffu);
    g_idt[vector].offset_high   = (uint32_t)(handler >> 32);
    g_idt[vector].reserved      = 0;
}

void idt_install_user_gate(uint64_t vector, uint64_t handler)
{
    if (vector >= IDT_VECTOR_COUNT)
        return;

    idt_set_gate(vector, handler, 0, IDT_TYPE_ATTR_USER_INT);
}

void idt_register_regs_handler(uint64_t vector, idt_regs_handler_t fn)
{
    if (vector >= IDT_VECTOR_COUNT)
        return;

    g_regs_handler[vector] = fn;
}

/*
 * 0x80 的兜底处理函数: 在 syscall_init() 注册真正的 syscall_dispatch 之前,
 * 任何 int $0x80 都必须得到"干净的失败"而不是 panic —— 用户态随时可以执行
 * 这条指令, 内核不能因为"系统调用表还没装好"就崩。
 * 写 r->rax = -BANIX_ENOSYS, 与"未实现的调用号"同一语义 (见 banix/syscall.h);
 * iretq 会把它带成用户态的返回值。
 */
static void syscall_unregistered(struct regs *r)
{
    if (g_syscall_unregistered_logged < 2u) {
        irq_diag("[syscall] int 0x80 before syscall_init(): returning -ENOSYS\n");
        g_syscall_unregistered_logged++;
    }

    r->rax = (uint64_t)BANIX_ENOSYS;
}

void idt_init(void)
{
    /*
     * 1) TSS + IST1 先就位。#DF 的门马上要引用 IST1; 若 IST 索引指向一个还没
     *    装载的 TSS, 该门一旦被使用就是三重故障。ltr 必须在 lidt 之前完成。
     */
    tss_init();

    /* 2) 0-31: 每个异常一个真实桩。只有 #DF 用 IST1。 */
    for (uint64_t v = 0; v < 32; v++)
        idt_set_gate(v, isr_stub_table[v], (uint8_t)(v == 8 ? IDT_IST_DOUBLE_FAULT : 0),
                     IDT_TYPE_ATTR_KERNEL_INT);

    /* 3) 0x20..0x4F: 中断桩。每桩压入自己的真实向量号, 于是能查到处理函数表。 */
    for (uint64_t i = 0; i < IRQ_VECTOR_COUNT; i++)
        idt_set_gate((uint64_t)IRQ_VECTOR_BASE + i, irq_stub_table[i], 0,
                     IDT_TYPE_ATTR_KERNEL_INT);

    /* 4) 0x50..0x7F: 未使用向量, 共享桩 (打印后 panic, 不静默返回) */
    for (uint64_t v = (uint64_t)IRQ_VECTOR_BASE + IRQ_VECTOR_COUNT;
         v < IDT_VECTOR_SYSCALL; v++)
        idt_set_gate(v, (uint64_t)(uintptr_t)&isr_unexpected, 0, IDT_TYPE_ATTR_KERNEL_INT);

    /*
     * 5) 0x80: 系统调用入口。**DPL=3 的中断门** + isr.S 的真实桩 isr128
     *    (isr_stub_table[128])。不能指向共享桩 isr_unexpected: 那样进到
     *    isr_dispatch 的向量号是哨兵 0x100, 会被当成"未知向量"直接 panic。
     *    这里先把兜底处理函数挂上: syscall_init() 之后会被 syscall_dispatch 覆盖,
     *    在那之前用户态 int $0x80 只会拿到 -ENOSYS, 不会把内核打崩。
     */
    idt_install_user_gate(IDT_VECTOR_SYSCALL, isr_stub_table[IDT_VECTOR_SYSCALL]);
    idt_register_regs_handler(IDT_VECTOR_SYSCALL, syscall_unregistered);

    /* 6) 0x81..0xFE: 未使用向量, 共享桩 */
    for (uint64_t v = (uint64_t)IDT_VECTOR_SYSCALL + 1u; v < SPURIOUS_VECTOR; v++)
        idt_set_gate(v, (uint64_t)(uintptr_t)&isr_unexpected, 0, IDT_TYPE_ATTR_KERNEL_INT);

    /* 7) 0xFF: LAPIC spurious 专用门 —— 只 iretq, 不 EOI、不 panic */
    idt_set_gate(SPURIOUS_VECTOR, (uint64_t)(uintptr_t)&isr_spurious, 0,
                 IDT_TYPE_ATTR_KERNEL_INT);

    struct idt_ptr ptr;
    ptr.limit = (uint16_t)(sizeof(g_idt) - 1);
    ptr.base  = (uint64_t)(uintptr_t)&g_idt[0];

    /*
     * __asm__ volatile + "memory" clobber: 确保 lidt 不会被重排到门数组初始化之前
     * (CPU 可能在 lidt 之后、某个门写好之前就取中断)。
     * 刻意不 sti: 是否开中断由 kmain 决定。
     */
    __asm__ volatile ("lidt %0" : : "m"(ptr) : "memory");
}

void idt_register_handler(uint64_t vector, irq_handler_t fn, void *ctx)
{
    if (vector >= IDT_VECTOR_COUNT)
        return;

    g_handler[vector]     = fn;
    g_handler_ctx[vector] = ctx;
}

void irq_diag(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    kvprintf(fmt, ap);      /* 无锁、栈缓冲、可重入 —— 中断上下文唯一安全的输出 */
    va_end(ap);
}

const char *isr_exception_name(uint64_t vector)
{
    static const char *const names[32] = {
        [0]  = "#DE", [1]  = "#DB", [2]  = "NMI", [3]  = "#BP",
        [4]  = "#OF", [5]  = "#BR", [6]  = "#UD", [7]  = "#NM",
        [8]  = "#DF", [10] = "#TS", [11] = "#NP", [12] = "#SS",
        [13] = "#GP", [14] = "#PF", [16] = "#MF", [17] = "#AC",
        [18] = "#MC", [19] = "#XM", [20] = "#VE", [21] = "#CP",
        [29] = "#VC", [30] = "#SX",
    };

    if (vector >= 32)
        return NULL;   /* 9/15/22-28/31 也是 NULL: 留给调用方兜底 */
    return names[vector];
}

void isr_dispatch(struct regs *r)
{
    idt_regs_handler_t rfn = NULL;
    irq_handler_t fn = NULL;

    /* 哨兵 (IDT_VECTOR_UNEXPECTED = 0x100) 会越界, 必须先判范围 */
    if (r->vector < IDT_VECTOR_COUNT) {
        rfn = g_regs_handler[r->vector];
        fn  = g_handler[r->vector];
    }

    if (rfn != NULL || fn != NULL) {
        /*
         * 有处理函数: 调用后**正常返回**, isr_common 会把栈帧原样弹回并 iretq。
         * "要现场"的处理函数优先 (0x80 的 syscall_dispatch 就是这么进来的);
         * 中断线用 (vector, ctx) 形式。处理函数不负责 EOI —— 统一在这里发,
         * 免得每个处理函数都得记住, 也免得"提前 return 忘了 EOI"把线永久哑掉。
         */
        if (rfn != NULL)
            rfn(r);
        else
            fn(r->vector, g_handler_ctx[r->vector]);

        irq_eoi(r->vector);

        /*
         * 抢占点。**必须在 EOI 之后**: 若在 EOI 之前就切走, 中断控制器会一直
         * 认为这条线仍在服务中 —— 定时器中断从此不再到达, 表现为"时间停摆";
         * 而被切走的线程要等到下次被调度才可能补发 EOI, 那时已经晚了。
         * sched_need_resched() 带读后清除语义, 为假时零开销。
         *
         * IF 此刻必然为 0: 门是中断门 (type_attr = 0x8E, 0x80 是 0xEE),
         * CPU 进入时已清 IF; schedule() 也要求进入时 IF=0, 因此这里不需要、
         * 也不应该再 cli/sti。
         * 不经过 EOI 的路径 (0xFF LAPIC 伪中断, isr.S 的 isr_spurious 只有一条
         * iretq) 不走这里, 也就没有这个抢占点, 由下一次 tick 补上。
         */
        if (sched_need_resched())
            schedule();

        return;
    }

    if (r->vector >= (uint64_t)IRQ_VECTOR_BASE &&
        r->vector < (uint64_t)IRQ_VECTOR_BASE + IRQ_VECTOR_COUNT) {
        /*
         * 没有处理函数的中断线: **绝不能 panic**。
         * 8259 伪中断 (IRQ7/IRQ15)、IOAPIC 上别的子系统配过的线、以及"注册之前
         * 就到达的第一个 tick"都是完全正常的。但仍然必须 EOI, 否则该线的
         * 服务状态永远不消失, 之后再也收不到中断。
         * 诊断用 irq_diag (kvprintf, 无锁): 中断上下文里调会加锁的 kprintf 有
         * "打断一个正在输出的上下文再抢同一把锁"的自锁风险。
         */
        if (g_unhandled_irq_logged < 4u) {
            irq_diag("[irq] no handler for vector 0x%02lx (EOI anyway)\n",
                     (unsigned long)r->vector);
            g_unhandled_irq_logged++;
        }

        irq_eoi(r->vector);
        return;
    }

    /* 真异常 / 未知向量 */
    const char *name = isr_exception_name(r->vector);
    if (name == NULL)
        name = "unknown";

    /*
     * ---- 按 r->cs 的 RPL 分流: 用户态异常绝不 panic ----
     *
     * `pf.h` 写明的原则 ("不得在用户态故障路径里 panic —— 那是把用户错误升级成内核
     * 崩溃") 对**所有**异常向量都成立, 不只是 #PF: 一条 ud2 / 除零 / 非法访问都只是
     * 那个用户程序自己的错。阶段 7 之前这里是"一律 panic", 于是用户程序里的一条 SSE
     * 指令 (#UD) 就能把整机打死 (现场 `exception 0x06 (#UD) cs=0x0053`), 而且把一个
     * 用户程序的编译问题放大成 5 个验收套件全红。
     *
     * 用户态: 交给信号层 (SIGSEGV 的默认动作 = 终止该线程), 然后**正常返回**, 由
     *   isr_common iretq 回用户态。**绝不在这里 kthread_exit**: 终止必须发生在调度
     *   边界的确定性检查点, 否则退出码 128+11=139 无法被验收断言 (与 pf.c 同一条纪律)。
     *   诊断走 irq_diag (无锁、ISR 安全) 并限流 —— 这是 ISR 上下文, 绝不能调会加锁的
     *   kprintf (可能打断一个正持锁输出的上下文, 再抢同一把锁就是自锁)。
     *   语义简化 (有意): 阶段 7 没有 sigaction, #UD/#GP/#DE/#BP/#OF... 一律按 SIGSEGV
     *   处理 —— "用户错误就是进程死掉"。将来有信号处理函数时再按向量细分。
     * 内核态: 维持原样 (契约打印行 + panic_set_frame + panic) —— 那是内核 bug, 必须留现场。
     */
    const int from_user = ((r->cs & 3ull) != 0ull);

    /*
     * 对"用户态一律 SIGSEGV"的一处**有意例外**: 这几个向量即使来自 ring 3 也**不能返回**
     * —— #DF 的 iretq 几乎必然再次出错 (三连故障 = 机器重启, 比一次可控停机糟得多);
     * NMI(2)/#MC(18) 是硬件级事件, 不是"用户程序写错了指令"。它们仍走内核处置。
     */
    const int cannot_return = (r->vector == 2u  /* NMI */ ||
                               r->vector == 8u  /* #DF */ ||
                               r->vector == 18u /* #MC */);

    if (from_user && !cannot_return) {
        static uint32_t user_exc_logged;          /* 限流: ISR 上下文不刷屏 */

        /*
         * ---- B4: #XM(19) 是 SIMD 浮点异常 -> SIGFPE (Linux 语义), 其余仍 SIGSEGV ----
         *
         * 只投 SIGFPE 这一位就够了: sig_default_term() 现在**有** `case BANIX_SIGFPE`
         * (与 SIGSEGV 同属终止型), 所以终止不再依赖别的位。位图里只有 bit 8, 而
         * schedule() 的终止检查点用 `__builtin_ctz` (最低位) 取信号号 => 8 =>
         * 退出码 128+8 = **136** (Linux 的 SIGFPE 码), 线程照旧终止。
         *
         * 【历史】sig_default_term() 还没有 SIGFPE 那一项时, 这里曾在投完 SIGFPE 后
         * **再置一次 SIGSEGV 位** ({8,11} 同置, ctz 仍取 8 得 136) 以防 #XM 退化成
         * "被忽略、线程继续跑"。补上那条 case 后该兜底已删除, 语义变干净。
         */
        const int sig = (r->vector == 19u) ? BANIX_SIGFPE : BANIX_SIGSEGV;

        if (user_exc_logged < 4u) {
            irq_diag("[idt] user exception 0x%02lx (%s) rip=0x%lx -> %s (no panic)\n",
                     (unsigned long)r->vector, name, (unsigned long)r->rip,
                     (sig == BANIX_SIGFPE) ? "SIGFPE" : "SIGSEGV");
            /*
             * 决定性诊断: 把出错指令的前 8 个字节打出来, 把"猜是哪类故障"变成"看"。
             *   首字节 0x64 = FS 段前缀, 0x65 = GS 段前缀
             *   ⇒ 配合 MSR_FS_BASE=0 就能直接坐实 "%fs: 负偏移 -> 非规范地址 -> #GP"。
             * RIP 指向的页刚被取指过(指令流的一部分), 在当前 CR3 下可读, 直接解引用安全。
             */
            const uint8_t *ip = (const uint8_t *)(uintptr_t)r->rip;

            irq_diag("[idt]   insn: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                     (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3],
                     (unsigned)ip[4], (unsigned)ip[5], (unsigned)ip[6], (unsigned)ip[7]);
            /*
             * 指令是 `add %rax, 0x8(%rdx)` (#GP) —— 普通内存写, 能触发 #GP 只剩
             * "%rdx 非规范"。把寄存器原值打出来, 就能看出它是哪种垃圾:
             * 全 0 / 小值(未重定位的加数) / 高 16 位不符号扩展(非规范)。
             */
            irq_diag("[idt]   regs: rax=0x%lx rdx=0x%lx r15=0x%lx rcx=0x%lx err=0x%lx\n",
                     (unsigned long)r->rax, (unsigned long)r->rdx,
                     (unsigned long)r->r15, (unsigned long)r->rcx,
                     (unsigned long)r->error_code);
            user_exc_logged++;
        }

        if (signal_send_current((uint32_t)sig) != BANIX_OK) {
            if (user_exc_logged < 8u) {
                irq_diag("[idt] signal_send_current(%s) rejected - continuing anyway\n",
                         (sig == BANIX_SIGFPE) ? "SIGFPE" : "SIGSEGV");
                user_exc_logged++;
            }
        }

        return;                     /* iretq 回用户态; 终止在调度边界的检查点发生 */
    }

    /* 契约 (验收脚本可能按此解析): exception 0x%02lx (%s) error=0x%016lx */
    kprintf("exception 0x%02lx (%s) error=0x%016lx\n",
            (unsigned long)r->vector, name, (unsigned long)r->error_code);

    /*
     * 先把现场交给 panic, 再 panic: panic_at 会打印 rip/cs/rflags。
     * 内核态没有"可恢复的异常"概念, 一律停机, 避免带着损坏状态继续跑
     * 把真正的出错点掩盖掉。
     */
    panic_set_frame(r);
    panic("unhandled exception");
}

/* ======================= 中断控制器决策与 irq_* 接口 ======================= */

int irq_using_apic(void)
{
    return g_using_apic;
}

/* GSI -> 本机实际投递的向量号。两条路径的规则不同, 见 irq.h 文件头。 */
uint64_t irq_vector_of_gsi(uint32_t gsi)
{
    if (g_using_apic)
        return (uint64_t)IRQ_VECTOR_BASE + gsi;

    /*
     * PIC 路径: 8259 投递的向量取决于它的**线号**, 而 8259 的线是 ISA IRQ,
     * 不是 GSI。若 ACPI 有 ISO (ISA IRQ0 -> GSI2 这种), 同一个 GSI 与 ISA IRQ
     * 数值不同, 必须反查一次。ISO 表最多 16 项, 线性反查足够。
     * (QEMU 有 ISO 但一定有 APIC, 所以这条分支实际只在"有 MADT 却用不了 APIC"
     *  的怪机器上才起作用 —— 但正是它让那种机器还能 tick。)
     */
    uint32_t isa = gsi;

    for (uint32_t irq = 0; irq < 16u; irq++) {
        if (acpi_isa_irq_to_gsi(irq) == gsi) {
            isa = irq;
            break;
        }
    }

    return (uint64_t)IRQ_VECTOR_BASE + isa;
}

int irq_register(uint64_t gsi, irq_handler_t fn, void *ctx)
{
    if (fn == NULL || gsi >= IRQ_VECTOR_COUNT)
        return -1;

    idt_register_handler(irq_vector_of_gsi((uint32_t)gsi), fn, ctx);
    irq_unmask(gsi);
    return 0;
}

void irq_unmask(uint64_t gsi)
{
    if (gsi >= IRQ_VECTOR_COUNT)
        return;

    if (g_using_apic) {
        ioapic_unmask((uint32_t)gsi);

        /* 读回重定向项: 把"mask 位真的清掉了"变成日志里可核对的证据 */
        uint64_t rte = ioapic_read_entry((uint32_t)gsi);

        irq_diag("[ioapic] unmask gsi=%lu -> rte=0x%08lx%08lx vector=0x%02lx mask=%lu\n",
                 (unsigned long)gsi,
                 (unsigned long)(uint32_t)(rte >> 32), (unsigned long)(uint32_t)rte,
                 (unsigned long)(rte & 0xffu),
                 (unsigned long)((rte >> 16) & 1u));
        return;
    }

    uint64_t vector = irq_vector_of_gsi((uint32_t)gsi);

    if (vector - IRQ_VECTOR_BASE < 16u) {
        pic_unmask((uint8_t)(vector - IRQ_VECTOR_BASE));

        /*
         * 8259 的 INT 输出接在 LAPIC 的 LINT0 上 (见 apic.h)。这条线可能在
         * LINT0 配好之前就已经是高电平, 不会再产生新边沿, 所以放行之后重写一次
         * LINT0 让 LAPIC 重新评估线路状态 —— QEMU 在写 LVT LINT0 时会调用
         * apic_check_pic() 立即投递, 正好用上这个时机。
         */
        lapic_pic_kick();

        uint16_t imr = pic_get_imr();

        irq_diag("[pic] unmask irq%lu (vector 0x%02lx) -> imr master=0x%02x slave=0x%02x\n",
                 (unsigned long)(vector - IRQ_VECTOR_BASE), (unsigned long)vector,
                 (unsigned)(imr & 0xffu), (unsigned)((imr >> 8) & 0xffu));
    }
}

void irq_mask(uint64_t gsi)
{
    if (gsi >= IRQ_VECTOR_COUNT)
        return;

    if (g_using_apic) {
        ioapic_mask((uint32_t)gsi);

        uint64_t rte = ioapic_read_entry((uint32_t)gsi);

        irq_diag("[ioapic] mask gsi=%lu -> rte=0x%08lx%08lx mask=%lu\n",
                 (unsigned long)gsi,
                 (unsigned long)(uint32_t)(rte >> 32), (unsigned long)(uint32_t)rte,
                 (unsigned long)((rte >> 16) & 1u));
        return;
    }

    uint64_t vector = irq_vector_of_gsi((uint32_t)gsi);

    if (vector - IRQ_VECTOR_BASE < 16u) {
        pic_mask((uint8_t)(vector - IRQ_VECTOR_BASE));

        uint16_t imr = pic_get_imr();

        irq_diag("[pic] mask irq%lu -> imr master=0x%02x slave=0x%02x\n",
                 (unsigned long)(vector - IRQ_VECTOR_BASE),
                 (unsigned)(imr & 0xffu), (unsigned)((imr >> 8) & 0xffu));
    }
}

void irq_eoi(uint64_t vector)
{
    if (vector < (uint64_t)IRQ_VECTOR_BASE ||
        vector >= (uint64_t)IRQ_VECTOR_BASE + IRQ_VECTOR_COUNT)
        return;   /* 异常不需要 EOI */

    if (g_using_apic) {
        lapic_eoi();
        return;
    }

    /* PIC 路径: 由 pic_eoi 处理 IRQ7/IRQ15 伪中断的"该不该发 EOI" */
    pic_eoi((uint8_t)(vector - IRQ_VECTOR_BASE));
}

void irq_init(void)
{
    const struct acpi_info *ai = acpi_get();

    const int cpu_apic   = apic_cpu_supported();
    const int hhdm_ok    = g_bootinfo.hhdm_available ? 1 : 0;
    const int madt_ok    = ai->madt_ok ? 1 : 0;
    const uint32_t ioapics = ai->ioapic_count;
    const int msr_enabled = cpu_apic ? apic_msr_enabled() : 0;
    int pic_passthrough = 0;

    /*
     * 1) 8259 无条件重映射 (master 0x20 / slave 0x28) 并全屏蔽。
     *    即使稍后走 APIC 路径, 这一步也必须做: 阶段 1 之前 PIC 的向量基址是
     *    0x08-0x0F, 与 CPU 异常 8-15 撞车, 一个残余的 PIC 中断就会伪装成异常。
     */
    pic_init();
    g_using_apic = 0;

    /*
     * 2) 决定路径。四个条件缺一不可:
     *    CPUID 有片上 APIC + HHDM 可用 (否则没法访问 MMIO) + MADT 解析成功 +
     *    LAPIC 地址非 0 + 至少一个 IOAPIC。
     */
    if (cpu_apic && hhdm_ok && madt_ok && ai->lapic_phys != 0 && ioapics > 0) {
        uint64_t lapic_virt = ai->lapic_phys + g_bootinfo.hhdm_offset;

        if (lapic_init(lapic_virt) == 0 && ioapic_init() == 0) {
            g_using_apic = 1;
            pic_disable();      /* 双保险: APIC 路径下 8259 一条线都不许冒出来 */
        } else {
            /*
             * LAPIC 已使能但 IOAPIC 不可用: 必须把 LAPIC 的中断投递关掉,
             * 否则 PIC 的 ExtINT 也进不来 —— 会变成"一条中断都没有"。
             */
            lapic_soft_off();
        }
    } else if (cpu_apic && hhdm_ok) {
        /*
         * PIC 回退路径, 但**必须给 LAPIC 动一次手术**。
         *
         * PC 上 8259 的 INT 输出接在 LAPIC 的 LINT0 上, 并不直接进 CPU 的 INTR。
         * 当 MSR_IA32_APIC_BASE.bit11 = 1 (APIC 已使能) 且 LINT0 被屏蔽时, LAPIC
         * 会丢光 8259 的每一条中断: QEMU 的 apic_accept_pic_intr() 在此条件下返回 0,
         * 于是 apic_update_irq() 会清掉 CPU_INTERRUPT_HARD —— 而 8259 的 INT 线
         * 一直保持高电平, 不会再产生新边沿, 这个中断就永久丢了。
         * 症状恰恰是"PIC 侧每条线都放行了, 却一个 tick 都没有"(阶段 2 实测)。
         *
         * 所以这里把 LINT0 配成 ExtINT + 不屏蔽 (见 lapic_pic_passthrough)。
         * LAPIC 物理基址直接读 MSR_IA32_APIC_BASE, **不依赖 MADT** ——
         * MADT 解析失败正是这条路当前的真实处境, 照样要能修好。
         * MMIO 必须先确认已映射 (paging.c 的 HHDM 覆盖低端 MMIO), 否则跳过。
         */
        uint64_t lapic_phys = apic_msr_base();
        uint64_t lapic_virt = lapic_phys + g_bootinfo.hhdm_offset;

        if (lapic_phys != 0 && mmio_is_mapped(lapic_virt)) {
            uint32_t lint0_before = mmio_read32(lapic_virt + LAPIC_REG_LINT0);

            if (lapic_pic_passthrough(lapic_virt) == 0) {
                pic_passthrough = 1;

                kprintf("[apic] PIC mode: LINT0 0x%08lx -> 0x%08lx (ExtINT, unmasked), SVR=0x%08lx TPR=0x%08lx\n",
                        (unsigned long)lint0_before,
                        (unsigned long)lapic_reg_read(LAPIC_REG_LINT0),
                        (unsigned long)lapic_reg_read(LAPIC_REG_SVR),
                        (unsigned long)lapic_reg_read(LAPIC_REG_TPR));
            }
        }
    }

    /*
     * 3) 打印。全部在 kmain 的 intr_enable() 之前完成, 不会与中断输出交错。
     *    这一行的四个数字就是回退原因的完整证据链。
     */
    kprintf("[irq] probe: cpuid.apic=%d msr.apic_enabled=%d hhdm=%d madt=%d lapic_phys=0x%lx ioapics=%lu\n",
            cpu_apic, msr_enabled, hhdm_ok, madt_ok,
            (unsigned long)ai->lapic_phys, (unsigned long)ioapics);

    if (g_using_apic) {
        kprintf("[irq] controller: APIC + IOAPIC (lapic id=%lu, gsi=%lu, vectors 0x20..0x4f)\n",
                (unsigned long)lapic_id(), (unsigned long)ioapic_gsi_count());
    } else {
        uint16_t imr = pic_get_imr();

        /*
         * 这里的 IMR 是**装配刚结束时**的值 (全屏蔽): 每条线在被 irq_register()
         * 注册时才会放行, 每次放行都打一行 [pic]/[ioapic], 那才是最终状态。
         * 不要把这一行读成"最终仍然全屏蔽"。
         */
        kprintf("[irq] controller: 8259 PIC fallback (remapped to 0x20/0x28, imr now master=0x%02x slave=0x%02x; each irq_register unmasks its own line)\n",
                (unsigned)(imr & 0xffu), (unsigned)((imr >> 8) & 0xffu));

        if (!pic_passthrough)
            kprintf("[apic] PIC mode: WARNING LAPIC LINT0 NOT configured (msr_base=0x%lx mmio_mapped=%d) -> 8259 INT may be dropped by the LAPIC\n",
                    (unsigned long)apic_msr_base(),
                    cpu_apic ? mmio_is_mapped(apic_msr_base() + g_bootinfo.hhdm_offset) : 0);
    }
}
