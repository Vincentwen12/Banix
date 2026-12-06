#ifndef BANIX_KERNEL_IDT_H
#define BANIX_KERNEL_IDT_H

#include <kernel/irq.h>

#include <stdint.h>

/* struct regs 由 kernel/isr.h 完整定义 (异常/中断现场)。
 * 这里只前置声明: idt.h 只需要它的指针类型, 避免与 isr.h 互相包含。 */
struct regs;

/*
 * Banix IDT (阶段 0/1 建立, 阶段 2 扩展)。
 *
 * 前置条件 (硬性):
 *   idt_init() 必须在 gdt_init() **之后**调用。
 *
 * 理由: 每个 IDT 门里的选择子都是 0x28 (GDT_KERNEL_CODE_SELECTOR), 它指向
 * gdt.c 装的 64 位代码段。若 GDT 尚未安装 (或仍指向 Limine 放在可回收内存里的
 * 那张表, 而那段内存已被回收), CPU 在取中断时会先读选择子对应的代码段描述符,
 * 读到无效描述符就直接变成 #GP; 由于此时连 #GP 的门也可能无效, 很容易升级成
 * 三重故障并复位, 串口上只会看到"重启"而看不到任何现场。先 gdt_init 再 idt_init,
 * 可以保证每个门从被 lidt 装载那一刻起就是可用的。
 *
 * idt_init() 内部按顺序做三件事 (调用方不需要额外调用 tss_init):
 *   1. tss_init(): 装 TSS 描述符 + ltr, 准备 IST1 栈 (#DF 门要用);
 *   2. 填 256 个门;
 *   3. lidt。**不 sti** —— 是否开中断由 kmain 决定。
 *
 * 向量布局:
 *   0x00-0x1F  CPU 异常 (isr.S 真实桩), 其中 #DF(8) 的门带 IST=1;
 *   0x20-0x4F  中断 (irq_stub_table, 每桩压真实向量号), 由 isr_dispatch 分发;
 *   0x50-0x7F  isr_unexpected -> 打印 + panic;
 *   0x80       系统调用入口 (阶段 4): DPL=3 中断门 -> isr.S 的 isr128 真实桩,
 *              再由 isr_dispatch 交给"寄存器现场处理函数"(syscall_dispatch);
 *   0x81-0xFE  isr_unexpected -> 打印 + panic;
 *   0xFF       isr_spurious 专用门 -> 只 iretq (不 EOI、不 panic)。
 */

/* 向量总数与每个门的大小 (字节) */
#define IDT_VECTOR_COUNT 256
#define IDT_ENTRY_SIZE   16

/* 64 位中断门: P=1, DPL=0, type=0xE (interrupt gate)。
 * 用中断门 (type=0xE) 而不是陷阱门 (0xF) 是有意的: 中断门会清 IF, 处理函数
 * 不会被打断, 单核下就得到了"处理期间不可能重入"的强保证。 */
#define IDT_TYPE_ATTR_KERNEL_INT 0x8e

/*
 * DPL=3 的中断门 (P=1, DPL=3, type=0xE): 0x80 系统调用入口用这个。
 *
 * **必须是中断门 (0xE), 绝不能是陷阱门 (0xF)**:
 *   陷阱门不清 IF。用户态执行 int $0x80 时 IF=1, 于是整个系统调用会在**用户**
 *   的中断使能状态下运行 —— 内核里任何"我以为中断关着"的临界区 (自旋锁 irqsave、
 *   EOI 顺序、sched 的 IF=0 前提) 全部失效, 表现为随机的重入/死锁/丢中断。
 *   中断门进入时把 IF 清 0, 把"内核临界区"的前提重新建立起来。
 * 推论: 系统调用处理期间 IF=0。这**不妨碍**阻塞式系统调用 —— 需要睡眠的路径走
 *   wait_event_timeout, 它自己关中断、置 KT_SLEEPING、调 schedule(), 醒来精确还原
 *   (见 include/banix/syscall.h 顶部说明)。
 */
#define IDT_TYPE_ATTR_USER_INT 0xee

/* 双重故障 (#DF) 使用的 IST 索引。见 tss.c: 独立 8 KiB 栈, 免得"栈已经坏了"
 * 这个最常见的 #DF 成因把最后的现场也一起弄丢。 */
#define IDT_IST_DOUBLE_FAULT 1

/* 0x80 系统调用向量 (与 include/banix/syscall.h 的调用约定对应) */
#define IDT_VECTOR_SYSCALL 0x80u

/*
 * isr.S 导出的桩地址表, **索引 = 向量号**, 表长 129 (覆盖 0x00..0x80)。
 *
 *   0..31    异常的真实桩 (isr0..isr31)
 *   32..127  有意留白 (全 0): 0x20..0x4F 走 irq_stub_table, 0x50..0x7F 走共享桩,
 *            idt_init 不会读这些槽; 留白只是为了让"索引 = 向量号"成立
 *   128      0x80 系统调用入口的真实桩 (isr128)
 *
 * 元素类型是 uint64_t 而不是函数指针: C 侧不需要把函数指针转成整数, 也就不会
 * 产生任何指针转换告警 (与阶段 1 的做法一致)。
 * **isr.S 必须与这个长度一致** (它用 `.zero 8*(128-32)` 把索引凑到 128);
 * 改动任一边都要同步另一边 —— 自测里有 objdump 断言守着这一点。
 */
#define IDT_ISR_STUB_TABLE_ENTRIES 129
extern const uint64_t isr_stub_table[IDT_ISR_STUB_TABLE_ENTRIES];

/*
 * isr.S 中共享桩 isr_unexpected 压入的哨兵"向量号"。
 *
 * 0x50..0xFE 共用一个桩, 桩里无法知道真实向量号, 因此压入这个**不可能是合法
 * 向量**的值 (256), 交给 isr_exception_name() 返回 NULL, 日志显示 "unknown"。
 * 注意不能用 0xFF 当哨兵 —— 阶段 2 起 0xFF 是 LAPIC spurious 的真实向量号,
 * 已由专用门处理, 不再走共享桩。
 */
#define IDT_VECTOR_UNEXPECTED 0x100

/*
 * 装好 IDT (256 项) + TSS/IST, 不启用中断。
 * 依赖 gdt_init() 已经跑过。
 */
void idt_init(void);

/* tss.c 实现: 装 TSS 描述符 + ltr + 准备 IST1 栈。由 idt_init() 调用。 */
void tss_init(void);

/*
 * 给任意向量注册处理函数 (0x20..0x4F 之外的向量也可以, 例如给 #BP 挂钩子)。
 * 只写处理函数表, 不碰中断控制器、不解屏蔽 —— 需要解屏蔽请用 irq_register()。
 * ctx 原样传给处理函数。
 *
 * 未注册的向量按阶段 1 的语义处理: 异常 -> 打印 + panic。
 * 未注册的**中断线** (0x20..0x4F) 不 panic: 只发 EOI 并限流记一行诊断
 * (8259 伪中断、IOAPIC 上别人占用的线都属于正常现象)。
 */
void idt_register_handler(uint64_t vector, irq_handler_t fn, void *ctx);

/*
 * 安装一个 **DPL=3 的中断门** (type_attr = IDT_TYPE_ATTR_USER_INT = 0xEE)。
 * handler 是汇编桩的入口地址 (例如 isr_stub_table[IDT_VECTOR_SYSCALL])。
 * 只改门, 不碰处理函数表 —— 处理函数请用下面的 idt_register_regs_handler()。
 *
 * 现状: idt_init() 已经把 0x80 装成 DPL3 门并指向真实桩, 所以 syscall_init()
 * 通常**不需要**再调用它; 需要重装/自检时用它 (幂等)。
 */
void idt_install_user_gate(uint64_t vector, uint64_t handler);

/*
 * "需要完整寄存器现场"的向量处理函数。0x80 系统调用就是这一类:
 * syscall_dispatch(struct regs *r) 要从现场取号/参数并把返回值写回 r->rax
 * (见 kernel/syscall_k.h)。与 idt_register_handler() 的区别: 那个的签名是
 * (vector, ctx), 拿不到现场, 只适合中断线。
 *
 * 同一个向量的 regs 处理函数优先于普通 handler; 未注册时 0x80 走 idt.c 的兜底
 * (打印一行诊断 + r->rax = -BANIX_ENOSYS), **绝不 panic** —— 用户态可以随时
 * 执行 int $0x80, 内核不能因为"系统调用表还没装好"就崩。
 * 重新注册即覆盖 (syscall_init 会覆盖兜底)。
 */
typedef void (*idt_regs_handler_t)(struct regs *r);

void idt_register_regs_handler(uint64_t vector, idt_regs_handler_t fn);

/*
 * 进入 ring 3 的蹦床 (src/kernel/arch/x86_64/user_entry.S):
 *   在内核栈上构造 SS/RSP/RFLAGS/CS/RIP 五元组, 清通用寄存器, 然后 iretq。
 *   entry     = 用户态入口虚拟地址 (RIP)
 *   stack_top = 用户栈**栈顶**(高地址): iretq 之后 RSP 就是它。
 * 契约: 进入前处于**正常的 C 调用状态**, 在内核线程的栈上运行, 不返回。
 * **调用方必须先让 TSS.rsp0 指向本线程的内核栈顶** (tss_set_rsp0, 见 kernel/tss.h):
 * 从 ring 3 回来的第一个中断/异常是 CPU 读 rsp0 拿内核栈的, rsp0 为 0 就是三重故障。
 * 同样地, 用户地址空间 (vspace_switch) 与页表也要在调用前切好 —— 本函数只管
 * "构造 iretq 帧 + 清寄存器 + iretq", 不碰 CR3 与 TSS。
 *
 * 声明放在这里而不是新头文件: 它与"描述符表 + ring 切换"是同一套架构机制,
 * 且本任务的写盘范围只包含 idt.h 这一个头文件 (见 task-17)。
 * sched.c 的 kthread_start() 在 me->vspace != NULL 时调用它 (weak 引用)。
 */
void user_enter(uint64_t entry, uint64_t stack_top) __attribute__((noreturn));

/*
 * 阶段 7: 用一份**完整寄存器现场**进入 ring 3 (与 user_enter 并列, 不改它)。
 *
 * 为什么需要它: `fork` 的子进程必须在父进程**同一调用点**恢复, 而不是从程序的
 * 入口重新开始。所以子进程要"继续执行"的现场不是 (entry, stack_top) 两个值,
 * 而是父进程被 `int $0x80` 中断时保存的**整套** SS/RSP/RFLAGS/CS/RIP + 15 个通用
 * 寄存器 —— 其中 rax 被调用方改成 0, 于是子进程从 fork() 返回 0。
 *
 * 契约与 user_enter 完全相同 (正常 C 调用状态、内核栈上、不返回; 调用方必须先
 * 让 TSS.rsp0 指向本线程内核栈顶并切好 CR3)。
 * 唯一的差别: 本函数按 r 里的字段原样恢复, **不**清通用寄存器 (那正是它的意义)。
 *
 * 调用者: sched.c 的 fork 蹦床 (src/kernel/arch/x86_64/fork_entry.S) 在子线程
 * 第一次被调度时调用它, 参数是"放在子线程内核栈上的那份 struct regs 副本"。
 */
void user_enter_frame(const struct regs *r) __attribute__((noreturn));


#endif /* BANIX_KERNEL_IDT_H */
