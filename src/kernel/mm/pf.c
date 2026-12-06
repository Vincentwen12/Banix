/*
 * Banix — 缺页异常 (#PF, 向量 14) 处理 (阶段 7)
 *
 * 契约与**优先级顺序**写死在 include/kernel/pf.h, 本文件只是它的实现。顺序就是语义:
 *
 *   1. **fixup 优先** —— extable_lookup(r->rip) 命中 => 这是一条"允许失败的访存"
 *      (uaccess 的拷贝), 把 r->rax 置 -EFAULT、r->rip 改成恢复地址后直接返回。
 *      **必须在任何 panic 之前**: 用户内存访问的故障几乎总是这一种, 而且它连
 *      "用户地址"都不必是有效的用户地址 (预校验通过之后页表又变了就是这样)。
 *      顺序搞反的现场就是"用户程序传个坏指针把内核打死" —— build/pf-it 的变异体
 *      把这个分支挪到内核态 panic 之后, 断言必须变红。
 *   2. 内核态且**无** fixup => 内核自己访问了没映射的地址, 那是内核 bug: panic 留现场。
 *   3. 用户态故障 => vspace_fault_in(current->vspace, cr2, error):
 *        0  => 补页成功, 返回, iretq 重试 (按需分页/栈增长);
 *        负 => 这次访问对用户程序就是失败 => signal_send_current(SIGSEGV), **不停机**。
 *      终止发生在**调度边界的确定性检查点**, 所以退出码确定为 128+11 = 139 且可断言。
 *      **绝不**在这里 kthread_exit: 那会绕过那个检查点, 退出码就断言不了了。
 *   4. 其它 (例如用户态但 error 的 U 位为 0): 用户态 -> SIGSEGV, 内核态 -> panic。
 *
 * --------------------------------- ISR 上下文纪律 ---------------------------------
 *   - **不得调用会加锁的 kprintf**: 本函数可能打断一个正持锁输出的上下文, 再抢
 *     同一把锁就是自锁。诊断一律走 irq_diag (kvprintf, 无锁) 并**限流** ——
 *     照 idt.c 里 g_unhandled_irq_logged 的既有做法。只有 panic 路径用 kprintf
 *     (那种情况本来就要停机, 与 idt.c 的异常路径一致)。
 *   - pf_handler 会经 vspace_fault_in 让 pmm 分配页。pmm 侧已确认**没有任何锁**
 *     —— 不是"用了 irqsave 的锁", 而是**一把都没有** (grep spin_lock 零命中,
 *     bitmap_mark 就是裸的 `|=`)。所以 ISR 里调它**不会死锁**, 但**没有原子性保证**:
 *     中断若落在"挑中空闲位但还没标记"之间, ISR 会挑中**同一个位**, 而 bitmap_mark
 *     是幂等的 ⇒ **不会报错**, 同一物理页 (可能是页表页) 会交给两个拥有者,
 *     而 g_allocated_pages 还会少计。
 *     本条补页路径正是把"中断落在分配中途"变成可能的那个窗口 —— 互斥必须由 pmm.c
 *     自己补 spin_lock_irqsave 临界区 (task-57) 解决, **不在本文件里解决**。
 *     (这段注释的前一版只说了"没有锁 ⇒ ISR 里安全": 那对**死锁**成立, 对**原子性**
 *      不成立。留着它会把下一个读的人引到"已经安全了"的结论上 —— 注释与实现不一致
 *      本身就是缺陷。)
 */

#include <kernel/pf.h>

#include <banix/error.h>

#include <kernel/extable.h>
#include <kernel/idt.h>
#include <kernel/io.h>          /* read_cr2 */
#include <kernel/irq.h>         /* irq_diag (无锁, ISR 安全) */
#include <kernel/kprintf.h>     /* kprintf: **只在**缺页停机路径用 */
#include <kernel/panic.h>       /* panic_set_frame / panic */
#include <kernel/sched.h>       /* sched_current() */
#include <kernel/signal.h>      /* signal_send_current / BANIX_SIGSEGV */
#include <kernel/vspace.h>      /* vspace_fault_in */

/*
 * #PF error_code 的位 (Intel SDM)。判断分支时按名字用, 不写裸数字。
 * 另外两位这里用不到, 但值得记住: bit3 = RSVD (用保留位, 即 P=1 的非法 PTE,
 * 落在第 4 条里), bit4 = ID (故障发生在取指阶段)。
 */
#define PF_ERR_P     0x01u      /* 0 = 页不存在, 1 = 保护违规 (权限/保留位) */
#define PF_ERR_W     0x02u      /* 1 = 写操作 */
#define PF_ERR_U     0x04u      /* 1 = 故障发生在用户态 (与 cs 的 ring 应当一致) */

/* 向量 14; 单独起个名字, 免得两处裸写 14 之后改一处漏一处 */
#define PF_VECTOR 14u

#ifdef ISR_NATIVE_FRAME_TRACE
/* isr.S 在 isr_common 入口处保存的 CPU 原生帧 (task-77 测量 A)。见 isr.S 的注释。 */
extern uint64_t g_isr_native_rip;
extern uint64_t g_isr_native_cs;
extern uint64_t g_isr_native_rflags;
extern uint64_t g_isr_native_error;
#endif

/* 限流: ISR 里不能刷屏 (irq_diag 也是串口 I/O)。照 idt.c 的既有限流做法。 */
#define PF_DIAG_MAX 4u
static uint32_t g_diag_logged;

static struct pf_stats g_stats;

/*
 * 读 CR2 的可覆盖钩子。
 * 默认实现读真实寄存器; **宿主机测试提供强定义覆盖它** (弱符号模式, 与
 * serial_rx_inb / console_in_lock / pci_config_read32 一致) —— CR2 只能在 ring 0
 * 读, 而 build/pf-it 要在宿主机上注入"故障地址"。
 */
uint64_t pf_read_cr2(void) __attribute__((weak));
uint64_t pf_read_cr2(void)
{
    return read_cr2();
}

/*
 * 限流判定: 返回 1 = 这一条该打, 并把配额用掉。
 * 用谓词而不是 varargs 转发函数, 是为了让每条诊断**直接**调 irq_diag (无锁、ISR
 * 安全), 不必引入 va_list 转发 —— 也就不会有人图方便把它改成会加锁的 kprintf。
 *
 * 【诊断行的措辞是契约的一部分】验收的覆盖审计按 `faults=` / `fixups=` /
 * `user_resolved=` 这些**键值 token** 从 `[pf]` 行上提取计数, 并且**每个场景只期望
 * 一条带计数的行** (由 selftest 的 fault/demand 模式打印 pf_get_stats 的快照)。
 * 所以本文件的诊断行一律**不带**那些 token —— 措辞用 `recovered` / `fault-in`:
 *   [pf] recovered rip=0x... -> 0x...   (命中 fixup 并恢复)
 *   [pf] fault-in cr2=0x... err=0x...   (用户态故障, 交由信号层)
 * 多一条带计数的行会让"取哪一条"变成实现细节 —— 那是假 ZERO 的经典来源。
 */
static int pf_diag_ok(void)
{
    if (g_diag_logged >= PF_DIAG_MAX)
        return 0;

    g_diag_logged++;
    return 1;
}

/*
 * 内核态缺页 (无 fixup): 内核 bug, 必须留下现场并停机。
 * 这里可以用 kprintf —— 已经在停机路径上了, 与 idt.c 的异常路径惯例一致;
 * 并且先 panic_set_frame(r), 让转储里带上 rip/cs/rflags。
 */
static void pf_kernel_panic(const struct regs *r, uint64_t cr2, uint64_t err) __attribute__((noreturn));
static void pf_kernel_panic(const struct regs *r, uint64_t cr2, uint64_t err)
{
    /*
     * 契约 (验收脚本可能按此解析): 与 idt.c 的异常路径同一个形状, 免得解析器
     * 要认两种格式。
     */
    kprintf("exception 0x%02lx (%s) error=0x%016lx\n",
            (unsigned long)r->vector, "#PF", (unsigned long)err);
    kprintf("pf: kernel-mode page fault at cr2=0x%016lx rip=0x%016lx (no fixup entry)\n",
            (unsigned long)cr2, (unsigned long)r->rip);

#ifdef ISR_NATIVE_FRAME_TRACE
    /*
     * task-77 测量 A: 把 isr_common 在**进入任何 C 代码之前**保存的 CPU 原生帧与 struct regs
     * 现在看到的值并列打印。判据:
     *   native_rip == r->rip  ⇒ CPU 真的把高半区地址存进了帧, 而取指用的是 CR2 那个低地址
     *                            ⇒ 问题在"取指按 32 位地址做"那一层, 不在帧里;
     *   native_rip != r->rip  ⇒ **帧在进入 C 之后被覆盖** ⇒ 去抓那个 32 位写手。
     * 只打这一条 (不带 faults=/fixups= 那些计数 token, 免得污染覆盖审计的提取)。
     */
    kprintf("pf: NATIVE frame rip=0x%016lx cs=0x%016lx rflags=0x%016lx err=0x%016lx "
            "| struct rip=0x%016lx cs=0x%016lx rflags=0x%016lx err=0x%016lx "
            "| cr2=0x%016lx (low32=0x%08lx)\n",
            (unsigned long)g_isr_native_rip, (unsigned long)g_isr_native_cs,
            (unsigned long)g_isr_native_rflags, (unsigned long)g_isr_native_error,
            (unsigned long)r->rip, (unsigned long)r->cs, (unsigned long)r->rflags,
            (unsigned long)r->error_code,
            (unsigned long)cr2, (unsigned long)(uint32_t)cr2);
#endif

    panic_set_frame(r);
    panic("kernel page fault without fixup");
}

/*
 * 用户态故障的终止路径: 交给信号层 (SIGSEGV 的默认动作 = 终止该线程)。
 *   - **不在这里 kthread_exit**: 终止必须发生在调度边界的确定性检查点, 否则
 *     退出码 (128+11=139) 无法被验收断言;
 *   - **绝不 panic**: 把用户错误升级成内核崩溃正是本模块要消灭的东西。
 */
static void pf_user_segv(uint64_t cr2, uint64_t err, int rc)
{
    g_stats.user_segv++;

    if (pf_diag_ok())
        irq_diag("[pf] fault-in cr2=0x%lx err=0x%lx rc=%d -> SIGSEGV\n",
                 (unsigned long)cr2, (unsigned long)err, rc);

    if (signal_send_current(BANIX_SIGSEGV) != BANIX_OK) {
        /* 信号层拒绝不该发生 (号位是常量); 兜底也只记一行, 绝不 panic、绝不停机 */
        if (pf_diag_ok())
            irq_diag("[pf] signal_send_current(SIGSEGV) rejected\n");
    }
}

void pf_init(void)
{
    idt_register_regs_handler(PF_VECTOR, pf_handler);

    g_stats.faults        = 0;
    g_stats.fixups        = 0;
    g_stats.user_resolved = 0;
    g_stats.user_segv     = 0;
    g_stats.kernel_panic  = 0;
    g_diag_logged         = 0;
}

void pf_get_stats(struct pf_stats *out)
{
    if (out == NULL)                    /* pf.h 要求非 NULL; 防御不花钱 */
        return;

    *out = g_stats;
}

void pf_handler(struct regs *r)
{
    if (r == NULL)
        return;                         /* 不该发生; 这里也绝不 panic */

    const uint64_t cr2 = pf_read_cr2();
    const uint64_t err = r->error_code;
    const int from_user = ((r->cs & 3ull) != 0ull);
    const uint64_t fault_rip = r->rip;   /* 先留住: fixup 命中后 r->rip 会被改写 */

    g_stats.faults++;

    /*
     * ---- 1) fixup 优先 (无论 ring) ----
     * **这一步必须在最前面**: 这里的"故障地址"完全可以是内核自己在碰用户指针,
     * 而那条指令是允许失败的。挪到内核态 panic 之后就等于"用户坏指针打死内核"。
     */
    uint64_t fixup = 0;

    if (extable_lookup(fault_rip, &fixup) == BANIX_OK) {
        /*
         * 【2026-10-07 真机缺陷记录: 内核态 uaccess 碰"尚未落页的用户页"必须先补页】
         *
         * 原来的行为: 只要 fixup 命中就 r->rax = -EFAULT 并跳到恢复地址 —— 于是
         * **任何"写进按需分页用户缓冲"的系统调用都会误报 EFAULT**。
         *
         * 真机读数 (gcc -c):
         *     gcc 的 wait4 要把 status 写到 0x62a270 (它的 brk 堆区, 按需分页)
         *     ⇒ 我们直接 fixup ⇒ -EFAULT ⇒
         *     gcc: fatal error: failed to get exit status: Bad address
         * Linux 的语义不是"失败", 而是 **copy_to_user 遇到用户页缺页时替用户把页
         * 补上, 然后继续拷**。这正是"用户刚 brk 出来的堆, 第一次写就该成功"的依据。
         *
         * 修法(范围刻意收窄, 不改变既有失败语义):
         *   - 只在 **ring0** 故障 (内核替用户拷, from_user==0) 时尝试补页;
         *   - 只补**当前进程用户 VMA 内**的地址 (vspace_fault_in 自己会判, 不属于
         *     任何 VMA 就回 ENOENT ⇒ 继续走 fixup ⇒ 仍然是 -EFAULT);
         *   - 补页成功 ⇒ **不碰 r->rax/r->rip**, iretq 回去**重试那条拷贝指令**;
         *   - 其余一切 (补页失败 / ring3 / 无 vspace) 照旧走 fixup, 行为逐字不变。
         */
        if (!from_user) {
            const struct kthread *me = sched_current();
            struct vspace        *vs = (me != NULL) ? me->vspace : NULL;

            if (vs != NULL && vspace_fault_in(vs, cr2, err) == BANIX_OK) {
                g_stats.user_resolved++;

                if (pf_diag_ok())
                    irq_diag("[pf] uaccess fault-in cr2=0x%lx -> retry "
                             "(ring0 copy to a not-yet-faulted user page)\n",
                             (unsigned long)cr2);
                return;                      /* 重试拷贝指令 */
            }
        }

        g_stats.fixups++;

        r->rax = (uint64_t)(long)BANIX_EFAULT;   /* 拷贝函数据此返回错误码 */
        r->rip = fixup;                          /* 跳到恢复地址继续执行 */

        if (pf_diag_ok())
            irq_diag("[pf] recovered rip=0x%lx -> 0x%lx (cr2=0x%lx ring%d %s)\n",
                     (unsigned long)fault_rip, (unsigned long)fixup, (unsigned long)cr2,
                     from_user ? 3 : 0, ((err & PF_ERR_W) != 0ull) ? "write" : "read");
        return;
    }

    /*
     * ---- 2) 内核态且无 fixup => 内核 bug ----
     * (r->cs & 3) == 0 说明故障时在 ring 0, 而 .ex_table 里没有这条地址:
     * 内核自己解引用了一个没映射的地址。
     */
    if (!from_user) {
        g_stats.kernel_panic++;
        pf_kernel_panic(r, cr2, err);           /* noreturn */
    }

    /*
     * ---- 3) 用户态故障 => 交给地址空间的补页逻辑 ----
     * error 的 U 位为 1 才说明"故障发生在用户态" (与 cs 的 ring 一致时才是良构的;
     * 两者不一时按第 4 条处理)。
     */
    if ((err & PF_ERR_U) != 0ull) {
        const struct kthread *me = sched_current();
        struct vspace        *vs = (me != NULL) ? me->vspace : NULL;

        /*
         * vs == NULL: 用户态却没有地址空间 —— 良构下不会发生 (用户线程必有 vspace)。
         * 不能拿 NULL 去调 vspace_fault_in, 直接按"这次访问无效"处理: SIGSEGV。
         */
        const int rc = (vs != NULL) ? vspace_fault_in(vs, cr2, err) : BANIX_ENOENT;

        if (rc == BANIX_OK) {
            g_stats.user_resolved++;
            /* 返回后 isr_common iretq 重试那条指令 —— 按需分页/栈增长就是这条 */
            return;
        }

#ifdef LINUX_SYSCALL_TRACE
        /*
         * 诊断 (默认关): 打印**出错指令**的前 4 字节, 并判断它是否带 FS(0x64)/GS(0x65)
         * 段前缀 —— 用来确认 "cr2=0x8" 这类低地址故障是不是 `%fs:8` 且 FS base = 0。
         *
         * 【读哪里的字节】前缀在**故障指令**里, 所以读 `r->rip` (不是 cr2: cr2 是
         * 被访问的地址)。读之前必须先确认 rip 所在页**已映射** (vspace_query), 否则
         * 这次读会二次故障; 取不到就打印 unmapped, 绝不冒第二次故障的险。
         */
        {
            uint64_t ipa = 0, iflags = 0;
            unsigned long b0 = 0, b1 = 0, b2 = 0, b3 = 0;
            bool imapped = (vs != NULL) &&
                           (vspace_query(vs, r->rip & ~0xFFFull, &ipa, &iflags) == BANIX_OK);

            if (imapped) {
                const uint8_t *ip = (const uint8_t *)(uintptr_t)r->rip;
                b0 = ip[0]; b1 = ip[1]; b2 = ip[2]; b3 = ip[3];
            }

            irq_diag("[pf] insn rip=0x%lx bytes=%s%02lx %02lx %02lx %02lx fs_prefix=%s gs_prefix=%s cr2=0x%lx\n",
                     (unsigned long)r->rip,
                     imapped ? "" : "unmapped ",
                     b0, b1, b2, b3,
                     (imapped && b0 == 0x64ul) ? "yes" : "no",
                     (imapped && b0 == 0x65ul) ? "yes" : "no",
                     (unsigned long)cr2);
        }

        /*
         * 诊断 (默认关): 崩溃点的 **link_map 身份** —— "l_info[DT_STRTAB] 为 NULL" 到底
         * 属于**哪个被重定位对象**。现场是 `mov 0x68(%rbp),%rax` 后 `mov 0x8(%rax),%r11`
         * 而 rax == 0 ⇒ rbp 是某个 link_map。link_map 每个对象一份, 所以光知道
         * "l_info[5] == 0" 还定不了案, 必须把 l_addr / l_name / l_ld / l_info[0..7] 打出来。
         *
         * 判据: l_name == "libc.so.6" / 主程序路径 / ""(ld.so 自身) ⇒ 确定对象;
         *       再看 l_ld 指向的 .dynamic 里到底有没有 DT_STRTAB (配合 l_info 一起看)。
         *
         * 【安全】每一处读**先** vspace_query 确认该页已映射, 再做地址范围检查 ——
         * 这是诊断代码, 绝不能因为自己读错地址而二次故障: 那会把"用户态 SIGSEGV"
         * 升级成内核 panic, 反而把原现场掩盖掉。取不到就打 0 / <unmapped>。
         */
        {
            const uint64_t rbp = r->rbp;
            uint64_t l_addr = 0, l_name = 0, l_ld = 0;
            uint64_t info[8];
            bool     bok = false;
            char     nm[49];

            /* link_map: +0x00 l_addr, +0x08 l_name, +0x10 l_ld */
            for (unsigned i = 0u; i < 3u; i++) {
                const uint64_t va = rbp + 8ull * (uint64_t)i;
                uint64_t pa = 0, fl = 0;

                if (vs != NULL && va >= VSPACE_MIN_ADDR && va < VSPACE_STACK_TOP &&
                    vspace_query(vs, va & ~0xFFFull, &pa, &fl) == BANIX_OK) {
                    const uint64_t v = *(const volatile uint64_t *)(uintptr_t)va;
                    if (i == 0u) l_addr = v;
                    if (i == 1u) l_name = v;
                    if (i == 2u) l_ld   = v;
                    bok = true;
                }
            }
            (void)l_addr;

            /* l_info[0..7] 在 +0x40; DT_STRTAB 是 index 5 (= +0x68), DT_SYMTAB 是 6 (= +0x70) */
            for (unsigned i = 0u; i < 8u; i++) {
                const uint64_t va = rbp + 0x40ull + 8ull * (uint64_t)i;
                uint64_t pa = 0, fl = 0;

                info[i] = 0;
                if (vs != NULL && va >= VSPACE_MIN_ADDR && va < VSPACE_STACK_TOP &&
                    vspace_query(vs, va & ~0xFFFull, &pa, &fl) == BANIX_OK)
                    info[i] = *(const volatile uint64_t *)(uintptr_t)va;
            }

            /* l_name 指向的字符串: 逐字节**安全**读, 最多 48 字节 */
            nm[0] = '\0';
            for (unsigned i = 0u; i < 48u; i++) {
                const uint64_t va = l_name + (uint64_t)i;
                uint64_t pa = 0, fl = 0;

                if (l_name == 0u || vs == NULL || va < VSPACE_MIN_ADDR || va >= VSPACE_STACK_TOP ||
                    vspace_query(vs, va & ~0xFFFull, &pa, &fl) != BANIX_OK) {
                    nm[i] = '\0';
                    break;
                }

                const char c = *(const volatile char *)(uintptr_t)va;
                nm[i] = c;
                nm[i + 1u] = '\0';
                if (c == '\0')
                    break;
            }
            nm[48] = '\0';

            irq_diag("[pf] link_map rbp=0x%lx readable=%s l_addr=0x%lx l_name=0x%lx l_ld=0x%lx name=\"%s\"\n",
                     (unsigned long)rbp, bok ? "yes" : "no",
                     (unsigned long)l_addr, (unsigned long)l_name, (unsigned long)l_ld, nm);
            irq_diag("[pf] link_map l_info[0..7]= %lx %lx %lx %lx %lx %lx %lx %lx (idx5=DT_STRTAB idx6=DT_SYMTAB; 0 可能是 <unmapped>)\n",
                     (unsigned long)info[0], (unsigned long)info[1],
                     (unsigned long)info[2], (unsigned long)info[3],
                     (unsigned long)info[4], (unsigned long)info[5],
                     (unsigned long)info[6], (unsigned long)info[7]);
        }
#endif

        /*
         * ENOENT (不属于任何 VMA / 写只读区) 与 ENOMEM (内存耗尽) 对用户程序都是
         * "这次访问失败", **不是**内核崩溃。其它错误码同理兜底。
         */
        pf_user_segv(cr2, err, rc);
        return;
    }

    /*
     * ---- 4) 其它 ----
     * 到这里只剩"用户态但 error 的 U 位为 0"这种非良构现场 (内核态已在第 2 条拦掉)。
     */
    if (from_user) {
        pf_user_segv(cr2, err, BANIX_EFAULT);
        return;
    }

    /* 内核态兜底 (第 2 条已经拦过, 这里只是让路径完备) */
    g_stats.kernel_panic++;
    pf_kernel_panic(r, cr2, err);
}
