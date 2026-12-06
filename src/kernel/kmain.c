/*
 * Banix 内核 C 入口 (阶段 2)
 *
 * 顺序不是随意的, 每一步都为了让"出错时还能看到现场":
 *
 *   1. 输出通道最先可用, 且 hello 横幅在任何可能失败的初始化之前打出 ——
 *      这样即使后面某步崩了, 日志里也能看到内核确实被加载并运行了。
 *   2. Limine 信息尽早取走: 所有 response 都指向 bootloader 可回收内存。
 *   3. GDT/IDT 先装 (含 TSS+IST 与中断门), 这样后面任何异常都能被捕获成
 *      可读的崩溃转储, 而不是三重故障重启。
 *   4. 物理内存 -> 页表 -> 堆。页表重建会切 CR3, 是全程最危险的一步;
 *      paging.c 在切换前会用新表做软件走表自检, 不过就不切。
 *   5. 中断控制器与定时器最后初始化, **全部打印都在 sti 之前完成** ——
 *      否则中断会和初始化输出交错, 日志没法看。
 *   6. sti 之后才跑自测: timer 子测试需要 tick 真的在走。
 *   7. 阶段 3 起: sched_init() 必须在 sti **之前** (注册 waitqueue 的 block/wake
 *      hook、建 idle 线程、注册 tick 钩子, 这些都不该被打断), 而抢占标志在
 *      sched_init 内置位, sti 之后自然生效。
 *
 * 阶段 0/1 的验收字串 (`hello banix` 与全部 [limine] 行) 原样保留;
 * 收尾标记从 `banix: phase 1 ok` 改为 `banix: phase 2 init done`。
 *
 * 阶段 3 的线程模型 (见 sched.h): kmain 自己就是 **boot 线程** (id 1, 栈是 .bss
 * 里的 BSP 栈, stack_owned=false); idle (id 0) 由 sched_init() 新建。所以下面的
 * selftest_run() 运行在一个**正常线程**里, 可以 kthread_create / kthread_join,
 * 而不会把 idle 拖进"睡眠"状态。收尾用 kthread_exit(0) 而不是死循环 hlt ——
 * 退出后系统交给 idle 兜底。
 */

#include <kernel/acpi.h>
#include <kernel/bootinfo.h>
#include <kernel/console.h>
#include <kernel/crashdump.h>
#include <kernel/drivers/rtc.h>
#include <kernel/drivers/virtio_net.h>
#include <kernel/net/net.h>      /* 阶段 9: 协议栈 (net.c/ip.c ...) */
#include <kernel/exec.h>
#include <kernel/extable.h>
#include "fs/ext2root.h"         /* task-75: IDE 盘 ext2 接根 (见下方 7a-bis 调用) */
#include <kernel/dev/ata.h>      /* 阶段 7 D1: ATA PIO 块设备 */
#include <kernel/fs/procfs.h>
#include <kernel/gdt.h>
#include <kernel/idt.h>
#include <kernel/init_proc.h>
#include <kernel/io.h>
#include <kernel/irq.h>
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/log.h>            /* 运行期日志门控: 默认安静, banix.verbose=1 打开 */
#include <kernel/paging.h>
#include <kernel/pci.h>
#include <kernel/pf.h>
#include <kernel/pmm.h>
#include <kernel/sched.h>
#include <kernel/selftest.h>
#include <kernel/serial.h>
#include <kernel/smp.h>
#include <kernel/syscall_k.h>
#include <kernel/timer.h>
#include <kernel/vfs_bringup.h>

void kmain(void);   /* 前置声明: kmain 是入口, 没有头文件 (补上它, -Wmissing-prototypes 才干净) */

void kmain(void)
{
    /* ---- 1) 输出通道 ---- */
    serial_init();
    console_init();
    crashdump_init();

    kprintf("hello banix\n");

    /* ---- 2) Limine 启动信息 (尽量早) ---- */
    bootinfo_init();          /* base revision 不支持时内部直接 panic */
    /* 日志门控必须在第一个 KTRACE 可能触发之前初始化 (它只读 g_bootinfo.cmdline,
     * 紧跟 bootinfo_init 是最早也最稳的位置)。默认安静: 用户要求关掉那批逐次 exec /
     * 逐号位 的诊断刷屏; `banix.verbose=1` 可随时开回来。 */
    banix_log_init();
    bootinfo_dump();

    /* ---- 3) 描述符表: 先能捕获异常, 再谈别的 ---- */
    gdt_init();
    idt_init();               /* 含 TSS/IST 与 0x20..0x4F 中断门 */

    /*
     * 阶段 7: 接管 #PF (向量 14) 并自检 fixup 表。
     *
     * 顺序理由:
     *   - **必须在 intr_enable() 之前** —— 否则会留下一个"中断已开但 #PF 还走
     *     旧的 panic 路径"的窗口, 用户态第一个正常缺页就把整机打死;
     *   - `extable_check()` 紧跟其后: 它验证 .ex_table 的每条记录都落在内核镜像
     *     跨度内。一张错位的 fixup 表比没有表更危险 (它会让内核在错误的地址上
     *     继续执行), 所以宁可在启动时就 panic。
     *   - 两者都不依赖 pmm/kheap (纯读 + 注册), 所以放在内存子系统之前是安全的。
     */
    pf_init();
    {
        uint32_t n_fixups = extable_check();
        kprintf("banix: pf handler installed (vector 14), ex_table entries=%lu\n",
                (unsigned long)n_fixups);
    }

    /* ---- 4) 内存子系统 ---- */
    pmm_init();
    {
        struct pmm_stats s;
        pmm_stats(&s);
        kprintf("banix: pmm ready, free=%lu/%lu pages, bitmap=0x%lx (%lu bytes)\n",
                (unsigned long)s.free_pages, (unsigned long)s.total_pages,
                (unsigned long)pmm_bitmap_phys(), (unsigned long)pmm_bitmap_bytes());
    }

    paging_init();            /* 建新表 -> 软件走表自检 -> 才切 CR3 */
    crashdump_set_paging_ready();

    /*
     * 打开用户态的 SSE: CR4.OSFXSR | CR4.OSXMMEXCPT, 并把 CR0 设成 MP=1 / EM=0。
     *
     * 【为什么必须做】任何**现成的** Linux 二进制 (ld.so / glibc / coreutils / python)
     * 都是编译器默认开 SSE2 编出来的。CR4.OSFXSR == 0 时, Ring 3 的**第一条 SSE 指令**
     * 就 #UD ⇒ 用户态看到 SIGSEGV(139), 而装载日志一切正常 —— "装得好好的、一执行就死"。
     * 实测就是这么红的: `[idt] user exception 0x06 (#UD) rip=0x6002125f` 落在 ld.so 的
     * .text 里, 之前所有装载/入口/auxv 都已正确。
     *
     * Banix 自己的用户程序一直靠 `-mno-sse` 绕开这件事(见 build.ps1 的 $UFLAGS), 但
     * **别人的二进制绕不开** —— 所以这条是"能跑真 Ubuntu 程序"的硬前置, 而不是可选优化。
     * 位置: 必须在任何用户代码之前 (紧跟 paging_init, 早于所有 Ring 3 路径)。
     */
    {
        uint64_t cr0 = read_cr0();

        cr0 = (cr0 | (1ull << 1)) & ~(1ull << 2);   /* MP=1, EM=0 */
        write_cr0(cr0);

        uint64_t cr4 = read_cr4();

        cr4 |= (1ull << 9) | (1ull << 10);          /* OSFXSR | OSXMMEXCPT */
        write_cr4(cr4);
        kprintf("cpu: SSE enabled for ring 3 (CR4.OSFXSR=1 OSXMMEXCPT=1 CR0.MP=1 EM=0)\n");
    }

    kheap_init();

    /* ---- 5) 中断控制器与定时器 (此时仍未开中断) ---- */
    acpi_init();
    pci_init();               /* 阶段 6: 枚举 PCI 总线 (只打印, 不绑定驱动) */

    /* 阶段 6: 驱动探测。**两者都必须容忍失败** ——
     * RTC 是 CMOS 端口, 基本必成; virtio-net 只在 QEMU 挂了网卡时才存在 (没挂
     * 返回 -ENOENT 属正常)。所以这里只打印结果, 绝不让任何一项挡住启动。
     * 探测顺序紧跟 pci_init(): 两个驱动都要按 PCI 设备表来找自己。 */
    {
        struct rtc_time rt;
        int rrc = rtc_read(&rt);
        if (rrc == 0)
            kprintf("[rtc] %04u-%02u-%02u %02u:%02u:%02u\n",
                    (unsigned)rt.year, (unsigned)rt.month, (unsigned)rt.day,
                    (unsigned)rt.hour, (unsigned)rt.minute, (unsigned)rt.second);
        else
            kprintf("[rtc] not available (%d / %s)\n", rrc, banix_strerror(rrc));

        uint64_t unixsec = 0;
        if (rtc_unix_time(&unixsec) == 0)
            kprintf("[rtc] unix time %lu\n", (unsigned long)unixsec);
    }
    {
        int vrc = virtio_net_init();
        if (vrc == 0) {
            uint8_t mac[6];
            virtio_net_get_mac(mac);
            kprintf("[net] virtio-net up, mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            /* 阶段 9: 协议栈起来 (静态配置; 驱动在但栈初始化失败不挡启动) */
            int nrc = net_init();
            if (nrc != 0)
                kprintf("[net] stack init failed (%d / %s)\n", nrc, banix_strerror(nrc));
        } else {
            kprintf("[net] virtio-net not present (%d / %s)\n", vrc, banix_strerror(vrc));
        }
    }

    irq_init();
    timer_init(100);

    /* 阶段 6: 串口接收与控制台输入。必须在 irq_init() 之后 (irq_register 的前置
     * 条件); console_in_init 也应在 intr_enable() 之前, 免得用户态一敲键就撞上
     * 还没初始化的行规程。 */
    serial_rx_init();
    console_in_init();

    /* ---- 6) 调度器 (阶段 3): 仍在 sti 之前 ----
     * 当前上下文变成 boot 线程 (id 1); 新建 idle (id 0); 注册 waitqueue 的
     * block/wake hook; 把 sched_tick 挂到 timer 的 tick 钩子上; 打开抢占。
     * 放在 sti 之前, 是为了让"注册 hook / 建 idle"这几步不被打断。
     */
    sched_init();

    /* 阶段 6: 把串口轮询挂到 tick 钩子后面。
     * **不能直接 timer_set_tick_hook(serial_rx_poll)** —— 那是单槽, 已经被
     * sched_tick 占用; 装早了被覆盖(静默失效), 装晚了就抢掉调度器的 tick
     * (时间片与超时唤醒全废)。attach_tick 的语义是"先 poll 再调用 next",
     * 钩子槽仍归 sched_tick, 两边都不丢。 */
    serial_rx_attach_tick(sched_tick);
    kprintf("[sched] ready: boot=id %u idle=id %u threads=%lu quantum=%u ticks preempt=%s\n",
            (unsigned)KTHREAD_ID_BOOT, (unsigned)KTHREAD_ID_IDLE,
            (unsigned long)sched_thread_count(), (unsigned)SCHED_QUANTUM,
            sched_preemption_enabled() ? "on" : "off");

    /* ---- 7) 文件系统 (阶段 5): 仍在 sti 之前 ----
     * 建 rootfs(tmpfs) -> 把 initramfs 模块解包进 / -> 把 ext2 模块只读挂到 /mnt,
     * 并给 boot 线程装上 fd 0/1/2 与 cwd="/"。放在 sched_init() 之后是因为 fd 表与
     * cwd 挂在 struct kthread 上, 需要 sched_current() 已经可用。
     * 每一项分级失败、绝不 panic (见 vfs_bringup.h)。
     */
    vfs_bringup();

    /*
     * ---- ATA PIO 块设备 (阶段 7, D1) ----
     *
     * 【为什么插在这里】
     *   1) 在 kheap_init()/console_init() 之后: 设备模式的单块 bounce 要 kmalloc,
     *      几何与超级块要 kprintf;
     *   2) 在 intr_enable() 之前 —— 本驱动是**纯轮询且不取锁**的: 放在"还没有别的线程/
     *      中断能并发访问同一条通道"的阶段做探测与诊断读, 才不需要额外互斥;
     *      intr_enable() 之后就必须由调用方自己串行化 (见 ata.h 的上下文约束);
     *   3) 放在 vfs_bringup() 之后: 块设备属于存储 bring-up, 但**它自己不挂文件系统** ——
     *      ata_probe_ext2() 只是经块设备读 superblock 并打印几何。
     *
     * 【失败策略】分级失败, 绝不 panic: 没有 IDE 盘的机器完全合法, 只打一行警告。
     */
    {
        const int ata_ndev = ata_init();          /* 探测 primary master + slave */

        if (ata_ndev <= 0) {
            kprintf("[ata] no ATA device on the primary channel (IDE disabled?)\n");
        } else {
            ata_dump();
            if (ata_probe_ext2(NULL, 0) != BANIX_OK)
                kprintf("[ata] warning: no ext2 superblock on the attached ATA disk(s)\n");
        }
    }

    /* ---- 7a-bis) IDE 盘 ext2 接进根命名空间 (task-75) ----
     * 只追加这一处调用 (连同上面一行 include); 设计理由与只读/overlay 分工
     * 见 src/kernel/fs/ext2root.c 的文件头。无盘 / 非 ext2 / 挂载失败都分级回落,
     * 绝不 panic: 根保持 tmpfs+initramfs, 原有启动路径一字不变。
     */
    ext2root_bringup();

    /* ---- 7b) procfs (阶段 7, D3): 只读挂到 /proc ----
     * 放在 vfs_bringup() 之后: 此时 rootfs(tmpfs) 已建好、initramfs 与 ext2 模块已接上,
     * 才有可挂载的目录树; 放在 syscall_init()/proc_init() 之前, 保证任何用户任务第一次
     * lookup /proc/... 时它已经在 (用户态在 intr_enable() 之后才可能跑)。
     * 失败只打一行警告、绝不 panic —— 与 vfs_bringup() 的分级失败同一纪律:
     * 少一个 /proc 不该拦住启动, 但必须在日志里看得见。
     */
    {
        int procfs_rc = procfs_mount();

        if (procfs_rc == BANIX_OK) {
            kprintf("[procfs] mounted at /proc (read-only)\n");
        } else {
            kprintf("[procfs] mount at /proc failed: %d / %s\n",
                    procfs_rc, banix_strerror(procfs_rc));
        }
    }

    /* ---- 8) 系统调用: 仍在 sti 之前 ----
     * syscall_init() 装 0x80 的 DPL=3 门并注册阶段 4 的调用;
     * fs_syscall_init() **必须在其之后** —— 它要把号位 1 的 write 覆盖成 VFS 版。
     * 必须在 intr_enable() 之前完成, 否则用户态可能在门还没装好时就来敲 0x80。
     */
    syscall_init();
    fs_syscall_init();
    driver_init();

    /* ---- 9) 可执行格式注册表 + 进程调用 (阶段 6): 仍在 sti 之前 ----
     * proc_init() 内部会注册 "bex"/"elf" 两种格式 (**先 .bex 再 ELF**) 并注册
     * 号位 23/24/25, 所以这里不再单独调 exec_init()。**必须有人调用** ——
     * 注册表为空时所有 exec/spawn 都返回 -ENOEXEC/-ENOSYS, 而那种"什么都没发生"
     * 的失败最难查。
     */
    proc_init();

    /*
     * 阶段 7 (L0): Linux `syscall`/`sysretq` 入口 (MSR: EFER.SCE / STAR / LSTAR / FMASK)。
     * **必须在任何 Ring 3 线程执行 `syscall` 之前**完成 —— 不初始化则 LSTAR=0, 用户态第一条
     * `syscall` 会跳到 0 地址取指 ⇒ 内核态 #PF ⇒ panic。这里在 sti 之前、proc_init 之后。
     * (沿用 init_proc.c 里 syscall_set_initial_brk 的 extern 声明惯例, 免得动 include 块。)
     */
    {
        extern void linux_syscall_init(void);

        linux_syscall_init();
    }

    kprintf("banix: interrupt controller = %s\n",
            irq_using_apic() ? "APIC+IOAPIC" : "PIC (fallback)");
    kprintf("banix: phase 2 init done\n");

    /* ---- 8) 开中断: 从这里开始 tick 才会走, 抢占也随之生效 ---- */
    intr_enable();

    /*
     * ---- 8.5) SMP: 把 AP 真的启动起来并停在 park 状态 ----
     * 放在开中断之后: 等待 AP 报到用 timer_ms() 做超时, 而 tick 依赖 IF=1。
     * AP 目前不进调度器 (单核假设还在), 所以这一步只产生"起来了"的证据。
     */
    (void)smp_init();

    /* ---- 9) 自测 (场景由 cmdline 选择; fault-* 场景不会返回) ---- */
    selftest_run();

    /* ---- 10) 首个用户态进程 (阶段 4) ----
     * 由 selftest_run() 负责拉起 (见 selftest.c 的 user/abi/all 模式):
     * 那里能拿到 kernel_exec_init() 的返回值并据此打印 `selftest user: PASS/FAIL`,
     * 若这里再调一次就会把 init 跑两遍。所以启动路径只有一处。
     * 代价是 `banix.selftest=none`(安静启动) 不会进入 Ring 3 —— 这是有意的。
     */

    /* ---- 11) 收尾: 退出 boot 线程, 之后由 idle 兜底 ----
     * 不用 for(;;) hlt: 那样会占着 boot 线程不放, 而且 kthread_exit 才能让
     * 将来 join boot 的代码正常收到退出事件。
     */
    kthread_exit(0);
}
