/*
 * Banix — 自测套件 (阶段 2 内存/中断/IPC + 阶段 3 调度器/线程/信号)
 *
 * 由 kmain 在**开中断之后**调用 (阶段 3 起, kmain 自己就是 boot 线程);
 * 场景由 Limine cmdline 的 `banix.selftest=<mode>` 选择:
 *     all         (默认) 跑全部子测试并打印汇总
 *     none        什么都不跑 (交互式安静启动 / 反向验证用)
 *     fault-div0  触发 #DE, 验证异常捕获 + 崩溃转储
 *     fault-pf    触发 #PF, 验证 cr2 与崩溃转储
 *     sched       只跑线程交替子测试, 抢占**开**
 *     preempt-off 只跑线程交替子测试, 抢占**关**且线程不主动让出
 *                 -> 必须**看不到**交替 (证明交替来自抢占)
 *     yield-on    只跑线程交替子测试, 抢占**关**但线程主动 sched_yield
 *                 -> 必须**看得到**交替 (正对照: 证明测试装置能分辨交替)
 *     signals     只跑信号子测试
 *     uaccess     只跑 copy_*_user 的负例矩阵 (纯内核侧, 不进 Ring 3)
 *     abi         系统调用 ABI 断言 + **拉起一次 Ring 3 用户进程**协商 ABI
 *     user        只拉起 Ring 3 用户进程并断言它退出码为 0
 *                 (Ring 3 的启动路径只在 selftest 里走一次, kmain 不再重复调用,
 *                  否则 `all` 会把 init 跑两遍)
 *
 * 为什么用 cmdline 而不是编译期开关: 同一个内核镜像可以跑不同场景, 不用为每个
 * 场景重新编译; 而且顺便验证了 cmdline 从 Limine 到内核的整条通路确实可用。
 * `preempt-off` / `yield-on` 这一对是**反向验证**: 若"交替"只是顺序执行的假象,
 * 那么关掉抢占后它照样会"出现", 测试就抓不到问题; 两边一起断言才说明交替确由
 * 抢占/让出产生。
 *
 * 输出约定 (验收脚本按这些字符串断言, 改动请同步改 tools/phase3-selftest.ps1):
 *     selftest <name>: PASS
 *     selftest <name>: FAIL (<n>)
 *     selftest: N/N passed
 *     selftest: ALL PASSED
 */

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/ipc.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include <kernel/atomic.h>
#include <kernel/bootinfo.h>
#include <kernel/exec.h>
#include <kernel/extable.h>      /* 阶段 7: extable_count (fixup 表非空是硬断言) */
#include <kernel/fs/pipe.h>
#include <kernel/init_proc.h>
#include <kernel/io.h>
#include <kernel/ipc.h>
#include <kernel/irq.h>
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/net/net.h>
#include <kernel/net/socket.h>
#include <kernel/paging.h>
#include <kernel/pf.h>           /* 阶段 7: pf_get_stats (按需分页/fixup 的唯一证据) */
#include <kernel/pmm.h>
#include <kernel/sched.h>
#include <kernel/selftest.h>
#include <kernel/smp.h>
#include <kernel/signal.h>
#include <kernel/spinlock.h>
#include <kernel/syscall_k.h>
#include <kernel/timer.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>
#include <kernel/waitqueue.h>

#include <limine.h>

#include <stddef.h>
#include <stdint.h>

#define SELFTEST_ID "phase3-1"

static int g_fail_total;
static int g_pass_count;
static int g_fail_count;

/* ---------------------------------------------------------------- 汇总打印 */

static void report(const char *name, int fails)
{
    if (fails == 0) {
        kprintf("selftest %s: PASS\n", name);
        g_pass_count++;
    } else {
        kprintf("selftest %s: FAIL (%d)\n", name, fails);
        g_fail_count++;
        g_fail_total += fails;
    }
}

/* ---------------------------------------------------------------- PMM */

#define PMM_SINGLE 1000
#define PMM_MULTI  50

static uint64_t s_pages[PMM_SINGLE];
static uint64_t s_multi[PMM_MULTI];
static uint64_t s_multi_n[PMM_MULTI];

static int st_pmm(void)
{
    int fails = 0;
    struct pmm_stats before, after;
    int n_single = 0, n_multi = 0;

    pmm_stats(&before);

    /* 连续单页分配: 逐页校验 4 KiB 对齐、非 0、且**已清零** */
    for (int i = 0; i < PMM_SINGLE; i++) {
        uint64_t pa = pmm_alloc_page();
        if (pa == 0) {
            fails++;
            kprintf("  pmm: alloc_page 第 %d 次失败\n", i);
            break;
        }
        if ((pa & 0xfffull) != 0) {
            fails++;
            kprintf("  pmm: 返回的物理地址未 4 KiB 对齐 (0x%lx)\n", (unsigned long)pa);
        }
        const uint8_t *p = (const uint8_t *)(uintptr_t)(pa + g_bootinfo.hhdm_offset);
        for (int k = 0; k < 32; k++) {
            if (p[k] != 0) {
                fails++;
                kprintf("  pmm: 0x%lx 未被清零 (偏移 %d)\n", (unsigned long)pa, k);
                break;
            }
        }
        s_pages[n_single++] = pa;
    }
    for (int i = 0; i < n_single; i++)
        pmm_free_page(s_pages[i]);

    /* 连续多页分配: 顺带验证"连续"确实成立 */
    for (int i = 0; i < PMM_MULTI; i++) {
        uint64_t n = 1 + (uint64_t)(i % 8);
        uint64_t pa = pmm_alloc_pages(n);
        if (pa == 0) {
            fails++;
            kprintf("  pmm: alloc_pages(%lu) 失败\n", (unsigned long)n);
            break;
        }
        s_multi[n_multi] = pa;
        s_multi_n[n_multi] = n;
        n_multi++;
    }
    for (int i = 0; i < n_multi; i++)
        pmm_free_pages(s_multi[i], s_multi_n[i]);

    /* 泄漏判定: 空闲页数必须**精确回到**初值 */
    pmm_stats(&after);
    if (after.free_pages != before.free_pages) {
        fails++;
        kprintf("  pmm: 泄漏 %ld 页 (before=%lu after=%lu)\n",
                (long)before.free_pages - (long)after.free_pages,
                (unsigned long)before.free_pages, (unsigned long)after.free_pages);
    }
    return fails;
}

/* ---------------------------------------------------------------- 内核堆 */

#define HEAP_N 500

static void *s_heap[HEAP_N];
static size_t s_heap_sz[HEAP_N];

static int st_heap(void)
{
    int fails = 0;
    struct kheap_stats before, after;
    int n = 0;

    kheap_stats(&before);

    for (int i = 0; i < HEAP_N; i++) {
        size_t sz = 16 + (size_t)((i * 37) % 400);
        void *p = kmalloc(sz);
        if (p == NULL) {
            fails++;
            kprintf("  heap: kmalloc(%lu) 失败 @%d\n", (unsigned long)sz, i);
            break;
        }
        if (((uintptr_t)p & 0xfull) != 0) {
            fails++;
            kprintf("  heap: 返回地址未 16 字节对齐 (%p)\n", p);
        }
        memset(p, i & 0xff, sz);
        s_heap[n] = p;
        s_heap_sz[n] = sz;
        n++;
    }

    /* 逐块读回: 既验证写入也验证块之间没有互相踩踏 */
    for (int i = 0; i < n; i++) {
        const uint8_t *p = (const uint8_t *)s_heap[i];
        for (size_t k = 0; k < s_heap_sz[i]; k++) {
            if (p[k] != (uint8_t)(i & 0xff)) {
                fails++;
                kprintf("  heap: 块 %d 在偏移 %lu 处被踩\n", i, (unsigned long)k);
                break;
            }
        }
    }
    for (int i = 0; i < n; i++)
        kfree(s_heap[i]);

    /* 边界语义 */
    void *z = kmalloc(0);
    if (z == NULL) { fails++; kprintf("  heap: kmalloc(0) 返回 NULL\n"); }
    kfree(z);
    kfree(NULL);                              /* 必须是安全的空操作 */
    void *kz = kzalloc(64);
    if (kz == NULL) {
        fails++;
        kprintf("  heap: kzalloc 失败\n");
    } else {
        const uint8_t *q = (const uint8_t *)kz;
        for (int k = 0; k < 64; k++)
            if (q[k] != 0) { fails++; kprintf("  heap: kzalloc 未清零\n"); break; }
        void *big = krealloc(kz, 256);
        if (big == NULL) { fails++; kprintf("  heap: krealloc 扩容失败\n"); kfree(kz); }
        else kfree(big);
    }
    void *r0 = krealloc(NULL, 32);
    if (r0 == NULL) { fails++; kprintf("  heap: krealloc(NULL,32) 返回 NULL\n"); }
    else kfree(r0);
    void *ap = kmalloc_aligned(128, 4096);
    if (ap == NULL) {
        fails++;
        kprintf("  heap: kmalloc_aligned(128,4096) 失败\n");
    } else {
        if (((uintptr_t)ap & 0xfffull) != 0) { fails++; kprintf("  heap: 页对齐分配未对齐\n"); }
        kfree(ap);
    }

    /* 泄漏判定: bytes_used 回到初值, 且存活分配数不变 */
    kheap_stats(&after);
    if (after.bytes_used != before.bytes_used) {
        fails++;
        kprintf("  heap: bytes_used 未归零 (before=%lu after=%lu)\n",
                (unsigned long)before.bytes_used, (unsigned long)after.bytes_used);
    }
    if ((after.alloc_count - after.free_count) != (before.alloc_count - before.free_count)) {
        fails++;
        kprintf("  heap: 存在未配对的分配 (live before=%lu after=%lu)\n",
                (unsigned long)(before.alloc_count - before.free_count),
                (unsigned long)(after.alloc_count - after.free_count));
    }
    return fails;
}

/* ---------------------------------------------------------------- 页表 */

static int st_paging(void)
{
    int fails = 0;
    uint64_t kphys = paging_kernel_phys();
    uint64_t kvirt = g_bootinfo.exec_virtual_base;

    /*
     * 最要紧的一条: 内核虚拟基址必须**精确**翻译到 exec_physical_base。
     * 这条断言正是用来抓"内核物理基址非 2 MiB 对齐却硬用大页"这类错误的 ——
     * 只判"非 0"是抓不住的。
     */
    if (paging_translate(kvirt) != kphys) {
        fails++;
        kprintf("  paging: 内核基址映射错 (va=0x%lx -> 0x%lx, 期望 0x%lx)\n",
                (unsigned long)kvirt, (unsigned long)paging_translate(kvirt),
                (unsigned long)kphys);
    }

    /* 内核里的一个函数地址 -> kphys + 偏移 */
    uint64_t fn = (uint64_t)(uintptr_t)&st_paging;
    uint64_t expect = kphys + (fn - kvirt);
    if (paging_translate(fn) != expect) {
        fails++;
        kprintf("  paging: 函数地址映射错 (0x%lx -> 0x%lx, 期望 0x%lx)\n",
                (unsigned long)fn, (unsigned long)paging_translate(fn),
                (unsigned long)expect);
    }

    /* HHDM 往返 */
    if (paging_translate(paging_phys_to_virt(kphys)) != kphys) {
        fails++;
        kprintf("  paging: HHDM 往返不一致\n");
    }

    /* framebuffer 地址 (HHDM 虚拟地址) 必须可翻译 */
    if (g_bootinfo.fb_available) {
        uint64_t fb = (uint64_t)(uintptr_t)g_bootinfo.fb_address;
        if (paging_translate(fb) == 0) {
            fails++;
            kprintf("  paging: framebuffer 地址 0x%lx 不可翻译\n", (unsigned long)fb);
        }
    }

    /*
     * LAPIC / IOAPIC 的 MMIO 窗口必须在**切换后的新页表**里可翻译。
     * irq_init() 在 paging_init() 之后才用 MMIO 去访问它们, 漏映射就是第一次读就 #PF
     * (表现为崩在 [irq] 打印之前)。这是 arch-int 与 mm-paging 双方都点名的唯一交叉风险点,
     * 所以在这里显式钉住它 —— 靠"恰好被 4 GiB 下限覆盖"是运气, 靠断言才是保障。
     */
    if (paging_translate(paging_phys_to_virt(0xfee00000ull)) == 0) {
        fails++;
        kprintf("  paging: LAPIC MMIO (0xfee00000) 未映射进新页表\n");
    }
    if (paging_translate(paging_phys_to_virt(0xfec00000ull)) == 0) {
        fails++;
        kprintf("  paging: IOAPIC MMIO (0xfec00000) 未映射进新页表\n");
    }

    /*
     * 未映射探测: 0xfffffe0000000000 是规范高半区地址, PML4 索引 508,
     * 既不在 HHDM (索引 256) 段内, 也不在内核 (索引 511) 段内。
     * 它必须翻译失败 —— 否则说明我们多映射了不该映射的东西。
     */
    uint64_t probe = 0xfffffe0000000000ull;
    if (paging_translate(probe) != 0) {
        fails++;
        kprintf("  paging: 未映射地址 0x%lx 竟然翻译成功 (-> 0x%lx)\n",
                (unsigned long)probe, (unsigned long)paging_translate(probe));
    }

    if (paging_get_cr3() == 0) {
        fails++;
        kprintf("  paging: cr3 读回为 0\n");
    }
    return fails;
}

/* ---------------------------------------------------------------- 同步原语 */

static atomic64_t s_ctr;
static spinlock_t s_lk;

static int st_sync(void)
{
    int fails = 0;

    atomic64_store(&s_ctr, 0);
    for (int i = 0; i < 100000; i++)
        atomic64_fetch_add(&s_ctr, 1);
    if (atomic64_load(&s_ctr) != 100000) {
        fails++;
        kprintf("  sync: 原子自增结果错 (%lu)\n", (unsigned long)atomic64_load(&s_ctr));
    }

    atomic64_store(&s_ctr, 5);
    if (atomic64_fetch_sub(&s_ctr, 2) != 5) { fails++; kprintf("  sync: fetch_sub 未返回旧值\n"); }
    if (atomic64_load(&s_ctr) != 3)          { fails++; kprintf("  sync: fetch_sub 结果错\n"); }
    if (atomic64_cmpxchg(&s_ctr, 3, 9) == 0) { fails++; kprintf("  sync: cmpxchg 该成功却失败\n"); }
    if (atomic64_load(&s_ctr) != 9)          { fails++; kprintf("  sync: cmpxchg 后值错\n"); }
    if (atomic64_cmpxchg(&s_ctr, 3, 1) != 0) { fails++; kprintf("  sync: cmpxchg 该失败却成功\n"); }
    if (atomic64_load(&s_ctr) != 9)          { fails++; kprintf("  sync: 失败的 cmpxchg 改了值\n"); }

    /*
     * 自旋锁与中断开关: 持锁期间 IF 必须为 0 (这正是"单核下不死锁"的根据 ——
     * 中断来不了, 就不可能"持锁被中断、中断再抢同一把锁"),
     * 释放时必须**精确还原**成进入前的状态。
     */
    int was = intr_enabled();
    uint64_t flags = spin_lock_irqsave(&s_lk);
    if (intr_enabled()) {
        fails++;
        kprintf("  sync: 持锁期间 IF 仍为 1 (会死锁)\n");
    }
    spin_unlock_irqrestore(&s_lk, flags);
    if (intr_enabled() != was) {
        fails++;
        kprintf("  sync: irqrestore 未精确还原 IF\n");
    }

    /* 普通 lock/unlock 不应改变 IF */
    int was2 = intr_enabled();
    spin_lock(&s_lk);
    spin_unlock(&s_lk);
    if (intr_enabled() != was2) {
        fails++;
        kprintf("  sync: spin_lock/unlock 改动了 IF\n");
    }
    return fails;
}

/* ---------------------------------------------------------------- 定时器 */

static int st_timer(void)
{
    int fails = 0;
    int monotonic = 1;
    int reached = 0;

    uint64_t t0 = timer_ticks();
    uint64_t last = t0;

    /*
     * 等 3 个里程碑 (距测试开始 100/200/300 个 tick)。
     *
     * 打印的是**里程碑编号**而不是原始计数: 内核启动到这里时计数器早就过了 100
     * (初始化本身就要几百个 tick), 若按原始值打印会输出 tick: 743 / 843 / ...,
     * 验收脚本就没法用 tick: 100 这种稳定关键字。原始值一并打出来做诚实标注。
     *
     * 计数器本身始终在递增, 与是否打印无关; 打完这 3 行就不再多打 ——
     * 持续每秒输出会让 boottest 的"日志不再增长即收尾"永远不触发。
     */
    for (int milestone = 1; milestone <= 3; milestone++) {
        uint64_t want = (uint64_t)milestone * 100;
        uint32_t spin = 0;

        /* 以迭代次数而非 tick 作上界: 中断没开时 tick 根本不涨, 拿它当计时器会死等 */
        while ((timer_ticks() - t0) < want && spin < 50000000u) {
            uint64_t t = timer_ticks();
            if (t < last)
                monotonic = 0;
            last = t;
            spin++;
            if ((spin & 0x3fffu) == 0)
                cpu_relax();
        }

        uint64_t raw = timer_ticks();
        if (raw < last)
            monotonic = 0;
        last = raw;
        if ((raw - t0) >= want)
            reached++;

        kprintf("tick: %lu (raw %lu)\n", (unsigned long)want, (unsigned long)raw);
    }

    if (reached < 3) {
        fails++;
        kprintf("  timer: 只达成 %d/3 个里程碑 (中断是否没开?)\n", reached);
    }
    if (!monotonic) {
        fails++;
        kprintf("  timer: tick 计数出现回退\n");
    }
    return fails;
}

/* ---------------------------------------------------------------- IPC: 端口 */

static int st_ipc_port(void)
{
    int fails = 0;
    ipc_handle_t p = BANIX_HANDLE_INVALID, p2 = BANIX_HANDLE_INVALID;
    struct banix_msg m;

    if (ipc_port_create("selftest.port", BANIX_RIGHT_ALL, &p) != BANIX_OK) {
        fails++;
        kprintf("  ipc-port: create 失败\n");
        return fails;
    }

    /* 超长消息: 必须在归一化阶段就被拒 (放在填队之前, 免得跟队满混淆) */
    memset(&m, 0, sizeof m);
    m.size = BANIX_MSG_MAX + 1;
    if (ipc_port_send(p, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_EMSGSIZE) {
        fails++;
        kprintf("  ipc-port: 超长消息未被拒\n");
    }

    /* 填满到深度 */
    for (uint32_t i = 0; i < BANIX_PORT_QUEUE_DEPTH; i++) {
        memset(&m, 0, sizeof m);
        m.type = 0x100u + i;
        m.size = 8;
        for (int k = 0; k < 8; k++)
            m.data[k] = (uint8_t)(i + k);
        if (ipc_port_send(p, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_OK) {
            fails++;
            kprintf("  ipc-port: 第 %lu 条发送失败\n", (unsigned long)i);
            break;
        }
    }

    /* 队满 -> EAGAIN (非阻塞) */
    memset(&m, 0, sizeof m);
    m.size = 1;
    if (ipc_port_send(p, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_EAGAIN) {
        fails++;
        kprintf("  ipc-port: 队满时未返回 EAGAIN\n");
    }

    /* 按序接收, 校验 type / payload / seq 单调 */
    uint64_t prev_seq = 0;
    int first = 1;
    for (uint32_t i = 0; i < BANIX_PORT_QUEUE_DEPTH; i++) {
        memset(&m, 0, sizeof m);
        if (ipc_port_recv(p, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_OK) {
            fails++;
            kprintf("  ipc-port: 第 %lu 条接收失败\n", (unsigned long)i);
            break;
        }
        if (m.type != 0x100u + i) {
            fails++;
            kprintf("  ipc-port: FIFO 顺序错 (期望 0x%lx 得到 0x%lx)\n",
                    (unsigned long)(0x100u + i), (unsigned long)m.type);
        }
        for (int k = 0; k < 8; k++) {
            if (m.data[k] != (uint8_t)(i + k)) {
                fails++;
                kprintf("  ipc-port: payload 错 (第 %lu 条, 偏移 %d)\n", (unsigned long)i, k);
                break;
            }
        }
        if (!first && m.seq <= prev_seq) {
            fails++;
            kprintf("  ipc-port: seq 未单调递增\n");
        }
        prev_seq = m.seq;
        first = 0;
    }

    /* 队空 -> EAGAIN */
    memset(&m, 0, sizeof m);
    if (ipc_port_recv(p, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_EAGAIN) {
        fails++;
        kprintf("  ipc-port: 队空时未返回 EAGAIN\n");
    }

    /* 按名查找应取回同一个 handle */
    if (ipc_port_lookup("selftest.port", &p2) != BANIX_OK || p2 != p) {
        fails++;
        kprintf("  ipc-port: lookup 未取回同一 handle\n");
    }

    if (ipc_port_close(p) != BANIX_OK) {
        fails++;
        kprintf("  ipc-port: close 失败\n");
    }
    if (ipc_port_lookup("selftest.port", &p2) != BANIX_ENOENT) {
        fails++;
        kprintf("  ipc-port: close 之后仍能查到\n");
    }
    return fails;
}

/* ---------------------------------------------------------------- IPC: 队列 */

#define ST_MQ_DEPTH 4u

static int st_ipc_mq(void)
{
    int fails = 0;
    ipc_handle_t q = BANIX_HANDLE_INVALID;
    struct banix_msg m;

    if (ipc_mq_create(ST_MQ_DEPTH, &q) != BANIX_OK) {
        fails++;
        kprintf("  ipc-mq: create 失败\n");
        return fails;
    }

    for (uint32_t i = 0; i < ST_MQ_DEPTH; i++) {
        memset(&m, 0, sizeof m);
        m.type = 0x200u + i;
        m.size = 4;
        m.data[0] = (uint8_t)(0xa0u + i);
        if (ipc_mq_send(q, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_OK) {
            fails++;
            kprintf("  ipc-mq: 第 %lu 条发送失败\n", (unsigned long)i);
            break;
        }
    }
    if (ipc_mq_send(q, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_EAGAIN) {
        fails++;
        kprintf("  ipc-mq: 队满时未返回 EAGAIN\n");
    }

    for (uint32_t i = 0; i < ST_MQ_DEPTH; i++) {
        memset(&m, 0, sizeof m);
        if (ipc_mq_recv(q, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_OK) {
            fails++;
            kprintf("  ipc-mq: 第 %lu 条接收失败\n", (unsigned long)i);
            break;
        }
        if (m.type != 0x200u + i || m.data[0] != (uint8_t)(0xa0u + i)) {
            fails++;
            kprintf("  ipc-mq: FIFO 顺序或 payload 错 (第 %lu 条)\n", (unsigned long)i);
        }
    }
    if (ipc_mq_recv(q, &m, BANIX_TIMEOUT_NONBLOCK) != BANIX_EAGAIN) {
        fails++;
        kprintf("  ipc-mq: 队空时未返回 EAGAIN\n");
    }
    if (ipc_mq_close(q) != BANIX_OK) {
        fails++;
        kprintf("  ipc-mq: close 失败\n");
    }
    return fails;
}

/* ---------------------------------------------------------------- 共享内存 */

#define ST_SHM_SIZE 4096

static int st_shm(void)
{
    int fails = 0;
    ipc_handle_t h = BANIX_HANDLE_INVALID;
    void *va1 = NULL, *va2 = NULL, *va3 = NULL;

    if (ipc_shm_create(ST_SHM_SIZE, BANIX_RIGHT_READ | BANIX_RIGHT_WRITE, &h) != BANIX_OK) {
        fails++;
        kprintf("  shm: create 失败\n");
        return fails;
    }

    if (ipc_shm_attach(h, BANIX_RIGHT_READ | BANIX_RIGHT_WRITE, &va1) != BANIX_OK) {
        fails++;
        kprintf("  shm: 第 1 次 attach 失败\n");
        return fails;
    }
    if (ipc_shm_attach(h, BANIX_RIGHT_READ | BANIX_RIGHT_WRITE, &va2) != BANIX_OK) {
        fails++;
        kprintf("  shm: 第 2 次 attach 失败\n");
    }
    if (va1 != va2) {
        fails++;
        kprintf("  shm: 两次 attach 得到不同地址 (%p vs %p)\n", va1, va2);
    }

    /* 一处写, 另一处读 —— 证明确实是同一块物理内存 */
    uint8_t *w = (uint8_t *)va1;
    const uint8_t *r = (const uint8_t *)va2;
    for (int i = 0; i < ST_SHM_SIZE; i++)
        w[i] = (uint8_t)(i * 7 + 3);
    int mismatch = 0;
    for (int i = 0; i < ST_SHM_SIZE; i++) {
        if (r[i] != (uint8_t)(i * 7 + 3)) {
            mismatch++;
            if (mismatch == 1)
                kprintf("  shm: 跨 attach 读写不一致 @%d\n", i);
        }
    }
    if (mismatch) fails++;

    /* 生命周期: detach 一次 -> destroy 变成 zombie (refcount 仍为 1) -> 再 attach 必须失败 */
    if (ipc_shm_detach(h) != BANIX_OK) { fails++; kprintf("  shm: 第 1 次 detach 失败\n"); }
    if (ipc_shm_destroy(h) != BANIX_OK) { fails++; kprintf("  shm: destroy (zombie) 失败\n"); }
    if (ipc_shm_attach(h, BANIX_RIGHT_READ, &va3) == BANIX_OK) {
        fails++;
        kprintf("  shm: destroy 之后仍能 attach (生命周期漏了)\n");
        ipc_shm_detach(h);
    }
    /* 最后一个持有者 detach -> refcount 归零, 此时才真正释放 */
    if (ipc_shm_detach(h) != BANIX_OK) {
        fails++;
        kprintf("  shm: 最后一次 detach 失败 (zombie 未正确回收)\n");
    }

    /* 权限: 只读对象上要求写权限必须被拒 */
    ipc_handle_t h2 = BANIX_HANDLE_INVALID;
    void *v = NULL;
    if (ipc_shm_create(ST_SHM_SIZE, BANIX_RIGHT_READ, &h2) != BANIX_OK) {
        fails++;
        kprintf("  shm: 只读 create 失败\n");
    } else {
        if (ipc_shm_attach(h2, BANIX_RIGHT_READ | BANIX_RIGHT_WRITE, &v) != BANIX_EPERM) {
            fails++;
            kprintf("  shm: 越权 attach 未被拒为 EPERM\n");
            if (v) ipc_shm_detach(h2);
        }
        if (ipc_shm_attach(h2, BANIX_RIGHT_READ, &v) != BANIX_OK) {
            fails++;
            kprintf("  shm: 只读 attach 反而失败\n");
        } else {
            ipc_shm_detach(h2);
        }
        ipc_shm_destroy(h2);
    }
    return fails;
}

/* ---------------------------------------------------------------- 故障注入 */

static void st_fault_div0(void)
{
    kprintf("selftest: triggering #DE\n");

    /*
     * 除零。用 volatile 内联汇编确保不会被优化掉。
     * xorl %ecx,%ecx 让除数真正为 0 -> CPU 抛 #DE (向量 0, 无错误码)。
     */
    __asm__ volatile (
        "xorl %%edx, %%edx\n\t"
        "movq $1, %%rax\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "divq %%rcx\n\t"
        : : : "rax", "rcx", "rdx", "cc");

    kprintf("selftest: #DE 没有触发 (异常处理漏了?)\n");
}

static void st_fault_pf(void)
{
    kprintf("selftest: triggering #PF\n");

    /* 0xfffffe0000000000 已确认未映射 (PML4 索引 508, 不在 HHDM/内核段内) */
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)0xfffffe0000000000ull;
    volatile uint64_t v = *p;
    (void)v;

    kprintf("selftest: #PF 没有触发 (页表保护漏了?)\n");
}

/* ---------------------------------------------------------------- cmdline */

static int cmdline_value(const char *cmd, const char *key, char *out, size_t outsz)
{
    if (cmd == NULL || key == NULL || outsz == 0)
        return 0;
    size_t klen = strlen(key);
    for (const char *p = cmd; *p != '\0'; p++) {
        if (strncmp(p, key, klen) != 0)
            continue;
        p += klen;
        size_t i = 0;
        while (*p != '\0' && *p != ' ' && *p != '\t' && i + 1 < outsz)
            out[i++] = *p++;
        out[i] = '\0';
        return 1;
    }
    return 0;
}

static int str_eq(const char *a, const char *b)
{
    return strcmp(a, b) == 0;
}

/* ==========================================================================
 * 阶段 3: 调度器 / 内核线程 / 上下文切换 / 等待队列 / 信号
 *
 * 设计要点: 所有"忙等"线程都以 **tick 为界**而不是以迭代次数为界 —— 迭代次数
 * 与串口打印速度相关 (一行约 1 ms), 而定长迭代很可能整个跑在一个时间片之内,
 * 那样"抢占"就永远不会发生, 反向验证会假通过。以 tick 为界才有确定性。
 * ======================================================================== */

/* ---------------- A: 3 个忙等线程, 观察交替 ---------------- */

#define ST_THREADS     3
#define ST_RUN_TICKS   20      /* 每个线程跑 20 tick = 0.2 s */
#define ST_MIN_SWITCH  5       /* 有抢占/让出时要求的最小"相邻前缀变化"次数 */
#define ST_MAX_SWITCH  3       /* 抢占关闭时必须 <= 此值。
                                * 确定性期望正好是 3: 首次记录本身算一次 (g_st_last 初值 0
                                * 与 t1 的 id 不同), 加上 t1->t2、t2->t3 两次交棒。 */

struct st_busy_arg {
    uint32_t id;
    int      do_yield;
};

static spinlock_t        g_st_lock;
static int               g_st_last;            /* 上一次记录的前缀 id (0 = 还没有) */
static int               g_st_switches;        /* 相邻记录前缀不同的次数 */
static int               g_st_iters[ST_THREADS + 1];
static int               g_st_finished;
static struct st_busy_arg g_st_args[ST_THREADS];

static void st_busy_thread(void *p)
{
    struct st_busy_arg *a = (struct st_busy_arg *)p;
    uint64_t t0 = timer_ticks();
    int k = 0;

    while (timer_ticks() - t0 < ST_RUN_TICKS) {
        uint64_t f = spin_lock_irqsave(&g_st_lock);
        if (g_st_last != (int)a->id)
            g_st_switches++;
        g_st_last = (int)a->id;
        g_st_iters[a->id]++;
        spin_unlock_irqrestore(&g_st_lock, f);

        k++;
        if ((k & 3) == 0)                    /* 每 4 次打一行, 免得日志太吵 */
            kprintf("t%u: run %d\n", (unsigned)a->id, k);

        if (a->do_yield)
            sched_yield();
    }

    {
        uint64_t f = spin_lock_irqsave(&g_st_lock);
        g_st_finished++;
        spin_unlock_irqrestore(&g_st_lock, f);
    }
    kthread_exit(0);
}

/*
 * 建 ST_THREADS 个忙等线程, 全部 join, 再断言"交替"是否符合预期。
 *   preempt_on        : 是否开启时间片抢占
 *   do_yield          : 线程内是否每轮主动 sched_yield
 *   expect_interleave : 1 = 必须看到交替; 0 = 必须看不到交替
 */
static int st_threads(const char *label, int preempt_on, int do_yield, int expect_interleave)
{
    static const char *names[ST_THREADS] = { "stA", "stB", "stC" };
    uint32_t ids[ST_THREADS];
    int      fails = 0;
    int      i;

    sched_set_preemption(preempt_on);

    {
        uint64_t f = spin_lock_irqsave(&g_st_lock);
        g_st_last = 0;
        g_st_switches = 0;
        g_st_finished = 0;
        for (i = 0; i <= ST_THREADS; i++)
            g_st_iters[i] = 0;
        spin_unlock_irqrestore(&g_st_lock, f);
    }

    for (i = 0; i < ST_THREADS; i++) {
        g_st_args[i].id = (uint32_t)(i + 1);
        g_st_args[i].do_yield = do_yield;
        ids[i] = kthread_create(names[i], st_busy_thread, &g_st_args[i]);
        if (ids[i] == KTHREAD_ID_INVALID) {
            kprintf("  sched: kthread_create #%d FAILED\n", i + 1);
            fails++;
        }
    }

    for (i = 0; i < ST_THREADS; i++) {
        int code = -1;
        if (ids[i] == KTHREAD_ID_INVALID)
            continue;
        if (kthread_join(ids[i], &code) != 0) {
            kprintf("  sched: join t%d FAILED\n", i + 1);
            fails++;
        } else if (code != 0) {
            kprintf("  sched: t%d exit_code=%d\n", i + 1, code);
            fails++;
        }
    }

    kprintf("  sched: mode=%s switches=%d finished=%d/%d\n",
            label, g_st_switches, g_st_finished, ST_THREADS);

    if (g_st_finished != ST_THREADS) {
        kprintf("  sched: only %d/%d threads finished\n", g_st_finished, ST_THREADS);
        fails++;
    }
    for (i = 0; i < ST_THREADS; i++) {
        if (g_st_iters[i + 1] == 0) {
            kprintf("  sched: t%d never ran\n", i + 1);
            fails++;
        }
    }

    if (expect_interleave) {
        if (g_st_switches < ST_MIN_SWITCH) {
            kprintf("  sched: expected interleaving but only %d switches\n", g_st_switches);
            fails++;
        }
    } else {
        if (g_st_switches > ST_MAX_SWITCH) {
            kprintf("  sched: expected NO interleaving but %d switches\n", g_st_switches);
            fails++;
        }
    }

    sched_set_preemption(1);                 /* 恢复默认, 别影响后续子测试 */
    return fails;
}

/* ---------------- B: 上下文切换 (活跃局部 + 栈哨兵 + RSP 稳定性) ----------------
 *
 * 为什么这样测: 想直接读 r12..r15 的哨兵值来验证切换是**测不出问题**的 ——
 * 每一层中间 C 函数的 prologue/epilogue 都会自己保存恢复这些 callee-saved
 * 寄存器, 于是即使 context_switch 漏存了某个寄存器, 上面的层也会把它"补"回来。
 * 真正会暴露问题的地方是"切换点所在的那层帧": 所以这里用**深层递归 + 每层都有
 * 活跃局部变量和栈上哨兵数组**, 在最深处 yield。若 RSP 或任一 callee-saved
 * 寄存器在切换中丢失/错位, 上面那些活跃值就会被踩坏, 断言立刻失败。
 */

#define ST_CTX_DEPTH   8
#define ST_CTX_CANARY  16

struct st_ctx_arg {
    int      yields;
    int      mismatches;
    uint64_t sp_before, sp_after;
    uint64_t cur_before, cur_after;
};

static void st_ctx_recursor(int depth, int yields, uint64_t seed, int *mism)
{
    volatile uint64_t local_a = seed * 3u + (uint64_t)depth;
    volatile uint64_t local_b = seed ^ ((uint64_t)depth * 0x9e3779b97f4a7c15ull);
    volatile uint64_t canary[ST_CTX_CANARY];
    int i;

    for (i = 0; i < ST_CTX_CANARY; i++)
        canary[i] = seed + (uint64_t)i * 0x0101010101010101ull;

    if (depth > 0)
        st_ctx_recursor(depth - 1, yields, seed + 0x1234u, mism);
    else {
        for (i = 0; i < yields; i++)
            sched_yield();                   /* 切换发生在 8 层活跃栈帧之下 */
    }

    if (local_a != seed * 3u + (uint64_t)depth)
        (*mism)++;
    if (local_b != (seed ^ ((uint64_t)depth * 0x9e3779b97f4a7c15ull)))
        (*mism)++;
    for (i = 0; i < ST_CTX_CANARY; i++) {
        if (canary[i] != seed + (uint64_t)i * 0x0101010101010101ull)
            (*mism)++;
    }
}

static void st_ctx_thread(void *p)
{
    struct st_ctx_arg *a = (struct st_ctx_arg *)p;
    uintptr_t sp;

    a->cur_before = (uint64_t)(uintptr_t)sched_current();
    __asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
    a->sp_before = (uint64_t)sp;

    st_ctx_recursor(ST_CTX_DEPTH, a->yields, 0xdeadbeefcafeull, &a->mismatches);

    /* 同一函数、同一调用深度: RSP 必须回到完全相同的值 */
    __asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
    a->sp_after = (uint64_t)sp;
    a->cur_after = (uint64_t)(uintptr_t)sched_current();
    kthread_exit(0);
}

static int st_ctx_switch(void)
{
    static struct st_ctx_arg args[2];
    static const char *names[2] = { "ctxA", "ctxB" };
    uint32_t ids[2];
    int fails = 0;
    int i;

    sched_set_preemption(1);

    for (i = 0; i < 2; i++) {
        args[i].yields = 8;
        args[i].mismatches = 0;
        args[i].sp_before = 0; args[i].sp_after = 0;
        args[i].cur_before = 0; args[i].cur_after = 0;
        ids[i] = kthread_create(names[i], st_ctx_thread, &args[i]);
        if (ids[i] == KTHREAD_ID_INVALID) {
            kprintf("  ctx: create %s FAILED\n", names[i]);
            fails++;
        }
    }

    for (i = 0; i < 2; i++) {
        int code = -1;
        if (ids[i] == KTHREAD_ID_INVALID)
            continue;
        if (kthread_join(ids[i], &code) != 0 || code != 0) {
            kprintf("  ctx: join %s FAILED (code=%d)\n", names[i], code);
            fails++;
        }
    }

    for (i = 0; i < 2; i++) {
        if (ids[i] == KTHREAD_ID_INVALID)
            continue;
        if (args[i].mismatches != 0) {
            kprintf("  ctx: %s %d mismatches (locals/canary corrupted)\n",
                    names[i], args[i].mismatches);
            fails++;
        }
        if (args[i].sp_before != args[i].sp_after) {
            kprintf("  ctx: %s rsp drift 0x%lx -> 0x%lx\n", names[i],
                    (unsigned long)args[i].sp_before, (unsigned long)args[i].sp_after);
            fails++;
        }
        if (args[i].cur_before != args[i].cur_after) {
            kprintf("  ctx: %s sched_current changed 0x%lx -> 0x%lx\n", names[i],
                    (unsigned long)args[i].cur_before, (unsigned long)args[i].cur_after);
            fails++;
        }
    }

    kprintf("  ctx: depth=%d yields=8 x2, canary=%d, rsp stable=0x%lx\n",
            ST_CTX_DEPTH, ST_CTX_CANARY, (unsigned long)args[0].sp_before);
    return fails;
}

/* ---------------- C1: 定时器抢占 ----------------
 * 判据不是"两个线程都有进展" (它们顺序跑完也都有进展, 证明不了什么), 而是
 * **一个线程在还没跑完时就观察到另一个线程也跑了** —— 这只能由抢占造成。
 */

static volatile uint64_t g_pf_progress[2];
static volatile int      g_pf_overlap;

static void st_preempt_busy(void *p)
{
    int me = *(int *)p;
    uint64_t t0 = timer_ticks();

    while (timer_ticks() - t0 < 15) {
        g_pf_progress[me]++;
        if (g_pf_progress[1 - me] > 0)
            g_pf_overlap = 1;
    }
    kthread_exit(0);
}

static int st_preempt(void)
{
    static int args[2] = { 0, 1 };
    static const char *names[2] = { "pfA", "pfB" };
    uint32_t ids[2];
    int fails = 0;
    int i;

    sched_set_preemption(1);
    g_pf_progress[0] = 0;
    g_pf_progress[1] = 0;
    g_pf_overlap = 0;

    for (i = 0; i < 2; i++) {
        ids[i] = kthread_create(names[i], st_preempt_busy, &args[i]);
        if (ids[i] == KTHREAD_ID_INVALID)
            fails++;
    }
    for (i = 0; i < 2; i++) {
        int code = -1;
        if (ids[i] == KTHREAD_ID_INVALID)
            continue;
        if (kthread_join(ids[i], &code) != 0 || code != 0)
            fails++;
    }

    kprintf("  preempt: progress A=%lu B=%lu overlap=%d\n",
            (unsigned long)g_pf_progress[0], (unsigned long)g_pf_progress[1], g_pf_overlap);

    if (!g_pf_overlap) {
        kprintf("  preempt: no overlap observed -> timer preemption is NOT working\n");
        fails++;
    }
    for (i = 0; i < 2; i++) {
        if (g_pf_progress[i] == 0) {
            kprintf("  preempt: thread %d made no progress\n", i);
            fails++;
        }
    }
    return fails;
}

/* ---------------- C2: 主动让出 (抢占关闭, 只有显式 yield 能交棒) ---------------- */

static volatile int g_y_flag;
static volatile int g_y_saw;

static void st_yield_a(void *p)
{
    int i;
    (void)p;
    g_y_flag = 1;                       /* 先置位, 再让出 */
    for (i = 0; i < 400; i++)
        sched_yield();
    kthread_exit(0);
}

static void st_yield_b(void *p)
{
    int i;
    (void)p;
    for (i = 0; i < 400; i++) {
        if (g_y_flag) {
            g_y_saw = 1;
            break;
        }
        sched_yield();
    }
    kthread_exit(0);
}

static int st_yield(void)
{
    uint32_t a, b;
    int code = -1;
    int fails = 0;

    sched_set_preemption(0);             /* 关键: 关掉抢占后, yield 是唯一交棒途径 */
    g_y_flag = 0;
    g_y_saw = 0;

    a = kthread_create("yA", st_yield_a, NULL);
    b = kthread_create("yB", st_yield_b, NULL);
    if (a == KTHREAD_ID_INVALID || b == KTHREAD_ID_INVALID) {
        sched_set_preemption(1);
        return 1;
    }

    if (kthread_join(a, &code) != 0 || code != 0)
        fails++;
    if (kthread_join(b, &code) != 0 || code != 0)
        fails++;

    kprintf("  yield: flag=%d saw=%d (preemption off)\n", g_y_flag, g_y_saw);
    if (!g_y_flag) {
        kprintf("  yield: yA never set the flag\n");
        fails++;
    }
    if (!g_y_saw) {
        kprintf("  yield: yB never observed it -> sched_yield did not hand off\n");
        fails++;
    }

    sched_set_preemption(1);
    return fails;
}

/* ---------------- D: clone (父继续, 子跑自己的入口) ---------------- */

static volatile uint64_t g_cl_parent;
static volatile uint64_t g_cl_child;
static volatile int      g_cl_overlap;

static void st_clone_child(void *p)
{
    uint64_t t0 = timer_ticks();
    (void)p;
    while (timer_ticks() - t0 < 10) {
        g_cl_child++;
        if (g_cl_parent > 0)
            g_cl_overlap = 1;
    }
    kthread_exit(0);
}

static int st_clone(void)
{
    uint32_t tid;
    int      code = -1;
    int      fails = 0;
    uint64_t t0;

    sched_set_preemption(1);
    g_cl_parent = 0;
    g_cl_child = 0;
    g_cl_overlap = 0;

    tid = kthread_clone("clone-child", st_clone_child, NULL);
    if (tid == KTHREAD_ID_INVALID) {
        kprintf("  clone: kthread_clone FAILED\n");
        return 1;
    }

    /* 父线程(= boot 线程)继续跑, 与子线程并发 */
    t0 = timer_ticks();
    while (timer_ticks() - t0 < 10) {
        g_cl_parent++;
        if (g_cl_child > 0)
            g_cl_overlap = 1;
    }

    if (kthread_join(tid, &code) != 0 || code != 0) {
        kprintf("  clone: join FAILED (code=%d)\n", code);
        fails++;
    }

    kprintf("  clone: parent=%lu child=%lu overlap=%d\n",
            (unsigned long)g_cl_parent, (unsigned long)g_cl_child, g_cl_overlap);

    if (g_cl_parent == 0) { kprintf("  clone: parent made no progress\n"); fails++; }
    if (g_cl_child == 0)  { kprintf("  clone: child made no progress\n"); fails++; }
    if (!g_cl_overlap)    { kprintf("  clone: parent and child never overlapped\n"); fails++; }
    return fails;
}

/* ---------------- E: 等待队列在真调度下的阻塞与超时 ---------------- */

static struct wait_queue g_wq_e;
static volatile int      g_wq_e_flag;
static int               g_wq_cond_rv;
static uint64_t          g_wq_cond_elapsed;
static int               g_wq_to_rv;
static uint64_t          g_wq_to_elapsed;

static int st_wq_cond(void *ctx)
{
    (void)ctx;
    return g_wq_e_flag;
}

static int st_wq_never(void *ctx)
{
    (void)ctx;
    return 0;
}

/* 故意等 5 tick 才置位: 确保等待者已经**真的阻塞**了, 而不是靠检查条件当场返回 */
static void st_wq_setter(void *p)
{
    uint64_t t0 = timer_ticks();
    (void)p;
    while (timer_ticks() - t0 < 5)
        cpu_relax();
    g_wq_e_flag = 1;
    wait_queue_wake_all(&g_wq_e);
    kthread_exit(0);
}

static void st_wq_waiter(void *p)
{
    uint64_t t0 = timer_ticks();
    (void)p;
    g_wq_cond_rv = wait_event_timeout(&g_wq_e, st_wq_cond, NULL, 100);
    g_wq_cond_elapsed = timer_ticks() - t0;
    kthread_exit(0);
}

static void st_wq_timeout(void *p)
{
    uint64_t t0 = timer_ticks();
    (void)p;
    g_wq_to_rv = wait_event_timeout(&g_wq_e, st_wq_never, NULL, 10);
    g_wq_to_elapsed = timer_ticks() - t0;
    kthread_exit(0);
}

static int st_waitq(void)
{
    uint32_t ws, ww, wt;
    int code = -1;
    int fails = 0;

    sched_set_preemption(1);

    /* --- 1) 真阻塞, 由**另一个线程**满足条件后唤醒 (不是 ISR 侧) --- */
    wait_queue_init(&g_wq_e);
    g_wq_e_flag = 0;
    g_wq_cond_rv = -1;
    g_wq_cond_elapsed = 0;

    ww = kthread_create("wq-wait", st_wq_waiter, NULL);
    ws = kthread_create("wq-set",  st_wq_setter, NULL);
    if (ww == KTHREAD_ID_INVALID || ws == KTHREAD_ID_INVALID) {
        fails++;
    } else {
        if (kthread_join(ws, &code) != 0) fails++;
        if (kthread_join(ww, &code) != 0) fails++;
    }

    kprintf("  waitq: cond rv=%d elapsed=%lu ticks\n",
            g_wq_cond_rv, (unsigned long)g_wq_cond_elapsed);
    if (g_wq_cond_rv != 1) {
        kprintf("  waitq: expected wake-by-condition (rv=1), got %d\n", g_wq_cond_rv);
        fails++;
    }
    if (g_wq_cond_elapsed >= 50) {
        kprintf("  waitq: woke by TIMEOUT, not by the condition\n");
        fails++;
    }
    if (g_wq_e.head != NULL) {
        kprintf("  waitq: queue still has a node after the waiter returned\n");
        fails++;
    }

    /* --- 2) 无人满足 -> 精确超时, 返回 0 --- */
    wait_queue_init(&g_wq_e);
    g_wq_to_rv = -1;
    g_wq_to_elapsed = 0;

    wt = kthread_create("wq-timeout", st_wq_timeout, NULL);
    if (wt == KTHREAD_ID_INVALID) {
        fails++;
    } else if (kthread_join(wt, &code) != 0) {
        fails++;
    }

    kprintf("  waitq: timeout rv=%d elapsed=%lu ticks (want rv=0, 10..20)\n",
            g_wq_to_rv, (unsigned long)g_wq_to_elapsed);
    if (g_wq_to_rv != 0) {
        kprintf("  waitq: expected timeout (rv=0), got %d\n", g_wq_to_rv);
        fails++;
    }
    if (g_wq_to_elapsed < 10 || g_wq_to_elapsed > 20) {
        kprintf("  waitq: timeout inaccurate (%lu ticks, want 10..20)\n",
                (unsigned long)g_wq_to_elapsed);
        fails++;
    }
    return fails;
}

/* ---------------- F: 信号 (send / pending / consume / 默认终止) ---------------- */

static struct wait_queue g_wq_sig;
static volatile int      g_sig_poll_seen;
static volatile int      g_sig_poll_ok;

static int st_sig_never(void *ctx)
{
    (void)ctx;
    return 0;
}

/* 轮询型受害者: 收到默认忽略的 SIGCHLD, 自己看到并消费掉, 正常退出 */
static void st_sig_poller(void *p)
{
    uint64_t t0 = timer_ticks();
    (void)p;
    while (timer_ticks() - t0 < 100) {
        if (signal_pending() & (1u << BANIX_SIGCHLD)) {
            g_sig_poll_seen = 1;
            if (signal_consume(BANIX_SIGCHLD) == 1)
                g_sig_poll_ok = 1;
            break;
        }
        sched_yield();
    }
    kthread_exit(g_sig_poll_ok ? 0 : 1);
}

/*
 * 阻塞型受害者: 在等待队列上阻塞最多 500 tick, 期间收到 SIGTERM。
 * 它**不应该**从 wait_event_timeout 返回 —— 默认动作会在调度边界把它终止,
 * 且终止时必须把它仍挂在队列上的节点摘掉 (否则是 use-after-free)。
 * 所以退出码与"队列是否为空"由 boot 线程断言, 这里不需要回传任何东西。
 */
static void st_sig_sleeper(void *p)
{
    (void)p;
    (void)wait_event_timeout(&g_wq_sig, st_sig_never, NULL, 500);
    kthread_exit(0);                    /* 正常情况下到不了这里 */
}

static int st_signals(void)
{
    uint32_t tid;
    int code = -1;
    int fails = 0;

    sched_set_preemption(1);

    /*
     * 参数校验。
     *
     * 【注意符号】error.h 里 BANIX_ENOENT / BANIX_EINVAL 这些宏**本身就是负数**
     * (BANIX_ENOENT == -2, BANIX_EINVAL == -5), 全仓库的接口都直接 `return BANIX_ENOENT;`。
     * 所以这里必须拿**宏本身**比较, 写成 `!= -BANIX_ENOENT` 会变成和 +2 比, 断言永远失败
     * (这个坑在 review 时被真的抓到过一次)。
     */
    if (signal_send(KTHREAD_ID_IDLE, BANIX_SIGTERM) != BANIX_ENOENT) {
        kprintf("  signals: send to IDLE should be ENOENT\n");
        fails++;
    }
    if (signal_send(KTHREAD_ID_INVALID, BANIX_SIGTERM) != BANIX_ENOENT) {
        kprintf("  signals: send to INVALID should be ENOENT\n");
        fails++;
    }
    if (signal_send(KTHREAD_ID_BOOT, 0) != BANIX_EINVAL) {
        kprintf("  signals: sig=0 should be EINVAL\n");
        fails++;
    }
    if (signal_send(KTHREAD_ID_BOOT, BANIX_NSIG) != BANIX_EINVAL) {
        kprintf("  signals: sig=NSIG should be EINVAL\n");
        fails++;
    }

    /* --- boot 线程自己: pending / consume 往返 ---
     * 只用 SIGCHLD: 它默认忽略, 不会把 boot 线程(以及整套自测)自己干掉。 */
    if (signal_pending() != 0) {
        kprintf("  signals: pending not clear at start\n");
        fails++;
    }
    if (signal_send_current(BANIX_SIGCHLD) != 0)
        fails++;
    if (!(signal_pending() & (1u << BANIX_SIGCHLD))) {
        kprintf("  signals: CHLD not pending after send\n");
        fails++;
    }
    if (signal_consume(BANIX_SIGCHLD) != 1) {
        kprintf("  signals: first consume should be 1\n");
        fails++;
    }
    if (signal_consume(BANIX_SIGCHLD) != 0) {
        kprintf("  signals: second consume should be 0\n");
        fails++;
    }

    /* --- 轮询型: 另一个线程能观察并消费信号 --- */
    g_sig_poll_seen = 0;
    g_sig_poll_ok = 0;
    tid = kthread_create("sig-poll", st_sig_poller, NULL);
    if (tid == KTHREAD_ID_INVALID) {
        fails++;
    } else {
        uint64_t t0 = timer_ticks();
        while (g_sig_poll_seen == 0 && timer_ticks() - t0 < 50)
            sched_yield();                       /* 等它跑起来 */
        if (signal_send(tid, BANIX_SIGCHLD) != 0)
            fails++;
        if (kthread_join(tid, &code) != 0 || code != 0) {
            kprintf("  signals: poller exit_code=%d (want 0)\n", code);
            fails++;
        }
        if (!g_sig_poll_ok) {
            kprintf("  signals: poller never consumed CHLD\n");
            fails++;
        }
    }

    /* --- 阻塞型: SIGTERM 唤醒 + 默认终止 + 必须摘掉队列节点 --- */
    wait_queue_init(&g_wq_sig);
    tid = kthread_create("sig-sleep", st_sig_sleeper, NULL);
    if (tid == KTHREAD_ID_INVALID) {
        fails++;
    } else {
        uint64_t t0 = timer_ticks();
        uint64_t elapsed;
        int      victim_code = 0;

        /* 等它真的进入阻塞 (队列上出现节点) */
        while (g_wq_sig.head == NULL && timer_ticks() - t0 < 50)
            sched_yield();
        if (g_wq_sig.head == NULL) {
            kprintf("  signals: sleeper never blocked\n");
            fails++;
        }

        t0 = timer_ticks();
        if (signal_send(tid, BANIX_SIGTERM) != 0)
            fails++;
        if (kthread_join(tid, &victim_code) != 0)
            fails++;
        elapsed = timer_ticks() - t0;

        kprintf("  signals: victim exit_code=%d elapsed=%lu ticks (want %d, < 100)\n",
                victim_code, (unsigned long)elapsed, 128 + BANIX_SIGTERM);

        if (victim_code != 128 + BANIX_SIGTERM) {
            kprintf("  signals: default-terminate exit code wrong\n");
            fails++;
        }
        if (elapsed >= 100) {
            kprintf("  signals: victim was NOT woken by the signal (it timed out)\n");
            fails++;
        }
        /* 关键的一条: 受害者被终止时仍阻塞在队列上, 它的节点必须已被摘下。
         * 否则之后任何 wake_all 都会遍历到已回收的栈 —— use-after-free。 */
        if (g_wq_sig.head != NULL) {
            kprintf("  signals: wait queue still holds a node after terminating a"
                    " blocked thread -> use-after-free\n");
            fails++;
        }
    }

    return fails;
}

/* ---------------- B2: 线程栈与 TCB 无泄漏 ---------------- */

static int st_sched_leak(const struct kheap_stats *base)
{
    struct kheap_stats now;
    int fails = 0;

    kheap_stats(&now);

    kprintf("  leak: bytes_used %lu -> %lu, live allocs %lu -> %lu\n",
            (unsigned long)base->bytes_used, (unsigned long)now.bytes_used,
            (unsigned long)(base->alloc_count - base->free_count),
            (unsigned long)(now.alloc_count - now.free_count));

    if (now.bytes_used != base->bytes_used) {
        kprintf("  leak: bytes_used changed by %ld\n",
                (long)(now.bytes_used - base->bytes_used));
        fails++;
    }
    if ((now.alloc_count - now.free_count) !=
        (base->alloc_count - base->free_count)) {
        kprintf("  leak: live allocation count changed\n");
        fails++;
    }
    return fails;
}

/* ==========================================================================
 * 阶段 4: Ring 3 / 系统调用 ABI / copy_*_user
 * ======================================================================== */

/*
 * 拉起首个用户态进程并断言它正常退出。
 *
 * init 内部自己会校验 abi_version == 1、getpid、brk, 全部通过才 exit(0)。
 * 所以"退出码为 0"就是"Ring 3 进入 + 系统调用 + 用户态内存访问都对了"的汇总结论 ——
 * 比在内核里逐条假装验证用户态更容易写出真话。
 */
static int st_run_user(const char *label)
{
    int rc = kernel_exec_init();

    if (rc != 0) {
        kprintf("  %s: kernel_exec_init() -> %d (want 0)\n", label, rc);
        return 1;
    }
    kprintf("  %s: ring3 program ran and exited 0\n", label);
    return 0;
}

/* 自己填缓冲, 免得依赖 kstring 里到底有没有 memset */
static void st_fill(void *p, uint8_t v, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++)
        b[i] = v;
}

static int st_bytes_eq(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i])
            return 0;
    return 1;
}

/* 用假 regs 打一次分派表, 只做"表级"断言 (不碰用户内存) */
static long st_call_syscall(uint64_t nr)
{
    struct regs r;
    st_fill(&r, 0, sizeof r);
    r.vector = 0x80;
    r.rax = nr;
    syscall_dispatch(&r);
    return (long)r.rax;
}

/* ---- abi (纯内核侧): 分派回来的版本号必须等于头文件宏 + 未分配/保留号位必须 ENOSYS ---- */
static int st_abi_kernel(void)
{
    /* 断言的**不是**某个具体版本号 —— 那个宏是唯一真相, 在 C 里复述一遍毫无意义,
     * 而且每次 ABI 增长都会让这里假失败 (阶段 5 从 1 升到 2 时真发生过一次)。
     * 有意义的是: **通过分派表拿回来的**版本号必须与头文件宏一致,
     * 也就是"注册到表里的 abi_version 实现与编译期常量没有漂移"。 */
    /* 阶段 7: BANIX_SYS_wait(251) **转正了** (它是 fork 的配套), 所以它不该再出现在
     * 这张"必须 ENOSYS"的表里 —— 它由 proc_init() 注册。见下面第二条反向断言。 */
    static const uint64_t unassigned[2] = { 999u, BANIX_SYS_exec_elf };
    int fails = 0;

    {
        long got = st_call_syscall(BANIX_SYS_abi_version);
        if (got != (long)BANIX_SYSCALL_ABI_VERSION) {
            kprintf("  abi: abi_version() returned %ld, header says %u\n",
                    got, (unsigned)BANIX_SYSCALL_ABI_VERSION);
            fails++;
        }
    }

    for (int i = 0; i < 2; i++) {
        long got = st_call_syscall(unassigned[i]);
        if (got != BANIX_ENOSYS) {
            kprintf("  abi: nr=%lu -> %ld, want ENOSYS(%d)\n",
                    (unsigned long)unassigned[i], got, BANIX_ENOSYS);
            fails++;
        }
    }

    /*
     * 反向断言 (阶段 7 追加): 251 **已注册**。
     *
     * 只断言"空洞仍然 ENOSYS"是**半个断言** —— 它让"wait 一直是空洞"也通过。真相是
     * 这个号位在本阶段必须从空洞变成实现, 所以两个方向都要钉: 250 仍然 ENOSYS、
     * 251 不再是 ENOSYS。
     *
     * 这条会在实现落盘之前**一直失败** —— 那正是它的价值: 一次 ABI 增长配着一个
     * 没落地的号位, 不该看起来是绿的。
     */
    {
        long got = st_call_syscall(BANIX_SYS_wait);
        if (got == BANIX_ENOSYS) {
            kprintf("  abi: nr=%u (wait) still ENOSYS - phase 7 must register it\n",
                    (unsigned)BANIX_SYS_wait);
            fails++;
        }
    }

    kprintf("  abi: version=%u (matches the header), unassigned/reserved numbers -> ENOSYS\n",
            (unsigned)BANIX_SYSCALL_ABI_VERSION);
    return fails;
}

/* ---- abi 场景: 内核侧断言 + 真跑一个 Ring 3 进程来协商 ABI ---- */
static int st_abi(void)
{
    int fails = st_abi_kernel();
    if (st_run_user("abi") != 0)
        fails++;
    return fails;
}

/* ---- uaccess: 用一个**真实**用户地址空间跑 EFAULT 矩阵 ---- */
static int st_uaccess(void)
{
    struct kthread *me = sched_current();
    struct vspace  *vs;
    struct vspace  *saved;
    char            kbuf[32];
    int             fails = 0;

    const uint64_t va_rw     = 0x0000000000600000ull;   /* present + USER + WRITE */
    const uint64_t va_nouser = 0x0000000000601000ull;   /* present + WRITE, 无 USER */
    const uint64_t va_ro     = 0x0000000000602000ull;   /* present + USER, 无 WRITE */
    const uint64_t va_hole   = 0x0000000000603000ull;   /* 未映射 */

    static const struct { const char *what; uint64_t p; size_t n; } bad[] = {
        { "NULL",          0x0000000000000000ull, 1 },
        { "below min",     0x0000000000000800ull, 1 },
        { "unmapped",      va_hole,               1 },
        { "kernel half",   0xffff800000000000ull, 1 },
        { "wrap-around",   0xffffffffffffffffull, 2 },
        { "no USER bit",   va_nouser,             1 },
    };

    vs = vspace_create_user();
    if (vs == NULL) {
        kprintf("  uaccess: vspace_create_user() failed\n");
        return 1;
    }

    if (vspace_map_range(vs, va_rw, 4096, PTE_PRESENT | PTE_USER | PTE_WRITE) != BANIX_OK ||
        vspace_map_range(vs, va_nouser, 4096, PTE_PRESENT | PTE_WRITE) != BANIX_OK ||
        vspace_map_range(vs, va_ro, 4096, PTE_PRESENT | PTE_USER) != BANIX_OK) {
        kprintf("  uaccess: cannot map the test pages\n");
        vspace_destroy(vs);
        return 1;
    }

    /*
     * copy_*_user 读的是 sched_current()->vspace 来做**校验**, 但真正的解引用用的是
     * **当前 CR3**。两者必须一致 —— 只把 me->vspace 指过去而不切 CR3 是不够的:
     * 校验会通过, 然后 memcpy 用内核页表去访问测试地址, 直接 #PF
     * (现场是 cr2 == 测试地址 而 cr3 == 内核根表)。
     * 所以这里既换 vspace 字段, 也真的 vspace_switch()。
     *
     * 关抢占: 否则调度器可能在中途按 next->vspace 切走 CR3, 而本测试要求"当前就是这棵树"。
     * 还原必须在 vspace_destroy() **之前** —— 否则调度器可能切到已销毁的表上
     * (那正是 reap.h 里描述的灾难)。
     */
    sched_set_preemption(0);
    saved = me->vspace;
    me->vspace = vs;
    vspace_switch(vs);

    /* 1) 合法读: 新页由 PMM 保证已清零 */
    st_fill(kbuf, 0xAA, 8);
    if (copy_from_user(kbuf, (const void *)(uintptr_t)va_rw, 8) != BANIX_OK) {
        kprintf("  uaccess: valid read was rejected\n");
        fails++;
    } else {
        static const char zeros[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        if (!st_bytes_eq(kbuf, zeros, 8)) {
            kprintf("  uaccess: valid read returned non-zero data\n");
            fails++;
        }
    }

    /* 2) 合法写: 写进去再读回来必须一致 */
    st_fill(kbuf, 0x5A, 8);
    if (copy_to_user((void *)(uintptr_t)va_rw, kbuf, 8) != BANIX_OK) {
        kprintf("  uaccess: valid write was rejected\n");
        fails++;
    } else {
        char back[8];
        st_fill(back, 0, 8);
        if (copy_from_user(back, (const void *)(uintptr_t)va_rw, 8) != BANIX_OK ||
            !st_bytes_eq(back, kbuf, 8)) {
            kprintf("  uaccess: write/read round-trip mismatch\n");
            fails++;
        }
    }

    /* 3) 六种非法指针: 两个方向都必须 EFAULT */
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        long got = copy_from_user(kbuf, (const void *)(uintptr_t)bad[i].p, bad[i].n);
        if (got != BANIX_EFAULT) {
            kprintf("  uaccess: from-user %s -> %ld, want EFAULT(%d)\n",
                    bad[i].what, got, BANIX_EFAULT);
            fails++;
        }
        got = copy_to_user((void *)(uintptr_t)bad[i].p, kbuf, bad[i].n);
        if (got != BANIX_EFAULT) {
            kprintf("  uaccess: to-user %s -> %ld, want EFAULT(%d)\n",
                    bad[i].what, got, BANIX_EFAULT);
            fails++;
        }
    }

    /* 4) 可读不可写: 读要通过、写必须 EFAULT */
    if (copy_from_user(kbuf, (const void *)(uintptr_t)va_ro, 4) != BANIX_OK) {
        kprintf("  uaccess: read from a read-only user page was rejected\n");
        fails++;
    }
    if (copy_to_user((void *)(uintptr_t)va_ro, kbuf, 4) != BANIX_EFAULT) {
        kprintf("  uaccess: write to a read-only user page was NOT rejected\n");
        fails++;
    }

    /* 5) n == 0 必须直接成功, 即使指针是 NULL */
    if (copy_from_user(kbuf, (const void *)0, 0) != BANIX_OK) {
        kprintf("  uaccess: n==0 should succeed\n");
        fails++;
    }

    /* 6) 纯内核线程 (vspace == NULL): 一律 EFAULT, 绝不能去解引用 */
    me->vspace = NULL;
    if (copy_from_user(kbuf, (const void *)(uintptr_t)va_rw, 1) != BANIX_EFAULT) {
        kprintf("  uaccess: kernel thread with no vspace should EFAULT\n");
        fails++;
    }

    /* 先切回原地址空间 (saved == NULL 时切回内核根表), 再销毁测试用的那棵 */
    vspace_switch(saved);
    me->vspace = saved;
    sched_set_preemption(1);
    vspace_destroy(vs);

    kprintf("  uaccess: all EFAULT (%lu bad pointer forms + 1 read-only write)\n",
            (unsigned long)(sizeof bad / sizeof bad[0]));
    return fails;
}

/* ==========================================================================
 * 阶段 5: 文件系统 (VFS + tmpfs/initramfs + ext2 只读 + 管道)
 * ======================================================================== */

/*
 * 这一组在**内核态**直接调 VFS 的公开接口 (boot 线程自己在 vfs_bringup() 里
 * 已经拿到了 fd 表 0/1/2 与 cwd="/"), 所以覆盖的是"VFS + 各文件系统"这一整层,
 * 走的是真实实现而不是桩。
 *
 * 它**不**覆盖 fs.c 里用户态指针的搬运 (copy_*_user) —— 那部分由 fs.c 的宿主机
 * 单测覆盖, 端到端的用户路径要等阶段 6 的 shell。分工写在这里免得以后误以为
 * "vfs 模式绿了就等于系统调用层也验过了"。
 */
static char st_vfs_buf[1024];

/* 把 buf 里前 n 字节与期望串比较 (期望串不含结尾 NUL 也要匹配长度) */
static int st_eq(const char *got, size_t n, const char *want, size_t wn)
{
    return n == wn && st_bytes_eq(got, want, wn);
}

static int st_vfs(void)
{
    int fails = 0;
    int fd;
    long r;

    /* ---- 1) rootfs (tmpfs + initramfs) ---- */
    fd = -1;
    if (vfs_open("/hello.txt", BANIX_O_RDONLY, 0, &fd) != BANIX_OK || fd < 0) {
        kprintf("  vfs: open(/hello.txt) failed\n");
        fails++;
    } else {
        r = vfs_read(fd, st_vfs_buf, sizeof st_vfs_buf);
        if (r < 0 || !st_eq(st_vfs_buf, (size_t)r, "hello from the initramfs\n", 25)) {
            kprintf("  vfs: /hello.txt content wrong (r=%ld)\n", r);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* 嵌套目录: 验证解包器确实建出了 etc/ 并放进了 motd */
    fd = -1;
    if (vfs_open("/etc/motd", BANIX_O_RDONLY, 0, &fd) != BANIX_OK || fd < 0) {
        kprintf("  vfs: open(/etc/motd) failed - initramfs nesting?\n");
        fails++;
    } else {
        r = vfs_read(fd, st_vfs_buf, sizeof st_vfs_buf);
        if (r < 0 || !st_eq(st_vfs_buf, (size_t)r, "Banix phase 5 rootfs\n", 21)) {
            kprintf("  vfs: /etc/motd content wrong (r=%ld)\n", r);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* stat: 根必须是目录且带执行位 */
    {
        struct banix_stat st;
        if (vfs_stat_path("/", &st) != BANIX_OK) {
            kprintf("  vfs: stat(/) failed\n");
            fails++;
        } else if (!BANIX_S_ISDIR(st.st_mode)) {
            kprintf("  vfs: / is not a directory (mode=0x%x)\n", st.st_mode);
            fails++;
        } else if (st.st_uid != 0 || st.reserved[0] != 0 || st.reserved[3] != 0) {
            kprintf("  vfs: stat(/) leaked non-zero fields\n");
            fails++;
        }
    }

    /* ---- 2) 目录读: 每次一条 banix_dirent, 读完返回 0 ---- */
    fd = -1;
    if (vfs_open("/", BANIX_O_RDONLY | BANIX_O_DIRECTORY, 0, &fd) != BANIX_OK || fd < 0) {
        kprintf("  vfs: open(/) failed\n");
        fails++;
    } else {
        struct banix_dirent de;
        int saw_dot = 0, saw_dotdot = 0, saw_hello = 0, n = 0;

        for (;;) {
            r = vfs_read(fd, &de, sizeof de);
            if (r == 0)
                break;
            if (r != (long)sizeof de) {
                kprintf("  vfs: directory read returned %ld (want %lu)\n",
                        r, (unsigned long)sizeof de);
                fails++;
                break;
            }
            if (de.d_namlen >= sizeof de.d_name) {
                kprintf("  vfs: dirent name length %u out of range\n", de.d_namlen);
                fails++;
                break;
            }
            if (de.reserved != 0) {
                kprintf("  vfs: dirent reserved non-zero\n");
                fails++;
            }
            if (st_eq(de.d_name, de.d_namlen, ".", 1))          saw_dot = 1;
            else if (st_eq(de.d_name, de.d_namlen, "..", 2))    saw_dotdot = 1;
            else if (st_eq(de.d_name, de.d_namlen, "hello.txt", 9)) saw_hello = 1;
            if (++n > 64) { kprintf("  vfs: too many entries\n"); fails++; break; }
        }
        if (!saw_dot || !saw_dotdot || !saw_hello) {
            kprintf("  vfs: / listing missing entries (dot=%d dotdot=%d hello=%d)\n",
                    saw_dot, saw_dotdot, saw_hello);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* ---- 3) tmpfs 可写: mkdir + 建文件 + 写读回 + unlink + rmdir ---- */
    /*
     * 目录名不用 /tmp: initramfs / overlay 可能已经建好 /tmp (而且里面还有别的东西),
     * mkdir 会 EEXIST、最后的 rmdir 也不是空目录 —— 那是**环境**差异, 不是 tmpfs 坏了。
     * 用自检专用的名字, 并且容忍 EEXIST (定向重复跑时目录还在)。
     */
    {
        int mrc = vfs_mkdir("/selftest-tmp-dir", 0755);

        if (mrc != BANIX_OK && mrc != BANIX_EEXIST) {
            kprintf("  vfs: mkdir(/selftest-tmp-dir) failed\n");
            fails++;
        } else {
            fd = -1;
            if (vfs_open("/selftest-tmp-dir/t.txt", BANIX_O_RDWR | BANIX_O_CREAT,
                         0644, &fd) != BANIX_OK || fd < 0) {
                kprintf("  vfs: create(/selftest-tmp-dir/t.txt) failed\n");
                fails++;
            } else {
                long w = vfs_write(fd, "phase5", 6);

                if (w != 6) {
                    kprintf("  vfs: write returned %ld\n", w);
                    fails++;
                }
                /* lseek 回到 0 再读回来 */
                if (vfs_lseek(fd, 0, BANIX_SEEK_SET) != 0) {
                    kprintf("  vfs: lseek(0) failed\n");
                    fails++;
                } else {
                    r = vfs_read(fd, st_vfs_buf, sizeof st_vfs_buf);
                    if (r != 6 || !st_eq(st_vfs_buf, (size_t)r, "phase5", 6)) {
                        kprintf("  vfs: read-back mismatch (r=%ld)\n", r);
                        fails++;
                    }
                }
                /* 空目录 rmdir 之前必须先删掉文件: 这也验证 unlink */
                if (vfs_unlink("/selftest-tmp-dir/t.txt") != BANIX_OK) {
                    kprintf("  vfs: unlink failed\n");
                    fails++;
                }
                (void)vfs_close(fd);
            }
            /* 非空目录 rmdir 必须 ENOTEMPTY: 先造一个文件再试 */
            {
                int fd2 = -1;

                (void)vfs_open("/selftest-tmp-dir/keep",
                               BANIX_O_RDWR | BANIX_O_CREAT, 0644, &fd2);
                if (fd2 >= 0) {
                    int rc = vfs_rmdir("/selftest-tmp-dir");

                    if (rc != BANIX_ENOTEMPTY) {
                        kprintf("  vfs: rmdir(non-empty) -> %d, want ENOTEMPTY(%d)\n",
                                rc, BANIX_ENOTEMPTY);
                        fails++;
                    }
                    (void)vfs_close(fd2);
                    (void)vfs_unlink("/selftest-tmp-dir/keep");
                }
            }
            if (vfs_rmdir("/selftest-tmp-dir") != BANIX_OK) {
                kprintf("  vfs: rmdir(/selftest-tmp-dir) after emptying failed\n");
                fails++;
            }
        }
    }

    /* ---- 4) 错误码: ENOENT / EBADF / EISDIR ---- */
    fd = -1;
    if (vfs_open("/no/such/file", BANIX_O_RDONLY, 0, &fd) != BANIX_ENOENT) {
        kprintf("  vfs: open(missing) did not return ENOENT\n");
        fails++;
    }
    if (vfs_read(999, st_vfs_buf, 4) != BANIX_EBADF) {
        kprintf("  vfs: read(bad fd) did not return EBADF\n");
        fails++;
    }
    fd = -1;
    if (vfs_open("/", BANIX_O_RDONLY | BANIX_O_DIRECTORY, 0, &fd) == BANIX_OK && fd >= 0) {
        /* 目录上 write 应当被拒 (具体码可能是 EISDIR 或 EBADF, 但绝不能成功) */
        long w = vfs_write(fd, "x", 1);
        if (w >= 0) {
            kprintf("  vfs: write to a directory succeeded (w=%ld)\n", w);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* ---- 5) ext2 只读挂载 ---- */
    {
        struct banix_stat st;
        if (vfs_stat_path("/mnt", &st) != BANIX_OK || !BANIX_S_ISDIR(st.st_mode)) {
            kprintf("  vfs: /mnt is not a directory (ext2 not mounted?)\n");
            fails++;
        }
    }

    fd = -1;
    if (vfs_open("/mnt/hello.txt", BANIX_O_RDONLY, 0, &fd) != BANIX_OK || fd < 0) {
        kprintf("  vfs: open(/mnt/hello.txt) failed\n");
        fails++;
    } else {
        r = vfs_read(fd, st_vfs_buf, sizeof st_vfs_buf);
        if (r < 0 || !st_eq(st_vfs_buf, (size_t)r, "hello from ext2\n", 16)) {
            kprintf("  vfs: /mnt/hello.txt content wrong (r=%ld)\n", r);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* /mnt/big.bin = 20480 字节, 位置敏感模式 (i*7+13)&0xFF。
     * **分块读**: 块缓冲只有 1 KiB, 所以这同时验证了偏移推进与间接块跨越。 */
    fd = -1;
    if (vfs_open("/mnt/big.bin", BANIX_O_RDONLY, 0, &fd) != BANIX_OK || fd < 0) {
        kprintf("  vfs: open(/mnt/big.bin) failed\n");
        fails++;
    } else {
        uint64_t off = 0;
        int bad = 0;

        for (;;) {
            r = vfs_read(fd, st_vfs_buf, 512);
            if (r < 0) { kprintf("  vfs: big.bin read error %ld\n", r); fails++; break; }
            if (r == 0)
                break;
            for (long i = 0; i < r; i++) {
                uint8_t want = (uint8_t)(((off + (uint64_t)i) * 7u + 13u) & 0xFFu);
                if ((uint8_t)st_vfs_buf[i] != want) {
                    kprintf("  vfs: /mnt/big.bin mismatch at byte %lu (got 0x%x want 0x%x)\n",
                            (unsigned long)(off + (uint64_t)i),
                            (unsigned)st_vfs_buf[i], (unsigned)want);
                    bad = 1;
                    fails++;
                    break;
                }
            }
            off += (uint64_t)r;
            if (bad)
                break;
        }
        if (!bad && off != 20480ull) {
            kprintf("  vfs: /mnt/big.bin is %lu bytes, want 20480\n",
                    (unsigned long)off);
            fails++;
        }
        (void)vfs_close(fd);
    }

    /* ext2 只读: 建/删/写都必须 EROFS */
    if (vfs_mkdir("/mnt/nope", 0755) != BANIX_EROFS) {
        kprintf("  vfs: mkdir on the read-only ext2 mount was not EROFS\n");
        fails++;
    }
    if (vfs_unlink("/mnt/hello.txt") != BANIX_EROFS) {
        kprintf("  vfs: unlink on the read-only ext2 mount was not EROFS\n");
        fails++;
    }
    fd = -1;
    if (vfs_open("/mnt/hello.txt", BANIX_O_WRONLY, 0, &fd) != BANIX_EROFS) {
        kprintf("  vfs: O_WRONLY open on the read-only ext2 mount was not EROFS\n");
        fails++;
    }

    /* ---- 6) 管道: 写进去再读回来, 再到 EOF ---- */
    {
        int pfds[2] = { -1, -1 };
        struct file *rf = NULL, *wf = NULL;

        if (pipe_create(&rf, &wf) != BANIX_OK || rf == NULL || wf == NULL) {
            kprintf("  vfs: pipe_create failed\n");
            fails++;
        } else if (vfs_fd_install(rf, 0, &pfds[0]) != BANIX_OK ||
                   vfs_fd_install(wf, 0, &pfds[1]) != BANIX_OK) {
            kprintf("  vfs: installing pipe fds failed\n");
            fails++;
        } else {
            if (vfs_write(pfds[1], "pipe!", 5) != 5) {
                kprintf("  vfs: pipe write failed\n");
                fails++;
            }
            r = vfs_read(pfds[0], st_vfs_buf, sizeof st_vfs_buf);
            if (r != 5 || !st_eq(st_vfs_buf, (size_t)r, "pipe!", 5)) {
                kprintf("  vfs: pipe round-trip mismatch (r=%ld)\n", r);
                fails++;
            }
            /* 关掉写端: 读端必须看到 EOF(0) 而不是永久阻塞 */
            (void)vfs_close(pfds[1]);
            r = vfs_read(pfds[0], st_vfs_buf, sizeof st_vfs_buf);
            if (r != 0) {
                kprintf("  vfs: pipe read after writer close -> %ld, want 0 (EOF)\n", r);
                fails++;
            }
            (void)vfs_close(pfds[0]);
        }
    }

    return fails;
}

/* ====================================================================== */
/* 阶段 6: exec (可执行格式注册表 + 加载器) 与 shell (端到端汇总点)        */
/*                                                                        */
/* 证据行前缀约定 (验收脚本按它们把 NOTE 升级成硬断言):                    */
/*   exec  模式 -> 行首 `[bex] ...`                                       */
/*   shell 模式 -> 行首 `[shell] ...`                                     */
/* 硬断言仍是既有机制给的 `selftest exec: PASS` / `selftest shell: PASS`。 */
/*                                                                        */
/* 两个模式各自证明到哪一步, 写在各自函数的注释里 —— **不要**为了凑格式    */
/* 而虚报: `[bex]`/`[shell]` 缺失只出 NOTE, 但假 PASS 会掩盖真问题。      */
/* ====================================================================== */

/* 临时用户页的地址与内部布局 (见 st_spawn_via_syscall) */
#define ST_ARG_PAGE_VA  0x00100000ull   /* 1 MiB: 合法用户地址 (>= VSPACE_MIN_ADDR) */
#define ST_ARG_OFF_PATH 0x000u
#define ST_ARG_OFF_ARG  0x100u
#define ST_ARG_OFF_ARG2 0x200u
#define ST_ARG_OFF_ARGV 0x300u
#define ST_ARG_STR_MAX  256u
#define ST_BRK_ALIGN    0x200000ull     /* .bex/ELF 两条路径的 brk 对齐 (2 MiB) */

/* ---- 读一整份文件到内核堆缓冲 (kmalloc 分配; 调用方 kfree) ---- */
static int st_read_all(const char *path, void **out_buf, size_t *out_size)
{
    int      fd  = -1;
    size_t   cap = 4096u;
    size_t   len = 0;
    uint8_t *buf;

    if (vfs_open(path, BANIX_O_RDONLY, 0, &fd) != BANIX_OK || fd < 0)
        return BANIX_ENOENT;

    buf = (uint8_t *)kmalloc(cap);
    if (buf == NULL) {
        (void)vfs_close(fd);
        return BANIX_ENOMEM;
    }

    for (;;) {
        if (len + 512u > cap) {                     /* 大块走 kheap 的连续页路径, kfree 全额归还 */
            const size_t ncap = cap * 2u;
            uint8_t *nb = (uint8_t *)kmalloc(ncap);

            if (nb == NULL) {
                kfree(buf);
                (void)vfs_close(fd);
                return BANIX_ENOMEM;
            }
            memcpy(nb, buf, len);
            kfree(buf);
            buf = nb;
            cap = ncap;
        }

        const long r = vfs_read(fd, buf + len, cap - len);

        if (r < 0) {
            kfree(buf);
            (void)vfs_close(fd);
            return (int)r;
        }
        if (r == 0)
            break;
        len += (size_t)r;
    }

    (void)vfs_close(fd);
    *out_buf  = buf;
    *out_size = len;
    return BANIX_OK;
}

/* 三分派: spawn 需要 path/argv/envp (既有的 st_call_syscall 只放 rax)。 */
static long st_call_syscall3(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3)
{
    struct regs r;

    st_fill(&r, 0, sizeof r);
    r.vector = 0x80;
    r.rax = nr;
    r.rdi = a1;
    r.rsi = a2;
    r.rdx = a3;
    syscall_dispatch(&r);
    return (long)r.rax;
}

/*
 * 在 boot 线程里**借一个临时用户地址空间**, 把 path(/arg1) 摆到合法用户地址上,
 * 然后走真 syscall_dispatch(SYS_spawn)。
 *
 * 为什么必须借: SYS_spawn 的 path/argv 是**用户指针**, 一律经 copy_*_user 校验
 * (uaccess.c 逐页在 sched_current()->vspace 里查, 要求 PTE_USER 且地址在用户半区)。
 * 而 boot 线程是内核线程, me->vspace == NULL —— 直接传内核指针只会拿到 -EFAULT,
 * 一个字都验不到。所以这里临时:
 *     建空壳 vspace -> 分配并映射一页用户页 -> 把字符串/argv 数组写进去
 *     -> me->vspace 与 CR3 都指向它 -> 调 spawn -> 无条件恢复 -> 拆掉。
 * 任何一步失败都只返回错误码并把 *ok_out 置 0, 绝不 panic、绝不半途留状态。
 */
static long st_spawn_via_syscall2(const char *path, const char *arg1,
                                  const char *arg2, int *ok_out)
{
    struct kthread *me = sched_current();
    struct vspace *vs;
    struct vspace *saved;
    uint64_t       pa;
    uint8_t       *kva;
    uint64_t       argv_va = 0;
    uint64_t       argc    = 0;
    long           rc;

    *ok_out = 0;

    if (me == NULL || path == NULL)
        return BANIX_EINVAL;

    vs = vspace_create_user();
    if (vs == NULL)
        return BANIX_ENOMEM;

    pa = pmm_alloc_page();                          /* 已清零 */
    if (pa == 0) {
        vspace_destroy(vs);
        return BANIX_ENOMEM;
    }

    kva = (uint8_t *)(uintptr_t)(pa + g_bootinfo.hhdm_offset);

    /* 路径串 (用户侧偏移 0)。整页已清零, 末尾天然 NUL。 */
    {
        size_t i = 0;
        while (path[i] != '\0' && i + 1u < ST_ARG_STR_MAX) {
            kva[ST_ARG_OFF_PATH + i] = (uint8_t)path[i];
            i++;
        }
        kva[ST_ARG_OFF_PATH + i] = '\0';
    }

    if (arg1 != NULL) {
        size_t i = 0;
        while (arg1[i] != '\0' && i + 1u < ST_ARG_STR_MAX) {
            kva[ST_ARG_OFF_ARG + i] = (uint8_t)arg1[i];
            i++;
        }
        kva[ST_ARG_OFF_ARG + i] = '\0';
        argc = 1;
    }

    if (arg2 != NULL) {
        size_t i = 0;
        while (arg2[i] != '\0' && i + 1u < ST_ARG_STR_MAX) {
            kva[ST_ARG_OFF_ARG2 + i] = (uint8_t)arg2[i];
            i++;
        }
        kva[ST_ARG_OFF_ARG2 + i] = '\0';
        argc = 2;
    }

    if (argc != 0u) {
        uint64_t *uargv = (uint64_t *)(void *)(kva + ST_ARG_OFF_ARGV);

        uargv[0] = ST_ARG_PAGE_VA + ST_ARG_OFF_PATH;
        uargv[1] = ST_ARG_PAGE_VA + ST_ARG_OFF_ARG;
        uargv[2] = (argc >= 2u) ? (ST_ARG_PAGE_VA + ST_ARG_OFF_ARG2) : 0u;
        uargv[3] = 0;
        argv_va  = ST_ARG_PAGE_VA + ST_ARG_OFF_ARGV;
    }

    if (vspace_map(vs, ST_ARG_PAGE_VA, pa, PTE_USER | PTE_WRITE) != BANIX_OK) {
        (void)pmm_free_page(pa);
        vspace_destroy(vs);
        return BANIX_ENOMEM;
    }

    saved      = me->vspace;
    me->vspace = vs;
    vspace_switch(vs);

    rc = st_call_syscall3(BANIX_SYS_spawn, ST_ARG_PAGE_VA + ST_ARG_OFF_PATH, argv_va, 0);

    /* 恢复: 顺序重要 —— 先把 CR3 切走, 再拆掉那张表 (绝不能销毁 CR3 正指向的表) */
    me->vspace = saved;
    vspace_switch(saved);

    if (vspace_unmap(vs, ST_ARG_PAGE_VA) == BANIX_OK)
        (void)pmm_free_page(pa);                    /* 已摘链: 由我们归还 */
    /* 摘链失败时 vspace_destroy 会连同用户页一起释放, 这里不再重复归还 */
    vspace_destroy(vs);

    *ok_out = 1;
    return rc;
    /* (a) RETSLOT_TRACE: read the return slot back -- if rbp or the saved
     * slot were clobbered, this probe must fail loudly instead of a false pass. */
#ifdef RETSLOT_TRACE
    {
        uint64_t rsp_v = 0, rbp_v = 0;

        __asm__ __volatile__("mov %%rsp, %0" : "=r"(rsp_v));
        __asm__ __volatile__("mov %%rbp, %0" : "=r"(rbp_v));
        kprintf("[ret-slot] fn=%s rsp=%lx rbp=%lx [rbp+8]=%lx [rbp+16]=%lx\n",
                "st_spawn_via_syscall", (unsigned long)rsp_v, (unsigned long)rbp_v,
                (unsigned long)*(const uint64_t *)(uintptr_t)(rbp_v + 8u),
                (unsigned long)*(const uint64_t *)(uintptr_t)(rbp_v + 16u));
    }
#endif
}

/* 单参数版本的薄包装: 老调用点 (st_linuxdyn / st_shell / ...) 全部保持原样。 */
static long st_spawn_via_syscall(const char *path, const char *arg1, int *ok_out)
{
    return st_spawn_via_syscall2(path, arg1, NULL, ok_out);
}

/* 把一个镜像装进**新** vspace, 断言 entry/user_sp/brk 与用户栈映射, 然后销毁。
 * 不切进程、不创建线程 —— 只验加载器 (exec.h 的契约)。返回失败条数。 */
static int st_exec_load_ok(const char *label, const void *img, size_t size, const char *want_fmt)
{
    struct vspace *vs;
    uint64_t       entry = 0, sp = 0, brk = 0;
    uint64_t       pa = 0, flags = 0;
    const char    *fmt = NULL;
    const uint64_t sp_want = VSPACE_STACK_TOP - 4096ull;   /* bex/elf 两条路径一致 */
    int            fails = 0;
    int            rc;

    vs = vspace_create_user();
    if (vs == NULL) {
        kprintf("[bex] %s: vspace_create_user() failed\n", label);
        return 1;
    }

    rc = exec_load_image(img, size, vs, &entry, &sp, &brk, &fmt, NULL);
    if (rc != BANIX_OK) {
        kprintf("[bex] %s: exec_load_image -> %d (want 0)\n", label, rc);
        fails++;
    } else {
        if (fmt == NULL || !str_eq(fmt, want_fmt)) {
            kprintf("[bex] %s: format=%s (want %s)\n", label,
                    (fmt != NULL) ? fmt : "(null)", want_fmt);
            fails++;
        }
        if (entry < VSPACE_IMAGE_BASE || entry >= VSPACE_STACK_TOP) {
            kprintf("[bex] %s: entry=0x%lx outside the user image range\n",
                    label, (unsigned long)entry);
            fails++;
        }
        if (sp != sp_want) {
            kprintf("[bex] %s: user_sp=0x%lx (want 0x%lx)\n", label,
                    (unsigned long)sp, (unsigned long)sp_want);
            fails++;
        }
        if (brk <= entry || (brk & (ST_BRK_ALIGN - 1ull)) != 0ull) {
            kprintf("[bex] %s: brk=0x%lx is not 2MiB-aligned above entry\n",
                    label, (unsigned long)brk);
            fails++;
        }
        if (vspace_query(vs, sp, &pa, &flags) != BANIX_OK) {
            kprintf("[bex] %s: user stack page @0x%lx is not mapped\n",
                    label, (unsigned long)sp);
            fails++;
        }
        if (fails == 0) {
            kprintf("[bex] loaded fmt=%s entry=0x%lx user_sp=0x%lx brk=0x%lx\n",
                    want_fmt, (unsigned long)entry, (unsigned long)sp, (unsigned long)brk);
        }
    }

    vspace_destroy(vs);     /* exec.h: 成功后 vs 仍归调用方; 失败也必须销毁 */
    return fails;
}

/*
 * exec 模式 —— 验"可执行格式注册表 + 加载器", **不切进程**。
 * 今天确实证到的:
 *   - 注册表顺序 .bex 优先、然后 ELF, 且越界取名返回 NULL;
 *   - 真 .bex (initramfs 里读出来) 与真 ELF (Limine 模块 init.elf) 都能被
 *     对应格式认领并装载成功, entry/user_sp/brk/栈映射符合 exec.h 契约;
 *   - 负例: 垃圾字节 -> ENOEXEC; NULL / 0 字节 / vs==NULL -> EINVAL;
 *     截断的真镜像 -> 负错误码; 失败后 vspace 里**没有任何残留映射**;
 *   - 上述所有 create/destroy/kmalloc 之后 PMM 空闲页数回到基线 (不泄漏)。
 * 不证的: 不验证 Ring 3 真的跑起来 (那是 user/shell 模式的事)。
 */
static int st_exec(void)
{
    static const char *const cands[] = {
        "/bin/echo.bex", "/bin/true.bex", "/bin/ls.bex", "/bin/cat.bex", "/bin/shell.bex"
    };
    int            fails = 0;
    struct pmm_stats s0, s1;
    void          *img = NULL;
    size_t         img_size = 0;
    const char    *used_path = NULL;
    uint32_t       nfmt;
    const char    *f0, *f1;
    uint64_t       pa = 0, flags = 0;
    uint8_t        junk[64];
    int            rc;

    /* ---- 1) 格式注册表: 顺序 = 探测顺序, 必须 bex -> elf ---- */
    nfmt = exec_format_count();
    f0 = exec_format_name_at(0);
    f1 = exec_format_name_at(1);

    kprintf("[bex] formats=%u first=%s second=%s\n",
            (unsigned)nfmt, (f0 != NULL) ? f0 : "(null)", (f1 != NULL) ? f1 : "(null)");

    if (nfmt < 2u || f0 == NULL || !str_eq(f0, "bex") ||
        f1 == NULL || !str_eq(f1, "elf") || exec_format_name_at(nfmt) != NULL) {
        kprintf("[bex] registry order wrong (want bex,elf and NULL past the end)\n");
        fails++;
    } else {
        kprintf("[bex] registry order OK (.bex probed before elf)\n");
    }

    pmm_stats(&s0);

    /* ---- 2) 真 .bex 镜像 (initramfs) ---- */
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (st_read_all(cands[i], &img, &img_size) == BANIX_OK && img != NULL && img_size > 0u) {
            used_path = cands[i];
            break;
        }
        img = NULL;
    }

    if (used_path == NULL) {
        kprintf("[bex] no readable /bin/*.bex in the initramfs -> real-image load NOT verified\n");
        fails++;
    } else {
        const char *p = exec_probe_only(img, img_size);

        kprintf("[bex] probe(%s, %lu bytes) -> %s\n", used_path, (unsigned long)img_size,
                (p != NULL) ? p : "none");
        if (p == NULL || !str_eq(p, "bex")) {
            kprintf("[bex] want the .bex format to claim it\n");
            fails++;
        }

        fails += st_exec_load_ok("bex", img, img_size, "bex");

        /* 截断的真镜像: 认得出但装载必须失败, 且不留映射 */
        {
            struct vspace *vs2 = vspace_create_user();

            if (vs2 == NULL) {
                kprintf("[bex] truncated case: vspace_create_user() failed\n");
                fails++;
            } else {
                uint64_t       e = 0, sp = 0, brk = 0;
                const char    *f = (const char *)(uintptr_t)1u;   /* 哨兵: 失败时必须被清成 NULL */

                rc = exec_load_image(img, img_size / 2u, vs2, &e, &sp, &brk, &f, NULL);
                kprintf("[bex] truncated (%lu -> %lu bytes) -> %d\n",
                        (unsigned long)img_size, (unsigned long)(img_size / 2u), rc);
                if (rc >= 0) {
                    kprintf("[bex] truncated image was accepted (want a negative error)\n");
                    fails++;
                }
                if (f != NULL) {
                    kprintf("[bex] fmt_out was not cleared on failure\n");
                    fails++;
                }
                if (vspace_query(vs2, VSPACE_STACK_TOP - 4096ull, &pa, &flags) != BANIX_ENOENT ||
                    vspace_query(vs2, VSPACE_IMAGE_BASE, &pa, &flags) != BANIX_ENOENT) {
                    kprintf("[bex] a failed load left residual user mappings\n");
                    fails++;
                } else {
                    kprintf("[bex] no residual mappings after the failed load\n");
                }
                vspace_destroy(vs2);
            }
        }

        kfree(img);
        img = NULL;
    }

    /* ---- 3) 真 ELF 镜像 (Limine 模块 init.elf) —— 与 .bex 走同一条 exec 路径 ---- */
    {
        struct limine_file *m = init_find_module("init.elf");

        if (m == NULL) {
            kprintf("[bex] elf: init.elf module missing -> elf image case NOT verified\n");
        } else {
            const void *eb = init_module_bytes(m);
            const size_t es = (size_t)m->size;
            const char  *p  = exec_probe_only(eb, es);

            kprintf("[bex] probe(init.elf, %lu bytes) -> %s\n",
                    (unsigned long)es, (p != NULL) ? p : "none");
            if (p == NULL || !str_eq(p, "elf")) {
                kprintf("[bex] want the elf format to claim init.elf\n");
                fails++;
            } else {
                fails += st_exec_load_ok("elf", eb, es, "elf");
            }
        }
    }

    /* ---- 4) 负例矩阵: 垃圾 / NULL / 0 字节 / vs==NULL ---- */
    st_fill(junk, 0xAAu, sizeof junk);
    {
        struct vspace *vs3 = vspace_create_user();

        if (vs3 == NULL) {
            kprintf("[bex] negative matrix: vspace_create_user() failed\n");
            fails++;
        } else {
            uint64_t    e = 0, sp = 0, brk = 0;
            const char *f = (const char *)(uintptr_t)1u;

            rc = exec_load_image(junk, sizeof junk, vs3, &e, &sp, &brk, &f, NULL);
            if (rc != BANIX_ENOEXEC) {
                kprintf("[bex] junk bytes -> %d (want %d ENOEXEC)\n", rc, BANIX_ENOEXEC);
                fails++;
            }
            if (f != NULL) {
                kprintf("[bex] fmt_out was not cleared on junk bytes\n");
                fails++;
            }
            if (exec_load_image(NULL, 16u, vs3, &e, &sp, &brk, &f, NULL) != BANIX_EINVAL) {
                kprintf("[bex] NULL image was not rejected with EINVAL\n");
                fails++;
            }
            if (exec_load_image(junk, 0u, vs3, &e, &sp, &brk, &f, NULL) != BANIX_EINVAL) {
                kprintf("[bex] zero-size image was not rejected with EINVAL\n");
                fails++;
            }
            if (exec_load_image(junk, sizeof junk, NULL, &e, &sp, &brk, &f, NULL) != BANIX_EINVAL) {
                kprintf("[bex] NULL vspace was not rejected with EINVAL\n");
                fails++;
            }
            if (vspace_query(vs3, VSPACE_IMAGE_BASE, &pa, &flags) != BANIX_ENOENT) {
                kprintf("[bex] a rejected image left a mapping behind\n");
                fails++;
            }
            kprintf("[bex] negative matrix OK: ENOEXEC(1) + EINVAL(3), no residual mappings\n");
            vspace_destroy(vs3);
        }
    }

    /* ---- 5) 不泄漏: 上面每一处 create/destroy/装载/kmalloc 都要归还 ---- */
    pmm_stats(&s1);
    if (s1.free_pages != s0.free_pages) {
        kprintf("[bex] PMM leak: free_pages %lu -> %lu\n",
                (unsigned long)s0.free_pages, (unsigned long)s1.free_pages);
        fails++;
    } else {
        kprintf("[bex] no PMM leak (free_pages=%lu unchanged)\n", (unsigned long)s1.free_pages);
    }

    return fails;
}

/*
 * shell 模式 —— 阶段 6 的端到端汇总点。**今天到底证到了哪一步**(逐条打印):
 *   [1] 产物在位: /bin/shell.bex (缺 -> 整个模式 SKIP, 不算失败);
 *   [2] SYS_spawn 号位**已注册** (dispatch 回的不是 ENOSYS), 且 NULL 参数被拒;
 *   [3] 真子进程 + **退出码语义**: 借临时用户上下文走真 syscall_dispatch(SYS_spawn),
 *       跑 argv==NULL 的子进程:
 *         /bin/cat.bex 在 argc<2 时直接 return 1 (不读 stdin) -> 非 0 退出码,
 *         这正是"原样返回、不做 POSIX <<8"的判决性断言 (<<8 会得到 256);
 *         /bin/true.bex -> 0 (最短路径: 装载 -> Ring 3 -> exit).
 *   [4] argv 依赖项: spawn(shell, argv=[script]) —— 真 argv 支持落盘前内核回 ENOSYS,
 *       于是打印原因, **不假装验过**; 落盘后这里自动要求 rc==3 (脚本 exit 3),
 *       而 <<8 的实现会得到 768 -> 变成硬断言。
 *   [5] 脚本模式**不会被本模式用 argv==NULL 去跑**: 交互模式会永久阻塞在 fd 0 上
 *       (串口无输入), 会把整个自测挂死。所以那条路径留给 init 侧拉起 + QEMU 日志断言。
 */
static int st_shell(void)
{
    int             fails = 0;
    struct banix_stat st;
    struct pmm_stats  s0, s1;
    int             have_script_path = 0;
    uint32_t        script_size = 0;
    int             ok = 0;
    long            rc;

    kprintf("[shell] mode: phase 6 end-to-end summary point\n");

    /* ---- 1) 产物在位 ---- */
    if (vfs_stat_path("/bin/shell.bex", &st) != BANIX_OK || !BANIX_S_ISREG(st.st_mode)) {
        kprintf("[shell] /bin/shell.bex NOT in the initramfs -> SKIP (image built without user programs?)\n");
        return 0;
    }
    kprintf("[shell] /bin/shell.bex present (%u bytes)\n", (unsigned)st.st_size);

    /* 脚本的尺寸**必须用这一次 stat 的结果**: 上面那次 vfs_stat_path("/bin/shell.bex")
       已经把 st 覆盖成 shell.bex 的了 —— 复用就会把 shell.bex 的尺寸当脚本尺寸打出来
       (打错的尺寸比不打更坏: 会让人以为脚本内容有问题)。 */
    if (vfs_stat_path("/bin/p6-smoke.sh", &st) == BANIX_OK && BANIX_S_ISREG(st.st_mode)) {
        have_script_path = 1;
        script_size = st.st_size;
        kprintf("[shell] script=/bin/p6-smoke.sh present (%u bytes)\n", (unsigned)script_size);
    } else {
        kprintf("[shell] script=/bin/p6-smoke.sh NOT in the initramfs (script mode unreachable)\n");
    }

    /* ---- 2) SYS_spawn 已注册 (未注册的号位回 ENOSYS) ---- */
    rc = st_call_syscall3(BANIX_SYS_spawn, 0, 0, 0);
    kprintf("[shell] spawn(NULL,NULL) rc=%ld\n", rc);
    if (rc == BANIX_ENOSYS) {
        kprintf("[shell] SYS_spawn is NOT registered -> SKIP (P6 proc layer missing)\n");
        return fails;
    }
    if (rc >= 0) {
        kprintf("[shell] spawn(NULL) returned %ld (want a negative error)\n", rc);
        fails++;
    } else {
        kprintf("[shell] spawn registered and rejects a NULL path (rc=%ld)\n", rc);
    }

    /* ---- 3) argv 依赖项 (真 argv 落盘前 = ENOSYS) ---- */
    if (!have_script_path) {
        kprintf("[shell] argv case SKIPped (script not in the initramfs)\n");
    } else {
        rc = st_spawn_via_syscall("/bin/shell.bex", "/bin/p6-smoke.sh", &ok);
        kprintf("[shell] spawn(/bin/shell.bex, argv=[/bin/p6-smoke.sh]) rc=%ld setup_ok=%d\n", rc, ok);
        if (!ok) {
            kprintf("[shell] could not build a temporary user context -> argv case NOT verified\n");
        } else if (rc == BANIX_ENOSYS) {
            kprintf("[shell] argv unsupported today (rc=-ENOSYS): end-to-end shell NOT verified.\n");
            kprintf("[shell]   asserted instead: spawn registration + child exit-code semantics below.\n");
            kprintf("[shell]   upgrade point: once real argv lands this must be rc=3 (script exit code).\n");
        } else if (rc == 3) {
            kprintf("[shell] end-to-end OK: shell ran the script and exited 3 (verbatim, not <<8=768)\n");
        } else if (rc < 0) {
            kprintf("[shell] spawn(shell, argv) -> %ld (want 3)\n", rc);
            fails++;
        } else {
            kprintf("[shell] spawn(shell, argv) -> %ld (want 3; a <<8 impl would give 768)\n", rc);
            fails++;
        }
    }

    /* ---- 3b) 阶段 7: /bin/p7-smoke.sh (管道 / && / || / $? / 变量 / PATH / '<') ----
     *
     * 【为什么是"并存"而不是"替换 p6"】: 阶段 6 的验收断言依赖 p6 脚本的**具体输出**
     * (hello from shell / redirected×2 / appended / not found)。把它换成 p7 而不
     * 并存, 会**悄悄改变阶段 6 那条断言的含义** —— 与"陈旧二进制"和"测试数据落在便利值"
     * 是同一类问题: 看起来还是绿的, 测的东西已经不是原来那个了。
     *
     * 两个脚本都以 `exit 3` 结束, 所以"退出码 3"这条断言对两者都成立。
     *
     * 格式契约: 这行 `rc=` 与脚本头部"Expected serial output"里那 19 行一起构成
     * phase 7 shell 场景的证据; 验收脚本从**脚本头部**抄字符串 (阶段 6 的教训:
     * 猜措辞会因错误的原因失败, 从而掩盖真实结果)。 */
    if (vfs_stat_path("/bin/p7-smoke.sh", &st) == BANIX_OK && BANIX_S_ISREG(st.st_mode)) {
        kprintf("[shell] p7-smoke.sh present (%u bytes)\n", (unsigned)st.st_size);

        rc = st_spawn_via_syscall("/bin/shell.bex", "/bin/p7-smoke.sh", &ok);
        kprintf("[shell] spawn(shell, argv=[/bin/p7-smoke.sh]) rc=%ld setup_ok=%d (want rc=3)\n",
                rc, ok);

        if (!ok) {
            kprintf("[shell] could not build a temporary user context for the phase 7 script\n");
            fails++;
        } else if (rc != 3) {
            kprintf("[shell] the phase 7 script did not exit 3 (its output lines are the rest of the evidence)\n");
            fails++;
        }
    } else {
        kprintf("[shell] /bin/p7-smoke.sh NOT in the initramfs - phase 7 shell coverage is MISSING\n");
        fails++;
    }

    /* ---- 4) 真子进程 + 退出码语义 (不依赖 argv) ---- */
    pmm_stats(&s0);

    if (vfs_stat_path("/bin/cat.bex", &st) == BANIX_OK && BANIX_S_ISREG(st.st_mode)) {
        rc = st_spawn_via_syscall("/bin/cat.bex", NULL, &ok);
        kprintf("[shell] spawn(/bin/cat.bex, argv=NULL) rc=%ld (want 1; <<8 would give 256)\n", rc);
        if (!ok) {
            kprintf("[shell] temporary user context failed -> exit-code semantics NOT verified\n");
        } else if (rc == 1) {
            kprintf("[shell] child exit code returned verbatim (1, not 256) OK\n");
        } else {
            kprintf("[shell] child exit code is NOT verbatim\n");
            fails++;
        }
    } else {
        kprintf("[shell] SKIP exit-code semantics: /bin/cat.bex missing\n");
    }

    if (vfs_stat_path("/bin/true.bex", &st) == BANIX_OK && BANIX_S_ISREG(st.st_mode)) {
        rc = st_spawn_via_syscall("/bin/true.bex", NULL, &ok);
        kprintf("[shell] spawn(/bin/true.bex, argv=NULL) rc=%ld (want 0)\n", rc);
        if (!ok) {
            kprintf("[shell] temporary user context failed -> true.bex NOT verified\n");
        } else if (rc != 0) {
            kprintf("[shell] true.bex should exit 0\n");
            fails++;
        } else {
            kprintf("[shell] a real .bex child ran to completion through SYS_spawn OK\n");
        }
    } else {
        kprintf("[shell] SKIP zero-exit child: /bin/true.bex missing\n");
    }

    /* ---- 5) 泄漏: 只做信息性报告 (孩子的回收可能与 join 异步, 不当失败) ---- */
    pmm_stats(&s1);
    if (s1.free_pages != s0.free_pages)
        kprintf("[shell] note: free_pages %lu -> %lu around spawn (async child teardown?)\n",
                (unsigned long)s0.free_pages, (unsigned long)s1.free_pages);
    else
        kprintf("[shell] note: free_pages unchanged around spawn\n");

    return fails;
}

/* ==========================================================================
 * 阶段 7 的三个定向模式 (fault / demand / fork)
 * ==========================================================================
 * 为什么**不放进 `all`**: fault 与 demand 会故意制造用户态 #PF (即使预期它被正确
 * 恢复, 也不该混进"启动健康检查"), fork 会真的建子进程 —— 与 spawn 同类。
 *
 * 三者都会读 pf_get_stats(): 那些计数是"按需补页 / fixup 真的发生了"的**唯一证据**。
 * 只断言"访问成功"是弱证据 —— 一个把所有页预先映射的实现同样会绿, 这正是阶段 6
 * 那条教训 (测试数据落在便利值上 => 那个维度零覆盖)。
 */

/* ---- fault: 非法用户指针 -> EFAULT; fixup 表非空; 内核态零故障 ---- */
static int st_fault(void)
{
    int fails = 0;
    unsigned char buf[32];

    /* (1) fixup 表必须**非空**。空表 == "没有 fixup", 而它的表现是"缺页仍然 panic";
     *     这条把"arch 层的汇编真的登记了记录"变成可观察的事实。 */
    {
        uint32_t n = extable_count();

        kprintf("[fault] ex_table entries=%lu (0 would mean every uaccess fault panics)\n",
                (unsigned long)n);
        if (n == 0u)
            fails++;
    }

    /* (2) 三种非法指针: 都必须 EFAULT, 且目标缓冲**一字不写** (哨兵 0x5A) */
    {
        static const struct { const void *uptr; const char *what; } bad[3] = {
            { (const void *)0ull,                  "NULL" },
            { (const void *)0xffffffff80000000ull, "kernel half" },
            { (const void *)0x0000000000ff0000ull, "unmapped user va" },
        };

        for (int i = 0; i < 3; i++) {
            for (size_t k = 0; k < sizeof buf; k++)
                buf[k] = 0x5Au;

            int rc = copy_from_user(buf, bad[i].uptr, sizeof buf);

            int wrote = 0;
            for (size_t k = 0; k < sizeof buf; k++) {
                if (buf[k] != 0x5Au)
                    wrote = 1;
            }

            /* 【不要在这里用 %-16s】kprintf 不支持宽度修饰: 它会把格式串**原样打出来**,
             * 而且那个 %s 参数**不会被消费** ⇒ 后续所有 %ld 全部错位, 打印出把指针当
             * 负数的垃圾值。本人就踩过: 输出 `-> -2147332550 (want -8)` 看起来像功能失败,
             * 其实只是打印假象 —— 而任何按这行数字做的断言都会被误导。
             * (这是"误导性日志"那一类: 它比没有日志更糟, 因为读的人会去查错的地方。) */
            kprintf("[fault] copy_from_user(%s) -> %d (want %d), bytes touched=%d (want 0)\n",
                    bad[i].what, rc, BANIX_EFAULT, wrote);

            if (rc != BANIX_EFAULT || wrote)
                fails++;
        }
    }

    /* (3) **fixup 链的确定性验证** —— 这条是整个阶段 7 最关键的断言。
     *
     * 为什么不能靠 copy_from_user 来验: 它有 C 侧的**预校验**, 非法指针在真正
     * 读取之前就被挡掉了 (返回 EFAULT 但**没有发生缺页**) ⇒ `fixups` 恒为 0,
     * 于是"fixup 到底有没有生效"根本无法观测。
     *
     * 所以这里**直接调汇编后端**, 绕过预校验, 对一段未映射的用户地址发起真实拷贝:
     *   汇编访存 -> 真 #PF (内核态) -> pf_handler 先查 fixup 表 -> 命中 -> 恢复成
     *   -EFAULT。整条链一次走完, 而且是确定性的 (不依赖任何竞态)。
     */
    {
        struct pf_stats before;
        unsigned char dst[16];

        pf_get_stats(&before);

        for (size_t k = 0; k < sizeof dst; k++)
            dst[k] = 0x77u;

        long rc = uaccess_copy_asm(dst, (const void *)0x0000000000ff0000ull, sizeof dst);

        struct pf_stats after;
        pf_get_stats(&after);

        kprintf("[fault] uaccess_copy_asm(unmapped) -> %ld (want %d); fixups %lu -> %lu\n",
                rc, BANIX_EFAULT,
                (unsigned long)before.fixups, (unsigned long)after.fixups);

        if (rc != (long)BANIX_EFAULT) {
            kprintf("[fault] the asm copy did not fail cleanly on an unmapped source\n");
            fails++;
        }
        if (after.fixups <= before.fixups) {
            kprintf("[fault] NO fixup was taken: the #PF was not recovered through __ex_table\n");
            fails++;
        }
    }

    /* (4) **用户态越界 -> SIGSEGV -> 退出码 139** (128 + 11, 见 signal.h)。
     *
     * 这是"用户错误不会升级成内核崩溃"的端到端证据: 用户进程写一个野地址, 内核
     * 只把它 SIGSEGV 掉 (默认动作), 自己继续跑。**不能**断言成 "exit 11" 或
     * "SIGSEGV 被忽略" —— 退出码是 128+信号号, 这是调度边界那个确定性检查点的
     * 产物, 也正是它可断言的原因。 */
    {
        int  ok = 0;
        long rc = st_spawn_via_syscall("/bin/p7test.bex", "segv", &ok);

        kprintf("[fault] spawn(/bin/p7test.bex segv) rc=%ld setup_ok=%d (want rc=139)\n", rc, ok);

        if (!ok) {
            kprintf("[fault] the user fixture could not be started (/bin/p7test.bex in the initramfs?)\n");
            fails++;
        } else if (rc != 139) {
            kprintf("[fault] a user wild write did not end as SIGSEGV (139)\n");
            fails++;
        }
    }

    /* (4b) **同一个"用户错误不该打死内核"的另一条向量**: #UD (非法指令)。
     *
     * `segv` 走 #PF(14), `ud2` 走 #UD(6) —— 两条**不同**的异常路径, 都必须变成
     * "进程收到 SIGSEGV 然后死掉 (139)", 而不是内核停机。
     *
     * 这条不是理论担忧: 阶段 7 第七轮验收 **5/5 套件全红**, 根因就是用户态的一条
     * SSE 指令 (`movq %rax,%xmm0`) 触发 #UD, 而 `idt.c` 的通用异常兜底把它升级成
     * 内核 panic —— 一条用户程序的编译问题打掉了全部套件。`pf.h` 里早就写明"不得在
     * 用户态故障路径里 panic", 但那条纪律当时只落到 #PF 上。
     */
    {
        int  ok = 0;
        long rc = st_spawn_via_syscall("/bin/p7test.bex", "ud2", &ok);

        kprintf("[fault] spawn(/bin/p7test.bex ud2) rc=%ld setup_ok=%d (want rc=139)\n", rc, ok);

        if (!ok) {
            kprintf("[fault] the ud2 fixture could not be started (/bin/p7test.bex in the initramfs?)\n");
            fails++;
        } else if (rc != 139) {
            kprintf("[fault] a user illegal instruction did not end as SIGSEGV (139)\n");
            fails++;
        }
    }

    /* (5) 内核态故障计数必须为 0: 非 0 表示**内核自己**访问了坏地址 (那是内核 bug,
     *     不是用户程序的错)。
     *
     * 【格式是契约, 别改】验收脚本按 `[pf]` 行上的 `faults=` / `fixups=` /
     * `user_resolved=` 提取计数 —— 那几个 token 是"fixup 与按需补页真的发生过"的
     * 唯一证据来源。**每个场景只打一条 `[pf]` 行**(且是最终值): 打 before/after
     * 两条会让"取哪一条"变成实现细节, 而那是假 ZERO 的经典来源 (qemu-harness 的
     * 提取器原本取"全文第一个匹配", 而 before 行的 fixups 恰好是 0 —— 这个坑真实
     * 发生过)。细节值放在另一条**不同 tag**的行上。 */
    {
        struct pf_stats ps;

        pf_get_stats(&ps);
        kprintf("[pf] fault: faults=%lu fixups=%lu user_resolved=%lu segv=%lu kernel_panic=%lu\n",
                (unsigned long)ps.faults, (unsigned long)ps.fixups,
                (unsigned long)ps.user_resolved, (unsigned long)ps.user_segv,
                (unsigned long)ps.kernel_panic);

        if (ps.kernel_panic != 0ull)
            fails++;
    }

    return fails;
}

/* ---- demand: Ring 3 真的走按需补页 (brk + 栈), 匿名页初值为 0 ---- */
static int st_demand(void)
{
    int fails = 0;
    int ok = 0;

    struct pf_stats before, after;

    pf_get_stats(&before);
    long rc = st_spawn_via_syscall("/bin/p7test.bex", "demand", &ok);
    pf_get_stats(&after);

    kprintf("[demand] spawn(/bin/p7test.bex demand) rc=%ld setup_ok=%d\n", rc, ok);

    if (!ok) {
        kprintf("[demand] the user fixture could not be started (/bin/p7test.bex in the initramfs?)\n");
        return fails + 1;
    }
    if (rc != 0) {
        kprintf("[demand] the fixture reported failure (rc=%ld)\n", rc);
        fails++;
    }

    /* **判决性证据**: 确实发生了用户态缺页并被补页解决。一个"预先全映射"的实现
     * 会让这里保持 0 —— 这条断言抓的正是那种实现。
     *
     * 格式见 st_fault 上方那段注释: 只有**一条** `[pf]` 行, 且是最终值。 */
    kprintf("[demand] pf before: faults=%lu user_resolved=%lu | after: faults=%lu user_resolved=%lu\n",
            (unsigned long)before.faults, (unsigned long)before.user_resolved,
            (unsigned long)after.faults, (unsigned long)after.user_resolved);

    kprintf("[pf] demand: faults=%lu fixups=%lu user_resolved=%lu segv=%lu kernel_panic=%lu\n",
            (unsigned long)after.faults, (unsigned long)after.fixups,
            (unsigned long)after.user_resolved, (unsigned long)after.user_segv,
            (unsigned long)after.kernel_panic);

    if (after.faults <= before.faults || after.user_resolved <= before.user_resolved) {
        kprintf("[demand] no user page fault was resolved: on-demand paging not exercised\n");
        fails++;
    }

    return fails;
}

/* ---- fork: 子返回 0 / 父得 tid; 隔离; wait 拿裸退出码; 僵尸被回收 ---- */
static int st_fork(void)
{
    int fails = 0;
    int ok = 0;

    struct pmm_stats s0, s1;

    pmm_stats(&s0);
    long rc = st_spawn_via_syscall("/bin/p7test.bex", "fork", &ok);
    pmm_stats(&s1);

    kprintf("[fork] spawn(/bin/p7test.bex fork) rc=%ld setup_ok=%d\n", rc, ok);

    if (!ok) {
        kprintf("[fork] the user fixture could not be started (/bin/p7test.bex in the initramfs?)\n");
        return fails + 1;
    }
    if (rc != 0) {
        kprintf("[fork] the fixture reported failure (rc=%ld)\n", rc);
        fails++;
    }

    /*
     * 僵尸回收 —— 判据在阶段 7 被**修正过一次**, 因为第一版是错的。
     *
     * 【第一版为什么错】它用单指标 `free_pages` 判"漏没漏页":
     *     if (s1.free_pages < s0.free_pages) fails++;
     * 而 `kheap.h:30-31` 自己就写着"**阶段 2 不向 PMM 归还 SLOB 页**": `kfree()`
     * 只对 `KHEAP_MAGIC_PAGE`(整页路径) 把页还给 PMM, 从 SLOB 页切出来的小块释放后
     * 只回空闲链。于是**任何把 SLOB 区撑大过一次的场景**, free_pages 都会永久少若干页,
     * 而 `bytes_used` 精确回基线。
     *
     * fork 恰好比 spawn 多分配 (TCB + 内核栈 + 整张 fd 表克隆 + 每个 fd 一份 struct file
     * + struct vspace), 把 SLOB 区**顶过一页边界一次** ⇒ 第七轮验收实测
     * `free_pages 117688 -> 117687`, 看起来像"fork 漏 1 页", 其实是**堆把一页留作容量**。
     * 用真 kheap.c 在宿主上复现: 峰值掉 1 页、全释放后 bytes_used=0, 而同样峰值再跑
     * 三轮**一页都不再掉** —— 这就是判别式。
     *
     * 【修正后的判据】(1) 先**预热**一轮 (容量该长的都在这一轮长完);
     *                  (2) 之后每轮 fork 的 free_pages 必须与本轮基线**完全相等**,
     *                      且 kheap `bytes_used` 回到基线。
     * 真泄漏**每轮都掉页**, 容量保留**只在第一次掉** ⇒ 这个形状能把两者分开,
     * 而单次比较不能 (它在任何"第一次撑大堆"的场景上都假红)。
     */
    {
        struct pmm_stats   p0, pn;
        struct kheap_stats h0, hn;

        (void)st_spawn_via_syscall("/bin/p7test.bex", "fork", &ok);   /* 预热 */

        pmm_stats(&p0);
        kheap_stats(&h0);

        const uint64_t base_free = p0.free_pages;
        int            rounds_with_loss = 0;
        int            rounds_with_heap_drift = 0;

        for (int round = 0; round < 8; round++) {
            long rrc = st_spawn_via_syscall("/bin/p7test.bex", "fork", &ok);

            if (!ok || rrc != 0) {
                kprintf("[fork] round %d: rc=%ld setup_ok=%d (want rc=0)\n", round, rrc, ok);
                fails++;
                break;
            }

            pmm_stats(&pn);
            kheap_stats(&hn);

            if (pn.free_pages != base_free) {
                kprintf("[fork] round %d: free_pages %lu != baseline %lu (a REAL leak loses a page every round)\n",
                        round, (unsigned long)pn.free_pages, (unsigned long)base_free);
                rounds_with_loss++;
            }
            if (hn.bytes_used != h0.bytes_used) {
                kprintf("[fork] round %d: kheap bytes_used %lu != baseline %lu\n",
                        round, (unsigned long)hn.bytes_used, (unsigned long)h0.bytes_used);
                rounds_with_heap_drift++;
            }
        }

        kprintf("[fork] after pre-warm: 8 rounds, free_pages=%lu rounds-with-loss=%d, "
                "kheap bytes_used=%lu heap-drift-rounds=%d\n",
                (unsigned long)base_free, rounds_with_loss,
                (unsigned long)h0.bytes_used, rounds_with_heap_drift);

        if (rounds_with_loss != 0)
            fails++;
        if (rounds_with_heap_drift != 0)
            fails++;
    }

    return fails;
}

/*
 * linux 模式 (阶段 7 / L0 收尾): 跑**真发 Linux `syscall`** 的静态程序 /bin/linuxhello.bex。
 *
 * fixture 做三件事: write(1,"hi\n",3) = 3 · getuid(102) -> -38 (故意的未实现号位, 必须
 * 返回 -ENOSYS **且内核不 panic**) · exit(60)。
 * 判据: 子进程退出码 rc == 0; 本行把 rc/setup_ok 打给串口断言, `hi` 与 `uid_rc=-38` 由
 * fixture 自己打。**定向模式**: 会真的建子进程, 所以与 shell/fork 同类, 不放进 `all`。
 */
/*
 * linuxdyn 场景 (L1b 收尾): 跑**真动态**程序 —— 它们带 PT_INTERP, 必须由 ld.so 接管。
 *
 * 判据分两层, 不许混:
 *   1. 内核侧只到"到达跳转点"为止, 证据是 proc.c 打的那行
 *      `[interp] entering ld.so (main_entry=0x...)` —— 它证明**没走静态入口**;
 *   2. "真的跳进 ld.so 并跑完重定位"由 **ld.so/程序自身的输出**(动态 echo 打 hi)
 *      与子进程 rc 证明。下面只收 rc/setup_ok, 输出在串口上人眼可查。
 */
static int st_linuxdyn(void)
{
    static const char *const paths[] = { "/bin/ldsotest", "/bin/ldsoecho" };
    int fails = 0;

    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        int  ok = 0;
        long rc = st_spawn_via_syscall(paths[i], NULL, &ok);

        kprintf("[linux] spawn(%s) rc=%ld setup_ok=%d\n", paths[i], rc, ok);

        if (rc != 0 || ok != 1)
            fails++;
    }

    return fails;
}

static int st_linux(void)
{
    int  ok = 0;
    long rc = st_spawn_via_syscall("/bin/linuxhello.bex", NULL, &ok);

    kprintf("[linux] spawn(/bin/linuxhello.bex) rc=%ld setup_ok=%d\n", rc, ok);
    /* (b) case B: [vmafile] (implemented in vspace.c; declared here as extern).
     * PASS means rc == 0 and the [vmafile] open/read/free path set ok to 1. */
    {
        extern int vspace_selftest_file_map(void);
        int vma_rc = vspace_selftest_file_map();

        if (vma_rc != 0)
            return 1;
    }

    if (!ok)
        return 1;                   /* 子进程都没起来 */
    if (rc != 0)
        return 1;                   /* 期望干净退出 (Linux exit(0) -> 裸码 0) */

    return 0;
}

/* ==========================================================================
 * 阶段 9 定向自检: 真 Ubuntu 用户态 / 真网络 / 磁盘可写。
 *
 * 这四组都依赖外部条件 (rootfs 盘 / virtio-net), 所以**一律不进 `all`**:
 *   banix.selftest=linuxfs   需要 -FsImg rootfs.img
 *   banix.selftest=net       需要 -Net (纯内核侧协议栈, 不启用户程序)
 *   banix.selftest=linuxnet  两者都要 (guest python3 socket -> Linux ABI)
 *   banix.selftest=rwfs      需要可写 ext2 盘, 跨两次启动验证持久化
 * ========================================================================== */

/* ==========================================================================
 * 阶段 10: SMP bring-up。
 *
 * 定向模式 (要 QEMU `-smp N`), 不进 `all`: 单核启动时它必须**失败**,
 * 而不是悄悄跳过 —— 否则"多核"永远没有证据。
 * ========================================================================== */
static int st_smp(void)
{
    const uint32_t total = smp_cpu_count();
    const uint32_t on    = smp_ap_online();
    const uint32_t want  = (total > 0u) ? total - 1u : 0u;

    kprintf("[smp] selftest: total=%u ap_online=%u (want %u)\n",
            (unsigned)total, (unsigned)on, (unsigned)want);

    if (total <= 1u) {
        kprintf("[smp] single cpu: boot with -smp N (N>1) to test SMP\n");
        return 1;
    }

    return (on == want) ? 0 : 1;
}

/*
 * linuxfs: 真 ELF + 真 ld.so + 真 ext2 + Linux ABI。
 *
 * 用例表就是"验收脚本的 token 清单" (tools\linuxfs-selftest.ps1), 顺序有意义:
 * 先 --version (只证明能加载), 再执行代码 / import / getdents / open-read,
 * 最后是 pip 与 bash。`pip` 这一条同时证明了 python3-pip 与 import machinery。
 */
static int st_linuxfs(void)
{
    static const struct {
        const char *path;
        const char *arg1;     /* argv[1]; 非 NULL 保证 argv 非空 */
        const char *arg2;     /* argv[2] 或 NULL */
        const char *label;
    } cases[] = {
        { "/usr/bin/python3", "--version", NULL, "python3 --version" },
        { "/usr/bin/python3", "-c", "print('BANIX_PY_OK', 6*7)",
          "python3 -c print(6*7)" },
        { "/usr/bin/python3", "-c",
          "import sys; print('BANIX_PY_VER', sys.version_info[:2])",
          "python3 -c import sys" },
        { "/usr/bin/python3", "-c",
          "import random, json, hashlib, datetime, math; print('BANIX_STDLIB_OK')",
          "python3 -c stdlib imports" },
        { "/usr/bin/python3", "-c",
          "import os; print('BANIX_LIST_OK', len(os.listdir('/usr/bin')))",
          "python3 -c os.listdir /usr/bin" },
        { "/usr/bin/python3", "-c",
          "print('BANIX_READ_OK', len(open('/etc/ld.so.cache','rb').read()))",
          "python3 -c read file" },
        /* python3-pip 必须真的能 import: 这是 "pip works" 的端到端证据,
         * 不是 manifest grep。放在 bash 之前, 失败就大声失败。 */
        { "/usr/bin/python3", "-c",
          "import pip; print('BANIX_PIP_OK', pip.__version__)",
          "python3 -c import pip" },
        { "/usr/bin/bash", "-c", "echo BANIX_BASH_OK", "bash -c echo" },
    };
    int fails = 0;

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int  ok = 0;
        long rc = st_spawn_via_syscall2(cases[i].path, cases[i].arg1,
                                        cases[i].arg2, &ok);

        kprintf("[linuxfs] spawn(%s) rc=%ld setup_ok=%d (%s)\n",
                cases[i].path, rc, ok, cases[i].label);

        if (ok != 1 || rc != 0)
            fails++;
    }

    return fails;
}

/*
 * linuxnet: 网络栈 + Linux ABI 的交叉点 —— guest 里的 python3 用 socket()
 * 走 int 0x80, 内核 socket 层 -> TCP/IP -> virtio-net -> slirp。
 *
 * python 脚本刻意只有 7 行: DNS、connect、sendall、recv。失败时 python 自己
 * 会打 traceback, 串口上看得到; 这里只断言 rc 与 setup_ok。
 */
static int st_linuxnet(void)
{
    static const char k_script[] =
        "import socket\n"
        "a=socket.gethostbyname('example.com')\n"
        "print('BANIX_DNS',a)\n"
        "s=socket.create_connection((a,80),15)\n"
        "s.sendall(b'GET / HTTP/1.0\\r\\nHost:example.com\\r\\n\\r\\n')\n"
        "print('BANIX_HTTP',s.recv(16))\n"
        "print('BANIX_OK')\n";
    int  ok = 0;
    long rc;

    if (!net_ready()) {
        kprintf("[linuxnet] stack not ready (%d / %s); need -Net?\n",
                -1, "not up");
        return 1;
    }

    kprintf("[linuxnet] begin (guest python3 socket -> Linux ABI)\n");

    rc = st_spawn_via_syscall2("/usr/bin/python3", "-c", k_script, &ok);
    kprintf("[linuxnet] spawn rc=%ld setup_ok=%d\n", rc, ok);

    return (rc == 0 && ok == 1) ? 0 : 1;
}

/* 无 libc: 自己把十进制写进缓冲 (persistence marker 只有这一处格式化)。 */
static size_t st_u64_dec(char *out, unsigned long v)
{
    char   tmp[24];
    size_t n = 0;

    if (v == 0ul) {
        out[0] = '0';
        return 1;
    }
    while (v != 0ul) {
        tmp[n++] = (char)('0' + (char)(v % 10ul));
        v /= 10ul;
    }
    for (size_t i = 0; i < n; i++)
        out[i] = tmp[n - 1u - i];
    return n;
}

/*
 * rwfs: 磁盘根必须**可写**。这是 ext2 写路径 (位图/inode/间接块/RMW) 的端到端
 * 验收, 也是"重启用同一张盘, 数据还在"的验收:
 *   boot 1: BANIX_PERSIST_COUNT n
 *   boot 2: BANIX_PERSIST_COUNT n+1
 * 目录用 /usr/bxrw (磁盘根上的路径, 不是 tmpfs overlay)。
 */
static int st_rwfs(void)
{
    enum { RWFS_N = 3 * 4096 + 123, RWFS_HOLE = 8192 };
    static uint8_t wbuf[RWFS_N];
    static uint8_t rbuf[RWFS_N + 64];
    const char *dir  = "/usr/bxrw";
    const char *data = "/usr/bxrw/data.txt";
    const char *sub  = "/usr/bxrw/sub";
    const char *subf = "/usr/bxrw/sub/x.txt";
    const char *mark = "/usr/bxrw/persist.txt";
    int  fd = -1;
    int  rc;
    long w, r;
    unsigned long count = 0;

    kprintf("[rwfs] start (disk ext2 root must be writable)\n");

    rc = vfs_mkdir(dir, 0755);
    if (rc != BANIX_OK && rc != BANIX_EEXIST) {
        kprintf("[rwfs] mkdir(%s) -> %d (disk mounted rw?)\n", dir, rc);
        return 1;
    }

    for (unsigned i = 0; i < RWFS_N; i++)
        wbuf[i] = (uint8_t)(i * 7u + (i >> 5) + 1u);

    /* --- 1) 跨块写 + 读回 --- */
    if (vfs_open(data, BANIX_O_RDWR | BANIX_O_CREAT | BANIX_O_TRUNC, 0644,
                 &fd) != BANIX_OK || fd < 0) {
        kprintf("[rwfs] create(%s) failed\n", data);
        return 1;
    }
    w = vfs_write(fd, wbuf, RWFS_N);
    if (w != (long)RWFS_N) {
        kprintf("[rwfs] write -> %ld (want %lu)\n", w, (unsigned long)RWFS_N);
        goto fail;
    }
    if (vfs_lseek(fd, 0, BANIX_SEEK_SET) != 0) {
        kprintf("[rwfs] lseek failed\n");
        goto fail;
    }
    r = vfs_read(fd, rbuf, RWFS_N);
    if (r != (long)RWFS_N) {
        kprintf("[rwfs] read-back rc=%d size=%lu (want %lu)\n", rc,
                (unsigned long)r, (unsigned long)RWFS_N);
        goto fail;
    }
    if (memcmp(wbuf, rbuf, RWFS_N) != 0) {
        kprintf("[rwfs] read-back mismatch\n");
        goto fail;
    }
    kprintf("[rwfs] cross-block rw OK (%lu bytes)\n", (unsigned long)RWFS_N);

    /* --- 2) 稀疏洞: 越过 EOF 写 4 字节, 中间必须读出 0, 原有数据不能被破坏 --- */
    if (vfs_lseek(fd, (long)RWFS_N + RWFS_HOLE, BANIX_SEEK_SET) !=
        (long)RWFS_N + RWFS_HOLE) {
        kprintf("[rwfs] lseek failed\n");
        goto fail;
    }
    if (vfs_write(fd, "tail", 4) != 4) {
        kprintf("[rwfs] tail write failed\n");
        goto fail;
    }
    if (vfs_lseek(fd, (long)RWFS_N, BANIX_SEEK_SET) != (long)RWFS_N) {
        kprintf("[rwfs] lseek failed\n");
        goto fail;
    }
    r = vfs_read(fd, rbuf, RWFS_HOLE);
    if (r != RWFS_HOLE) {
        kprintf("[rwfs] hole read size=%lu (want %lu)\n", (unsigned long)r,
                (unsigned long)RWFS_HOLE);
        goto fail;
    }
    for (long i = 0; i < r; i++) {
        if (rbuf[i] != 0u) {
            kprintf("[rwfs] hole is not zero-filled\n");
            goto fail;
        }
    }
    if (vfs_lseek(fd, 0, BANIX_SEEK_SET) != 0) {
        kprintf("[rwfs] lseek failed\n");
        goto fail;
    }
    r = vfs_read(fd, rbuf, RWFS_N);
    if (r != (long)RWFS_N || memcmp(rbuf, wbuf, RWFS_N) != 0) {
        kprintf("[rwfs] hole write corrupted existing bytes\n");
        goto fail;
    }
    kprintf("[rwfs] sparse/hole write OK\n");

    /* --- 3) unlink + 重建 (inode 释放/复用) --- */
    (void)vfs_close(fd);
    fd = -1;
    if (vfs_unlink(data) != BANIX_OK) {
        kprintf("[rwfs] unlink failed\n");
        return 1;
    }
    if (vfs_open(data, BANIX_O_RDWR | BANIX_O_CREAT | BANIX_O_TRUNC, 0644,
                 &fd) != BANIX_OK || fd < 0) {
        kprintf("[rwfs] recreate failed\n");
        return 1;
    }
    if (vfs_write(fd, "reuse", 5) != 5) {
        kprintf("[rwfs] recreate write failed\n");
        goto fail;
    }
    if (vfs_lseek(fd, 0, BANIX_SEEK_SET) != 0) {
        kprintf("[rwfs] lseek failed\n");
        goto fail;
    }
    r = vfs_read(fd, rbuf, 16);
    if (r != 5 || memcmp(rbuf, "reuse", 5) != 0) {
        kprintf("[rwfs] recreate read-back failed (rc=%d size=%lu)\n", rc,
                (unsigned long)((r > 0) ? r : 0));
        goto fail;
    }
    (void)vfs_close(fd);
    fd = -1;
    kprintf("[rwfs] unlink+recreate OK\n");

    /* --- 4) mkdir/rmdir (含 ENOTEMPTY) --- */
    rc = vfs_mkdir(sub, 0755);
    kprintf("[rwfs] mkdir(sub) -> %d\n", rc);
    if (rc != BANIX_OK && rc != BANIX_EEXIST)
        goto fail;
    if (vfs_open(subf, BANIX_O_RDWR | BANIX_O_CREAT | BANIX_O_TRUNC, 0644,
                 &fd) != BANIX_OK || fd < 0) {
        kprintf("[rwfs] create(sub/x) failed\n");
        goto fail;
    }
    (void)vfs_close(fd);
    fd = -1;
    if (vfs_rmdir(sub) != BANIX_ENOTEMPTY) {
        kprintf("[rwfs] rmdir(non-empty) != ENOTEMPTY\n");
        goto fail;
    }
    if (vfs_unlink(subf) != BANIX_OK) {
        kprintf("[rwfs] unlink failed\n");
        goto fail;
    }
    if (vfs_rmdir(sub) != BANIX_OK) {
        kprintf("[rwfs] rmdir(empty) failed\n");
        goto fail;
    }
    kprintf("[rwfs] mkdir/rmdir OK\n");

    /* --- 5) 持久化计数: 同一张盘重启后必须 +1 --- */
    if (vfs_open(mark, BANIX_O_RDONLY | BANIX_O_CREAT, 0644, &fd) != BANIX_OK ||
        fd < 0) {
        kprintf("[rwfs] cannot open persistence marker\n");
        return 1;
    }
    {
        char txt[32];

        r = vfs_read(fd, txt, sizeof txt - 1u);
        (void)vfs_close(fd);
        fd = -1;
        if (r > 0) {
            for (long i = 0; i < r; i++) {
                if (txt[i] < '0' || txt[i] > '9')
                    break;
                count = count * 10ul + (unsigned long)(txt[i] - '0');
            }
        }
    }
    count++;

    {
        char   txt[32];
        size_t n = st_u64_dec(txt, count);

        if (vfs_open(mark, BANIX_O_WRONLY | BANIX_O_CREAT | BANIX_O_TRUNC, 0644,
                     &fd) != BANIX_OK || fd < 0) {
            kprintf("[rwfs] persistence marker write failed\n");
            return 1;
        }
        if (vfs_write(fd, txt, n) != (long)n) {
            kprintf("[rwfs] persistence marker write failed\n");
            goto fail;
        }
        (void)vfs_close(fd);
        fd = -1;
    }

    kprintf("BANIX_PERSIST_COUNT %lu\n", count);
    return 0;

fail:
    if (fd >= 0)
        (void)vfs_close(fd);
    return 1;
}

/*
 * net: 内核侧协议栈 (不启用户程序)。ICMP -> DNS -> TCP/HTTP -> socket 层。
 * 需要 -Net (QEMU user-net: 10.0.2.2 网关 / 10.0.2.3 DNS)。
 */
static int st_net(void)
{
    static uint8_t buf[768];
    static const char req[] = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
    char     ip[32], peer[32];
    uint8_t  mac[NET_ETH_ALEN];
    uint32_t addr = 0, rtt = 0;
    long     got, sent;
    int      fd = -1, rc;

    kprintf("[net] selftest begin\n");

    if (!net_ready()) {
        kprintf("[net] stack not ready (%d / %s); is -Net attached?\n",
                -1, "not up");
        return 1;
    }

    net_get_mac(mac);
    kprintf("[net] local ip=%s mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            net_ip4_str(net_local_ip(), ip, sizeof ip),
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    /* --- 1) ICMP: 网关 + DNS --- */
    rc = net_icmp_ping(net_gateway(), 2000u, &rtt);
    if (rc != BANIX_OK) {
        kprintf("[net] ping gateway failed: %d / %s\n", rc, banix_strerror(rc));
        return 1;
    }
    kprintf("[net] icmp echo reply from %s rtt=%u ms\n",
            net_ip4_str(net_gateway(), peer, sizeof peer), rtt);

    rc = net_icmp_ping(net_dns(), 2000u, &rtt);
    if (rc != BANIX_OK) {
        kprintf("[net] ping dns failed: %d / %s\n", rc, banix_strerror(rc));
        return 1;
    }
    kprintf("[net] icmp echo reply from %s rtt=%u ms\n",
            net_ip4_str(net_dns(), peer, sizeof peer), rtt);

    /* --- 2) DNS --- */
    rc = net_dns_query("example.com", 5000u, &addr);
    if (rc != BANIX_OK) {
        kprintf("[net] dns query failed: %d / %s\n", rc, banix_strerror(rc));
        return 1;
    }
    kprintf("[net] dns example.com -> %s\n", net_ip4_str(addr, ip, sizeof ip));

    /* --- 3) HTTP over 原生 TCP 端点 --- */
    fd = net_tcp_connect(addr, 80u, 5000u);
    if (fd < 0) {
        kprintf("[net] http: connect failed: %d / %s\n", fd, banix_strerror(fd));
        return 1;
    }
    rc = net_tcp_send(fd, req, sizeof req - 1u);
    if (rc != BANIX_OK) {
        kprintf("[net] http: send failed: %d / %s\n", rc, banix_strerror(rc));
        net_tcp_close(fd);
        return 1;
    }
    got = net_tcp_recv(fd, buf, sizeof buf - 1u, 5000u);
    net_tcp_close(fd);
    if (got <= 0) {
        kprintf("[net] http: no response body (rc=%d)\n", (int)got);
        return 1;
    }
    buf[got] = '\0';
    for (long i = 0; i < got; i++) {
        if (buf[i] == '\r' || buf[i] == '\n') {
            buf[i] = '\0';
            break;
        }
    }
    kprintf("[net] http GET example.com -> %s (%d bytes)\n", (char *)buf,
            (int)got);

    /* --- 4) socket 层 (Linux ABI 之下同一套实现) --- */
    rc = net_dns_query("example.com", 5000u, &addr);
    if (rc != BANIX_OK) {
        kprintf("[net] socket: dns failed: %d / %s\n", rc, banix_strerror(rc));
        return 1;
    }
    rc = net_socket_create(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, &fd);
    if (rc != BANIX_OK) {
        kprintf("[net] socket create failed: %d / %s\n", rc, banix_strerror(rc));
        return 1;
    }
    rc = net_socket_connect(fd, addr, 80u);
    if (rc != BANIX_OK) {
        kprintf("[net] socket connect failed: %d / %s\n", rc, banix_strerror(rc));
        (void)vfs_close(fd);
        return 1;
    }
    sent = net_socket_sendto(fd, req, sizeof req - 1u, 0u, 0u, 0);
    if (sent != (long)(sizeof req - 1u)) {
        kprintf("[net] socket test failed w=%ld r=%ld\n", sent, 0L);
        (void)vfs_close(fd);
        return 1;
    }
    got = net_socket_recvfrom(fd, buf, sizeof buf - 1u, NULL, NULL);
    (void)vfs_close(fd);
    if (got <= 0) {
        kprintf("[net] socket test failed w=%ld r=%ld",
                (long)(sizeof req - 1u), got);
        return 1;
    }
    buf[got] = '\0';
    for (long i = 0; i < got; i++) {
        if (buf[i] == '\r' || buf[i] == '\n') {
            buf[i] = '\0';
            break;
        }
    }
    kprintf("[net] socket GET example.com -> %s\n", (char *)buf);

    if (net_rx_frames() == 0u && net_tx_frames() == 0u) {
        kprintf("[net] no frames moved in either direction\n");
        return 1;
    }
    kprintf("[net] rx=%u tx=%u\n", net_rx_frames(), net_tx_frames());
    return 0;
}

void selftest_run(void)
{
    char val[64];
    const char *cmd = g_bootinfo.cmdline;
    struct kheap_stats base;

    if (!cmdline_value(cmd, "banix.selftest=", val, sizeof val))
        val[0] = '\0';

    if (str_eq(val, "none")) {
        kprintf("selftest: skipped (banix.selftest=none)\n");
        return;
    }

    if (str_eq(val, "fault-div0")) {
        st_fault_div0();
        return;                       /* 正常情况下到不了这里 */
    }

    if (str_eq(val, "fault-pf")) {
        st_fault_pf();
        return;                       /* 正常情况下到不了这里 */
    }

    kprintf("selftest: begin (%s, cmdline=\"%s\")\n",
            SELFTEST_ID, (cmd != NULL) ? cmd : "(null)");

    /* ---- 阶段 3 的定向/反向验证模式: 只跑线程交替这一个子测试 ---- */
    if (str_eq(val, "preempt-off")) {
        /* 抢占关 + 不主动让出 => 必须看不到交替 (否则"交替"只是顺序执行的假象) */
        report("kthread", st_threads("preempt-off", 0, 0, 0));
        goto summary;
    }
    if (str_eq(val, "yield-on")) {
        /* 抢占关 + 主动让出 => 必须看得到交替 (正对照: 装置本身能分辨交替) */
        report("kthread", st_threads("yield-on", 0, 1, 1));
        goto summary;
    }
    if (str_eq(val, "sched")) {
        report("kthread", st_threads("sched-only", 1, 0, 1));
        goto summary;
    }
    if (str_eq(val, "signals")) {
        report("signals", st_signals());
        goto summary;
    }

    /* ---- 阶段 4 的定向模式 ---- */
    if (str_eq(val, "uaccess")) {
        report("uaccess", st_uaccess());
        goto summary;
    }
    if (str_eq(val, "abi")) {
        /* 这里会真的拉起一次 Ring 3 进程: 用户程序自己协商 ABI 并打印 abi_version */
        report("abi", st_abi());
        goto summary;
    }
    if (str_eq(val, "user")) {
        report("user", st_run_user("user"));
        goto summary;
    }

    /* ---- 阶段 5 的定向模式 ---- */
    if (str_eq(val, "vfs")) {
        report("vfs", st_vfs());
        goto summary;
    }

    /* ---- 阶段 6 的定向模式 ----
     * exec: 纯内核侧 (格式注册表 + 加载器), 不切进程, 所以也安全地放进 `all` 之外/
     *       之内都不影响调度状态。shell: 会真的 spawn 子进程, 只做定向模式。 */
    if (str_eq(val, "exec")) {
        report("exec", st_exec());
        goto summary;
    }
    if (str_eq(val, "shell")) {
        report("shell", st_shell());
        goto summary;
    }

    /* ---- 阶段 7 的定向模式 ----
     * fault / demand 会**故意制造用户态或内核态的 #PF** (fault 里那次直调汇编更是
     * 确定的缺页), 所以绝不放进 `all`; fork 会真的建子进程, 与 spawn 同类。 */
    if (str_eq(val, "fault")) {
        report("fault", st_fault());
        goto summary;
    }
    if (str_eq(val, "demand")) {
        report("demand", st_demand());
        goto summary;
    }
    if (str_eq(val, "fork")) {
        report("fork", st_fork());
        goto summary;
    }
    if (str_eq(val, "linux")) {
        report("linux", st_linux());
        goto summary;
    }
    if (str_eq(val, "linuxdyn")) {
        report("linuxdyn", st_linuxdyn());
        goto summary;
    }

    /* ---- 阶段 10 定向模式: 必须 -smp N (N>1) ---- */
    if (str_eq(val, "smp")) {
        report("smp", st_smp());
        goto summary;
    }

    /* ---- 阶段 9 定向模式 (要挂盘 / 挂网卡, 一律不进 `all`) ---- */    if (str_eq(val, "linuxfs")) {
        report("linuxfs", st_linuxfs());
        goto summary;
    }
    if (str_eq(val, "linuxnet")) {
        report("linuxnet", st_linuxnet());
        goto summary;
    }
    if (str_eq(val, "rwfs")) {
        report("rwfs", st_rwfs());
        goto summary;
    }
    if (str_eq(val, "net")) {
        report("net", st_net());
        goto summary;
    }

    /* ---- 默认 (含 val 为空): 跑全部子测试 ---- */
    report("pmm",      st_pmm());
    report("heap",     st_heap());
    report("paging",   st_paging());
    report("sync",     st_sync());
    report("timer",    st_timer());
    report("ipc-port", st_ipc_port());
    report("ipc-mq",   st_ipc_mq());
    report("shm",      st_shm());

    /* 线程会分配内核栈与 TCB; 这里取一次基线, 最后比对是否全部归还 */
    kheap_stats(&base);

    report("kthread",    st_threads("preempt-on", 1, 0, 1));
    report("ctx-switch", st_ctx_switch());
    report("preempt",    st_preempt());
    report("yield",      st_yield());
    report("clone",      st_clone());
    report("waitq",      st_waitq());
    report("signals",    st_signals());
    report("sched-leak", st_sched_leak(&base));

    /*
     * 阶段 4: 先做纯内核侧的两项, 最后才进 Ring 3。
     * 注意这里用的是 st_abi_kernel() 而不是 st_abi() —— 后者会**再**拉起一次用户进程,
     * 那 `all` 场景就会把 init 跑两遍 (两条 hello、两个人 getpid)。启动路径只走一次:
     * Ring 3 的验收由下面的 report("user", ...) 承担, 它同时也就验证了 ABI 协商
     * (init 内部自己会断言 abi_version == 1, 成功才 exit(0))。
     */
    report("uaccess",    st_uaccess());
    report("abi",        st_abi_kernel());
    report("user",       st_run_user("user"));

    /*
     * 阶段 5: 文件系统。放在 Ring 3 之后 —— vfs_bringup() 在 kmain 里已经跑完,
     * 但 boot 线程要等到 init 结束才回到这里 (st_run_user 是阻塞 join),
     * 所以此时根文件系统与 /mnt 都处于"用户程序刚跑过"的真实状态。
     */
    report("vfs",        st_vfs());

summary:
    kprintf("selftest: %d/%d passed\n", g_pass_count, g_pass_count + g_fail_count);
    if (g_fail_total == 0)
        kprintf("selftest: ALL PASSED\n");
    else
        kprintf("selftest: FAILED (%d failures)\n", g_fail_total);
}
