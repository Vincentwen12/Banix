/*
 * Banix — 64 位 TSS 与 IST1 栈 (x86_64, 阶段 2)
 *
 * 为什么需要 TSS:
 *   长模式下 CPU 已经不用 TSS 做任务切换, 但**双重故障备用栈**这类机制仍然依赖
 *   TSS 里的 IST 指针: #DF 门若带了非 0 的 IST 索引, CPU 会无条件切到该 IST 栈
 *   再压异常帧。若 #DF 发生时正在用的栈本身就是坏的 (这正是双重故障的常见原因),
 *   不切栈就必然三重故障复位 —— 现场全丢。所以 #DF 门用 IST1, 且 IST1 必须指向
 *   一块**独立、确定不会被复用**的栈。这就是本文件存在的唯一理由。
 *
 * 与 GDT 的分工: 本文件只准备 TSS 结构的内存布局与 IST 栈; 把它的物理布局写成
 * GDT 槽 7/8 的 16 字节描述符并执行 ltr 由 gdt.c 的 gdt_load_tss() 完成 ——
 * 描述符表的所有知识都留在 gdt.c 一处。
 *
 * rsp0 阶段 2 刻意留 0: 只有从 ring 3 进 ring 0 时 CPU 才会读 rsp0, 而阶段 2
 * 全在内核态。阶段 3 起由调度器在每次切换前用 tss_set_rsp0() 更新它 (见 tss.h);
 * tss_init() 本身仍然保持"清零 + 只装 IST1"的行为不变。
 */

#include <kernel/gdt.h>
#include <kernel/idt.h>
#include <kernel/tss.h>

#include <stddef.h>
#include <stdint.h>

/* IST1 栈: 8 KiB 足够容纳 #DF 处理路径 (panic + 崩溃转储的全部栈使用) */
#define IST1_STACK_SIZE 8192u

/*
 * 64 位 TSS 布局 (Intel SDM 8.7)。共 104 字节, 描述符 limit = 103。
 * IST1..IST7 是 7 个"备用栈顶"指针 (注意: 存的是**栈顶**, 栈向下生长)。
 */
struct tss64 {
    uint32_t reserved0;
    uint64_t rsp0;          /* ring0 栈 (用户态进入时用; 阶段 2 留 0) */
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist1;          /* #DF 门用这个 */
    uint64_t ist2;
    uint64_t ist3;
    uint64_t ist4;
    uint64_t ist5;
    uint64_t ist6;
    uint64_t ist7;
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;    /* I/O 许可位图偏移; 填 sizeof(tss) = 越界 -> 拒绝所有 port I/O */
} __attribute__((packed));

_Static_assert(sizeof(struct tss64) == 104, "64 位 TSS 必须是 104 字节 (limit=103)");

/* 16 字节对齐: IST 切换后 RSP 的低 4 位直接来自这里 */
static uint8_t g_ist1_stack[IST1_STACK_SIZE] __attribute__((aligned(16)));

static struct tss64 g_tss;

void tss_init(void)
{
    /*
     * 显式清零: .bss 虽然已由 entry.S 清过, 但 tss_init 允许被重复调用
     * (例如将来的 CPU 热插拔), 重复清零无副作用。
     */
    uint8_t *p = (uint8_t *)&g_tss;

    for (size_t i = 0; i < sizeof(g_tss); i++)
        p[i] = 0;

    /* IST 存栈顶: 栈向下生长, 所以是数组末尾 */
    g_tss.ist1 = (uint64_t)(uintptr_t)(g_ist1_stack + IST1_STACK_SIZE);

    /* iomap_base 指向 TSS 之外 -> 没有合法的 I/O 许可位图 -> 拒绝所有 port I/O */
    g_tss.iomap_base = (uint16_t)sizeof(g_tss);

    /* 装进 GDT 槽 7/8 并 ltr。GDTR 的 limit 在阶段 1 就已覆盖到槽 8。 */
    gdt_load_tss((uint64_t)(uintptr_t)&g_tss, (uint32_t)(sizeof(g_tss) - 1));
}

void tss_set_rsp0(uint64_t rsp0)
{
    /*
     * rsp0 是**栈顶**(高地址): 从 ring 3 进 ring 0 时 CPU 把它直接装进 RSP,
     * 再往下压异常帧 —— 所以调用方必须传"栈的最后一个可用字节 + 1", 而不是栈底。
     *
     * 只改 TSS 内存里的字段, 不需要重新 ltr: TR 指向的就是这块内存, 描述符本身
     * (基址/limit) 没变。写入是单条 8 字节对齐 store (rsp0 在 packed 结构里偏移 4,
     * 但整个 TSS 是 4 字节对齐的静态对象), x86-64 上对已映射内存的原子性由
     * "目标线程切走前先写"这条时序保证 —— 见 tss.h 的调用时机说明。
     */
    g_tss.rsp0 = rsp0;
}

uint64_t tss_get_rsp0(void)
{
    return g_tss.rsp0;
}
