/*
 * Banix — 早期 GDT (x86_64)
 *
 * 内容与布局见 include/kernel/gdt.h。这里只做两件事:
 *   1. 把 Limine 协议规定的 7 项描述符 (外加两个给 TSS 的预留槽) 写进
 *      内核镜像里的静态数组;
 *   2. lgdt 之后**正式重载** CS 与 DS/ES/SS。
 *
 * 为什么重载 CS 不能省:
 *   选择子 0x28 在 lgdt 前后数值一样, 看起来"没变", 但 CPU 的段寄存器里缓存的
 *   是旧 GDT 的描述符内容。lgdt 只改 GDTR, 不会让任何已缓存的段寄存器失效。
 *   阶段 0/1 后面会回收 Limine 占的内存, 一旦旧 GDT 所在页被复用, 只有重新装载
 *   选择子 (lretq 装 CS, mov 装数据段) 才能让段寄存器指向新的描述符。
 */

#include <kernel/gdt.h>

/* 把选择子宏变成可以拼进汇编字符串的文本 (宏本身不带 u 后缀, 见 gdt.h) */
#define GDT_STR_(x) #x
#define GDT_STR(x)  GDT_STR_(x)

/*
 * 8 字节的 GDT 描述符。字段顺序即内存中的字节顺序, 与 x86 的硬件格式一致:
 *   [0:2) limit[15:0]  [2:4) base[15:0]  [4] base[23:16]
 *   [5]   access       [6]   flags|limit[19:16]  [7] base[31:24]
 */
struct gdt_entry {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_middle;
    uint8_t  access;
    uint8_t  granularity;
    uint8_t  base_high;
} __attribute__((packed));

/* lgdt 的操作数: 2 字节 limit + 8 字节线性基址, 必须 packed */
struct gdt_ptr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

/*
 * 描述符取值逐一对照 Limine 自带的 GDT (access = P|DPL|S|type, granularity 里
 * bit5 = L 只对 64 位代码段有意义):
 *   16/32 位段用 limit=0xffff 覆盖 64 KiB / 4 GiB (G=1 时), 64 位段 limit 被忽略。
 *   末尾 index 7、8 未显式初始化, 按 C 规则为全 0 (not present); 阶段 2 由
 *   gdt_load_tss() 把它们填成 16 字节 TSS 描述符 (低/高两个 8 字节槽)。
 *   阶段 4 的槽 9/10 用**指定初始化器**追加 (不是移动已有项): 用户数据/代码段,
 *   access 分别 0xF2/0xFA (含 DPL=3), 代码段 gran 0x20 = L=1。
 *   aligned(8): GDTR 指向的基址按 8 字节对齐, 也免得后面的字节级写入跨缓存行。
 */
static struct gdt_entry g_gdt[GDT_ENTRY_COUNT] __attribute__((aligned(8))) = {
    /* 0x00 null */
    { 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00 },
    /* 0x08 16 位代码 */
    { 0xffff, 0x0000, 0x00, 0x9a, 0x00, 0x00 },
    /* 0x10 16 位数据 */
    { 0xffff, 0x0000, 0x00, 0x92, 0x00, 0x00 },
    /* 0x18 32 位代码 */
    { 0xffff, 0x0000, 0x00, 0x9a, 0xcf, 0x00 },
    /* 0x20 32 位数据 */
    { 0xffff, 0x0000, 0x00, 0x92, 0xcf, 0x00 },
    /* 0x28 64 位代码 (L=1, D=0, G=0) */
    { 0x0000, 0x0000, 0x00, 0x9a, 0x20, 0x00 },
    /* 0x30 64 位数据 */
    { 0x0000, 0x0000, 0x00, 0x92, 0x00, 0x00 },
    /* 槽 7/8 = TSS (阶段 2 由 gdt_load_tss 填, 现在保持全 0) */

    /* 0x48 槽 9: 64 位数据段 DPL=3 (用户 SS/DS) */
    [GDT_USER_DATA_INDEX] = { 0x0000, 0x0000, 0x00, 0xf2, 0x00, 0x00 },
    /* 0x50 槽 10: 64 位代码段 DPL=3 (用户 CS, L=1) */
    [GDT_USER_CODE_INDEX] = { 0x0000, 0x0000, 0x00, 0xfa, 0x20, 0x00 },
};

/* 表项数与描述符大小必须在编译期就对得上, 否则 GDTR 会指向表外的垃圾 */
_Static_assert(GDT_ENTRY_COUNT == 11, "g_gdt 的槽位数与 gdt.h 的预留不一致");
_Static_assert(GDT_USER_DATA_INDEX == 9 && GDT_USER_CODE_INDEX == 10,
               "用户段必须在槽 9/10: 0x4b/0x53 选择子由索引决定");
_Static_assert(sizeof(struct gdt_entry) == 8, "GDT 描述符必须是 8 字节");
_Static_assert(sizeof(struct gdt_ptr) == 10, "GDTR 操作数必须是 10 字节 (2+8)");

void gdt_init(void)
{
    struct gdt_ptr ptr;

    /*
     * limit = 表大小 - 1, 覆盖全部 11 个槽位 (0x38/0x40 的 TSS 槽, 以及阶段 4
     * 追加的 0x48/0x50 用户段槽)。覆盖这些槽是有意的:
     *   - TSS 描述符必须落在 GDTR limit 之内, 否则 ltr 先吃 #GP;
     *   - 用户段必须落在 limit 之内, 否则第一次 iretq 的 CS 检查就 #GP。
     * 未被 gdt_init/gdt_load_tss 填过的槽是 not present, 误加载同样 #GP,
     * 不会有"静默拿到垃圾描述符"的风险。
     */
    ptr.limit = (uint16_t)(sizeof(g_gdt) - 1);
    ptr.base  = (uint64_t)(uintptr_t)&g_gdt[0];

    __asm__ volatile ("lgdt %0" : : "m"(ptr) : "memory");

    /*
     * 重载 CS: push 新的 CS, push 64 位模式下的"返回地址", 再 lretq——lretq 会
     * 依次弹出 RIP 与 CS, 于是 CS 被真正重新装载, 同时执行流落到本地标号 1 上。
     * 不能用远跳转 (ljmp) 是因为 64 位模式已废弃 0xEA 形式的 far jmp 立即数编码。
     */
    __asm__ volatile (
        "pushq $" GDT_STR(GDT_KERNEL_CODE_SELECTOR) "\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "lretq\n\t"
        "1:\n\t"
        :
        :
        : "rax", "memory");

    /* 再重载数据段。CS 之外的段寄存器不会因 lgdt 而更新, 必须显式重装。 */
    __asm__ volatile (
        "movw $" GDT_STR(GDT_KERNEL_DATA_SELECTOR) ", %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%ss\n\t"
        :
        :
        : "rax", "memory");
}

void gdt_load_tss(uint64_t base, uint32_t limit)
{
    /*
     * 槽 7: 标准 8 字节描述符 (limit/base 低 24 位 + access + flags)。
     * access = 0x89: P=1, DPL=0, S=0 (系统段), type=9 (64 位 TSS, 可用)。
     * granularity 字节 = limit[19:16] | flags: G=0, D/B=0, L=0, AVL=0 —— 64 位
     * TSS 的 limit 是字节粒度, 不需要 G=1。
     */
    g_gdt[GDT_TSS_INDEX].limit_low    = (uint16_t)(limit & 0xffffu);
    g_gdt[GDT_TSS_INDEX].base_low     = (uint16_t)(base & 0xffffu);
    g_gdt[GDT_TSS_INDEX].base_middle  = (uint8_t)((base >> 16) & 0xffu);
    g_gdt[GDT_TSS_INDEX].access       = 0x89u;
    g_gdt[GDT_TSS_INDEX].granularity  = (uint8_t)((limit >> 16) & 0x0fu);
    g_gdt[GDT_TSS_INDEX].base_high    = (uint8_t)((base >> 24) & 0xffu);

    /*
     * 槽 8: 高位部分 —— 前 4 字节是 base[63:32], 后 4 字节是保留位 (必须为 0)。
     * 逐字节写: g_gdt 的元素是 packed (对齐 1), 用 uint32_t* 去写会引入对齐假设。
     */
    uint8_t *hi = (uint8_t *)&g_gdt[GDT_TSS_INDEX_HIGH];

    hi[0] = (uint8_t)(base >> 32);
    hi[1] = (uint8_t)(base >> 40);
    hi[2] = (uint8_t)(base >> 48);
    hi[3] = (uint8_t)(base >> 56);
    hi[4] = 0;
    hi[5] = 0;
    hi[6] = 0;
    hi[7] = 0;

    /* 装载任务寄存器 (TR)。选择子 0x38 = 索引 7 << 3 | RPL 0。 */
    uint16_t sel = (uint16_t)GDT_TSS_SELECTOR;

    __asm__ volatile ("ltr %0" : : "rm"(sel) : "memory");
}
