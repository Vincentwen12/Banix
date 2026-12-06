#ifndef BANIX_KERNEL_GDT_H
#define BANIX_KERNEL_GDT_H

/*
 * Banix 早期 GDT (阶段 0/1)。
 *
 * 为什么必须自己装一份 GDT:
 *   Limine 交接时用的 GDT 位于"可回收"内存里。阶段 0/1 之后只要开始回收引导器
 *   内存, 旧 GDT 随时会失效, 而 CPU 每次取中断/异常都要读描述符缓存之外的选择子
 *   目标。因此最迟在启用 IDT 之前装一份我们自己的、放在内核镜像里的 GDT。
 *
 * 布局严格照 Limine 协议文档 (字节序与 limine 自带 GDT 一致), 因此交接瞬间的
 * CS=0x28 / DS=ES=SS=0x30 在 lgdt 之后依然是合法选择子, 不需要改任何既有代码:
 *
 *   索引  选择子  描述符
 *   0     0x00    null
 *   1     0x08    16 位代码
 *   2     0x10    16 位数据
 *   3     0x18    32 位代码
 *   4     0x20    32 位数据
 *   5     0x28    64 位代码   <- 内核 CS
 *   6     0x30    64 位数据   <- 内核 DS/ES/SS
 *   7     0x38    (阶段 2: 16 字节 TSS 描述符的低 8 字节, 由 gdt_load_tss 填)
 *   8     0x40    (阶段 2: 16 字节 TSS 描述符的高 8 字节, 由 gdt_load_tss 填)
 *   9     0x48    (阶段 4: 64 位数据段 DPL=3; 用户态装 0x4b = 0x48|RPL3)
 *   10    0x50    (阶段 4: 64 位代码段 DPL=3; 用户态装 0x53 = 0x50|RPL3)
 *
 * 槽 7/8 在阶段 1 是全 0 (not present), 误加载会得到 #GP——这正是想要的;
 * 阶段 2 由 gdt_load_tss() 填成合法的 TSS 描述符再 ltr。
 * 阶段 4 的两个用户段**追加**在末尾: 槽 0-6 的 Limine 布局与槽 7/8 的 TSS 位置
 * 一个字都不许动 (iretq 的 CS/SS 与外部既有假设都依赖这些索引)。
 */

#include <stdint.h>

/* 选择子。注意: GDT_KERNEL_CODE_SELECTOR / GDT_KERNEL_DATA_SELECTOR 会被
 * gdt.c 用字符串化宏直接嵌进内联汇编 (pushq $0x28 / movw $0x30, %ax),
 * 因此这里必须是"无后缀的十六进制字面量", 不要写成 0x28u。 */
#define GDT_KERNEL_CODE_SELECTOR 0x28
#define GDT_KERNEL_DATA_SELECTOR 0x30

/* 有效描述符个数 (索引 0..6) */
#define GDT_VALID_ENTRY_COUNT 7
/* 表里槽位数: 7 个有效项 + 2 个 TSS 槽 (7/8) + 2 个用户段槽 (9/10) */
#define GDT_ENTRY_COUNT       11

/*
 * 阶段 2: 16 字节 TSS 描述符占用槽 7 (低 8 字节) 与槽 8 (base[63:32] + 保留),
 * 选择子 0x38。GDTR 的 limit 从阶段 1 起就覆盖到槽 8, 所以填完直接 ltr 即可,
 * 不需要重新 lgdt。
 */
#define GDT_TSS_INDEX      7
#define GDT_TSS_INDEX_HIGH (GDT_TSS_INDEX + 1)
#define GDT_TSS_SELECTOR   0x38

/*
 * 阶段 4: 用户态 (DPL=3) 段描述符, 追加在槽 9/10。
 *   槽 9  0x48 (= 9<<3)  64 位数据段: access 0xF2 (P=1,DPL=3,S=1,type=2 可写数据),
 *                         gran 0x00
 *   槽 10 0x50 (= 10<<3) 64 位代码段: access 0xFA (P=1,DPL=3,S=1,type=0xA 可读代码),
 *                         gran 0x20 (L=1 长模式代码段)
 *
 * 下面两个宏给的是 **RPL3 形式** —— 用户态 (iretq 的 CS/SS) 必须带 RPL3, 否则
 * 第一次 iretq 就 #GP。0x4b = 0x48|3, 0x53 = 0x50|3。
 * 同样**不写 u 后缀**: 会被字符串化/嵌进汇编立即数 (同 0x28/0x30 的理由)。
 */
#define GDT_USER_DATA_INDEX    9
#define GDT_USER_CODE_INDEX    10
#define GDT_USER_DATA_SELECTOR 0x4b
#define GDT_USER_CODE_SELECTOR 0x53

/* 装好 GDT 并正式重载 CS/DS/ES/SS。必须在 idt_init() 之前调用。 */
void gdt_init(void);

/*
 * 把 64 位 TSS 的 16 字节描述符写进 GDT 槽 7/8, 然后执行 ltr $0x38。
 *
 * 契约:
 *   - base  = TSS 结构的线性地址 (内核高半区地址);
 *   - limit = sizeof(tss) - 1, 64 位 TSS 固定为 103;
 *   - access = 0x89 (P=1, DPL=0, 系统段, type=9 = 64 位 TSS 可用);
 *   - 必须在 gdt_init() 之后调用 (GDTR 必须先指向本文件这张表);
 *   - 描述符必须落在 GDTR limit 之内 —— 阶段 1 的 limit 已覆盖槽 8, 无需再 lgdt。
 * 由 tss.c 的 tss_init() 调用, 其他调用方不需要自己碰描述符字节。
 */
void gdt_load_tss(uint64_t base, uint32_t limit);

#endif /* BANIX_KERNEL_GDT_H */
