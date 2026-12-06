#ifndef BANIX_KERNEL_CRASHDUMP_H
#define BANIX_KERNEL_CRASHDUMP_H

#include <stdint.h>

/*
 * Banix — 崩溃转储 (阶段 2)
 *
 * 三条铁律。崩溃路径上违反任何一条, 结果都是"想看现场"变成"二次崩溃、现场全丢":
 *   1. 不分配任何内存 —— 堆此刻可能已经被写坏;
 *   2. 不取任何锁     —— 锁可能正被一个死在半路的持有者占着;
 *   3. 不依赖堆       —— 同上。
 *
 * 因此本模块:
 *   - 不调用 kmalloc/kfree/kheap_* 之类任何分配或统计接口;
 *   - 不调用任何自旋锁/irqsave 原语;
 *   - 不调用 kprintf: 它会取一把 irqsave 自旋锁, 转储自己的输出也不经它;
 *   - 自己所有输出都走 panic_raw_puts(): 直接 serial_write() 轮询发送,
 *     绕过 console sink 列表与所有锁。
 *
 * 验收门禁: `nm -u crashdump.o` 与 `nm -u panic.o` 中不得出现
 * kprintf / spin_lock* / kmalloc。所有临时缓冲都在栈上且长度固定。
 */

struct regs;

/*
 * 清空发布用的无锁快照并复位内部标志 (快照位于 .bss, 复位后等价于"不可信")。
 * 由 kmain 尽早调用。不打印任何东西, 不返回错误。
 */
void crashdump_init(void);

/*
 * 打印完整转储 (顺序见 crashdump.c 顶部注释)。
 *   r      : 异常现场, 允许为 NULL (显式 panic 没有异常帧, 此时只打可读到的东西);
 *   reason : 原因字符串, 允许为 NULL。
 * 不返回。重入 (转储自身再次崩溃) 时立即放弃, 避免把栈耗尽。
 */
void crashdump_dump(const struct regs *r, const char *reason);

/*
 * 绕过 console sink 列表与所有锁的原始输出: 只走 COM1, 轮询 LSB。
 * 无状态、可重入 (唯一的工作区是调用方的字符串)。
 */
void panic_raw_puts(const char *s);

/* ------------------------------------------------------------------ 页表就绪
 * 页表就绪后, 回溯在解引用每个帧指针之前会额外用 paging_translate() 确认该页
 * 已映射, 以免"为了打印回溯而再吃一次缺页"。
 * mm/paging.c 落地后由 kmain 调用 crashdump_set_paging_ready() 打开该检查。
 */
void crashdump_set_paging_ready(void);
int  crashdump_paging_ready(void);

/* ------------------------------------------------------------------ 无锁快照
 * 冻结接口之外的可选钩子: 让 pmm/kheap 把"我还可信吗"用少量标量发布出来,
 * 转储只读这些标量, 不调用任何分配器函数、不取锁。
 *
 * magic cookie 协议 (尽力而为, 不追求严格原子; 撞上写入只会退化成"不打印"):
 *   发布方: magic = 0 -> 写各字段 -> magic = CRASHDUMP_SNAPSHOT_MAGIC
 *   读取方: 读 magic (不是 MAGIC 即判不可信) -> 读字段 -> 再读 magic (变了即不可信)
 */
#define CRASHDUMP_SNAPSHOT_MAGIC 0x424E5844554D5031ULL   /* "BNXDUMP1" */

struct crashdump_snapshot {
    uint64_t magic;
    uint64_t pmm_total_pages;
    uint64_t pmm_free_pages;
    uint64_t heap_used_bytes;
    uint64_t heap_free_bytes;
    uint64_t heap_alloc_count;
};

/* 定义在 crashdump.c 的 .bss。写入方只允许写 8 字节对齐的标量 (x86-64 上原子)。 */
extern volatile struct crashdump_snapshot g_crashdump_snapshot;

/* 由 pmm 在每次更新计数后调用 (转储只读, 不做合理性判断以外的加工) */
void crashdump_publish_pmm(uint64_t total_pages, uint64_t free_pages);

/* 由 kheap 在每次分配/释放后调用。仅在启用堆状态打印时才有意义 (见下)。 */
void crashdump_publish_heap(uint64_t used_bytes, uint64_t free_bytes, uint64_t alloc_count);

/*
 * 转储是否打印堆状态。默认 0 = 不打印。
 *
 * 取舍理由 (见 crashdump.c 的 dump_memory_state 注释):
 *   kheap_stats() 要加锁, 转储绝对不能调用; 而堆的"当前用量"只有 kheap 自己
 *   算得出来, 那套账本恰恰是崩溃时最可能被写坏的东西。相比之下 pmm 的
 *   total/free 只是一对计数器, 发布成本与风险都低得多。
 *   所以默认只打 pmm, 堆留一个编译期开关: 需要时用 -DCRASHDUMP_PRINT_HEAP=1
 *   重新编译, 并让 kheap 调 crashdump_publish_heap() 更新无锁快照。
 *   关闭时既不引用任何 kheap 符号, 也不打印任何堆数值 (只打一行 "heap: skipped")。
 */
#ifndef CRASHDUMP_PRINT_HEAP
#define CRASHDUMP_PRINT_HEAP 0
#endif

#endif /* BANIX_KERNEL_CRASHDUMP_H */
