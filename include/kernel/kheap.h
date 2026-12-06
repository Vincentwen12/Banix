#ifndef BANIX_KERNEL_KHEAP_H
#define BANIX_KERNEL_KHEAP_H

#include <stddef.h>
#include <stdint.h>

/*
 * Banix — 内核堆 (SLOB, 阶段 2)
 *
 * 接口已冻结 (阶段 2 验收按此调用, 签名不得改)。
 *
 * 设计: 首适配 (first-fit) 空闲链 + 块头 + 就地合并。块头 32 字节、16 字节对齐,
 * 恒位于返回指针正前方 (p - 32), 因此 kfree/统计不需要任何旁路映射表。
 *
 *   - 小请求 (<= 半页) 从 SLOB 空闲链里切;
 *   - 大请求 (> 半页) 走"专用连续页"路径 (直接问 PMM 要连续页, kfree 时归还);
 *     这类块的 magic 与 SLOB 块不同, kfree 按 magic 分流。
 *   - 释放时与地址相邻的空闲块合并 (块永不跨页, HHDM 下地址相邻 == 物理相邻)。
 *   - 全部公开接口内部用 spin_lock_irqsave (spinlock.h), 可从中断上下文调用。
 *   - 双释放 / 野指针 / 未对齐指针一律打印后 panic, 绝不静默。
 *
 * 时序: pmm_init() 与 paging_init() 之后调用一次 kheap_init()。
 */

struct kheap_stats {
    /*
     * 语义 (供验收做精确泄漏判定):
     *
     *   bytes_total  堆当前向 PMM 持有的页总字节数 (SLOB 页 + 专用连续页);
     *                取新页时增加, 专用页归还 PMM 时减少。单调不减的只有
     *                "SLOB 页" 部分 (阶段 2 不向 PMM 归还 SLOB 页)。
     *   bytes_used   当前在外块的 **payload 容量**之和: 每次成功分配加上该块的
     *                payload 容量, 每次成功释放减去同一个值。因此只要调用方
     *                成对 alloc/free, 它必然精确回到分配前的值 (可判泄漏)。
     *   bytes_free   bytes_total - bytes_used。它包含块头与对齐填充, 所以
     *                恒有 bytes_used + bytes_free == bytes_total。
     *   alloc_count  成功分配次数 (kmalloc / kzalloc / krealloc 的扩容 / 
     *                kmalloc_aligned 都算一次)。
     *   free_count   成功释放次数。以下两条边界**刻意不计入** free_count,
     *                以便 "alloc_count - free_count" 精确表示存活分配数:
     *                  kfree(NULL)  —— 空操作, 既不释放也不计数;
     *                  (krealloc(p, 0) 等价于 kfree(p), 算一次 free。)
     */
    uint64_t bytes_total, bytes_used, bytes_free, alloc_count, free_count;
};

/* 初始化: 取第一个堆页。失败 (PMM 无页) 直接 panic。重复调用是 no-op。 */
void kheap_init(void);

/*
 * 分配 size 字节。
 *   size == 0 取最小块 (16 字节) —— 不返回 NULL, 也不返回可写的 0 字节。
 *   返回地址恒 16 字节对齐; 失败返回 NULL。
 *   size > 半页 (2048) 时走专用连续页路径。
 */
void *kmalloc(size_t size);

/* kmalloc + 把 **全部 payload 容量** 清零 (空闲链里可能残留旧数据, 必须真清)。 */
void *kzalloc(size_t size);

/*
 * 重分配。
 *   krealloc(NULL, n) == kmalloc(n)
 *   krealloc(p, 0)    == kfree(p); return NULL
 *   能就地满足 (现块容量 >= 新需求) 时原地返回, 否则新分配 + 拷贝 + 释放旧的
 *   (拷贝长度取新旧较小者)。失败返回 NULL 且**原块保持有效**。
 */
void *krealloc(void *ptr, size_t size);

/*
 * 释放。kfree(NULL) 是安全空操作 (且不计入 free_count, 见 kheap_stats 注释)。
 * 双释放 / 野指针 / 未对齐指针 -> 打印后 panic。
 */
void kfree(void *ptr);

/*
 * 按 align 对齐分配 size 字节。align 必须是 2 的幂 (否则 panic):
 *   align >= 4096  走 PMM 连续页路径, 返回 HHDM 虚拟地址, 严格按 align 对齐;
 *   align <  4096  走 SLOB 内部对齐 (空闲链里就地切出对齐块),
 *                  恒满足 align, 且至少 16 字节对齐。
 * size == 0 取最小块。失败返回 NULL。
 */
void *kmalloc_aligned(size_t size, size_t align);

/* 读取统计。out == NULL 时安全忽略。可在任何上下文调用 (内部取锁)。 */
void kheap_stats(struct kheap_stats *out);

#endif /* BANIX_KERNEL_KHEAP_H */
