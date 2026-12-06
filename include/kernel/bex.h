#ifndef BANIX_KERNEL_BEX_H
#define BANIX_KERNEL_BEX_H

#include <banix/bex.h>

#include <stddef.h>
#include <stdint.h>

/*
 * ============================ .bex 加载器 (内核侧, 阶段 6) ============================
 *
 * 格式定义 (含进 Ring 3 的栈布局契约与段权限) 全在 include/banix/bex.h —— 那是与
 * 用户态工具链共用的跨边界头, 这里是内核侧的用法。
 *
 * 和 elf.c 一样, 加载是"先装进**指定**的 vspace, 全部成功之后调用方再切过去":
 * 失败时旧地址空间毫发无损, 也不会留下半装的新地址空间。
 *
 * 分工:
 *   bex.c    —— 纯格式层: 只读校验 + 规划 (不碰 vspace/PMEM)。任何畸形镜像都在
 *              这一层被拒, 因此**零副作用**。
 *   loader.c —— 执行层: 按规划映射/拷贝/零填/映射栈; 任何一步失败都把**本次**
 *              已映射的页 unmap 并归还 PMM。
 * ==================================================================================
 */

struct vspace;

/* 一个已校验、已规划的段 (所有字段都已页对齐到映射粒度)。 */
struct bex_segment {
    uint64_t vaddr;      /* 段起始虚拟地址 (4 KiB 对齐, 用户半区) */
    uint64_t file_off;   /* 镜像内偏移 */
    uint64_t file_size;  /* 需要从镜像**拷贝**的字节数 (data 段 = data_size) */
    uint64_t mem_size;   /* file_size + bss_size; 之后的尾部到 map_size 只做零填 */
    uint64_t map_size;   /* 页对齐后的映射长度 (>= mem_size, 可能是 0 = 空段) */
    uint64_t flags;      /* BEX_CODE_FLAGS / BEX_DATA_FLAGS */
};

/* 校验通过后的完整加载规划 (纯数据, 不涉及任何地址空间)。 */
struct bex_plan {
    uint64_t entry;             /* 入口 (落在 code 段内) */
    struct bex_segment code;    /* code_size == 0 时 map_size == 0 (不映射) */
    struct bex_segment data;    /* data_size + bss_size == 0 时不映射 */
    uint64_t stack_base;        /* VSPACE_STACK_TOP - stack_map_size */
    uint64_t stack_map_size;    /* stack_size 向上取整到页 (0 -> 默认 64 KiB) */
    uint64_t stack_top;         /* **初始 %rsp**: 栈区间最上面那一页的起始地址 */
    uint64_t brk;               /* 各段末端向上对齐到 2 MiB (与 elf.c 一致) */
};

/* 便宜的三字段探测 (magic/version/arch), 供 exec 注册表挑选加载器用。
 * 只读前 12 字节, size 不够就返回 0 —— 不做任何别的校验。返回 1 = 看起来是 .bex。 */
int bex_probe(const void *image, size_t size);

/*
 * 纯校验 + 规划: **不碰任何地址空间 / 不分配任何内存**, 因此畸形镜像在这里被拒时
 * 天然零副作用。成功返回 0 并填 *out; 任何格式问题返回 -BANIX_ENOEXEC。
 * image == NULL / out == NULL 返回 -BANIX_EINVAL。
 *
 * 校验清单 (任一不过 -> -BANIX_ENOEXEC):
 *   magic / version / arch; flags 里的 PIE 位必须为 0 且不得有未知位;
 *   reserved[6] 必须全 0 (严格); code_off+code_size <= size; data_off+data_size <= size;
 *   code/data 的 vaddr 4 KiB 对齐且整段落在用户半区 (VSPACE_MIN_ADDR..VSPACE_USER_TOP);
 *   两段按页对齐后不得重叠 (空段不参与); entry 必须落在 [code_vaddr, code_vaddr+code_size);
 *   data_size+bss_size 不得溢出; stack_size <= 1 MiB; 栈区间不得与镜像区间重叠。
 */
int bex_validate(const void *image, size_t size, struct bex_plan *out);

/*
 * 校验并加载进 vs。
 *   成功: 返回 0, 并写 *entry_out / *stack_top_out / *brk_out (任一可传 NULL)。
 *         stack_top_out 就是 user_enter() 要的初始 %rsp (见 banix/bex.h 的栈契约)。
 *   失败: 负错误码 —— 格式问题 -BANIX_ENOEXEC; 参数非法 -BANIX_EINVAL;
 *         映射失败则原样返回 vspace_map_range 的错误 (-BANIX_ENOMEM 等)。
 *
 * 失败清理语义 (重要): 只撤销**本次**映射的页 (先 unmap 再 pmm_free_page),
 * **不销毁 vs、不碰 vs 里原有的映射** —— vs 的所有权始终在调用方。因此调用方在
 * 失败后可以安全地 vspace_destroy(vs) (若这个 vs 就是为本程序新建的), 也可以
 * 继续用它装别的东西。
 *
 * 成功时栈是**已清零**的: 栈顶那一页全 0 恰好就是 "argc=0 / argv={NULL} /
 * envp={NULL}" 的默认布局, 需要真 argv 的调用方 (SYS_spawn) 从 stack_top 往上摆。
 */
int bex_load(const void *image, size_t size, struct vspace *vs,
             uint64_t *entry_out, uint64_t *stack_top_out, uint64_t *brk_out);

#endif /* BANIX_KERNEL_BEX_H */
