#ifndef BANIX_KERNEL_ELF_H
#define BANIX_KERNEL_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <kernel/vspace.h>

/*
 * ============================ ELF64 静态可执行加载器 (阶段 4) ============================
 *
 * 只支持**静态链接的 ET_EXEC** ELF64 (小端、x86_64)。不支持:
 *   - 动态链接 (PT_DYNAMIC / PT_INTERP): 返回 -BANIX_ENOEXEC;
 *   - 重定位 (ET_REL/ET_DYN): 返回 -BANIX_ENOEXEC (PIE 留到阶段 7+);
 *   - 多入口/解释器。
 *
 * 加载进**指定的** vspace (而不是当前地址空间), 这样 exec 可以"先装好再切"。
 * 任何一项校验失败都返回负错误码, **绝不 panic, 也绝不留下半装的地址空间**
 * (本次已映射的用户页会回滚归还 PMM)。
 * ======================================================================================
 */

/*
 * 加载结果。
 *   entry     e_entry; 必须落在某个可执行 PT_LOAD 段内, 否则 -BANIX_ENOEXEC。
 *   brk_start 所有 PT_LOAD 段末端 (p_vaddr + p_mem_size) 向上对齐到 2 MiB。
 *   brk_end   初始 program break; 阶段 4 等于 brk_start (尚未映射堆)。
 */
struct elf_image {
    uint64_t entry;
    uint64_t brk_start;
    uint64_t brk_end;

    /*
     * ---- P1-L1b: 解释器 (PT_INTERP) 的装载结果 (追加字段, 不插在中间) ----
     *
     * 边界 (Lead 裁定): 摆栈 / 选入口 / 跳转**不归加载器**, 归调用方 (exec 层) —— 与既有
     * "elf_load 只加载, argv 由 sys_spawn 摆" 的分离一致。加载器只报告"装在哪、从哪进"。
     *
     * 不变量: `has_interp == false` 时其余字段**全为 0** (elf_load 入口清零), 所以调用方
     * 必须先看 has_interp; 静态可执行 (.bex / init / 既有程序) 永远走 has_interp == false。
     */
    bool     has_interp;            /* 该映像是否要求解释器 */
    char     interp_path[256];      /* PT_INTERP 解析出的路径 (NUL 结尾) */
    uint64_t interp_base;           /* 装载 ld.so 的基址 (0x7F0000000000) */
    uint64_t interp_entry;          /* ld.so 的 e_entry (调用方应从**这里**进) */
    uint64_t interp_phdr;           /* ld.so 的 AT_PHDR */
    uint64_t main_phdr;             /* **主程序**的 AT_PHDR */
};

/*
 * 校验并加载。
 *   image/size  内核虚拟地址上的整份 ELF 字节 (调用方负责读进内核缓冲)
 *   vs          目标地址空间 (必须已 vspace_create_user() 且非 NULL)
 *   out         成功时写入加载结果
 * 返回 0 成功; 失败负错误码 (-BANIX_ENOEXEC 格式/校验失败, -BANIX_ENOMEM 无页,
 * -BANIX_EINVAL 参数非法)。
 *
 * 段映射属性: 由 p_flags 决定 —— PF_X 段不加 PTE_NX, PF_W 段加 PTE_WRITE,
 * 全部都带 PTE_USER。**可写段与可执行段不共用同一页**(W^X 的弱形式):
 * 若某个 PT_LOAD 同时有 PF_W 与 PF_X, 阶段 4 允许 (会打印一行警告),
 * 但阶段 7 的严格 W^X 会拒绝。
 */
int elf_load(const void *image, size_t size, struct vspace *vs, struct elf_image *out);

#endif /* BANIX_KERNEL_ELF_H */
