#ifndef BANIX_BEX_H
#define BANIX_BEX_H

#include <stdint.h>

/*
 * ============================ Banix 可执行格式 .bex (阶段 6) ============================
 *
 * 为什么自研格式: ELF 是为了"多架构 + 动态链接 + 重定位"设计的, 而 Banix 的用户程序
 * 是**静态、单架构、无重定位**的小程序。用一个 136 字节的固定头把"代码段/数据段/
 * 入口/栈大小"讲清楚, 加载器就只有几百行、没有解析器攻击面, 也不会出现"PT_LOAD 里
 * 藏了一个 p_vaddr==0 的空段"这类要靠顺序侥幸绕开的坑 (阶段 4 真踩过)。
 *
 * 这是**跨边界 ABI**: 用户态工具链 (把 ELF 转成 .bex 的打包器) 与内核加载器共用它。
 * 规则沿用 include/banix/ 的既有约定:
 *   - 只允许**追加**; 不得重排、不得复用已废弃的字段;
 *   - 废弃字段保留为**空洞**并永远写 0;
 *   - 任何破坏性变更都必须提升 BEX_VERSION, 旧版本按"不认识"明确拒绝。
 *
 * ---------------------------- 字节序与对齐 ----------------------------
 * 全部**小端**; 结构体按 1 字节对齐打包 (packed)。字段本身已经是自然对齐的
 * (4 个 u32 之后 u64 从偏移 16 开始), 所以 packed 不引入任何空洞 —— 只是把
 * "文件里的布局"钉死, 免得将来加字段时编译器悄悄插 padding。
 * 整个文件 = 头部(136 字节) + 各段内容, 段内容的位置由 *_off 给出。
 *
 * ---------------------------- data 段的两种合法形态 ----------------------------
 * **这一段是 bug 的现场记录, 别再"统一"回去。** 加载器曾经无条件做
 * `user_range_ok(data_vaddr, data_size + bss_size)`, 于是"没有数据段"的镜像
 * (`data_vaddr == 0`) 被整份拒收 —— 9 个 .bex 里 7 个装载不了 (ENOEXEC),
 * shell 的外部命令一个都拉不起来。而同一个 bex.c 在**重叠检查与 brk 计算**里
 * 早就写了 `data_mem != 0`, 只有那处范围检查漏了: **同一文件内部约定不一致**。
 *
 *   data_size == 0 && bss_size == 0:
 *       data_off = 0 / data_size = 0 / data_vaddr = 0 / bss_size = 0 —— **完全正常**,
 *       表示"这个程序没有可写数据映像"。加载器**不得**因为 data_vaddr == 0 就拒收
 *       (它不指向任何东西, 只表示这一段不存在)。tools/bex_pack.py 正是这样输出的。
 *   data_size == 0 && bss_size > 0   或   data_size > 0:
 *       data_vaddr **必须**是 4 KiB 对齐的合法用户半区地址 (0 一律拒) ——
 *       要往那里拷 data / 零填 bss。此时 data_off 在 data_size == 0 时为 0。
 *
 * 对照: **code 段没有"空"的情形** —— `code_size == 0` 一律拒, 因为入口必须落在
 * `[code_vaddr, code_vaddr + code_size)` 内, 零长度代码段按定义没有合法入口。
 * 所以 code 的范围检查保持**无条件**。
 *
 * ---------------------------- 段与权限 (内核按此映射) ----------------------------
 *   code: 权限 = PTE_USER                       (用户态可读**可执行**, **不加 PTE_NX**)
 *   data: 权限 = PTE_USER | PTE_WRITE | PTE_NX  (用户态可读写, 不可执行)
 *   bss : 紧接在 data 的**文件内容之后** [data_vaddr + data_size, +bss_size),
 *         由加载器**显式零填** (不占文件字节)。
 * 也就是说 W^X 在段粒度上成立: 可写页一定不可执行, 可执行页一定不可写。
 *
 * 注意 PTE_* 是内核侧的名字 (include/kernel/paging.h); 本头文件为了让"跨边界"
 * 成立, 用下面 BEX_PTE_* 把**位值**写死, 并由 loader.c 里的 _Static_assert 与
 * paging.h 的 PTE_* 逐位对齐 —— 两边一起改才能编过。
 *
 * ---------------------------- 进入 Ring 3 时的栈布局契约 ----------------------------
 * user_enter(entry, stack_top) iretq 进 Ring 3 后, **%rsp == stack_top**, 栈上内容
 * 必须恰好是 SysV 进程入口布局 (user/lib/start.S 就按这个读; 阶段 6 的 SYS_spawn
 * 按这个摆 argv):
 *
 *      %rsp + 0               : argc                      (8 字节, 小端)
 *      %rsp + 8               : argv[0]
 *      ...                    : argv[argc-1]
 *      %rsp + 8*(argc+1)      : NULL                      (argv 终止符)
 *      %rsp + 8*(argc+2)      : envp[0]
 *      ...                    : NULL                      (envp 终止符)
 *
 *   等价写法: argv = %rsp + 8, envp = argv + 8*(argc+1)。
 *   字符串本身 (argv[0] 指向的字节) 放在**更高的地址**上 (即栈顶方向), 由摆栈者
 *   负责; 内核侧只有 SYS_spawn 会摆真正的 argv。
 *
 * 【stack_top 是"最上面那一页的起始地址", 不是栈区间的上界】
 *   栈区间是 [VSPACE_STACK_TOP - stack_size, VSPACE_STACK_TOP), 初始
 *   %rsp = VSPACE_STACK_TOP - 4096 —— 落在**映射区间之内**, 下面还有
 *   stack_size - 4096 字节可以向下生长。
 *   若把 %rsp 设成区间上界 (VSPACE_STACK_TOP), 用户程序第一条 `mov (%rsp)` 就
 *   #PF, 现场是 `cr2 == 栈顶 && cs == 0x53` —— 阶段 4 真踩过这个差一页的坑。
 *   (栈顶那一页被 vspace_map_range 清零, 所以"argc=0 / argv={NULL} / envp={NULL}"
 *    的默认布局是**白送**的; 要摆 argv 的调用方从 stack_top 开始往上写即可。)
 *
 * ---------------------------- 用户地址布局 (权威: kernel/vspace.h) ----------------------------
 *   0x0000000000400000            程序镜像基址 (VSPACE_IMAGE_BASE)
 *   0x000000007ffff000            用户栈区间上界 (VSPACE_STACK_TOP)
 *   其余从各段末端对齐到 2 MiB 起, 归 brk
 *   [0x1000, 0x0000800000000000)  合法用户地址范围 (低页 0 一律拒绝)
 * .bex 的 code_vaddr / data_vaddr 由镜像自带, 但必须落在这个范围内且 4 KiB 对齐。
 * =====================================================================================
 */

#define BEX_MAGIC    0x00584542u   /* 'B','E','X','\0' 小端 */
#define BEX_VERSION  1u
#define BEX_ARCH_X86_64  1u

#define BEX_FLAG_STATIC  (1u << 0)   /* 静态链接 (无重定位/无解释器) */
#define BEX_FLAG_PIE     (1u << 1)   /* 预留: 位置无关。阶段 6 **不支持** -> 见到就拒 */
#define BEX_FLAG_KNOWN   (BEX_FLAG_STATIC | BEX_FLAG_PIE)

struct bex_header {
    uint32_t magic, version, arch, flags;
    uint64_t entry;
    uint64_t code_off, code_size, code_vaddr;
    uint64_t data_off, data_size, data_vaddr;
    uint64_t bss_size;
    uint64_t stack_size;    /* 0 = 默认 64 KiB */
    uint64_t reserved[6];
} __attribute__((packed));

/* 头部必须正好 136 字节, 且不含隐式 padding (改字段就等于改 ABI, 必须抬版本号)。 */
#define BEX_HEADER_SIZE 136u

/* 页大小: 必须与内核一致 (include/kernel/paging.h 的 4 KiB 页)。 */
#define BEX_PAGE_SIZE 4096u

/* 栈大小: 0 -> 默认 64 KiB; 上限 1 MiB (超了直接拒绝, 免得一个镜像吃掉整个 PMM)。 */
#define BEX_DEFAULT_STACK_SIZE (64u * 1024u)
#define BEX_MAX_STACK_SIZE     (1024u * 1024u)

/*
 * 段权限的**位值** (与 kernel/paging.h 的 PTE_* 相同; loader.c 有 _Static_assert 钉住)。
 * 内核加载器用 BEX_CODE_FLAGS / BEX_DATA_FLAGS 去 vspace_map_range。
 */
#define BEX_PTE_WRITE  (1ull << 1)    /* PTE_WRITE */
#define BEX_PTE_USER   (1ull << 2)    /* PTE_USER */
#define BEX_PTE_NX     (1ull << 63)   /* PTE_NX (bit 63) */

#define BEX_CODE_FLAGS (BEX_PTE_USER)
#define BEX_DATA_FLAGS (BEX_PTE_USER | BEX_PTE_WRITE | BEX_PTE_NX)

/* 栈的权限: 可读写、**不加 NX** —— 与阶段 4 的 ELF 路径 (init_proc.c) 逐位一致。
 * 严格的"栈不可执行"留待统一硬化阶段, 现在保持两条加载路径行为相同。 */
#define BEX_STACK_FLAGS (BEX_PTE_USER | BEX_PTE_WRITE)

/* brk: 各段末端向上对齐到 2 MiB (与 elf.c 的 BRK_ALIGN 同值, 两条加载路径一致)。 */
#define BEX_BRK_ALIGN 0x200000ull

#endif /* BANIX_BEX_H */
