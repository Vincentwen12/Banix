#ifndef BANIX_KERNEL_VSPACE_H
#define BANIX_KERNEL_VSPACE_H

#include <stddef.h>
#include <stdint.h>

#include <kernel/paging.h>      /* PTE_* 与 paging_* 声明 */

/*
 * ============================ 地址空间 (阶段 4, 阶段 7 扩展) ============================
 *
 * 一个 vspace 就是一棵 4 级页表。内核高半区 (PML4[256..511]) 由所有地址空间
 * **共享**(见 paging_clone_kernel_half), 用户半区 (PML4[0..255]) 各自独立。
 *
 * 用户态地址布局约定 (elf.c / bex loader / init 都按这一份):
 *   0x0000000000400000            程序起始 (镜像基址), 4 MiB
 *   0x000000007ffff000            用户栈顶 (栈**向下**增长, 见 VSPACE_STACK_MAX)
 *   其余从 ELF/.bex 各段末端对齐到 2 MiB 起, 归 brk
 *   [0x1000, 0x0000800000000000)  合法用户地址范围 (低页 0 一律拒绝)
 *
 * ---------------------------- 阶段 7: 匿名区 (VMA) 与按需分页 ----------------------------
 * 阶段 4..6 的做法是**预先**把 brk 与整段栈 vspace_map_range 全映射。阶段 7 改成
 * "登记区间 + 首次访问时补页":
 *
 *   - `vmas[]` 描述"这个地址空间里哪些区间是合法的匿名内存" (brk 区 + 栈区);
 *   - 页**不是**预先映射的: 用户第一次碰到某页会 #PF, 缺页处理函数 (pf.c) 调
 *     vspace_fault_in() 补一页 (pmm 保证新页已清零), iretq 重试即成功;
 *   - 落在 VMA 内但写一个只读区 -> 越权; 落在所有 VMA 之外 -> SIGSEGV。
 *
 * 这么做不是优化, 是**正确性**: 它让"访问一个没映射的页"成为一个可恢复事件
 * (按需补页或 SIGSEGV), 而不是把内核拖进 panic。它同时是将来 COW 的地基。
 *
 * 【本阶段只表达匿名区】: 没有文件映射 / mmap / mprotect。VMA 数组是**定长**的,
 * 因为为一个 8 项的数组引入动态分配不划算; 超限就返回 -ENOMEM (诚实失败, 不静默丢弃)。
 * =========================================================================
 */

#define VSPACE_MIN_ADDR   0x0000000000001000ull
#define VSPACE_USER_TOP   0x0000800000000000ull   /* 必须严格小于此值 */
#define VSPACE_IMAGE_BASE 0x0000000000400000ull
#define VSPACE_STACK_TOP  0x000000007ffff000ull

/* 进入用户态时**必须已经映射**的只有栈顶这一页 —— `user_enter` 的初始 %rsp 指向
 * 它的**起始**地址 (阶段 4 的教训: 指向区间末尾会立刻在 Ring 3 触发 #PF)。这条
 * 契约一个字都不许变。
 *
 * 阶段 7 起改成**只映射这一页**: 栈的其余部分只登记 VMA_STACK, 页由首次访问的
 * #PF 补上 (见 VSPACE_STACK_MAX)。旧宏 `VSPACE_STACK_PAGES 8u` 已删除 —— 它描述
 * 的是"预映射 8 页"的旧行为, 留着只会让下一个读者以为栈还是预先映射好的。 */
#define VSPACE_STACK_TOP_PAGE (VSPACE_STACK_TOP - 4096ull)

/* 栈区 (VMA_STACK) 允许的总跨度: 页**按需**向下增长到这里为止。越过它 -> 不属于任何
 * VMA -> SIGSEGV。
 *
 * C2 (L1a): 64 KiB 对真程序 (bash/python) 远远不够 —— 典型 Linux 默认 8 MiB, 这里取
 * 8 MiB。**改这个值必须同时重算上界**: 栈区 = [VSPACE_STACK_TOP - VSPACE_STACK_MAX,
 * VSPACE_STACK_TOP); 而匿名区 (brk/mmap) 的上界仍是 VSPACE_STACK_TOP (见 C6 说明)。
 * 两者相向而行 ⇒ 栈变大只让"匿名区能到达的最高地址"变低, 规则本身不变, 但**必须**靠
 * VMA 重叠检查 (EEXIST) 保证匿名区不会长进栈区。 */
#define VSPACE_STACK_MAX  (8ull * 1024ull * 1024ull)
/*
 * 【2026-10-06 试过 32 MiB, 已回退 —— 记录结论免得再走一遍】
 * 现象: gcc -c 的子进程 (cc1) 撞栈底 SIGSEGV:
 *     8 MiB 时 cr2=0x7f7fdfa8 (栈底 0x7f7ff000 外 0xa8)
 *    32 MiB 时 cr2=0x7dffdf80 (栈底 0x5ffff000 外 0x80)  ← **故障跟着上限走**
 * ⇒ 32 MiB 的栈不可能被一个小文件用满 ⇒ **根因不是"栈太小"**, 而是
 *   子进程越过已映射栈页时**缺页处理没有向下扩栈**(只有一个保护页的距离就被判 SIGSEGV)。
 *   `echo a; echo b` 的子进程只用一页, 所以撞不到; cc1 一深就撞。
 * ⇒ 所以上限回退到 8 MiB (32 MiB 只是把故障点搬走, 还扰动了匿名区扫描窗口的关系),
 *   真正要修的是**栈缺页的增长路径**(vspace/pf 侧)。
 */

/* 匿名区种类 */
#define VMA_ANON   0u   /* brk: 由 SYS_brk 移动, 页按需补 */
#define VMA_STACK  1u   /* 用户栈: 向下增长, 页按需补 */
#define VMA_FILE   2u   /* L1a-T1: mmap 的文件映射 (内容在 mmap 时急切灌入) */

/*
 * VMA 表容量。
 * C1 (L1a): 8 个槽位会被真程序耗尽 —— `ld.so` 每加载一个 `.so` 就要一条映射 (程序本身
 * 还要 brk + 栈), 一个中等规模的动态可执行文件打开十几个 `.so` 是常态。实测: 8 个槽位时
 * 第 9 次 `vspace_mmap` 直接 ENOMEM (见 build/scratch-linux 的 t_mmap_vma_full)。
 * 32 = 16 个 `.so` + brk + 栈 + 余量。**改这个值不需要改别处**: struct vspace 里的数组、
 * vspace_create_user 的分配 (整个 struct 一次性 kzalloc) 与 vspace_clone_user 的整体拷贝
 * 都是按 VSPACE_VMA_MAX 循环的 —— 但 struct 会变大, fork 的 free_pages 增量断言必须重测。
 */
#define VSPACE_VMA_MAX 512u
/*
 * 【2026-10-06: 32 -> 128, 被真程序撞破】
 * 32 是按"16 个 .so + brk + 栈 + 余量"估的, 对 ls/python3 够用。但 gcc 的编译器后端
 * **cc1** 要载入的库远不止 16 个 (libzstd / libmpc / libmpfr / libgmp / libisl / ...),
 * 每个 `.so` 的每个 PT_LOAD 段各占一个 VMA ⇒ 32 很快见底。
 * 真机症状 (LINUX_SYSCALL_TRACE 抓到的原话):
 *     [nr] 9 a0=0x10564000 a1=0xb2000 a2=0x5 a3=0x812 -> ret=0x10564000   ✓
 *     [nr] 9 a0=0x10616000 a1=0x11000 a2=0x1 a3=0x812 -> ret=-22 (EINVAL)  ✗
 *     cc1: error while loading shared libraries: libzstd.so.1:
 *          failed to map segment from shared object
 * 第二次 mmap 的地址紧邻上一个映射的结尾 ⇒ 不是地址冲突, 是**表满**。
 *
 * ⚠️ 代价 (头文件原注释已警告, 这里再钉一遍): struct vspace 变大
 *    (vmas[] 多 96 项), 而 vspace_create_user 整份 kzalloc、vspace_clone_user 整份拷贝
 *    ⇒ **fork 的 free_pages 增量断言必须重测**。所以这次改完立刻跑 20/20 全量回归,
 *    不通过就回退到 64 再测 (见下方注释)。
 *
 * 选 128 而不是 64: 128 覆盖"cc1 + 全部依赖 + 余量"一次到位, 少一轮试错;
 * 若 fork 断言因结构体变大而红, 退到 64 (仍比 32 宽一倍) 再测。
 */

struct kthread;

/*
 * 一个匿名区间。**[start, end) 必须页对齐**; flags 是映射时用的 PTE_* 组合
 * (至少含 PTE_USER; 可写区加 PTE_WRITE; 数据页一律 PTE_NX)。
 */
struct vma {
    uint64_t start;
    uint64_t end;
    uint64_t flags;
    uint32_t kind;      /* VMA_ANON / VMA_STACK */
    uint32_t used;      /* 0 = 空槽 */
};

struct vspace {
    uint64_t        pml4_phys;   /* 根表物理地址 (写进 CR3 的值) */
    struct kthread *owner;       /* 主要归属线程; 仅诊断用, 不参与生命周期 */

    struct vma      vmas[VSPACE_VMA_MAX];
    uint32_t        nvmas;       /* 已用槽位数 (仅诊断/自检用) */
};

/*
 * 新建一个用户地址空间: 取一页 PML4 并复制内核高半区。
 * 失败返回 NULL (PMM 无页)。
 */
struct vspace *vspace_create_user(void);

/*
 * 销毁: 释放用户半区 (PML4[0..255]) 涉及的所有页表页与已映射的**用户数据页**,
 * 再释放根表本身。
 *
 * 【硬性约束】**绝不能销毁当前 CR3 正指向的地址空间**。
 * 原因是它要释放根页表: 一旦释放, 下一次 TLB 未命中/page walk 就会去读已回收的
 * 内存 -> 三重故障, 而且什么都打印不出来。
 * 因此调用者必须是"运行在别的地址空间里"的上下文 —— 本工程里只有两处:
 *   1) kthread_join() 的 join 者 (它有自己的 vspace 或运行在内核空间);
 *   2) idle 的回收循环 (运行在内核空间, vspace == NULL)。
 * 见 kernel/reap.h。
 *
 * 阶段 7: 同时清空 VMA 表 (vmas[] 是 vspace 自己的字段, 随结构体一起释放; 但
 * nvmas 必须清零, 免得一个已归还的槽位被后来者当成有效区间)。
 */
void vspace_destroy(struct vspace *vs);

/* 映射 / 解除 / 查询 (转发到 paging_*_page, 只是把 vspace 换成 pml4_phys)。
 * 全部拒绝内核半区地址 (-BANIX_EINVAL)。 */
int vspace_map(struct vspace *vs, uint64_t va, uint64_t pa, uint64_t flags);
int vspace_unmap(struct vspace *vs, uint64_t va);
int vspace_query(struct vspace *vs, uint64_t va, uint64_t *pa_out, uint64_t *flags_out);

/*
 * 从 va 起映射 len 字节, **逐页从 PMM 取新页**并清零 (pmm 保证已清零)。
 *
 * 原子性: 要么全部成功, 要么把本次已经映射/分配的页全部回滚 (unmap + 归还 PMM),
 * 然后返回负错误码。调用方不必自己收拾残局。
 * len 会向上取整到页; va 必须 4 KiB 对齐。
 */
int vspace_map_range(struct vspace *vs, uint64_t va, size_t len, uint64_t flags);

/* ---------------------------------------------------------------------------
 * 阶段 7: 匿名区 (VMA) 与按需分页
 * ---------------------------------------------------------------------------
 * 注意区分两种映射的来源:
 *   - **镜像段与栈顶那一页**仍然用 vspace_map_range **立即**映射 —— 程序一进
 *     Ring 3 就要用它们, 让它们走缺页没有意义 (而且初始 RSP 必须在进入前就有效);
 *   - **brk 区与栈的其余部分**只登记 VMA, 页由首次访问的 #PF 补 (vspace_fault_in)。
 */

/*
 * 登记一个匿名区间。要求:
 *   - start/end 页对齐、start < end, 且**整段落在 [VSPACE_MIN_ADDR, VSPACE_STACK_TOP]**
 *     —— 也就是说**匿名区不得长进栈区**: `end` 可以**恰好等于** VSPACE_STACK_TOP
 *     (栈区自己就是这样), 但不能超过它。
 *     【为什么用 VSPACE_STACK_TOP 而不是 VSPACE_USER_TOP 当上界】brk 向上长、栈向下长,
 *     两者相向而行; 用栈顶当硬上界, 一次 `brk` 就**不可能**把自己顶进栈里 ——
 *     这比"两边各自检查"简单, 而且把冲突变成不可能而不是被检测。
 *   - 与已有 VMA **不得重叠** (相邻允许) -> 重叠返回 -BANIX_EEXIST;
 *   - 表满 -> -BANIX_ENOMEM (诚实失败, 不静默丢弃)。
 * 只登记, **不碰页表** —— 这是与 vspace_map_range 的本质区别。
 */
int vspace_vma_add(struct vspace *vs, uint64_t start, uint64_t end,
                   uint64_t flags, uint32_t kind);

/*
 * 撤销 [start, end) 的 VMA 登记 (**只动登记, 不 unmap 也不还页** —— 与 SYS_brk
 * 缩小只移指针的既有语义一致: 缩小后的地址不保证能重新分配)。
 * 区间必须与某个 VMA 完全匹配 (或落在它的一端), 否则 -BANIX_EINVAL。
 */
int vspace_vma_remove(struct vspace *vs, uint64_t start, uint64_t end);

/* 查询 va 是否落在某个 VMA 内; 是则返回 1, 否则 0。 */
int vspace_is_vma(const struct vspace *vs, uint64_t va);

/*
 * 缺页补页 —— **由 pf.c 的 #PF 处理函数调用**, 不在系统调用路径上直接调。
 *   va    故障地址 (不必页对齐; 内部会下对齐)
 *   err   #PF 的 error_code 原始值 (bit0=P, bit1=W/R, bit2=U/S, bit3=RSVD, bit4=ID)
 *
 * 返回:
 *   0              已补上那一页 (调用方返回后 iretq 重试该指令)
 *   -BANIX_ENOENT  va 不属于任何 VMA (真正的"没映射/越界访问")
 *   -BANIX_EACCES  va 在一个 VMA 里, 但这次访问**越权** —— 即"写一个不允许写的页"
 *                  (VMA 没带 PTE_WRITE), 或者对**已映射**页发生的是保护型故障 (P=1)
 *   -BANIX_ENOMEM  pmm 无页
 *
 * B5 (L1a) 为什么要把这两者分开: 它们对用户程序都是 SIGSEGV, 但对**诊断**完全不是
 * 一回事 —— "不属于任何 VMA"通常是缺页/越界, 而 EACCES 是写只读页或保护型故障
 * (后者若被当成缺页返回 0, 调用方 iretq 会无限重试同一个故障指令, 整机挂死)。
 * 本会话就有人把一次 err=0x7 的写保护故障读成了缺页。**调用方语义不变**: pf.c 对任何
 * 负返回值都发 SIGSEGV ⇒ 退出码仍然可断言。
 *
 * 【分配的是**新页**】pmm_alloc_page 保证已清零, 所以匿名页的初值恒为 0
 * (用户程序读未写的 brk 内存得到 0, 而不是上一个进程的残留 —— 这条要有断言)。
 */
int vspace_fault_in(struct vspace *vs, uint64_t va, uint64_t err);

/*
 * 把 src 的用户半区**克隆**成一份独立的地址空间 (供 SYS_fork 用)。
 *
 *   - 已映射的用户页**逐页复制内容到新分配的物理页** ⇒ 父子完全隔离
 *     (断言方式是: 同 VA 在父子两侧 paging_query_page 得到的 pa **不同**)。
 *   - 未映射的页**不复制** (VMA 里的空洞保持空洞 —— 按需分页照旧按需)。
 *   - VMA 表整体复制; 内核高半区共享 (paging_clone_kernel_half)。
 *   - dst 必须是 vspace_create_user() 刚建出来的; 失败时调用方负责 vspace_destroy(dst)。
 *
 * 【为什么是急拷贝而不是 COW】语义上 POSIX 只要求"父子隔离", 不要求 COW; COW 需要
 * 一张按 PFN 的引用计数表 + 一个 PTE_COW 软件位, 那是独立的优化。本阶段选择
 * **正确且简单**的急拷贝 (代价 O(用户内存), 本阶段每个进程都很小), COW 列在阶段 8+。
 */
int vspace_clone_user(const struct vspace *src, struct vspace *dst);

/* 诊断: 打印 vmas[] 表 (自测用)。 */
void vspace_dump_vmas(const struct vspace *vs);

/*
 * 切换到该地址空间 (写 CR3); 传 NULL 表示切回**内核**地址空间
 * (即 paging_init() 建的那棵根表)。
 * 若目标与当前相同则不写 CR3 (省掉一次 TLB 冲刷)。只能在内核态调用。
 */
void vspace_switch(struct vspace *vs);

/* 当前 CR3 指向的根表物理地址 (已去掉 PCID 低位)。 */
uint64_t vspace_current_pml4(void);

/* =====================================================================================
 * L1a-T1: 真 mmap / munmap / mprotect (急切映射, 语义照 Linux, 风格照 Banix)
 *
 * prot 用 **Linux 位**: 1=READ, 2=WRITE, 4=EXEC。
 * map_flags 用 **Linux 位**: 1=SHARED, 2=PRIVATE, 0x10=FIXED, 0x20=ANONYMOUS。
 *   (这些常量由 T2 放进 include/banix/linux.h; 本头文件只用数值, 不依赖它。)
 *
 * 与既有按需分页的关系: mmap 是**急切**的 —— 一次 vspace_map_range() 把整段页拿下并清零
 * (它自带失败全回滚), 再 vspace_vma_add() 登记。因此 mmap 出来的页**不会被 fault_in**
 * 再补 (fault_in 只服务 brk/栈)。munmap 真归还物理页给 PMM; mprotect 真改 PTE。
 *
 * 任何路径都**不 panic**:
 *   - vs/len/对齐/越界 ([VSPACE_MIN_ADDR, VSPACE_STACK_TOP)) -> BANIX_EINVAL
 *   - VMA 表满 (VSPACE_VMA_MAX) 或找不到空闲区间            -> BANIX_ENOMEM
 *   - mprotect 区间内有未映射页                             -> BANIX_ENOMEM
 * ===================================================================================== */

/* 纯函数: Linux prot -> PTE_* 组合 (不含 PTE_PRESENT, 由 paging_map_page 负责加上)。
   READ -> PTE_USER; WRITE -> +PTE_WRITE; 不含 EXEC -> +PTE_NX (数据页默认不可执行)。 */
uint64_t vspace_prot_to_pte(uint64_t prot);

/* 建立一个 len 字节 (向上取整到页) 的映射。
   - FIXED: va_hint 必须页对齐, 且覆盖到的**活映射先 munmap 掉** (POSIX 替换语义, 不泄漏页);
   - 非 FIXED: 从 mmap 窗口里逐页扫一个空闲区间 (避开镜像段/栈 VMA/已有 VMA);
   - 非 ANONYMOUS 且 fd >= 0: 用 vfs_lseek(fd, off) + vfs_read 把内容灌进页面, 短读尾部保持
     清零 (页本来就是 pmm 清零的, 所以短读只需不越界写);
   - 成功返回 0 且 *va_out = 起始 VA; 失败返回负错误码且**不留下任何映射/登记**。 */
int vspace_mmap(struct vspace *vs, uint64_t va_hint, size_t len,
                uint64_t prot, uint64_t map_flags, int fd, uint64_t off,
                uint64_t *va_out);

/* 撤销 [va, va+len): 页归还 PMM + 撤页表 + 撤 VMA 登记。未映射的页按 POSIX 忽略。
   VMA 登记按**精确区间**裁剪 (见 VERIFY), 三种形状都有定义的行为:
     - 与某个 VMA 完全一致 -> 整条撤销;
     - 只覆盖某个 VMA 的**后缀** [m, B) (m > A) -> 该 VMA 缩短为 [A, m), **只**释放
       [m, B) 的物理页, [A, m) 的活页与登记都保留;
     - 在某个 VMA **中间挖洞** [m, n) (A < m < n < B) -> 拆成左残段 [A, m) 与右残段
       [n, B), 两段都重新登记 (flags/kind 原样保留);
     - VMA 表满、残段登记不下 -> 打印一行并退化为"整条撤销" (响亮失败, 绝不静默留下
       "页还映射着却不在任何 VMA 里"的区间 —— 那会让后续 #PF 走 ENOENT 变 SIGSEGV)。 */
int vspace_munmap(struct vspace *vs, uint64_t va, size_t len);

/* 改 [va, va+len) 每一页的 PTE (真改, 不是桩): 保留地址位, 重设 PTE_WRITE 与 PTE_NX;
   区间内任何一页未映射 -> BANIX_ENOMEM (不做部分修改 —— 先全部检查再改)。成功后刷新 TLB。 */
int vspace_mprotect(struct vspace *vs, uint64_t va, size_t len, uint64_t prot);

#endif /* BANIX_KERNEL_VSPACE_H */
