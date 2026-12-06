#ifndef BANIX_KERNEL_SYSCALL_K_H
#define BANIX_KERNEL_SYSCALL_K_H

#include <stddef.h>
#include <stdint.h>

#include <kernel/isr.h>      /* struct regs: 系统调用入口拿到的寄存器现场 */

/*
 * ============================ 内核侧系统调用接口 (阶段 4) ============================
 *
 * 分工:
 *   - arch 层 (idt.c / isr.S) 只负责: 给向量 0x80 装一个 **DPL=3 的中断门**,
 *     并把 syscall_dispatch 注册成该向量的处理函数。它不知道任何调用号的含义。
 *   - 本模块 (syscall.c) 负责: 从 regs 取号与参数、查表、校验、分派、把返回值
 *     写回 regs->rax。
 *   - 各子系统 (fs.c / exec.c / ...) 在初始化时用 syscall_register() 挂上自己的实现。
 *
 * 这样阶段 5/6 新增文件系统与 exec 调用时, **不需要改动本文件或 arch 层**。
 * ==================================================================================
 */

/*
 * 系统调用实现函数的统一签名。
 * 六个参数原样来自用户寄存器; 返回值语义 = "写回 %rax 的值", 负值即错误。
 *   a0=%rdi, a1=%rsi, a2=%rdx, a3=%r10, a4=%r8, a5=%r9
 */
typedef long (*syscall_fn_t)(uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5);

/*
 * 阶段 7 追加: **需要系统调用现场**的实现签名 (r 是完整寄存器现场, 随后才是六个参数)。
 *
 * 目前只有 `fork` 用得上: 子进程必须在**父进程的同一调用点**以 rax=0 返回, 所以内核
 * 需要父进程的用户寄存器现场来给子进程构造 iretq 帧 (见 sched.h 的
 * kthread_create_user_forked 与 arch 层的 user_enter_frame)。
 *
 * 为什么不直接改 syscall_fn_t 的签名: 那会牵动全部已验收的实现 (fs/proc/driver/…),
 * 而它们一个都不需要 regs。加一张**只给需要者用**的表, 回归面为零。
 */
typedef long (*syscall_regs_fn_t)(struct regs *r, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5);

/*
 * 注册/覆盖一个系统调用号。
 *   nr   必须落在 [BANIX_SYS_native_base, BANIX_SYS_native_max] (见 banix/syscall.h),
 *        否则返回 -BANIX_EINVAL (防止误用留给 Linux ABI 的 [256,511] 段)。
 *   fn   不得为 NULL, 否则返回 -BANIX_EINVAL。
 *   name 仅用于诊断输出 (可为 NULL)。
 * 返回 0 表示成功。初始化阶段调用, 之后不再修改。
 */
int syscall_register(uint32_t nr, syscall_fn_t fn, const char *name);

/*
 * 阶段 7: 用"带寄存器现场"的签名注册一个系统调用号 (见上面 syscall_regs_fn_t)。
 *
 * 校验规则与 syscall_register 完全一致 (号位范围、fn 非 NULL)。
 * 分派时 **regs 表优先于普通表**: 同一个号两边都注册会被 regs 表覆盖。这是设计
 * 意图之外的情况 —— 别依赖它, 一个号只注册一次。
 * 必须与 syscall_register 一样在初始化阶段调用 (syscall_init() 之后)。
 */
int syscall_register_regs(uint32_t nr, syscall_regs_fn_t fn, const char *name);

/*
 * 安装 0x80 的用户门并让 arch 层把 syscall_dispatch 挂上。
 * 必须在 gdt_init()/idt_init() 之后、intr_enable() 之前调用。
 * 由 kmain 调用一次 (阶段 4 起)。
 */
void syscall_init(void);

/*
 * 0x80 的处理函数。由 isr.S 的桩 + isr_common 进入, r 指向完整寄存器现场。
 *
 * 契约:
 *   - 必须**任何路径都不 panic**: 未知号 -> -BANIX_ENOSYS; 参数非法 -> 对应负错误码。
 *   - 返回值通过 r->rax 交给 iretq 带回用户态。
 *   - 可以阻塞 (见 banix/syscall.h 顶部说明), 阻塞期间 r 所在的栈帧保持有效。
 *   - 不得假设自己运行在某个特定线程的地址空间里, 要用 sched_current() 去取。
 */
void syscall_dispatch(struct regs *r);

/* 诊断: 打印所有已注册调用号 (按号排序), 供自测/启动日志使用。 */
void syscall_dump(void);

/*
 * 阶段 5: 文件系统系统调用 (fs.c) 的初始化 —— 注册号位 8..20 并**覆盖**号位 1 的
 * `write` 实现 (阶段 4 的 write 只认 fd 1/2 且直接写控制台; 阶段 5 起 fd 1/2 是
 * 控制台字符设备, 必须经 VFS 才能让重定向与管道生效)。
 *
 * **调用顺序有硬性要求**: 必须在 syscall_init() 之后。反过来调会让阶段 4 的旧实现
 * 覆盖掉 VFS 版, 于是 `echo hi > file` 这类行为会静默失效 —— 而"静默"正是最难查的。
 */
void fs_syscall_init(void);

/*
 * ---- L1b: program break 的**公开入口** (给 Linux ABI 层用) ----
 *
 * 语义与 syscall.c 里既有的 sys_brk 逐条一致 (惰性 VMA_ANON / 失败不改变 break /
 * 上界 < VSPACE_STACK_TOP); 这里只是把它包成"按 tid 调用 + 回填当前 break"的形态,
 * 因为 Linux 的 brk(12) 在**失败时也要返回当前 break**, 而原生号位是返回错误码。
 *
 * 【不许在别处再存一份 break】: 状态只有 syscall.c 的 per-tid g_brk[] 一处
 * (exec 经 syscall_set_initial_brk() 喂入) —— 复制状态就是"两个真相来源"。
 *
 * 返回: >= 0 = 新的(或查询到的) break; < 0 = BANIX_* 错误码 (此时 *cur_out 是当前 break)。
 */
long syscall_brk(uint32_t tid, uint64_t new_brk, uint64_t *cur_out);

/*
 * 阶段 6: 用户态驱动框架 (driver.c) 的初始化 —— 注册号位 21 (drv_register) 与
 * 22 (drv_call) 并清空登记表。
 *
 * **必须在 syscall_init() 之后**调用 (理由同 fs_syscall_init: 它注册的是新号位,
 * 而 syscall_init 会把 0..BANIX_SYS_MAX 的表初始化一遍)。
 * 另有内核侧入口 driver_register_kernel()/driver_call_kernel() 供自测使用 ——
 * 内核线程走不了系统调用路径 (copy_from_user 在 vspace==NULL 时一律 EFAULT),
 * 那两个函数复用同一份查表/校验核心, 只是把 name/out_ptr 当内核指针。
 */
void driver_init(void);

/*
 * 阶段 6: 进程系统调用 (exec/proc.c) 的初始化 —— 注册 `bex`/`elf` 两种可执行格式
 * (**先 .bex 再 ELF**) 并注册号位 23 (`exec`) / 24 (`spawn`) / 25 (`waitpid`)。
 * 幂等。**必须在 syscall_init() 之后**调用。
 *
 * 注意: 它内部会调 exec_init(), 所以 kmain **不需要**再单独调一次 exec_init()
 * (重复调用无害 —— 两个都是幂等的 —— 但没必要)。
 * 没有人调用它的话, 23/24/25 全是 -ENOSYS, 而那种"什么都没发生"的失败最难查。
 */
void proc_init(void);

/* ===========================================================================
 * 用户态内存访问 (uaccess.c) —— 阶段 4
 * ===========================================================================
 * 这三个函数是"内核安全地碰用户内存"的唯一入口。系统调用实现**必须**用它们,
 * 不许直接解引用用户给的指针。
 *
 * 校验规则 (全部满足才拷贝, 否则返回 BANIX_EFAULT):
 *   1. n == 0 -> 直接成功;
 *   2. 指针加法不回绕;
 *   3. 整段落在用户半区 ([VSPACE_MIN_ADDR, VSPACE_USER_TOP)), 低页 0 一律拒绝
 *      (用于抓住 NULL 解引用);
 *   4. **逐页** 在 sched_current()->vspace 里查得到、且带 PTE_USER
 *      (copy_to_user 还要求 PTE_WRITE)。
 *
 * 任一页不合规就返回 BANIX_EFAULT, **绝不 panic、绝不部分写入后静默成功**。
 * 当前线程没有 vspace (纯内核线程) 时一律 EFAULT。
 * 返回 0 成功, 否则负错误码。
 *
 * 【阶段 7 起: 预校验 + fixup 双保险, 两者都要有】
 *   上面的逐页校验是**快路径**: 它在拷贝之前就挡掉绝大多数非法指针, 并给出确定的
 *   "一个字节都不写"语义。
 *   但"校验通过"**不等于**"拷贝期间不会缺页": 另一个线程可能 unmap 这一页, 或者
 *   按需分页/将来的 COW 让页表在校验之后才变化。所以真正的拷贝走
 *   `src/kernel/arch/x86_64/uaccess_copy.S` —— 它带 `__ex_table` (fixup) 条目;
 *   拷贝中若发生 #PF, 缺页处理函数把返回地址改到恢复点, 让拷贝返回 -EFAULT
 *   而不是崩掉内核。见 kernel/pf.h 与 kernel/extable.h。
 */
int copy_from_user(void *dst, const void *user_src, size_t n);
int copy_to_user(void *user_dst, const void *src, size_t n);

/*
 * 从用户态拷一个以 NUL 结尾的字符串到内核缓冲。
 *
 * 【校验方式与 copy_from_user 不同 —— 这是有意为之, 别再改回整段校验】
 *   本函数**逐字节往前走, 每进入一个新页先校验该页**, 遇到 NUL 就结束; 也就是
 *   **只要求"实际读到的那一段"合规**, 不要求 `[user_src, user_src+max)` 整段已映射。
 *
 *   为什么: 一个有 NUL 结尾的字符串**合法地结束在映射区尾部**(例如进程栈顶页的末尾)
 *   是正常情形。若预先校验整个 max 窗口, 这类字符串会因为"后面还有未映射页"被拒。
 *   这个错误真发生过: `SYS_spawn` 把 argv 字符串从栈顶页页尾往低地址摆, shell 拿到
 *   的脚本路径指针靠近 `0x7ffff000`, `+256` 越过映射区 ⇒ `SYS_open` 返回 EFAULT,
 *   而用户态自己能正常读那个字符串 (所以 shell 打得出路径)。规格错在文档, 不在调用方。
 *
 * 规则:
 *   1. max == 0 或 dst == NULL -> BANIX_EINVAL;
 *   2. **起始字节**必须落在合法用户页且带 PTE_USER, 否则 BANIX_EFAULT
 *      (低页 0 与 NULL 一律拒 —— 用来抓住 NULL 解引用);
 *   3. 每跨进一个新页先校验该页; 校验不过立刻 EFAULT, **绝不读未校验的字节**
 *      (正常路径因此不会 #PF; 校验与读取之间页表若被改动, 由上面的 fixup 兜底);
 *   4. 遇 NUL -> 成功;
 *   5. 走满 max 字节仍无 NUL -> 截断, dst[max-1] = '\0', 仍返回成功;
 *   6. 目标缓冲恒以 NUL 结尾。
 *
 * 对照: `copy_from_user` / `copy_to_user` 是"拷贝 n 字节", 它们的**整段**校验是对的,
 * 不放宽。
 */
int copy_str_from_user(char *dst, const char *user_src, size_t max);

/* ---------------------------------------------------------------------------
 * 阶段 7: uaccess 的**汇编后端** (src/kernel/arch/x86_64/uaccess_copy.S)
 * ---------------------------------------------------------------------------
 * 带 __ex_table fixup 记录的实际拷贝原语。**一般不该直接调用** —— 请用上面三个
 * C 入口 (它们先做便宜的预校验, 再调这里)。
 *
 * 直接调用它的**唯一合理场合是自测**: 它绕过 C 侧预校验, 于是能**确定性地**触发
 * 一次真实的 #PF 并验证整条 fixup 链 (asm -> #PF -> extable_lookup -> 恢复成
 * -EFAULT)。走 copy_from_user 时, "校验通过之后页才变得不可用"只能靠竞态发生,
 * 所以那条路径在测试里无法稳定复现 —— 这正是需要一个可直调入口的原因。
 *
 * 返回: uaccess_copy_asm -> 0 成功 / -BANIX_EFAULT;
 *       uaccess_copy_str_asm -> 长度(不含 NUL) / -BANIX_EFAULT。
 */
long uaccess_copy_asm(void *dst, const void *usrc, size_t n);
long uaccess_copy_str_asm(char *dst, const char *usrc, size_t max);

#endif /* BANIX_KERNEL_SYSCALL_K_H */
