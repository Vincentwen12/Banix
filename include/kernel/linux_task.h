#ifndef BANIX_KERNEL_LINUX_TASK_H
#define BANIX_KERNEL_LINUX_TASK_H

#include <stdint.h>

/*
 * ============ Linux ABI / L1 的"任务与线程"类系统调用 (阶段 7) ============
 *
 * 本头文件 + src/kernel/linux/linux_task.c 由 acpi-madt 独占; `linux_syscall.c` 与
 * `syscall_entry.S` 归 arch-cpu。**dispatch 侧按下面这四个签名调用** (冻结):
 *
 *      long linux_arch_prctl(uint64_t code, uint64_t addr);          (nr 158)
 *      long linux_futex(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout);
 *                                                                    (nr 202)
 *      long linux_set_tid_address(uint64_t tidptr);                   (nr 218)
 *      long linux_set_robust_list(uint64_t head, uint64_t len);       (nr 273)
 *
 * (号位写在括号里而不是嵌注释: **块注释里出现 `*`+`/` 会提前结束注释**, 这个坑本
 *  文件第一版就踩了一次 —— 满仓的中文块注释里尤其容易忘。)
 *
 * 约定: **成功非负, 失败一律负 Linux errno** (例如 `-(long)LINUX_EINVAL`), 绝不 panic。
 * 号位宏由 arch-cpu 追加在 `include/banix/linux.h` (本文件不改那个头)。
 *
 * ---------------------------------------------------------------------------
 * fs_base / gs_base: per-task 挂在哪
 * ---------------------------------------------------------------------------
 * `docs/linux-abi.md` 的实测结论要求 fs_base/gs_base **按任务保存** (否则阻塞型
 * syscall 期间别的任务改写 MSR, 回来后 `%fs:0x28` 会落到别人的 TLS ⇒ #PF), 并且
 * **每次回用户态前由 arch-cpu 的返回路径恢复 MSR**。
 *
 * 现阶段 `struct kthread` 里**还没有** fs_base/gs_base 字段 (那是 arch-cpu 的范围,
 * 他正在加)。为了让两边能立刻对接, 本模块自己维护一张 **按 tid 索引的小表**, 并提供
 * 下面这组**冻结访问器**: arch-cpu 的 `syscall_restore_msrs()` 只要调
 * `linux_task_fs_base(linux_task_current_tid())` / `_gs_base(...)` 即可, 不需要知道
 * 表的存在。
 *
 * 【将来换到 TCB 字段时】把本文件的三个访问器实现改成读写 `struct kthread` 的字段即可,
 * **调用方 (arch-cpu) 一行都不用改** —— 这就是把访问器冻结出来的意义。
 * 【fork 继承】调 `linux_task_fork_inherit(parent_tid, child_tid)` (由 arch-cpu 在
 * fork 的成功路径上调用; 不调则该子任务 fs/gs base 为 0, 等价于"干净的新任务")。
 */

/*
 * Linux errno: **唯一来源是 include/banix/linux.h** (L1b 收口)。本头曾经用 #ifndef 守卫
 * 兜底自己定义 `LINUX_EAGAIN 11u`; arch-cpu 已在 banix/linux.h 补上 (有符号 11), 所以
 * 这里改为直接 include —— 守卫式定义在"本头先于 banix/linux.h 被包含"时仍会先定义成
 * 11u, 随后再撞一次重复定义, 是**顺序相关**的隐患, 不如只留一个来源。
 */
#include <banix/linux.h>

/* ---------- 冻结: 子系统调用实现 (dispatch 用) ---------- */
long linux_arch_prctl(uint64_t code, uint64_t addr);
long linux_futex(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout);
long linux_set_tid_address(uint64_t tidptr);
long linux_set_robust_list(uint64_t head, uint64_t len);

/* ---------- 冻结: per-task fs/gs base 访问器 (arch-cpu 返回路径用) ---------- */
uint32_t linux_task_current_tid(void);
uint64_t linux_task_fs_base(uint32_t tid);
uint64_t linux_task_gs_base(uint32_t tid);
void     linux_task_set_fs_base(uint32_t tid, uint64_t v);
void     linux_task_set_gs_base(uint32_t tid, uint64_t v);
void     linux_task_fork_inherit(uint32_t parent_tid, uint32_t child_tid);

/* ---------- 架构固定 MSR (单一来源, 别在别处再写字面量) ---------- */
/*
 * MSR_FS_BASE: AMD/Intel 架构固定值。原来 `0xC0000100u` 在**两处**各写了一遍
 * (本模块的 exec 路径与 arch 的 syscall 返回路径), 本阶段已被"同一个数散落多处、
 * 改了一处"咬过多次 ⇒ 收在这里当**唯一定义处**。别处用 `#ifndef` 兜底即可。
 * (MSR_GS_BASE = 0xC0000101 目前没人写; 真要写时也放这里, 保持一处。)
 */
#ifndef MSR_FS_BASE
#define MSR_FS_BASE 0xC0000100u
#endif

/* ---------- arch_prctl 的 code (Linux x86-64 数值, 别改) ---------- */
#define LINUX_ARCH_SET_GS 0x1001u
#define LINUX_ARCH_SET_FS 0x1002u
#define LINUX_ARCH_GET_FS 0x1003u
#define LINUX_ARCH_GET_GS 0x1004u

/* ---------- futex op (只支持这两个 + 私有位) ---------- */
#define LINUX_FUTEX_WAIT 0u
#define LINUX_FUTEX_WAKE 1u

#endif /* BANIX_KERNEL_LINUX_TASK_H */
