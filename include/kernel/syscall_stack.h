#ifndef BANIX_KERNEL_SYSCALL_STACK_H
#define BANIX_KERNEL_SYSCALL_STACK_H

/*
 * 每线程 Linux syscall 栈的尺寸 + 栈底哨兵魔数。
 *
 * **单一来源**: 分配方 (src/kernel/sched/sched.c) 与检查方
 * (src/kernel/arch/x86_64/syscall_entry.S) 都从这个头文件取值。两边各写一份常量迟早会分叉
 * —— 本项目已经多次咬过"同一契约两份实现"这一类 (extable 宏、kprintf 格式支持集、
 * fd 表约定、指纹口径)。所以尺寸与魔数**只在这里定义一次**。
 *
 * ------------------------------ 尺寸依据 (实测) ------------------------------
 * 用 `-fstack-usage` 编译链上各 TU (-O2, 与内核完全同旗标) 量到的帧大小:
 *
 *   最深一条 Linux 号位链 (munmap):
 *     linux_syscall_dispatch .................. 128 B   [dynamic,bounded]
 *     vspace_unmap .............................  8 B   [static]
 *     pmm_free_page ............................ 32 B   [static]
 *     其中会走到的 kprintf 分支:
 *       kprintf ............................... 112 B   [static]
 *       kvprintf ............................. 1168 B   [dynamic,bounded]  <- 单项最大
 *     ---- 最坏合计约 1.6 KiB
 *
 * 其它深帧都不在 syscall 栈上: `vspace_selftest_file_map` 4352 B 属自测函数 (跑在线程内核栈),
 * `linux_read/write` 约 576/592 B —— 即使把这两个也算进来, 合计仍不到 2.3 KiB。
 *
 * ⇒ **16 KiB 已有约 10 倍余量**, 所以这里**保持 16 KiB**: 盲目扩大并不能修掉任何已定位的缺陷,
 *   只会把"真凶是谁"藏得更深 (而且会让溢出的哨兵更难触发)。
 *   若将来某条链的实测峰值逼近此值, **只改这一行** —— sched.c 的分配与 .S 的检查会同时跟着变。
 * ---------------------------- 什么是"栈底" ----------------------------
 * per-thread 栈布置: [syscall_stack, syscall_stack + SYSCALL_STACK_SIZE)。
 * %rsp 从**高地址** (stack_top) 开始向**低地址**增长, 所以栈底 = syscall_stack 本身。
 */
#define SYSCALL_STACK_SIZE      16384u

/*
 * 栈底哨兵: 入口**每次**进入时把它写到栈的最低一个字 (syscall_stack[0]), 派发返回后校验。
 *
 * 注意: 哨兵占用栈最低的 8 字节 ⇒ **可用栈深度 = SYSCALL_STACK_SIZE - 8**。这是一笔有意的
 * 交换: 用 8 字节换"溢出可被当场发现"。
 * (与本文件无关的一处同名数字: syscall_entry.S 里早期静态栈的 `.skip 16384` —— 那是入口在
 *  切到 per-thread 栈**之前**用的暂存栈, 与这里的 per-thread 尺寸是两件事, 刻意不共用。)
 *
 * 为什么必须"响亮失败": 静默的 syscall 栈溢出会冲掉返回地址 (本项目观测到的形状是返回地址
 * **高 32 位被清零** ⇒ 内核在**无关函数**里取指 #PF, cr2 与 rip 只差高 32 位), 定位这一族
 * 问题花了很久。有了哨兵, 同类问题从"考古"变成"一眼": 日志直接写出是哪个线程、栈底/栈顶、
 * 期望值与实际值, 并且**显式终止该线程**, 绝不回到已被写坏的栈上继续跑。
 */
#define SYSCALL_STACK_SENTINEL  0x5A5A5A5A5A5A5A5A

#endif /* BANIX_KERNEL_SYSCALL_STACK_H */
