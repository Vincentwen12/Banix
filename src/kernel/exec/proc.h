#ifndef BANIX_EXEC_PROC_H
#define BANIX_EXEC_PROC_H

#include <stddef.h>
#include <stdint.h>

#include <kernel/exec.h>

/*
 * ============================ 进程系统调用内核侧 (阶段 6) ============================
 *
 * SYS_exec(23) / SYS_spawn(24) / SYS_waitpid(25) 的实现。号位与语义见
 * include/banix/syscall.h。三个函数**签名与 syscall_fn_t 完全一致**, 所以
 * proc_init() 里可以直接 syscall_register() 挂上去 (见 syscall_k.h 的扩展点)。
 *
 * 【怎么接进内核】kmain 里在 syscall_init() 之后调用一次:
 *
 *      extern void proc_init(void);      // 与 init_proc.c 里 syscall_set_initial_brk
 *      ...                               // 同一个"extern 声明"惯例
 *      proc_init();
 *
 * 它做两件事: exec_init() 注册可执行格式 ("bex" -> "elf"), 然后注册 23/24/25 三个号位。
 * 不调用 proc_init() 的后果: 23/24/25 查表为空 => 一律 -ENOSYS。
 * (本文件放在 src/kernel/exec/ 下而不是 include/kernel/, 是为了守住 task-32 的写盘范围;
 *  对外只需要一个 proc_init 的 extern 声明, 见上。)
 *
 * ---------------------------- 本模块的语义 (阶段 6) ----------------------------
 * SYS_spawn(path, argv, envp) -> **子进程退出码** (阻塞):
 *   先把镜像装进新的 vspace, 再把 argv 摆到子进程栈顶, 再建 fd 表 (只继承 0/1/2),
 *   再**关抢占**建线程并挂 fds/cwd, 最后 kthread_join 阻塞等它结束。任何一步失败都
 *   原样回滚, 绝不留半个子进程 (argv 的校验与摆栈都在建线程**之前**)。
 *   argv: NULL 表示无参数 (argc=0, 栈上 [0][NULL][NULL]); 非 NULL 时按 banix/bex.h 的
 *   栈契约摆在 [VSPACE_STACK_TOP-4096, VSPACE_STACK_TOP) 这一页里:
 *       RSP+0=argc, RSP+8=argv[0..argc-1], RSP+8*(argc+1)=NULL, RSP+8*(argc+2)=NULL(envp)
 *   上限: argc <= 32, 单串 <= 256 字节, 所有字符串总字节 <= 4096; **argv 的任何问题
 *   (含其中指针不可读) 一律 -BANIX_EINVAL**。
 *
 *   envp: **阶段 7 起与 argv 完全同一套** (同一份 strvec_parse / args_place, 同样的
 *   上限, 同样"任何问题一律 -EINVAL")。这里曾经是"非 NULL -> -ENOSYS"的占位实现。
 *   布局: envp 的**本体**紧跟在 argv 的终止 NULL 之后, 即
 *       envp = argv + 8*(argc+1)          (与 user/lib/start.S:36-38 逐字一致)
 *   这条是**两个文件之间的契约: 改一边必须同时改另一边**。
 *   另注意"任何问题一律 EINVAL"是**有意的**、与 path 的 EFAULT 不同 —— 后来人
 *   不要"顺手统一"成 EFAULT。
 *
 * SYS_exec(path, argv, envp) (成功不返回):
 *   新映像先装进**新的** vspace —— 装载失败时当前进程毫发无损 (这是"先装好再切"的关键);
 *   成功后才切 CR3、销毁旧 vspace、user_enter() 进新入口。argv/envp 语义与 spawn 相同
 *   (argv 读的是**当前**进程的内存, 写在切换之前完成)。
 *
 * SYS_waitpid(pid, status_ptr, options) -> 被回收孩子的 tid, 没有孩子 -> -BANIX_ECHILD:
 *   阶段 6 的 spawn 是**阻塞**的, 所以父亲能调用 waitpid 时孩子**一定已经结束**:
 *   这里只做"查已结束的孩子并把状态写回" (不阻塞等待)。语义:
 *     pid > 0  : 等这一个孩子; pid == -1 : 任意一个孩子;
 *     pid == 0 / pid < -1 : 进程组语义未实现 -> -BANIX_EINVAL;
 *     options != 0 (例如 WNOHANG): 未实现 -> -BANIX_EINVAL;
 *     status_ptr == NULL: 允许 (只要结果, 不要状态);
 *     写入 status 的**就是退出码本身** (与 SYS_spawn 的返回值同一编码, 不做 POSIX 的 <<8 包装)。
 *   每个孩子只能被回收一次: 回收后同一个 pid 再查 -> -BANIX_ECHILD。
 * ==================================================================================
 */

/*
 * 【阶段 7: BANIX_ECHILD 的兜底定义已删除】
 * 它当初存在是因为 error.h 的号位只到 -25 (ESPIPE)。现在 error.h 已经**正式定义**
 * BANIX_ECHILD = -26 (含 banix_strerror 的 "ECHILD" 分支), 于是那个 #ifndef 变成了
 * **惰性的** —— 而惰性的重复定义正是漂移的温床: 哪天 error.h 改了号位, 这里的副本
 * 不会跟着变、也不会报错, 只会让某些路径悄悄用上旧值。
 *
 * 错误码只有**一个**定义点: include/banix/error.h。
 */

/*
 * proc_init() 的**权威声明**在 include/kernel/syscall_k.h (Lead 已加, kmain 已调用),
 * 这里不再重复声明 —— 两处同时声明会触发 -Wredundant-decls。
 * (BANIX_ECHILD 的兜底定义已在阶段 7 删除 —— 理由见上面那一段。)
 */

/*
 * VFS 侧镜像来源 (src/kernel/exec/exec_source_vfs.c): 填好 out->read_all, 让它用
 * vfs_open/vfs_read 把一个文件读进 kmalloc 缓冲 (失败时绝不写出 out_buf)。
 */
void exec_source_vfs(struct exec_source *out);

/* 系统调用实现 (syscall_fn_t 形状; 后三个参数为 ABI 预留, 未使用) */
long sys_exec(uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr,
              uint64_t a3, uint64_t a4, uint64_t a5);
long sys_spawn(uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr,
               uint64_t a3, uint64_t a4, uint64_t a5);
long sys_waitpid(uint64_t pid, uint64_t status_uptr, uint64_t options,
                 uint64_t a3, uint64_t a4, uint64_t a5);

#endif /* BANIX_EXEC_PROC_H */
