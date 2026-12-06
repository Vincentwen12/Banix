/*
 * Banix — 线程资源回收 (阶段 4 引入; 阶段 5/6 在此扩展)
 *
 * 本文件是 sched.c 里那个**弱引用钩子**的实现端:
 *     extern void banix_reap_thread_resources(struct kthread *) __attribute__((weak));
 *
 * 分层的理由、以及"为什么必须在别的上下文里调用"的硬性安全约束, 都写在
 * include/kernel/reap.h 里 —— 请先读那份注释。这里只强调三条:
 *
 *   1. 只能由 **kthread_join() 的 join 者** 或 **idle 的回收循环** 调用。
 *      绝不能在即将退出的线程自己的上下文里销毁自己的 vspace: 那一刻 CR3 还指着
 *      这棵页表, 而 vspace_destroy() 要释放它的**根页**; 释放之后下一次 TLB
 *      未命中/page walk 就会读到已回收的内存, 结果是三重故障, 连一行日志都留不下。
 *
 *   2. 顺序有依赖, 不可调换:
 *        驱动吊销 -> 地址空间 -> fd 表 -> cwd -> vfs_reap() -> 孤儿子进程
 *        -> (由 sched.c 释放) 内核栈与 TCB
 *      因为 fd 表里还挂着 inode 引用, 必须先关 fd 才能让引用计数归零,
 *      vfs_reap() 才有东西可回收。
 *
 *   3. 本函数**不**释放线程的内核栈与 TCB —— 那两样归 sched.c, 在钩子返回之后做。
 *
 * 为什么独立成文件: 阶段 4 只销毁 vspace, 阶段 5 要加 fd 表与延迟删除收尾。
 * 把扩展点集中在这一个文件里, sched.c (阶段 3 的文件) 就**永远不用再改**,
 * 也不会出现"阶段 3 文件依赖阶段 4/5 符号"的倒退。
 */

#include <kernel/reap.h>
#include <kernel/kprintf.h>   /* task-73: VSPACE_LEAK_TRACE 诊断需要 kprintf */

#include <kernel/sched.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>

/*
 * 阶段 6: 驱动表里保存的 `struct vspace *` 必须随拥有者一起吊销。
 *
 * 弱引用(仓库既有风格): driver.c 不在时链接照过, 这里判空跳过。**故意不 include
 * driver.h** —— 那会让"崩溃/回收路径"依赖驱动框架, 层次就倒了。
 *
 * 两个入口的分工:
 *   driver_reap_owner(vs)     —— 按地址空间吊销 (普通用户线程);
 *   driver_reap_owner_tid(id) —— 按 tid 吊销, 给"内核线程 (vspace == NULL)"的条目用。
 *                               否则一次"任何内核线程退出"都会误伤别的内核内驱动。
 */
extern void driver_reap_owner(struct vspace *vs) __attribute__((weak));
extern void driver_reap_owner_tid(uint32_t tid) __attribute__((weak));

/*
 * 阶段 7: 孤儿子进程的接手。弱引用理由同上 —— sched.c 由 sync-core 并行实现,
 * 未落盘时判空跳过 (没有 fork 子进程, 跳过的语义恰好是对的)。
 *
 * 硬化门禁 (-Werror) 收口: sched.h:349 也有一份**强**声明, 所以本地这份会被
 * -Wredundant-decls 判成重复。**删不得** (删了弱属性就丢, 宿主 harness 立刻
 * undefined reference), 所以就地抑制这一条并把原因留在这里。
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern uint32_t sched_orphan_children(uint32_t parent_id) __attribute__((weak));
#pragma GCC diagnostic pop

void banix_reap_thread_resources(struct kthread *t)
{
    if (t == NULL)
        return;

    /* ---- 0) 阶段 6: 吊销这个线程拥有的驱动条目 ----
     * **必须在销毁 vspace 之前**: 吊销是按 vspace 指针认领的, 而 vspace_destroy()
     * 之后那个指针要么悬垂、要么被下一个进程复用 —— 后者正是 sync-core 用
     * [witness] 测出来的那条"ring0 执行任意用户代码"路径 (修复前 vspace 地址被
     * 复用 + 同址可执行 => 旧条目照样被跳进去执行, 实测返回成功、方法跑了 1 次)。
     * 三道闸已经把"复用"挡住; 这里是**从根上**让悬垂条目不存在。
     */
    if (t->vspace != NULL && driver_reap_owner != NULL)
        driver_reap_owner(t->vspace);
    if (driver_reap_owner_tid != NULL)
        driver_reap_owner_tid(t->id);

    /* ---- 1) 拆地址空间 ----
     * vspace_destroy() 会释放用户半区 (PML4[0..255]) 的全部中间层页表页与已映射的
     * 用户数据页, 再释放根表页本身; 内核半区是各进程共享的, 它绝不触碰。
     *
     * task-73 的**泄漏实验** (默认关, $env:BANIX_DIAG='VSPACE_LEAK_TRACE' -> -DVSPACE_LEAK_TRACE):
     * 跳过销毁、只把指针置空 —— 若 panic 消失并打印出 `[linux] spawn(...) rc=...`,
     * 根因就确定在"回收地址空间"这条路径上 (而不是 spawn/ld.so 本身)。
     * 这是**诊断**, 不是修法: 带 trace 的构建永不作为验收表。
     */
    if (t->vspace != NULL) {
#ifdef VSPACE_LEAK_TRACE
        kprintf("reap: VSPACE_LEAK_TRACE: skipping vspace_destroy(tid=%u pml4=0x%llx) "
                "-- leak on purpose, diagnosis only\n",
                (unsigned)t->id, (unsigned long long)t->vspace->pml4_phys);
        t->vspace = NULL;
#else
        vspace_destroy(t->vspace);
        t->vspace = NULL;          /* 置空, 防止任何路径二次释放 */
#endif
    }

    /* ---- 2) 阶段 5: 关 fd 表 ----
     * 逐项 close, 递减 file 与 inode 的 refcount。顺序在 vspace 之后、vfs_reap()
     * 之前: fd 表里还挂着 inode 引用, 必须先放开, vfs_reap() 才有东西可回收。
     */
    if (t->fds != NULL) {
        vfs_fdtable_destroy(t->fds);
        t->fds = NULL;
    }

    /* cwd 那份引用同样要先放掉 —— 否则"cwd 指向一个已被 unlink 的目录"时,
     * 那个 dentry/inode 永远达不到 refcount==0, vfs_reap() 也收不掉它。 */
    if (t->cwd != NULL) {
        vfs_dentry_put(t->cwd);
        t->cwd = NULL;
    }

    /* ---- 3) 阶段 5: 延迟删除的收尾 ----
     * nlink==0 && refcount==0 的 inode 在这里真正释放 (调 fs 的 evict)。
     * 必须在关掉 fd 表与 cwd 之后, 见 include/kernel/reap.h 的顺序要求。
     */
    vfs_reap();

    /* ---- 5) 阶段 7: 把本线程的**僵尸子进程**交给 idle ----
     * fork 出来的子进程 reapable=false (必须由父进程 wait 回收), 所以父先死时
     * 那些僵尸就再没人管了 —— 每漏一次泄漏一个 TCB + 内核栈。
     * `sched_orphan_children` 只动 KT_DEAD 的子进程: 活着的子进程继续跑, 只是
     * 变成无父 (getppid 返回 0)。
     *
     * 弱引用 (与 driver_reap_owner 同一风格): sched.c 还没落盘这个函数时链接照过,
     * 这里判空跳过 —— 阶段 7 的实现是并行进行的, 不能让回收路径卡住整棵树的构建。
     * 落盘后弱引用会解析到强定义, 行为自动生效。
     */
    if (sched_orphan_children != NULL)
        (void)sched_orphan_children(t->id);

    /* 用户态相关的簿记一并清掉, 免得残留的半截状态被别的路径读到 */
    t->user_entry = 0;
    t->user_stack_top = 0;
}
