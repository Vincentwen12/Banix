#ifndef BANIX_KERNEL_REAP_H
#define BANIX_KERNEL_REAP_H

/*
 * ============================ 线程资源回收 (阶段 4 引入, 后续阶段扩展) ============================
 *
 * 【为什么需要单独一层】
 * 线程退出时要释放的东西跨越多个模块, 而且各阶段的模块不同:
 *   阶段 3: 只有内核栈与 TCB            (由 sched.c 自己释放)
 *   阶段 4: 再加用户地址空间 (vspace)
 *   阶段 5: 再加 fd 表, 之后还要 vfs_reap() 做延迟删除的收尾
 *
 * 如果让 sched.c (阶段 3 的文件) 直接去调 vspace_destroy/vfs_fdtable_destroy,
 * 它就变成"阶段 3 依赖阶段 4/5 的符号" —— 阶段 3 单独链接会失败, 分层被破坏。
 *
 * 于是一律走**弱引用钩子**: sched.c 里只有一句
 *     extern void banix_reap_thread_resources(struct kthread *) __attribute__((weak));
 *     if (banix_reap_thread_resources) banix_reap_thread_resources(t);
 * (与本仓库既有做法一致: waitqueue.c weak 引 sched_current_token,
 *  crashdump.c weak 引 paging_translate)。
 * 于是:
 *   - 阶段 3 单独链接时该符号解析为 0, 直接跳过 -> 不回归;
 *   - sched.c 只在阶段 4 被改**一次**, 以后永不再改;
 *   - 阶段 5/6 要扩展回收范围, 只改本文件对应的 reap.c。
 *
 * 【谁调用它 —— 这一条是硬性安全约束】
 * 只能在**不是该死线程自己**的上下文里调:
 *     1) kthread_join() 的 join 者
 *     2) idle 的回收循环 (只处理 KT_DEAD && reapable 的孤儿线程)
 *
 * 原因: 被销毁的 vspace 可能正是某个 CR3 的内容。vspace_destroy() 要释放根页表,
 * 若在"自己正跑在这个地址空间上"的上下文里释放, 下一次 TLB 未命中/page walk
 * 就会读已回收内存 -> 三重故障, 连现场都留不下。
 * 上述两个调用者都运行在**别的**地址空间 (自己的 vspace 或内核空间), 天然安全。
 *
 * 【回收顺序 —— 每一步都有实验证明的必要性, 不可调换】
 *     0. driver_reap_owner(t->vspace) + driver_reap_owner_tid(t->id)
 *                                    —— **必须最先**: 吊销属于这个线程的驱动条目。
 *        吊销是按 vspace 指针认领的, 而第 1 步之后那个指针要么悬垂、要么已被下一个
 *        进程复用 —— 后者会让"吊销"去清掉**新进程**的条目 (实测: 改序后钩子读到的是
 *        新拥有者的 pml4_phys)。这是 driver.c 那三条闸"检测复用"之外的**根因修复**。
 *     1. vspace_destroy(t->vspace)     —— 拆地址空间
 *     2. vfs_fdtable_destroy(t->fds)   —— 关 fd (递减 file/inode 引用计数)
 *     3. vfs_dentry_put(t->cwd)        —— 放掉 cwd 那份 dentry 引用
 *     4. vfs_reap()                    —— 收尾延迟删除 (nlink==0 && refcount==0)
 *     5. sched_orphan_children(t->id)  —— **阶段 7**: 把本线程的**僵尸**子进程
 *        交给 idle 回收。fork 出来的子进程 reapable=false (必须由父 wait 回收),
 *        所以父先死时那些僵尸就没人管了 —— 每漏一次就泄漏一个 TCB + 内核栈。
 *        活着的子进程不受影响 (它们继续跑, 成为无父进程, getppid 返回 0)。
 *     6. 内核栈 (stack_owned 时) 与 TCB —— 由 sched.c 在本钩子返回后释放
 *
 * 【为什么必须是这个顺序 —— 三条都是"去掉/改序"实验证明的, 不是推理】
 *   - 第 2 步必须在第 4 步之前: fd 表里还挂着 file/inode 引用, 不关掉引用计数永不
 *     归零, vfs_reap() 就收不到东西。**实测对照**: 把 fd 销毁挪到 reap 之后, 一个
 *     "已 unlink 但仍打开"的文件, 它的数据页与 inode 全部留在 PMM/kheap 里; 补一次
 *     vfs_reap() 立刻收干净 ⇒ 纯顺序依赖。
 *   - 第 3 步不可省略: cwd 若指向一个已被 unlink/rmdir 的目录, 它的 dentry 引用不减,
 *     dentry 与 inode 会双双卡在 refcount==1, 永远不进 vfs_reap()。**实测对照**:
 *     删掉这一句, kheap 不回基线且 dentry/inode 引用计数各卡 1。
 *   - 第 0 步必须最先, 理由见上。
 *
 * 【一条隐含前提, 将来会变的就它】
 *   第 1 步 (拆 vspace) 排在第 2 步 (关 fd) 之前, **只有在"所有 fops->close 都不访问
 *   用户内存"时才安全**。今天 ramfs / ext2 / pipe / console 的 close 都不碰用户地址
 *   空间 (实验也确认关 fd 与 vspace 无关)。**将来若出现 close 需要访问用户页**
 *   (异步写刷用户缓冲、设备 DMA 到用户页……), 这个顺序就必须翻转成"先关 fd 再拆
 *   vspace", 否则会踩空。
 * =============================================================================================
 */

struct kthread;

/*
 * 释放该线程持有的、由上层模块管理的资源 (vspace / fd 表 / 延迟删除收尾)。
 * 由 src/kernel/reap.c (Lead 独占) 实现, 随阶段扩展其内容。
 * 不得释放线程自己的内核栈与 TCB —— 那两样归 sched.c。
 */
void banix_reap_thread_resources(struct kthread *t);

#endif /* BANIX_KERNEL_REAP_H */
