#ifndef BANIX_KERNEL_FS_PIPE_H
#define BANIX_KERNEL_FS_PIPE_H

#include <kernel/vfs.h>

/*
 * ============================ 匿名管道 (阶段 5) ============================
 *
 * 语义 (Unix 管道的最小可用集):
 *   read : 有数据就返回已读字节数 (**部分读**, 不要求读满);
 *          空 + 仍有写者 -> 阻塞(带超时); 空 + 写者全关 -> 返回 0 (EOF)。
 *   write: 有空间就写入并返回已写字节数 (**部分写**);
 *          满 + 仍有读者 -> 阻塞(带超时); 读者全关 -> BANIX_EPIPE。
 *   阻塞超时 -> BANIX_EAGAIN (阶段 5 的 wait_event_timeout 带超时, 不做无限等待)。
 *   O_NONBLOCK   -> 不可用立即 BANIX_EAGAIN, 一次都不睡。
 *   seek         -> BANIX_ESPIPE。
 *   方向不符     -> BANIX_EBADF (读端 write / 写端 read)。
 *
 * 阻塞实现: 复用阶段 3 的 wait_queue, 线程真的 KT_SLEEPING 让出 CPU;
 *   **两端关闭时唤醒对端**:
 *     最后一个写者关闭 -> wake_all(读队列) -> 读端看到 EOF 而不是永久挂起;
 *     最后一个读者关闭 -> wake_all(写队列) -> 写端立刻得到 BANIX_EPIPE。
 *
 * 生命周期与 nlink 的选择:
 *   管道**不占任何目录项**, 因此 inode->nlink 恒为 0 (不是"合成值": 合成一个 1
 *   会让 VFS 的延迟删除判定以为还有名字指向它)。inode 的引用由两个 struct file 各
 *   持一份, 所以 refcount 归零只会发生在两端都被 vfs_close 关闭之后 —— 与
 *   vfs.h 的 "nlink==0 && refcount==0 才释放" 配合得刚刚好。
 *   环形缓冲与管道对象本身由 pipe.c 自己回收: 最后一个打开端关闭时释放;
 *   **若有阻塞中的操作, 那个操作持一份临时引用**, 于是管道对象活到它醒来返回为止
 *   —— 否则"关端唤醒对端"就会把对端正踩着的队列释放掉 (use-after-free)。
 * =======================================================================
 */

/* 环形缓冲容量 (字节)。写满就阻塞/部分写。 */
#define PIPE_BUF_SIZE 4096u

/*
 * 阻塞等待的超时 (tick)。阶段 5 不做无限等待: 超时返回 BANIX_EAGAIN。
 * 100 Hz 下 1000 tick ≈ 10 s; 取这个值是为了"真挂住了也不会把系统永久卡死",
 * 同时远大于正常交互的等待时间。
 */
#define PIPE_WAIT_TIMEOUT_TICKS 1000u

/*
 * 造一个匿名管道: 一个 VFS_PIPE inode + 两个 struct file (读端/写端)。
 * 两端**各自的 fops 覆盖 inode 的** —— 同一个 inode 上区分读写方向就是靠这一点。
 * 成功返回 BANIX_OK 并写 *read_end / *write_end (调用方负责把它们装进 fd 表);
 * 失败返回负错误码且两个输出参数都置 NULL。
 * 依赖: kheap_init() 与 vfs_init() 已经完成。
 */
int pipe_create(struct file **read_end, struct file **write_end);

#endif /* BANIX_KERNEL_FS_PIPE_H */
