/*
 * Banix -- IDE 盘 ext2 根接线 (task-75) 的对外接口
 *
 * 实现与全部设计理由见 ext2root.c 的文件头 (为什么不是"换成 ext2 根"、只读与
 * overlay 的分工、分级失败的边界)。
 */
#ifndef BANIX_KERNEL_FS_EXT2ROOT_H
#define BANIX_KERNEL_FS_EXT2ROOT_H

/*
 * 探测 ATA 盘上的 ext2 并把它的顶层目录 (/usr /lib /lib64 /etc) 接进根命名空间,
 * 同时保证 /tmp /dev /home /root /var /var/run 可写 (在 tmpfs 根上)。
 *
 * 返回 BANIX_OK          : 至少一个目录已挂上 (已打印可断言的 `[ext2root] mounted ...`)
 * 返回负错误码           : 无盘/非 ext2/挂载失败 —— 根保持 tmpfs+initramfs, 调用方继续启动
 *
 * 绝不 panic; 无候选时一行都不打印 (保持无盘启动日志逐字不变)。
 * 必须在 vfs_bringup() 之后、intr_enable() 之前调用 (ATA 驱动是纯轮询、不取锁)。
 */
int ext2root_bringup(void);

/*
 * 保证可写路径存在 (/tmp /dev /home /root /var /var/run), 它们落在 tmpfs 根上 ——
 * 磁盘 ext2 是只读的, python3 写 __pycache__/临时文件必须走这里。
 *
 * **必须在自检之后调用** (init_proc 侧): 现有 `selftest vfs` 自己会
 * vfs_mkdir("/tmp") 并要求返回成功, 谁先建过 /tmp 就会让它拿到 EEXIST 而判 FAIL。
 * 本函数与 ext2root_bringup() 挂载成功与否无关: 无盘启动同样需要有可写的 /tmp。
 * 幂等 (EEXIST 当作成功), 不 panic, 不打印成功路径。
 */
void ext2root_overlay_tmpfs(void);

#endif /* BANIX_KERNEL_FS_EXT2ROOT_H */
