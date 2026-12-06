#ifndef BANIX_KERNEL_FS_RAMFS_H
#define BANIX_KERNEL_FS_RAMFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct inode;

/*
 * ============================ ramfs / tmpfs / initramfs (阶段 5) ============================
 *
 * **一份实现同时当 ramfs 与 tmpfs**: 区别只在挂载标志 —— `vfs_mount(..., VFS_MS_RDONLY)`
 * 挂出来的就是只读的 ramfs, 不带该标志就是可写的 tmpfs。没有"两份代码"。
 * 只读挂载上**所有 VFS 可见的写操作** (create / unlink / mkdir / rmdir / write)
 * 一律返回 `BANIX_EROFS`。
 *
 * ------------------------------------------------------------------ 只读状态从哪来
 * `ramfs_create_root()` 在 `vfs_mount()` **之前**被调用, 那时挂载标志还不存在, 所以
 * 判定分三级 (`inode_is_ro()`, 见 ramfs.c):
 *   1. 根 inode: `inode->sb->flags & VFS_MS_RDONLY` (vfs_mount 会填 sb);
 *   2. 子项: `inode->sb` 通常是 NULL, 于是看 priv 里**从父目录继承来的 mount 指针**
 *      —— 这是**动态**的, 所以 remount -o ro 之后, 已经打开的 fd 再写也会立刻 EROFS;
 *   3. 还没挂载就建好的 inode: 退回"创建时从父目录继承的只读快照"兜底。
 * 本工程的时序是"先建根、再挂载、再解包", 所以 1/2 覆盖全部实际路径。
 *
 * ------------------------------------------------------------------ 数据表示 (inode->priv)
 * 每个 inode 一个 `struct ramfs_priv` (见 ramfs.c):
 *   - 目录: 一条**按创建顺序**的子项链 (只存 dentry —— 名字在 dentry->name, inode 在
 *     dentry->inode)。readdir 的"条目序号"就是这个链的下标; 顺序即创建顺序。
 *     **readdir 会先合成两个固有条目** (与 ext2 的真实条目、POSIX 的 `ls -a` 一致):
 *       序号 0 -> "."  (本目录自身, ino = 该目录 ino, type = BANIX_S_IFDIR)
 *       序号 1 -> ".." (父目录; **根目录的 ".." 指向自身**, POSIX 规定)
 *       序号 2.. 才是真实子项 (顺序 = 创建顺序)。
 *     路径解析里的 "."/".." 由 VFS 的 path.c 处理, 与本列表无关。
 *   - 文件: **连续缓冲**: `len` = 有效字节, `cap` = 容量。
 *       cap <  4096  -> 缓冲来自 kheap (kmalloc), 分配时整块清零 (绝不把堆里的旧数据
 *                       漏给用户态);
 *       cap >= 4096  -> 缓冲来自 pmm_alloc_pages (PMM 保证已清零), 用 HHDM 别名访问。
 *     扩容按几何增长; 从 kheap 迁到 PMM 时先拷贝再释放旧缓冲; 缩小时把尾巴清零
 *     (免得"缩短再写回"把旧内容读出来)。
 *   连续缓冲而不是块链: 阶段 5 的文件都很小, 读写/seek 只需一次 memcpy, 没有
 *   "块链遍历 + 跨块拼接"那类容易写错的地方。
 *
 * ------------------------------------------------------------------ 与 VFS 的分工 (vfs.h 的冻结契约)
 *   - inode/dentry 一律通过 `vfs_inode_alloc` / `vfs_dentry_alloc` 分配 (不自己 malloc)。
 *   - 引用计数: `vfs_inode_alloc` 给 refcount=1 (调用者那份)、nlink=0, 所以本文件建项时
 *     `in->nlink = 1`, 建完 dentry (它对 inode 取一次引用) 之后 `vfs_inode_put(in)`
 *     放掉 alloc 那份 —— 此后由 dentry 持有。refcount 别的地方一概不碰。
 *   - **dentry 树由 VFS 独占维护**: 本文件 `vfs_dentry_alloc(name, in, NULL)` (parent 传
 *     NULL, 挂链归 VFS), 并且 unlink/rmdir **从不调用 `vfs_dentry_detach`** —— 它们只做
 *     "摘掉自己目录链里的那一项 + nlink 递减", 子 dentry 由 VFS 在 iops 返回 0 之后摘。
 *     为了根本不需要 detach, 本文件把 dentry 的创建放在**最后一个可能失败的步骤之后**
 *     (见 ramfs.c 的 dir_add): 任何更早的失败都还没有 dentry 要收拾。
 *     **唯一例外是解包回滚**: 解包过程中建的 dentry 从未交给 VFS (VFS 只在 lookup/create
 *     的返回值上挂链), 所以没人会替我们摘; 不摘就会让 dentry 持有的 inode 引用永远不减,
 *     连数据页一起漏掉。因此 `ramfs_unpack` 失败回滚时会自己 `vfs_dentry_detach` 那些
 *     dentry (该函数对未挂链的对象是幂等的), 这与"VFS 摘链"的规则不冲突。
 *   - `nlink` 归 0 时置 `zombie = true`; 数据缓冲与 priv 只在 `iops->evict` 里归还 —— 即
 *     VFS 判定 `nlink == 0 && refcount == 0` 之后。**unlink 一个仍打开的文件不会释放
 *     数据** (延迟删除语义)。
 *   - `file->offset` 归 fops 自己读写 (VFS 不碰); 目录读也由 fops 实现 (填一条
 *     `struct banix_dirent`, offset 当条目序号, 越界返回 0)。
 *
 * ------------------------------------------------------------------ 冻结接口 / 时序
 *     vfs_init();
 *     struct inode *root;
 *     ramfs_create_root(&root);            // 造根目录 inode (不挂载、不建子项)
 *     vfs_mount("/", root, "tmpfs", 0);    // 或者 "ramfs" + VFS_MS_RDONLY
 *     ramfs_unpack(bytes, size, root);     // 解包进**已经挂好**的 root (不要再 vfs_mount)
 * 或者一步到位: `ramfs_mount_initramfs("/", bytes, size, flags)`。
 * ==========================================================================================
 */

/* initramfs 清单魔数 (与 tools/mkinitramfs.py 完全一致, 8 字节, 不含 NUL) */
#define RAMFS_INITRAMFS_MAGIC     "BANIXFS1"
#define RAMFS_INITRAMFS_MAGIC_LEN 8

/* 清单条目类型 */
#define RAMFS_ENTRY_FILE 1u
#define RAMFS_ENTRY_DIR  2u

/* 单条目的固定头长度: u32 type + u32 mode + u64 size + u16 namelen + u16 reserved */
#define RAMFS_ENTRY_HDR_LEN 20u
/* 整个清单的固定头: magic(8) + u32 entry_count */
#define RAMFS_HDR_LEN      12u

/*
 * 造一个 ramfs 的**根目录 inode**: 类型 VFS_DIR、权限 0755、nlink=1、
 * iops 指向 ramfs 自己的目录操作表 (含 evict)、priv 就绪 (空的子项链)。
 * 不挂载、不建任何子项。成功返回 0 并通过 *out 返回 inode (所有权交给调用者,
 * 由它交给 vfs_mount); 失败返回负错误码。
 */
int ramfs_create_root(struct inode **out);

/*
 * 便捷组合: create_root -> vfs_mount -> (可选) unpack。给 kmain 一步调用用。
 *   path   挂载点 ("/" 表示根)
 *   image  NULL 表示只挂载不灌数据
 *   flags  VFS_MS_RDONLY 决定只读态; fs_name 按它取 "ramfs" / "tmpfs"
 * vfs_mount 失败时会把刚建的根 inode 完整回收。unpack 失败时本次建的东西已回滚,
 * 挂载点保留为空目录 (阶段 5 没有 umount), 返回 unpack 的错误码。
 */
int ramfs_mount_initramfs(const char *path, const void *image, size_t size,
                          uint64_t flags);

/*
 * 把 "BANIXFS1" 清单解包进 `root` (必须是 ramfs 目录 inode, 通常是刚挂成 "/" 的那个)。
 *
 * 格式 (全部**小端**, 字段紧凑排列, **没有任何对齐填充**):
 *     头:  magic "BANIXFS1"            8 字节
 *          u32 entry_count
 *     每条: u32 type      1 = 普通文件, 2 = 目录
 *          u32 mode      权限位: **取低 12 位** (u/g/o 的 rwx + setuid/setgid/sticky),
 *                        与 VFS 的 `in->mode = mode & 0x0FFF` 完全一致 —— ramfs 不再
 *                        多加一层 `& 0777`, 否则 setuid/sticky 会被悄悄丢掉。
 *                        其中**可执行位**必须原样保留: 阶段 6 的 spawn/exec 依赖它
 *                        (见 `ramfs_inode_can_exec`)。
 *          u64 size      内容字节数 (目录必须为 0)
 *          u16 namelen   名字长度, 不含 NUL
 *          u16 reserved  必须为 0
 *          name          namelen 字节, 相对路径如 "bin/ls.bex"
 *          content       size 字节 (仅文件)
 *
 * 校验 (与生成器自检同样严格; 格式错误一律在**动树之前**的全量校验遍里拒掉, 零副作用):
 *   - magic; entry_count 与剩余长度自洽 (每条至少 21 字节);
 *   - type 只能是 1/2; reserved 必须为 0; 目录 size 必须为 0;
 *   - namelen ∈ [1, 255]; 名字不以 '/' 开头/结尾、不含 NUL、无空段、无 "."/".." 段、
 *     每段 ≤ VFS_NAME_MAX (255)、组件数 ≤ VFS_PATH_DEPTH_MAX;
 *   - 内容不得越过镜像末尾; 解析完 entry_count 条后**不得有剩余字节**
 *     (与生成器的 `off != len(image)` -> trailing bytes 一致);
 *   - 中间目录自动逐级创建 ("etc/motd" 无需单列 "etc"); 已存在的目录条目幂等
 *     (mode 以清单为准); 文件重名 -> EEXIST; 中途某段是文件 -> ENOTDIR。
 * 错误码: 格式非法 -> EINVAL; 名字过长 -> ENAMETOOLONG; 层级过深 -> ELOOP;
 *        内存/页不足 -> ENOMEM; 树冲突 -> EEXIST / ENOTDIR / EISDIR。
 * 任何失败都回滚本次调用建出来的东西 (含隐式创建的中间目录), 不留半个树, 绝不 panic。
 *
 * 注意: 解包是**挂载期的特权填充**, 不受只读标志限制 (否则"只读挂载的 rootfs 灌
 * initramfs"永远失败)。VFS 可见的写操作仍然在只读挂载上返回 EROFS。
 */
int ramfs_unpack(const void *image, size_t size, struct inode *root);

/*
 * 说明: 归还有两处入口, 都是**挂载期/回收期**调用, 不需要额外导出符号 ——
 *   - 数据缓冲与 priv: ramfs 把 `ramfs_inode_evict()` 填在自己两张 `inode_ops` 表的
 *     `evict` 槽位里 (目录表与普通文件表各一份), 由 VFS 在 nlink==0 && refcount==0 时
 *     调用 (见 vfs.h 的冻结契约);
 *   - inode 结构体本身由 VFS 释放。
 * 因此本文件只导出下面四个函数 (`ramfs_create_root` / `ramfs_mount_initramfs` /
 * `ramfs_unpack` / `ramfs_inode_can_exec`); 无谓的全局符号一个都不多。
 */

/*
 * ============================ 可执行性判定点 (阶段 6 的 spawn/exec 用) ============================
 *
 * `ramfs_inode_can_exec()` 是 **ramfs 侧唯一的"这个 inode 现在能不能执行"判定入口**。
 * spawn/exec 路径在真正加载镜像之前调它一次即可; 将来引入 uid/gid 或 capabilities 时,
 * **只改这个函数**, 调用方一行都不用动 (这正是把它单独做成入口的原因)。
 *
 * 阶段 6 的权限模型是 root-only, 所以当前实现**恒允许**, 只保留一条硬性条件:
 * 必须是 ramfs 管的**普通文件** (目录 / 设备 / 管道 / 别人的 inode 一律 false)。
 * 只读挂载不影响可执行性 —— 执行只需要读。
 *
 * 返回值: true = 可以执行; false = 不可以 (调用方应回 -BANIX_EACCES)。
 */
bool ramfs_inode_can_exec(const struct inode *in);

#endif /* BANIX_KERNEL_FS_RAMFS_H */
