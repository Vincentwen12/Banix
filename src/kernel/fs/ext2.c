/*
 * Banix — ext2 (阶段 5 只读解析; 阶段 7 接块设备; 阶段 8 起块设备来源可写)
 *
 * ============================================================================
 * 【挂载来源】
 *   阶段 5: 从**内存中的镜像**解析 —— 镜像由 Limine 模块承载
 *   (g_bootinfo.modules, path 形如 /boot/ext2.img), 由 kmain / init_proc 取出来,
 *   经 ext2_mount_mem() 挂到 /mnt (只读)。
 *
 *   阶段 7: 新增 ext2_mount_blkdev(), 经 struct block_device 读 ATA 上的 ext2
 *   (ext2root 挂到 /usr /usr/bin /lib /lib64 /etc)。
 *
 *   阶段 8: 块设备来源**可写** —— img_write() -> blockdev_write_bytes(),
 *   支持 create/unlink/mkdir/rmdir、直接/一级/二级间接块分配与截断。
 *   **内存镜像永远只读**: img_write() 在 dev == NULL 时直接返回 BANIX_EROFS,
 *   所以 /mnt 的只读契约不依赖调用方记得检查 fs->rw。
 *   设计与已知限制见 docs/writable-root.md。
 * ============================================================================
 *
 * 【安全不变式】
 *   1. 绝不 panic: 任何畸形都返回负错误码;
 *   2. 绝不越界: 每个字节偏移在解引用前都过 img_span_ok() (含溢出防护);
 *   3. 写路径只在 fs->rw == 1 时存在; 内存镜像上 create/unlink/mkdir/rmdir/write
 *      仍然一律 BANIX_EROFS (双保险: fs->rw 检查 + img_write 的 dev == NULL)。
 *
 * 【解析路径】超块 -> 组描述符表 -> inode 表 -> 目录项 -> 直接/一级/二级间接块。
 *   三级间接**读写都不支持** (返回 BANIX_ENOSYS): 本盘 2 GiB, 用不到;
 *   写路径也不制造"读不回来"的块。
 *
 * 【错误码约定】直接用 banix/error.h 的宏本身 (它们是负值), 不要写 -BANIX_ENOENT。
 */

#include <kernel/fs/ext2.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>
#include <kernel/dev/blockdev.h>     /* 阶段 7: ext2_mount_blkdev 的来源 */
#include <kernel/kheap.h>
#include <kernel/kstring.h>
#include <kernel/timer.h>            /* 阶段 8: 可写路径的 i_mtime/i_ctime */
#include <kernel/vfs.h>

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------ 常量 */

#define EXT2_SB_OFFSET        1024u    /* 超块固定在第 1024 字节 (与块大小无关) */
#define EXT2_SB_SIZE          1024u
#define EXT2_MAGIC            0xEF53u
#define EXT2_ROOT_INO         2u       /* 根目录 inode 号固定为 2 */
#define EXT2_NAME_MAX         255u
#define EXT2_DIRENT_MIN       8u       /* inode(4) + rec_len(2) + name_len(1) + type(1) */
#define EXT2_FT_REG_FILE      1u       /* 目录项 file_type (仅在 filetype 特性开启时有意义) */
#define EXT2_FT_DIR           2u
#define EXT2_OLD_INODE_SIZE   128u
#define EXT2_REV_OLD          0u
#define EXT2_REV_DYNAMIC      1u
#define EXT2_INODE_DISK_SIZE  128u     /* 经典 inode 大小 (扩展字段在 128 之外) */
#define EXT2_GD_SIZE          32u      /* ext2 组描述符 32 字节 (非 ext4 的 64 字节) */
#define EXT2_EXTENTS_FL       0x00080000u  /* i_flags: ext4 extent 树 */

/* 能力上限: 真正的边界由"镜像大小自洽"保证, 这里只是挡掉荒谬值/防溢出 */
#define EXT2_MAX_BLOCKS       (1u << 28)
#define EXT2_MAX_INODES       (1u << 24)
#define EXT2_MAX_GROUPS       1024u

/* s_feature_incompat: 置了这些位就意味着"按 ext2 经典布局解析会读错" */
#define EXT2_INCOMPAT_COMPRESSION 0x0001u
#define EXT2_INCOMPAT_FILETYPE    0x0002u  /* 只多一个目录项类型字节, 可安全忽略 */
#define EXT2_INCOMPAT_RECOVER     0x0004u  /* 需要日志重放, 数据可能不一致 */
#define EXT2_INCOMPAT_JOURNAL_DEV 0x0008u  /* 这本身是日志设备, 不是文件系统 */
#define EXT2_INCOMPAT_META_BG     0x0010u  /* 组描述符备份位置变了 */
#define EXT2_INCOMPAT_EXTENTS     0x0040u  /* inode 里是 extent 树, 不是块指针数组 */
#define EXT2_INCOMPAT_64BIT       0x0080u  /* 超块/组描述符变 64 字节布局 */
#define EXT2_INCOMPAT_MMP         0x0100u
#define EXT2_INCOMPAT_FLEX_BG     0x0200u  /* 块组元数据位置更自由 */

#define EXT2_INCOMPAT_UNSUPPORTED \
    (EXT2_INCOMPAT_COMPRESSION | EXT2_INCOMPAT_RECOVER | EXT2_INCOMPAT_JOURNAL_DEV | \
     EXT2_INCOMPAT_META_BG     | EXT2_INCOMPAT_EXTENTS | EXT2_INCOMPAT_64BIT     | \
     EXT2_INCOMPAT_MMP         | EXT2_INCOMPAT_FLEX_BG)

static const char EXT2_FS_NAME[] = "ext2";

/* ------------------------------------------------------------------ 磁盘结构
 * 全部 packed: 布局就是磁盘上的字节布局, 不做任何补齐假设。
 * 读取一律经 img_read() 拷进**局部变量**再取字段, 因此不存在未对齐访问与
 * 严格别名问题, 也不会有"顺手读到镜像外"的可能。
 */

struct ext2_superblock {
    uint32_t s_inodes_count;        /*   0 */
    uint32_t s_blocks_count;        /*   4 */
    uint32_t s_r_blocks_count;      /*   8 */
    uint32_t s_free_blocks_count;   /*  12 */
    uint32_t s_free_inodes_count;   /*  16 */
    uint32_t s_first_data_block;    /*  20 */
    uint32_t s_log_block_size;      /*  24: 块大小 = 1024 << 本值 */
    uint32_t s_log_frag_size;       /*  28 */
    uint32_t s_blocks_per_group;    /*  32 */
    uint32_t s_frags_per_group;     /*  36 */
    uint32_t s_inodes_per_group;    /*  40 */
    uint32_t s_mtime;               /*  44 */
    uint32_t s_wtime;               /*  48 */
    uint16_t s_mnt_count;           /*  52 */
    uint16_t s_max_mnt_count;       /*  54 */
    uint16_t s_magic;               /*  56 */
    uint16_t s_state;               /*  58 */
    uint16_t s_errors;              /*  60 */
    uint16_t s_minor_rev_level;     /*  62 */
    uint32_t s_lastcheck;           /*  64 */
    uint32_t s_checkinterval;       /*  68 */
    uint32_t s_creator_os;          /*  72 */
    uint32_t s_rev_level;           /*  76 */
    uint16_t s_def_resuid;          /*  80 */
    uint16_t s_def_resgid;          /*  82 */
    uint32_t s_first_ino;           /*  84 */
    uint16_t s_inode_size;          /*  88 */
    uint16_t s_block_group_nr;      /*  90 */
    uint32_t s_feature_compat;      /*  92 */
    uint32_t s_feature_incompat;    /*  96 */
    uint32_t s_feature_ro_compat;   /* 100 */
} __attribute__((packed));

_Static_assert(sizeof(struct ext2_superblock) == 104,
               "ext2 超块头部 (到 s_feature_ro_compat 为止) 必须是 104 字节");

struct ext2_group_desc {
    uint32_t bg_block_bitmap;       /*  0 */
    uint32_t bg_inode_bitmap;       /*  4 */
    uint32_t bg_inode_table;        /*  8 */
    uint16_t bg_free_blocks_count;  /* 12 */
    uint16_t bg_free_inodes_count;  /* 14 */
    uint16_t bg_used_dirs_count;    /* 16 */
    uint16_t bg_pad;                /* 18 */
    uint32_t bg_reserved[3];        /* 20 */
} __attribute__((packed));

_Static_assert(sizeof(struct ext2_group_desc) == 32, "ext2 组描述符必须是 32 字节");

struct ext2_inode_disk {
    uint16_t i_mode;                /*   0: 类型位 + 权限位 */
    uint16_t i_uid;                 /*   2 */
    uint32_t i_size;                /*   4 */
    uint32_t i_atime;               /*   8 */
    uint32_t i_ctime;               /*  12 */
    uint32_t i_mtime;               /*  16 */
    uint32_t i_dtime;               /*  20 */
    uint16_t i_gid;                 /*  24 */
    uint16_t i_links_count;         /*  26 */
    uint32_t i_blocks;              /*  28 */
    uint32_t i_flags;               /*  32 */
    uint32_t i_osd1;                /*  36 */
    uint32_t i_block[15];           /*  40: 12 直接 + 单间接 + 双间接 + 三间接 */
    uint32_t i_generation;          /* 100 */
    uint32_t i_file_acl;            /* 104 */
    uint32_t i_dir_acl;             /* 108 */
    uint32_t i_faddr;               /* 112 */
    uint8_t  i_osd2[12];            /* 116 */
} __attribute__((packed));

_Static_assert(sizeof(struct ext2_inode_disk) == EXT2_INODE_DISK_SIZE,
               "经典 ext2 inode 必须是 128 字节");
_Static_assert(offsetof(struct ext2_inode_disk, i_block) == 40,
               "i_block 必须在 inode 偏移 40");

struct ext2_dir_hdr {
    uint32_t inode;                 /* 0 = 空洞条目 (要跳过) */
    uint16_t rec_len;               /* 本条目总长, 4 字节对齐 */
    uint8_t  name_len;              /* 不含结尾 NUL */
    uint8_t  file_type;             /* 1=REG 2=DIR 3=CHR 4=BLK 5=FIFO 6=SOCK 7=LNK */
} __attribute__((packed));

_Static_assert(sizeof(struct ext2_dir_hdr) == EXT2_DIRENT_MIN, "目录项头必须是 8 字节");

/* 索引常量 (i_block 数组里三个间接指针的位置) */
#define EXT2_NDIR_BLOCKS  12u
#define EXT2_IND_BLOCK    12u
#define EXT2_DIND_BLOCK   13u
#define EXT2_TIND_BLOCK   14u

/* ------------------------------------------------------------------ 挂载上下文
 * 常驻。**不拷贝镜像** —— 只保存基址/长度/几何。
 * 每个 inode 的 priv 都指向同一个 fs (inode 号在 in->ino 里, 不需要 per-inode 状态)。
 * 生命周期: 挂载成功后活到关机 (没有 umount); 失败路径会 kfree 掉。
 */
struct ext2_fs {
    const uint8_t *image;          /* 内存镜像来源; dev != NULL 时为 NULL (二选一) */
    uint64_t       size;
    uint32_t       block_size;
    uint32_t       blocks_count;
    uint32_t       inodes_count;
    uint32_t       inodes_per_group;
    uint32_t       blocks_per_group;
    uint32_t       first_data_block;
    uint32_t       inode_size;
    uint32_t       groups;
    uint64_t       gdt_off;        /* 组描述符表的字节偏移 */

    /*
     * ---- 阶段 7: 块设备来源 ----
     * 与 image 二选一。dev != NULL 时所有字节都经 blockdev_read_bytes() 取, part_lba
     * 把"文件系统内偏移"换算成"设备绝对扇区"。
     * bounce 是**单块**缓冲, 只服务 ext2_block_ptr() 这种"要一个块指针"的调用方
     * (解释见 ext2_block_ptr); 惰性分配, 挂载成功后常驻 (本模块没有 umount)。
     */
    struct block_device *dev;
    uint64_t       part_lba;
    uint8_t       *bounce;
    uint32_t       bounce_block;

    /*
     * ---- 阶段 8: 可写 ----
     * rw 只在"块设备来源且设备带 write 回调"时为 1。内存镜像 (Limine 模块 / 宿主
     * 测试) 永远只读: img_write() 在 dev == NULL 时直接 EROFS, 所以 /mnt 上的既有
     * EROFS 契约一字不变。
     *
     * sb 是挂载时读到的超块副本, 写路径改完空块/空 inode 计数后由 ext2_sb_commit()
     * 写回。只维护**主**超块与**主**组描述符表: 本内核是唯一写者, 备份副本 (各组
     * 开头的 GDT 备份) 不更新 —— e2fsck 会提示, 但不影响本内核自身的一致性。
     */
    struct ext2_superblock sb;
    int            rw;
};

/* ------------------------------------------------------------------ ops 前置声明
 * 这几个函数与操作表互相引用 (表要函数地址, 函数要表), 所以先统一声明,
 * 操作表也在 ext2_make_inode() 之前定义好。
 * file->offset 归属见下面文件操作一节的注释 (fops 自己读、自己推进)。
 */
static int  ext2_lookup(struct inode *dir, const char *name, struct dentry **out);
static int  ext2_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out);
static int  ext2_create(struct inode *dir, const char *name, uint32_t mode,
                        struct dentry **out);
static int  ext2_unlink(struct inode *dir, const char *name);
static int  ext2_mkdir(struct inode *dir, const char *name, uint32_t mode);
static int  ext2_rmdir(struct inode *dir, const char *name);
static int  ext2_open(struct inode *in, struct file *f);
static long ext2_read(struct file *f, void *buf, size_t n);
static long ext2_dir_read(struct file *f, void *buf, size_t n);
static long ext2_write(struct file *f, const void *buf, size_t n);
static long ext2_seek(struct file *f, long off, int whence);

static const struct inode_ops ext2_dir_iops = {
    .lookup  = ext2_lookup,
    .create  = ext2_create,
    .unlink  = ext2_unlink,
    .mkdir   = ext2_mkdir,
    .rmdir   = ext2_rmdir,
    .readdir = ext2_readdir,
};

static const struct file_ops ext2_file_fops = {
    .open  = ext2_open,
    .read  = ext2_read,
    .write = ext2_write,
    .seek  = ext2_seek,
};

/* 目录的 file_ops 与文件不同: read 返回的是"一条 banix_dirent", 不是字节 */
static const struct file_ops ext2_dir_fops = {
    .open  = ext2_open,
    .read  = ext2_dir_read,
    .write = ext2_write,
    .seek  = ext2_seek,
};

/* ------------------------------------------------------------------ 边界检查 */

/* off..off+len 是否完全落在镜像内 (用减法形式, 不会因加法溢出而误判) */
static int img_span_ok(const struct ext2_fs *fs, uint64_t off, uint64_t len)
{
    return off <= fs->size && len <= fs->size - off;
}

/* 把镜像里的一段字节拷进局部变量; 越界返回 BANIX_EINVAL。
 *
 * 阶段 7: 这是**唯一**一个把字节从来源搬进来的出口 —— 内存镜像 memcpy, 块设备走
 * blockdev_read_bytes()。也就是说 ext2 的全部解析 (超块/组描述符/inode/间接块/目录项)
 * 一行没改就同时支持两种来源。
 * 设备读失败**原样上抛** (ETIMEDOUT/ENOENT/EINVAL...), 不压成"镜像畸形": 调用方
 * 需要能分清"盘坏了"与"这压根不是 ext2"。 */
static int img_read(const struct ext2_fs *fs, uint64_t off, void *dst, size_t n)
{
    if (!img_span_ok(fs, off, (uint64_t)n))
        return BANIX_EINVAL;

    if (fs->dev != NULL) {
        const uint64_t abs = fs->part_lba * (uint64_t)BLOCKDEV_SECTOR_SIZE + off;

        return blockdev_read_bytes(fs->dev, abs, dst, n);
    }

    memcpy(dst, fs->image + off, n);
    return BANIX_OK;
}

/* 读一个小端 u32; 越界返回 BANIX_EINVAL。
 * 刻意不再直接摸 fs->image: 设备模式下没有那块内存可摸, 必须与其余读取同一条出口。 */
static int img_le32(const struct ext2_fs *fs, uint64_t off, uint32_t *out)
{
    uint8_t b[4];
    int     rc = img_read(fs, off, b, sizeof b);

    if (rc != BANIX_OK)
        return rc;

    *out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return BANIX_OK;
}

/* 小端读写, 只作用于调用方给的字节缓冲 (不落盘; 落盘统一走 ext2_write_block)。 */
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/*
 * img_read() 的写镜像。**只有块设备来源可写**: 内存镜像 (Limine 模块 / 宿主测试)
 * 直接返回 BANIX_EROFS —— 这保证 /mnt 的只读契约不依赖调用方记得检查 fs->rw。
 * 越界一律 BANIX_EINVAL (与读同一把尺子), 绝不"写到镜像外"。
 */
static int img_write(const struct ext2_fs *fs, uint64_t off, const void *src, size_t n)
{
    if (fs->dev == NULL)
        return BANIX_EROFS;
    if (!img_span_ok(fs, off, (uint64_t)n))
        return BANIX_EINVAL;

    const uint64_t abs = fs->part_lba * (uint64_t)BLOCKDEV_SECTOR_SIZE + off;

    return blockdev_write_bytes(fs->dev, abs, src, n);
}

/* 整块读/写 (buf 至少 fs->block_size 字节)。块号先过 blocks_count。 */
static int ext2_read_block(const struct ext2_fs *fs, uint32_t block, void *buf)
{
    if (block >= fs->blocks_count)
        return BANIX_EINVAL;

    return img_read(fs, (uint64_t)block * fs->block_size, buf, fs->block_size);
}

static int ext2_write_block(const struct ext2_fs *fs, uint32_t block, const void *buf)
{
    if (block >= fs->blocks_count)
        return BANIX_EINVAL;

    return img_write(fs, (uint64_t)block * fs->block_size, buf, fs->block_size);
}

/* inode 号 -> 它在磁盘上的字节偏移 (经典 ext2: 表内第一项是 inode 1)。
 * ext2_raw_inode() 与 ext2_raw_inode_write() 共用这一份换算, 避免两处各错一次。 */
static int ext2_inode_offset(const struct ext2_fs *fs, uint32_t ino, uint64_t *out)
{
    if (ino == 0u || ino > fs->inodes_count)
        return BANIX_EINVAL;

    uint32_t group = (ino - 1u) / fs->inodes_per_group;
    uint32_t index = (ino - 1u) % fs->inodes_per_group;
    if (group >= fs->groups)
        return BANIX_EINVAL;

    struct ext2_group_desc gd;
    int rc = img_read(fs, fs->gdt_off + (uint64_t)group * EXT2_GD_SIZE, &gd, sizeof gd);
    if (rc != BANIX_OK)
        return rc;

    uint64_t off = (uint64_t)gd.bg_inode_table * fs->block_size +
                   (uint64_t)index * fs->inode_size;
    if (!img_span_ok(fs, off, fs->inode_size))
        return BANIX_EINVAL;

    *out = off;
    return BANIX_OK;
}

/*
 * 块号 -> 块首指针。这是"绝不越界读"的最后一道闸:
 * 每个块号 (含间接块里读出来的) 都必须 < blocks_count 且整块在来源内。
 * 返回 NULL = 非法, 调用方返回 BANIX_EINVAL。
 *
 * 【设备模式为什么需要 bounce】这个接口返回的是**指针**, 而块设备只能"读到缓冲里"。
 * 所以设备模式下它把块读进 fs->bounce 再返回 —— 一个块一份缓冲, 并且按块号缓存
 * (同一块连续要两次不会重复读盘)。
 * 【为什么单块就够 (不是随便定的)】本文件里它只有两个调用方, 且都满足"同时只持有一块":
 *   - ext2_data_read(): 拿到 p 后立刻 memcpy 出去, 循环下一轮才要下一块;
 *   - ext2_dir_walk(): 只拿它做 NULL 检查 (真正的读取都走 img_read + 绝对偏移),
 *     从不长期持有返回的指针。
 * 将来若出现"同时持两块"的调用方, 必须先把这里升级成多块缓存 (或改成"
 * 读到调用方给的缓冲"), 否则第二块会把第一块盖掉 —— 这条约束写在这里。
 * const 上的转换只为更新这块**只读缓存**; 所有写路径都不经过它 (需要 RMW 的地方
 * 用调用方自己的缓冲 + ext2_read_block()/ext2_write_block())。
 */
static const uint8_t *ext2_block_ptr(const struct ext2_fs *fs, uint32_t block)
{
    if (block >= fs->blocks_count)
        return NULL;
    uint64_t off = (uint64_t)block * fs->block_size;
    if (!img_span_ok(fs, off, fs->block_size))
        return NULL;

    if (fs->dev != NULL) {
        struct ext2_fs *mfs = (struct ext2_fs *)(uintptr_t)fs;

        if (mfs->bounce == NULL) {
            mfs->bounce = kmalloc(fs->block_size);
            mfs->bounce_block = UINT32_MAX;
            if (mfs->bounce == NULL)
                return NULL;              /* 分配失败 = 这块读不出来 (与非法块同一处置) */
        }
        if (mfs->bounce_block != block) {
            if (img_read(fs, off, mfs->bounce, fs->block_size) != BANIX_OK)
                return NULL;

            mfs->bounce_block = block;
        }
        return mfs->bounce;
    }

    return fs->image + off;
}

static int check_block(const struct ext2_fs *fs, uint32_t block)
{
    return (ext2_block_ptr(fs, block) != NULL) ? BANIX_OK : BANIX_EINVAL;
}

/* ------------------------------------------------------------------ inode 表 */

/*
 * 按 inode 号读经典 128 字节 inode。
 *
 * 【inode 表是 inode 1 起算的】表内第一个 128 字节属于 inode 1, 所以:
 *     offset = inode_table_block * block_size + (ino - 1) * inode_size
 * 用"从 0 起的索引"是最容易犯的错 (Linux/mke2fs 都是 1 起算) —— 错了会表现为
 * "根目录读出来是空的"。
 */
static int ext2_raw_inode(const struct ext2_fs *fs, uint32_t ino,
                          struct ext2_inode_disk *out)
{
    if (ino == 0u || ino > fs->inodes_count)
        return BANIX_EINVAL;

    uint64_t off = 0;
    int rc = ext2_inode_offset(fs, ino, &off);
    if (rc != BANIX_OK)
        return rc;

    rc = img_read(fs, off, out, sizeof *out);
    if (rc != BANIX_OK)
        return rc;

    /* i_flags 说是 extent 树 -> 块指针数组不成立, 阶段 5 不解析 */
    if ((out->i_flags & EXT2_EXTENTS_FL) != 0u)
        return BANIX_ENOSYS;

    /* 文件不可能比整个文件系统还大 (挡住畸形 i_size 让上层做天文数字次循环) */
    if ((uint64_t)out->i_size > (uint64_t)fs->blocks_count * fs->block_size)
        return BANIX_EINVAL;

    return BANIX_OK;
}

/*
 * 写回一个 inode (阶段 8)。
 *
 * zero_extra=1 表示这是一次**新分配**: inode_size > 128 (rev1 常见 256) 时,
 * 128 之外的扩展字段必须清零, 不能把前一个主人留下的垃圾带进来。
 * zero_extra=0 是普通更新: 读-改-写, 保留扩展字段。
 */
static int ext2_raw_inode_write(struct ext2_fs *fs, uint32_t ino,
                                const struct ext2_inode_disk *raw, int zero_extra)
{
    if (!fs->rw)
        return BANIX_EROFS;

    uint64_t off = 0;
    int rc = ext2_inode_offset(fs, ino, &off);
    if (rc != BANIX_OK)
        return rc;

    if (fs->inode_size == (uint32_t)sizeof *raw)
        return img_write(fs, off, raw, sizeof *raw);

    uint8_t *buf = kmalloc(fs->inode_size);
    if (buf == NULL)
        return BANIX_ENOMEM;

    if (zero_extra) {
        memset(buf, 0, fs->inode_size);
    } else {
        rc = img_read(fs, off, buf, fs->inode_size);
        if (rc != BANIX_OK) {
            kfree(buf);
            return rc;
        }
    }
    memcpy(buf, raw, sizeof *raw);
    rc = img_write(fs, off, buf, fs->inode_size);
    kfree(buf);
    return rc;
}

/* 本模块内部的类型判定。
 * 真实 VFS 的 vfs_inode_alloc() 做两件事 (见 src/kernel/vfs/vfs.c):
 *     in->type = vfs_type_to_sif(type);   —— 类型位 BANIX_S_IF* 放在 in->type
 *     in->mode = mode & 0x0FFFu;          —— mode 只留低 12 位权限
 * 所以判定必须看 in->type。这里同时容忍"mode 里也带类型位"的实现
 * (本模块传给 vfs_inode_alloc() 的 mode 参数就是完整 i_mode, 只是 VFS 会掩掉高位)。 */
static int ext2_is_dir(const struct inode *in)
{
    return in->type == BANIX_S_IFDIR || BANIX_S_ISDIR(in->mode);
}

/* ------------------------------------------------------------------ 块映射 */

/*
 * 逻辑块号 -> 物理块号。*out == 0 表示"空洞"(稀疏文件), 读出全 0。
 * 支持: 12 个直接块 + 一级间接 + 二级间接。
 * 三级间接**刻意不读**: 返回 BANIX_ENOSYS (1 KiB 块下要 64 MiB 以上的文件才用得到,
 * 阶段 5 的镜像只有 40 KiB; 语义已留好, 真正需要时在这里补一层即可)。
 */
static int ext2_bmap(const struct ext2_fs *fs, const struct ext2_inode_disk *raw,
                     uint64_t lba, uint32_t *out)
{
    uint32_t per = fs->block_size / 4u;   /* 一个间接块能放的块号个数 */

    if (lba < EXT2_NDIR_BLOCKS) {
        *out = raw->i_block[lba];
        return BANIX_OK;
    }

    uint64_t rest = lba - EXT2_NDIR_BLOCKS;

    if (rest < per) {                                   /* 一级间接 */
        uint32_t ib = raw->i_block[EXT2_IND_BLOCK];
        if (ib == 0u) { *out = 0u; return BANIX_OK; }
        if (ext2_block_ptr(fs, ib) == NULL) return BANIX_EINVAL;
        return img_le32(fs, (uint64_t)ib * fs->block_size + rest * 4u, out);
    }
    rest -= per;

    if (rest < (uint64_t)per * per) {                    /* 二级间接 */
        uint32_t ib = raw->i_block[EXT2_DIND_BLOCK];
        if (ib == 0u) { *out = 0u; return BANIX_OK; }
        if (ext2_block_ptr(fs, ib) == NULL) return BANIX_EINVAL;

        uint32_t idx1 = (uint32_t)(rest / per);
        uint32_t idx2 = (uint32_t)(rest % per);
        uint32_t mid = 0;
        int rc = img_le32(fs, (uint64_t)ib * fs->block_size + (uint64_t)idx1 * 4u, &mid);
        if (rc != BANIX_OK) return rc;
        if (mid == 0u) { *out = 0u; return BANIX_OK; }   /* 二级表项为空 = 空洞 */
        if (ext2_block_ptr(fs, mid) == NULL) return BANIX_EINVAL;
        return img_le32(fs, (uint64_t)mid * fs->block_size + (uint64_t)idx2 * 4u, out);
    }

    /* 三级间接 (i_block[14]): 阶段 5 刻意不读 —— 1 KiB 块下要 64 MiB 以上的文件
       才用得到, 而阶段 5 的镜像只有几十 KiB。语义留好: 需要时在这里补一层。 */
    return BANIX_ENOSYS;
}

/*
 * 按 offset+len 读文件数据 (支持跨块与间接块, 空洞读作 0)。
 * 返回实际读到的字节数 (可能 < len, 因为撞到 EOF), 或负错误码。
 * 绝不返回比 len 多的字节。
 */
static long ext2_data_read(const struct inode *in, const struct ext2_inode_disk *raw,
                           uint64_t offset, void *buf, size_t len)
{
    const struct ext2_fs *fs = in->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (offset >= in->size)
        return 0;                                   /* EOF */
    if ((uint64_t)len > in->size - offset)
        len = (size_t)(in->size - offset);

    uint8_t *dst = buf;
    size_t done = 0;

    while (done < len) {
        uint64_t cur  = offset + done;
        uint64_t lba  = cur / fs->block_size;
        uint32_t skip = (uint32_t)(cur - lba * fs->block_size);
        size_t   chunk = (size_t)(fs->block_size - skip);
        if (chunk > len - done)
            chunk = len - done;

        uint32_t blk = 0;
        int rc = ext2_bmap(fs, raw, lba, &blk);
        if (rc != BANIX_OK)
            return rc;

        if (blk == 0u) {
            memset(dst + done, 0, chunk);           /* 空洞 */
        } else {
            const uint8_t *p = ext2_block_ptr(fs, blk);
            if (p == NULL)
                return BANIX_EINVAL;
            memcpy(dst + done, p + skip, chunk);
        }
        done += chunk;
    }

    return (long)done;
}

/* ================================================================== 可写支持
 * 阶段 8: 让磁盘 ext2 真正可写 (pip / 编译器产物能落到盘上并跨重启存在)。
 *
 * 设计要点 (与读路径的约束一一对应):
 *   - 一切落盘都经 img_write() -> blockdev_write_bytes(); 内存镜像永远 EROFS;
 *   - 不长期持有 ext2_block_ptr() 的 bounce (它只有一块), 需要读-改-写的路径
 *     一律用调用方自己的缓冲 + ext2_read_block()/ext2_write_block();
 *   - 块号/inode 号在写入前都先过 blocks_count / inodes_count 与 img_span_ok();
 *   - 本内核是唯一写者, 因此只维护主超块 + 主 GDT, 不更新各组的 GDT 备份。
 * ================================================================== */

static int bit_test(const uint8_t *bm, uint32_t i)
{
    return (bm[i >> 3] >> (i & 7u)) & 1;
}

static void bit_set(uint8_t *bm, uint32_t i)
{
    bm[i >> 3] |= (uint8_t)(1u << (i & 7u));
}

static void bit_clr(uint8_t *bm, uint32_t i)
{
    bm[i >> 3] &= (uint8_t)~(1u << (i & 7u));
}

static int ext2_sb_commit(struct ext2_fs *fs)
{
    return img_write(fs, EXT2_SB_OFFSET, &fs->sb, sizeof fs->sb);
}

static int ext2_gd_write(struct ext2_fs *fs, uint32_t group,
                         const struct ext2_group_desc *gd)
{
    if (group >= fs->groups)
        return BANIX_EINVAL;

    return img_write(fs, fs->gdt_off + (uint64_t)group * EXT2_GD_SIZE,
                     gd, sizeof *gd);
}

static int ext2_zero_block(struct ext2_fs *fs, uint32_t block)
{
    uint8_t *z = kmalloc(fs->block_size);
    if (z == NULL)
        return BANIX_ENOMEM;

    memset(z, 0, fs->block_size);
    int rc = ext2_write_block(fs, block, z);
    kfree(z);
    return rc;
}

/*
 * 分配一个数据块。块组 g 的块位图第 i 位对应块
 *     first_data_block + g * blocks_per_group + i
 * 位为 1 表示已占用 (位图/inode 表/libc 数据都在里面), 所以只找 0 位。
 * 成功后: 置位 -> 写位图 -> 组内/全局空闲计数减一 -> 写回 GDT 与超块。
 */
static int ext2_alloc_block(struct ext2_fs *fs, uint32_t *out)
{
    uint8_t *bm = kmalloc(fs->block_size);
    if (bm == NULL)
        return BANIX_ENOMEM;

    for (uint32_t g = 0; g < fs->groups; g++) {
        struct ext2_group_desc gd;
        int rc = img_read(fs, fs->gdt_off + (uint64_t)g * EXT2_GD_SIZE,
                          &gd, sizeof gd);
        if (rc != BANIX_OK) {
            kfree(bm);
            return rc;
        }
        if (gd.bg_free_blocks_count == 0u)
            continue;

        rc = ext2_read_block(fs, gd.bg_block_bitmap, bm);
        if (rc != BANIX_OK) {
            kfree(bm);
            return rc;
        }

        const uint32_t base = fs->first_data_block + g * fs->blocks_per_group;

        for (uint32_t i = 0; i < fs->blocks_per_group; i++) {
            const uint32_t blk = base + i;
            if (blk >= fs->blocks_count)
                break;
            if (bit_test(bm, i) != 0)
                continue;

            bit_set(bm, i);
            rc = ext2_write_block(fs, gd.bg_block_bitmap, bm);
            if (rc != BANIX_OK) {
                kfree(bm);
                return rc;
            }

            gd.bg_free_blocks_count--;
            if (fs->sb.s_free_blocks_count != 0u)
                fs->sb.s_free_blocks_count--;

            rc = ext2_gd_write(fs, g, &gd);
            if (rc == BANIX_OK)
                rc = ext2_sb_commit(fs);
            kfree(bm);
            if (rc != BANIX_OK)
                return rc;

            *out = blk;
            return BANIX_OK;
        }
    }

    kfree(bm);
    return BANIX_ENOSPC;
}

static int ext2_free_block(struct ext2_fs *fs, uint32_t blk)
{
    if (blk < fs->first_data_block)
        return BANIX_EINVAL;

    const uint32_t rel = blk - fs->first_data_block;
    const uint32_t g   = rel / fs->blocks_per_group;
    const uint32_t i   = rel % fs->blocks_per_group;
    if (g >= fs->groups)
        return BANIX_EINVAL;

    struct ext2_group_desc gd;
    int rc = img_read(fs, fs->gdt_off + (uint64_t)g * EXT2_GD_SIZE, &gd, sizeof gd);
    if (rc != BANIX_OK)
        return rc;

    uint8_t *bm = kmalloc(fs->block_size);
    if (bm == NULL)
        return BANIX_ENOMEM;

    rc = ext2_read_block(fs, gd.bg_block_bitmap, bm);
    if (rc != BANIX_OK) {
        kfree(bm);
        return rc;
    }
    if (bit_test(bm, i) == 0) {
        kfree(bm);
        return BANIX_EINVAL;                 /* 双重释放 = 元数据已不一致 */
    }

    bit_clr(bm, i);
    rc = ext2_write_block(fs, gd.bg_block_bitmap, bm);
    if (rc != BANIX_OK) {
        kfree(bm);
        return rc;
    }

    gd.bg_free_blocks_count++;
    fs->sb.s_free_blocks_count++;

    rc = ext2_gd_write(fs, g, &gd);
    if (rc == BANIX_OK)
        rc = ext2_sb_commit(fs);
    kfree(bm);
    return rc;
}

/*
 * 分配一个 inode 号 (只做位图 + 计数; inode 内容由调用方写)。
 * is_dir 只影响 bg_used_dirs_count。
 */
static int ext2_alloc_inode(struct ext2_fs *fs, int is_dir, uint32_t *out)
{
    uint8_t *bm = kmalloc(fs->block_size);
    if (bm == NULL)
        return BANIX_ENOMEM;

    for (uint32_t g = 0; g < fs->groups; g++) {
        struct ext2_group_desc gd;
        int rc = img_read(fs, fs->gdt_off + (uint64_t)g * EXT2_GD_SIZE,
                          &gd, sizeof gd);
        if (rc != BANIX_OK) {
            kfree(bm);
            return rc;
        }
        if (gd.bg_free_inodes_count == 0u)
            continue;

        rc = ext2_read_block(fs, gd.bg_inode_bitmap, bm);
        if (rc != BANIX_OK) {
            kfree(bm);
            return rc;
        }

        for (uint32_t i = 0; i < fs->inodes_per_group; i++) {
            const uint32_t ino = g * fs->inodes_per_group + i + 1u;  /* inode 1 起算 */
            if (ino > fs->inodes_count)
                break;
            if (bit_test(bm, i) != 0)
                continue;

            bit_set(bm, i);
            rc = ext2_write_block(fs, gd.bg_inode_bitmap, bm);
            if (rc != BANIX_OK) {
                kfree(bm);
                return rc;
            }

            gd.bg_free_inodes_count--;
            if (is_dir)
                gd.bg_used_dirs_count++;
            if (fs->sb.s_free_inodes_count != 0u)
                fs->sb.s_free_inodes_count--;

            rc = ext2_gd_write(fs, g, &gd);
            if (rc == BANIX_OK)
                rc = ext2_sb_commit(fs);
            kfree(bm);
            if (rc != BANIX_OK)
                return rc;

            *out = ino;
            return BANIX_OK;
        }
    }

    kfree(bm);
    return BANIX_ENOSPC;
}

static int ext2_free_inode(struct ext2_fs *fs, uint32_t ino, int is_dir)
{
    if (ino == 0u || ino > fs->inodes_count)
        return BANIX_EINVAL;

    const uint32_t g = (ino - 1u) / fs->inodes_per_group;
    const uint32_t i = (ino - 1u) % fs->inodes_per_group;
    if (g >= fs->groups)
        return BANIX_EINVAL;

    struct ext2_group_desc gd;
    int rc = img_read(fs, fs->gdt_off + (uint64_t)g * EXT2_GD_SIZE, &gd, sizeof gd);
    if (rc != BANIX_OK)
        return rc;

    uint8_t *bm = kmalloc(fs->block_size);
    if (bm == NULL)
        return BANIX_ENOMEM;

    rc = ext2_read_block(fs, gd.bg_inode_bitmap, bm);
    if (rc != BANIX_OK) {
        kfree(bm);
        return rc;
    }
    if (bit_test(bm, i) == 0) {
        kfree(bm);
        return BANIX_EINVAL;
    }

    bit_clr(bm, i);
    rc = ext2_write_block(fs, gd.bg_inode_bitmap, bm);
    if (rc != BANIX_OK) {
        kfree(bm);
        return rc;
    }

    gd.bg_free_inodes_count++;
    if (is_dir && gd.bg_used_dirs_count != 0u)
        gd.bg_used_dirs_count--;
    fs->sb.s_free_inodes_count++;

    rc = ext2_gd_write(fs, g, &gd);
    if (rc == BANIX_OK)
        rc = ext2_sb_commit(fs);
    kfree(bm);
    return rc;
}

/*
 * 取**或建**逻辑块 lba 对应的物理块, 并把新块号写进 raw->i_block[] (直接块) 或
 * 一级/二级间接表。*grown 累计本次调用新建的块数 (数据块 + 间接块), 调用方据此
 * 更新 i_blocks (512 字节为单位)。
 *
 * 三级间接 (i_block[14]) 不写: 读路径本来就不解析它, 这里也不制造读不回来的块。
 */
static int ext2_bmap_alloc(struct ext2_fs *fs, struct ext2_inode_disk *raw,
                           uint64_t lba, uint32_t *out, uint32_t *grown)
{
    const uint32_t per = fs->block_size / 4u;
    uint8_t *ib = kmalloc(fs->block_size);
    if (ib == NULL)
        return BANIX_ENOMEM;

    int      rc = BANIX_OK;
    uint32_t holder = 0;          /* 需要读-改-写的间接块 */
    uint32_t slot = 0;            /* holder 内的表项下标 */

    if (lba < EXT2_NDIR_BLOCKS) {
        if (raw->i_block[lba] == 0u) {
            uint32_t nb = 0;
            rc = ext2_alloc_block(fs, &nb);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            rc = ext2_zero_block(fs, nb);
            if (rc != BANIX_OK) { (void)ext2_free_block(fs, nb); kfree(ib); return rc; }
            raw->i_block[lba] = nb;
            (*grown)++;
        }
        *out = raw->i_block[lba];
        kfree(ib);
        return BANIX_OK;
    }

    uint64_t rest = lba - EXT2_NDIR_BLOCKS;

    if (rest < per) {                                   /* 一级间接 */
        if (raw->i_block[EXT2_IND_BLOCK] == 0u) {
            uint32_t nb = 0;
            rc = ext2_alloc_block(fs, &nb);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            rc = ext2_zero_block(fs, nb);
            if (rc != BANIX_OK) { (void)ext2_free_block(fs, nb); kfree(ib); return rc; }
            raw->i_block[EXT2_IND_BLOCK] = nb;
            (*grown)++;
        }
        holder = raw->i_block[EXT2_IND_BLOCK];
        slot   = (uint32_t)rest;
    } else {
        rest -= per;
        if (rest >= (uint64_t)per * per) {              /* 三级间接: 不写 */
            kfree(ib);
            return BANIX_ENOSYS;
        }

        if (raw->i_block[EXT2_DIND_BLOCK] == 0u) {       /* 二级间接的顶层 */
            uint32_t nb = 0;
            rc = ext2_alloc_block(fs, &nb);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            rc = ext2_zero_block(fs, nb);
            if (rc != BANIX_OK) { (void)ext2_free_block(fs, nb); kfree(ib); return rc; }
            raw->i_block[EXT2_DIND_BLOCK] = nb;
            (*grown)++;
        }

        const uint32_t dind = raw->i_block[EXT2_DIND_BLOCK];
        const uint32_t idx1 = (uint32_t)(rest / per);
        const uint32_t idx2 = (uint32_t)(rest % per);

        rc = ext2_read_block(fs, dind, ib);
        if (rc != BANIX_OK) { kfree(ib); return rc; }

        uint32_t mid = rd32(ib + (uint64_t)idx1 * 4u);
        if (mid == 0u) {                                /* 二级间接的中间层 */
            uint32_t nb = 0;
            rc = ext2_alloc_block(fs, &nb);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            rc = ext2_zero_block(fs, nb);
            if (rc != BANIX_OK) { (void)ext2_free_block(fs, nb); kfree(ib); return rc; }
            wr32(ib + (uint64_t)idx1 * 4u, nb);
            rc = ext2_write_block(fs, dind, ib);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            mid = nb;
            (*grown)++;
        }
        holder = mid;
        slot   = idx2;
    }

    /* holder 是间接块: 取/建其中 slot 项 */
    rc = ext2_read_block(fs, holder, ib);
    if (rc != BANIX_OK) { kfree(ib); return rc; }

    uint32_t blk = rd32(ib + (uint64_t)slot * 4u);
    if (blk == 0u) {
        uint32_t nb = 0;
        rc = ext2_alloc_block(fs, &nb);
        if (rc != BANIX_OK) { kfree(ib); return rc; }
        rc = ext2_zero_block(fs, nb);
        if (rc != BANIX_OK) { (void)ext2_free_block(fs, nb); kfree(ib); return rc; }
        wr32(ib + (uint64_t)slot * 4u, nb);
        rc = ext2_write_block(fs, holder, ib);
        if (rc != BANIX_OK) { kfree(ib); return rc; }
        (*grown)++;
        blk = nb;
    }

    *out = blk;
    kfree(ib);
    return BANIX_OK;
}

/*
 * 释放 raw 引用的全部数据块 (直接 + 一级 + 二级间接), 清零 i_block[]/i_size/i_blocks。
 * 只动磁盘, 不写 inode —— 调用方决定何时 ext2_raw_inode_write()。
 */
static int ext2_truncate_blocks(struct ext2_fs *fs, struct ext2_inode_disk *raw)
{
    const uint32_t per = fs->block_size / 4u;
    uint8_t *ib = kmalloc(fs->block_size);
    if (ib == NULL)
        return BANIX_ENOMEM;

    int rc = BANIX_OK;

    for (uint32_t i = 0; i < EXT2_NDIR_BLOCKS; i++) {
        if (raw->i_block[i] != 0u) {
            rc = ext2_free_block(fs, raw->i_block[i]);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
            raw->i_block[i] = 0u;
        }
    }

    if (raw->i_block[EXT2_IND_BLOCK] != 0u) {
        const uint32_t ibk = raw->i_block[EXT2_IND_BLOCK];

        rc = ext2_read_block(fs, ibk, ib);
        if (rc != BANIX_OK) { kfree(ib); return rc; }
        for (uint32_t i = 0; i < per; i++) {
            const uint32_t b = rd32(ib + (uint64_t)i * 4u);
            if (b != 0u) {
                rc = ext2_free_block(fs, b);
                if (rc != BANIX_OK) { kfree(ib); return rc; }
            }
        }
        rc = ext2_free_block(fs, ibk);
        if (rc != BANIX_OK) { kfree(ib); return rc; }
        raw->i_block[EXT2_IND_BLOCK] = 0u;
    }

    if (raw->i_block[EXT2_DIND_BLOCK] != 0u) {
        const uint32_t dind = raw->i_block[EXT2_DIND_BLOCK];

        rc = ext2_read_block(fs, dind, ib);
        if (rc != BANIX_OK) { kfree(ib); return rc; }

        for (uint32_t i = 0; i < per; i++) {
            const uint32_t mid = rd32(ib + (uint64_t)i * 4u);
            if (mid == 0u)
                continue;

            uint8_t *mb = kmalloc(fs->block_size);
            if (mb == NULL) { kfree(ib); return BANIX_ENOMEM; }

            rc = ext2_read_block(fs, mid, mb);
            if (rc == BANIX_OK) {
                for (uint32_t j = 0; j < per; j++) {
                    const uint32_t b = rd32(mb + (uint64_t)j * 4u);
                    if (b != 0u) {
                        rc = ext2_free_block(fs, b);
                        if (rc != BANIX_OK)
                            break;
                    }
                }
            }
            kfree(mb);
            if (rc != BANIX_OK) { kfree(ib); return rc; }

            rc = ext2_free_block(fs, mid);
            if (rc != BANIX_OK) { kfree(ib); return rc; }
        }

        rc = ext2_free_block(fs, dind);
        if (rc != BANIX_OK) { kfree(ib); return rc; }
        raw->i_block[EXT2_DIND_BLOCK] = 0u;
    }

    /* 三级间接在读写路径都不支持, 这里也就没有需要释放的 */
    kfree(ib);
    raw->i_size  = 0u;
    raw->i_blocks = 0u;
    return BANIX_OK;
}

/* ------------------------------------------------------------------ 目录遍历 */

/* 回调返回 0 = 继续, 非 0 = 已取到需要的 (walk 正常结束)。 */
typedef int (*ext2_dir_cb)(void *ctx, uint32_t ino, const char *name, uint32_t namelen);

/*
 * 逐块、逐项遍历目录。所有校验都在解引用之前:
 *   - rec_len >= 8, 4 字节对齐, 不越出本块;
 *   - name_len <= rec_len - 8 且 <= 255;
 *   - 名字不含 '/' 也不含 '\0';
 *   - inode != 0 时 <= inodes_count; inode == 0 是空洞条目, 跳过。
 * 任何一条不符 -> BANIX_EINVAL (畸形), 绝不跳过继续读。
 */
static int ext2_dir_walk(const struct inode *dir, ext2_dir_cb cb, void *ctx)
{
    const struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;

    struct ext2_inode_disk raw;
    if (dir->ino == 0u || dir->ino > fs->inodes_count)
        return BANIX_EINVAL;
    int rc = ext2_raw_inode(fs, (uint32_t)dir->ino, &raw);
    if (rc != BANIX_OK)
        return rc;

    uint64_t total = raw.i_size;   /* 用磁盘上的权威大小: 同一启动里刚扩过目录也不会漏读新块 */

    for (uint64_t off = 0; off < total; off += fs->block_size) {
        uint64_t left = total - off;
        uint32_t used = (left < fs->block_size) ? (uint32_t)left : fs->block_size;
        uint64_t lba  = off / fs->block_size;

        uint32_t blk = 0;
        rc = ext2_bmap(fs, &raw, lba, &blk);
        if (rc != BANIX_OK)
            return rc;
        if (blk == 0u)
            continue;                               /* 空洞: 这个逻辑块没有目录项 */

        const uint8_t *bp = ext2_block_ptr(fs, blk);
        if (bp == NULL)
            return BANIX_EINVAL;
        uint64_t base = (uint64_t)blk * fs->block_size;

        uint32_t pos = 0;
        while (pos + EXT2_DIRENT_MIN <= used) {
            struct ext2_dir_hdr h;
            rc = img_read(fs, base + pos, &h, sizeof h);
            if (rc != BANIX_OK)
                return rc;

            if (h.rec_len < EXT2_DIRENT_MIN || (h.rec_len & 3u) != 0u ||
                (uint32_t)h.rec_len > used - pos)
                return BANIX_EINVAL;
            /* name_len <= 255 由类型本身保证 (name_len 是 uint8_t), 写进文档即可;
               这里真正要校验的是"名字不能超出本条目的 rec_len"。 */
            _Static_assert(EXT2_NAME_MAX >= 0xFFu, "name_len 是 uint8_t, 上限 255");
            if ((uint32_t)h.name_len > (uint32_t)h.rec_len - EXT2_DIRENT_MIN)
                return BANIX_EINVAL;
            if (h.inode == 0u && h.name_len != 0u)
                return BANIX_EINVAL;                /* 空洞条目不该带名字 */

            if (h.name_len > 0u) {
                char name[EXT2_NAME_MAX + 1];
                rc = img_read(fs, base + pos + EXT2_DIRENT_MIN, name, h.name_len);
                if (rc != BANIX_OK)
                    return rc;
                for (uint32_t i = 0; i < (uint32_t)h.name_len; i++) {
                    if (name[i] == '/' || name[i] == '\0')
                        return BANIX_EINVAL;
                }
                name[h.name_len] = '\0';

                if (h.inode != 0u) {
                    if (h.inode > fs->inodes_count)
                        return BANIX_EINVAL;
                    if (cb(ctx, h.inode, name, (uint32_t)h.name_len) != 0)
                        return BANIX_OK;            /* 回调已取到 */
                }
            }

            pos += h.rec_len;
        }
        /* 块尾剩余 < 8 字节: 视为填充, 不是错误 */
    }

    return BANIX_OK;
}

/* ------------------------------------------------------------------ inode 构造 */

static int ext2_make_inode(struct ext2_fs *fs, uint32_t ino, struct inode **out)
{
    struct ext2_inode_disk raw;
    int rc = ext2_raw_inode(fs, ino, &raw);
    if (rc != BANIX_OK)
        return rc;

    uint32_t mode = raw.i_mode;
    enum vfs_type vt;
    const struct inode_ops *iops = &vfs_empty_inode_ops;
    const struct file_ops  *fops = NULL;

    switch (mode & BANIX_S_IFMT) {
    case BANIX_S_IFDIR:                            /* 目录: lookup/readdir + 目录读 */
        vt = VFS_DIR;
        iops = &ext2_dir_iops;
        fops = &ext2_dir_fops;
        break;
    case BANIX_S_IFREG:                            /* 普通文件: 字节读 */
        vt = VFS_REG;
        fops = &ext2_file_fops;
        break;
    case BANIX_S_IFCHR:                            /* 字符设备: 阶段 5 不驱动 ext2 里的设备节点 */
        vt = VFS_CHR;
        break;
    default:                                       /* 符号链接/FIFO/socket/未知: 只当元数据 */
        vt = VFS_NONE;
        break;
    }

    struct inode *in = vfs_inode_alloc(vt, mode, iops, fops);
    if (in == NULL)
        return BANIX_ENOMEM;

    in->ino   = ino;
    in->uid   = raw.i_uid;
    in->gid   = raw.i_gid;
    in->size  = raw.i_size;
    in->atime = raw.i_atime;
    in->mtime = raw.i_mtime;
    in->ctime = raw.i_ctime;
    in->nlink = (int)raw.i_links_count;
    in->priv  = fs;        /* 只读镜像上下文 (常驻, 不拷贝镜像) */

    /*
     * i_mode 原样作为 mode 参数交给 vfs_inode_alloc(); VFS 会把类型位转进 in->type
     * (vfs_type_to_sif) 并把 in->mode 截成低 12 位权限。两边来自同一个 i_mode,
     * 所以 stat 用 in->type | in->mode 得到的类型与权限永远一致。
     * in->type 由 VFS 填, 本模块不去改它。
     */
    *out = in;
    return BANIX_OK;
}

/* ------------------------------------------------------------------ 目录操作 */

struct ext2_lk_ctx {
    const char *name;
    uint32_t    namelen;
    uint32_t    ino;
    int         found;
};

static int ext2_lk_cb(void *vctx, uint32_t ino, const char *name, uint32_t namelen)
{
    struct ext2_lk_ctx *c = vctx;
    if (namelen == c->namelen && memcmp(name, c->name, namelen) == 0) {
        c->ino = ino;
        c->found = 1;
        return 1;
    }
    return 0;
}

/*
 * 名字 -> dentry。
 * 冻结契约: 只传父 inode, 所以 parent 位置填 NULL —— VFS/path.c 拿到后自己设
 * child->parent 并串进父的 children 链; 而且 path.c 会先扫父的 children,
 * 命中就不再调本函数, 所以同一 (父,名字) 不会重复分配 dentry。
 */
static int ext2_lookup(struct inode *dir, const char *name, struct dentry **out)
{
    if (dir == NULL || name == NULL || out == NULL)
        return BANIX_EINVAL;
    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;

    size_t nl = strlen(name);
    if (nl == 0u || nl > EXT2_NAME_MAX)
        return BANIX_EINVAL;
    for (size_t i = 0; i < nl; i++) {
        if (name[i] == '/')
            return BANIX_EINVAL;
    }

    struct ext2_lk_ctx c;
    memset(&c, 0, sizeof c);
    c.name = name;
    c.namelen = (uint32_t)nl;

    int rc = ext2_dir_walk(dir, ext2_lk_cb, &c);
    if (rc != BANIX_OK)
        return rc;
    if (!c.found)
        return BANIX_ENOENT;

    struct inode *in = NULL;
    rc = ext2_make_inode(fs, c.ino, &in);
    if (rc != BANIX_OK)
        return rc;

    struct dentry *d = vfs_dentry_alloc(name, in, NULL);
    if (d == NULL) {
        vfs_inode_put(in);
        return BANIX_ENOMEM;
    }

    /*
     * vfs_dentry_alloc 的引用计数语义由 VFS 决定 (vfs.h: "各 fs 都走这个辅助,
     * 保证 refcount 一致")。P5-1 按经典语义实现: dentry 自己取一份 inode 引用,
     * 创建者把 inode 交出去之后 put 掉自己那一份, 于是最终只有 dentry 持有。
     * 若 VFS 改成"接管创建者的引用", 只需删掉下面这一行。
     */
    vfs_inode_put(in);

    *out = d;
    return BANIX_OK;
}

struct ext2_rd_ctx {
    uint64_t want;                 /* 想要第几条 (只数非空洞条目) */
    uint64_t seen;
    uint32_t ino;
    uint32_t namelen;
    char     name[EXT2_NAME_MAX + 1];
    int      found;
};

static int ext2_rd_cb(void *vctx, uint32_t ino, const char *name, uint32_t namelen)
{
    struct ext2_rd_ctx *c = vctx;
    if (c->seen == c->want) {
        c->ino = ino;
        c->namelen = namelen;
        memcpy(c->name, name, namelen);
        c->name[namelen] = '\0';
        c->found = 1;
        return 1;
    }
    c->seen++;
    return 0;
}

/*
 * 按条目序号取一条目录项 (0 = 第一条)。序号越界 -> BANIX_ENOENT (调用方据此判 EOF)。
 * 类型取自**子 inode 的 i_mode**, 不用目录项里的 file_type 字节 —— 后者在
 * "filetype" 特性关闭时恒为 0, 而 i_mode 永远是对的 (与 stat 同一来源)。
 */
static int ext2_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out)
{
    if (dir == NULL || out == NULL)
        return BANIX_EINVAL;
    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;

    struct ext2_rd_ctx c;
    memset(&c, 0, sizeof c);
    c.want = index;

    int rc = ext2_dir_walk(dir, ext2_rd_cb, &c);
    if (rc != BANIX_OK)
        return rc;
    if (!c.found)
        return BANIX_ENOENT;

    struct ext2_inode_disk raw;
    rc = ext2_raw_inode(fs, c.ino, &raw);
    if (rc != BANIX_OK)
        return rc;
    if ((raw.i_mode & BANIX_S_IFMT) == 0u)
        return BANIX_EINVAL;                       /* inode 连类型都没有 = 畸形 */

    memset(out, 0, sizeof *out);                   /* 名字尾部不留栈垃圾 */
    out->ino  = c.ino;
    out->type = raw.i_mode & BANIX_S_IFMT;
    memcpy(out->name, c.name, c.namelen + 1u);
    return BANIX_OK;
}

/* ================================================================== 目录改写
 * 只读挂载 (fs->rw == 0) 上, 下列函数的第一道检查就返回 EROFS; VFS 也会先按
 * 挂载标志拦一次。两条路径都保留: /mnt (内存镜像) 的既有 EROFS 契约与
 * "磁盘可写" 是两个独立事实, 不能让其中一个依赖另一个的实现细节。
 * ================================================================== */

/* 名字合法性: 非空、<= 255、不含 '/'。 */
static int ext2_name_ok(const char *name, uint32_t *len)
{
    if (name == NULL)
        return BANIX_EINVAL;

    const size_t n = strlen(name);
    if (n == 0u || n > EXT2_NAME_MAX)
        return BANIX_EINVAL;
    for (size_t i = 0; i < n; i++) {
        if (name[i] == '/')
            return BANIX_EINVAL;
    }

    *len = (uint32_t)n;
    return BANIX_OK;
}

/* 父目录里找名字 -> inode 号 (目录项层面, 不造 dentry/inode)。 */
static int ext2_find_ino(struct inode *dir, const char *name, uint32_t *ino)
{
    struct ext2_lk_ctx c;
    memset(&c, 0, sizeof c);
    c.name    = name;
    c.namelen = (uint32_t)strlen(name);

    int rc = ext2_dir_walk(dir, ext2_lk_cb, &c);
    if (rc != BANIX_OK)
        return rc;
    if (!c.found)
        return BANIX_ENOENT;

    *ino = c.ino;
    return BANIX_OK;
}

/*
 * 在目录里加一条目录项。先复用现有块的空洞/尾部余量, 都放不下才追加一个新块。
 * 追加时同步 dir->size, 让同一启动里的后续 lookup/readdir 立刻看到新块。
 */
static int ext2_dir_add(struct inode *dir, const char *name, uint32_t namelen,
                        uint32_t child, uint8_t ftype)
{
    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;

    struct ext2_inode_disk raw;
    int rc = ext2_raw_inode(fs, (uint32_t)dir->ino, &raw);
    if (rc != BANIX_OK)
        return rc;
    if ((raw.i_mode & BANIX_S_IFMT) != BANIX_S_IFDIR)
        return BANIX_ENOTDIR;

    const uint32_t need = (uint32_t)((EXT2_DIRENT_MIN + namelen + 3u) & ~3u);
    uint8_t *buf = kmalloc(fs->block_size);
    if (buf == NULL)
        return BANIX_ENOMEM;

    const uint64_t total = raw.i_size;

    for (uint64_t off = 0; off < total; off += fs->block_size) {
        const uint64_t left = total - off;
        const uint32_t used = (left < fs->block_size) ? (uint32_t)left
                                                      : fs->block_size;
        const uint64_t lba = off / fs->block_size;

        uint32_t blk = 0;
        rc = ext2_bmap(fs, &raw, lba, &blk);
        if (rc != BANIX_OK) { kfree(buf); return rc; }
        if (blk == 0u)
            continue;                       /* 目录里不该有洞, 有就跳过 */

        rc = ext2_read_block(fs, blk, buf);
        if (rc != BANIX_OK) { kfree(buf); return rc; }

        uint32_t pos = 0;
        while (pos + EXT2_DIRENT_MIN <= used) {
            struct ext2_dir_hdr h;
            memcpy(&h, buf + pos, sizeof h);

            if (h.rec_len < EXT2_DIRENT_MIN || (h.rec_len & 3u) != 0u ||
                (uint32_t)h.rec_len > used - pos) {
                kfree(buf);
                return BANIX_EINVAL;
            }

            if (h.inode == 0u) {
                /* 空洞条目: 整段拿来做新条目 (多余的尾部仍是本条目的 rec_len) */
                if (h.rec_len >= need) {
                    struct ext2_dir_hdr nh;
                    nh.inode     = child;
                    nh.rec_len   = h.rec_len;
                    nh.name_len  = (uint8_t)namelen;
                    nh.file_type = ftype;

                    memset(buf + pos, 0, h.rec_len);
                    memcpy(buf + pos, &nh, sizeof nh);
                    memcpy(buf + pos + EXT2_DIRENT_MIN, name, namelen);

                    rc = ext2_write_block(fs, blk, buf);
                    kfree(buf);
                    return rc;
                }
            } else {
                const uint32_t thisneed =
                    (uint32_t)((EXT2_DIRENT_MIN + h.name_len + 3u) & ~3u);

                if ((uint32_t)h.rec_len >= thisneed + need) {
                    /* 缩短本条目的 rec_len, 空出来的尾部放新条目 */
                    const uint16_t old = h.rec_len;
                    h.rec_len = (uint16_t)thisneed;
                    memcpy(buf + pos, &h, sizeof h);

                    const uint32_t npos = pos + thisneed;
                    struct ext2_dir_hdr nh;
                    nh.inode     = child;
                    nh.rec_len   = (uint16_t)(old - thisneed);
                    nh.name_len  = (uint8_t)namelen;
                    nh.file_type = ftype;

                    memcpy(buf + npos, &nh, sizeof nh);
                    memcpy(buf + npos + EXT2_DIRENT_MIN, name, namelen);

                    rc = ext2_write_block(fs, blk, buf);
                    kfree(buf);
                    return rc;
                }
            }

            pos += h.rec_len;
        }
    }

    /* 现有块都放不下: 追加一个逻辑块 (逻辑块号 = i_size / block_size) */
    uint32_t grown = 0;
    uint32_t blk   = 0;
    rc = ext2_bmap_alloc(fs, &raw, total / fs->block_size, &blk, &grown);
    if (rc != BANIX_OK) { kfree(buf); return rc; }

    memset(buf, 0, fs->block_size);
    struct ext2_dir_hdr nh;
    nh.inode     = child;
    nh.rec_len   = (uint16_t)fs->block_size;   /* 最后一条可以吃到块尾 */
    nh.name_len  = (uint8_t)namelen;
    nh.file_type = ftype;
    memcpy(buf, &nh, sizeof nh);
    memcpy(buf + EXT2_DIRENT_MIN, name, namelen);

    rc = ext2_write_block(fs, blk, buf);
    kfree(buf);
    if (rc != BANIX_OK)
        return rc;

    raw.i_size += fs->block_size;
    raw.i_blocks += grown * (fs->block_size / 512u);
    rc = ext2_raw_inode_write(fs, (uint32_t)dir->ino, &raw, 0);
    if (rc == BANIX_OK)
        dir->size = raw.i_size;
    return rc;
}

/*
 * 删一条目录项。优先并进前一条 (prev->rec_len += cur->rec_len); 若是本块第一条,
 * 就把它改成空洞 (inode=0), 保留 rec_len —— 绝不重排块内布局。
 */
static int ext2_dir_remove(struct ext2_fs *fs, uint32_t dir_ino,
                           const char *name, uint32_t namelen)
{
    struct ext2_inode_disk raw;
    int rc = ext2_raw_inode(fs, dir_ino, &raw);
    if (rc != BANIX_OK)
        return rc;

    uint8_t *buf = kmalloc(fs->block_size);
    if (buf == NULL)
        return BANIX_ENOMEM;

    const uint64_t total = raw.i_size;

    for (uint64_t off = 0; off < total; off += fs->block_size) {
        const uint64_t left = total - off;
        const uint32_t used = (left < fs->block_size) ? (uint32_t)left
                                                      : fs->block_size;
        const uint64_t lba = off / fs->block_size;

        uint32_t blk = 0;
        rc = ext2_bmap(fs, &raw, lba, &blk);
        if (rc != BANIX_OK) { kfree(buf); return rc; }
        if (blk == 0u)
            continue;

        rc = ext2_read_block(fs, blk, buf);
        if (rc != BANIX_OK) { kfree(buf); return rc; }

        uint32_t pos  = 0;
        uint32_t prev = UINT32_MAX;

        while (pos + EXT2_DIRENT_MIN <= used) {
            struct ext2_dir_hdr h;
            memcpy(&h, buf + pos, sizeof h);

            if (h.rec_len < EXT2_DIRENT_MIN || (h.rec_len & 3u) != 0u ||
                (uint32_t)h.rec_len > used - pos) {
                kfree(buf);
                return BANIX_EINVAL;
            }

            if (h.inode != 0u && (uint32_t)h.name_len == namelen &&
                memcmp(buf + pos + EXT2_DIRENT_MIN, name, namelen) == 0) {
                if (prev != UINT32_MAX) {
                    struct ext2_dir_hdr ph;
                    memcpy(&ph, buf + prev, sizeof ph);
                    ph.rec_len = (uint16_t)(ph.rec_len + h.rec_len);
                    memcpy(buf + prev, &ph, sizeof ph);
                } else {
                    h.inode     = 0u;
                    h.name_len  = 0u;
                    h.file_type = 0u;
                    memcpy(buf + pos, &h, sizeof h);
                }

                rc = ext2_write_block(fs, blk, buf);
                kfree(buf);
                return rc;
            }

            prev = pos;
            pos += h.rec_len;
        }
    }

    kfree(buf);
    return BANIX_ENOENT;
}

struct ext2_empty_ctx {
    int nonempty;
};

static int ext2_empty_cb(void *vctx, uint32_t ino, const char *name, uint32_t namelen)
{
    (void)ino;
    struct ext2_empty_ctx *c = vctx;

    if ((namelen == 1u && name[0] == '.') ||
        (namelen == 2u && name[0] == '.' && name[1] == '.'))
        return 0;

    c->nonempty = 1;
    return 1;
}

static uint32_t ext2_now_seconds(void)
{
    return (uint32_t)(timer_ms() / 1000u);
}

static int ext2_create(struct inode *dir, const char *name, uint32_t mode,
                       struct dentry **out)
{
    if (dir == NULL || out == NULL)
        return BANIX_EINVAL;

    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;
    if (!fs->rw)
        return BANIX_EROFS;

    uint32_t nl = 0;
    int rc = ext2_name_ok(name, &nl);
    if (rc != BANIX_OK)
        return rc;

    /* 已存在 -> EEXIST。VFS 通常先 lookup 过, 但文件系统仍是最后一道闸。 */
    struct dentry *ex = NULL;
    rc = ext2_lookup(dir, name, &ex);
    if (rc == BANIX_OK) {
        vfs_dentry_put(ex);
        return BANIX_EEXIST;
    }
    if (rc != BANIX_ENOENT)
        return rc;

    uint32_t ino = 0;
    rc = ext2_alloc_inode(fs, 0, &ino);
    if (rc != BANIX_OK)
        return rc;

    struct ext2_inode_disk raw;
    memset(&raw, 0, sizeof raw);
    raw.i_mode        = (uint16_t)(BANIX_S_IFREG | (mode & 07777u));
    raw.i_uid         = (uint16_t)dir->uid;
    raw.i_gid         = (uint16_t)dir->gid;
    raw.i_links_count = 1;
    raw.i_atime       = ext2_now_seconds();
    raw.i_ctime       = raw.i_atime;
    raw.i_mtime       = raw.i_atime;

    rc = ext2_raw_inode_write(fs, ino, &raw, 1);
    if (rc != BANIX_OK) {
        (void)ext2_free_inode(fs, ino, 0);
        return rc;
    }

    rc = ext2_dir_add(dir, name, nl, ino, EXT2_FT_REG_FILE);
    if (rc != BANIX_OK) {
        (void)ext2_free_inode(fs, ino, 0);
        return rc;
    }

    struct inode *in = NULL;
    rc = ext2_make_inode(fs, ino, &in);
    if (rc != BANIX_OK)
        return rc;

    struct dentry *d = vfs_dentry_alloc(name, in, NULL);
    if (d == NULL) {
        vfs_inode_put(in);
        return BANIX_ENOMEM;
    }

    vfs_inode_put(in);      /* dentry 持一份; 与 ext2_lookup 的引用语义一致 */
    *out = d;
    return BANIX_OK;
}

static int ext2_mkdir(struct inode *dir, const char *name, uint32_t mode)
{
    if (dir == NULL)
        return BANIX_EINVAL;

    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;
    if (!fs->rw)
        return BANIX_EROFS;

    uint32_t nl = 0;
    int rc = ext2_name_ok(name, &nl);
    if (rc != BANIX_OK)
        return rc;

    uint32_t tmp = 0;
    rc = ext2_find_ino(dir, name, &tmp);
    if (rc == BANIX_OK)
        return BANIX_EEXIST;
    if (rc != BANIX_ENOENT)
        return rc;

    uint32_t ino = 0;
    rc = ext2_alloc_inode(fs, 1, &ino);
    if (rc != BANIX_OK)
        return rc;

    uint32_t blk = 0;
    rc = ext2_alloc_block(fs, &blk);
    if (rc != BANIX_OK) {
        (void)ext2_free_inode(fs, ino, 1);
        return rc;
    }

    /* 新目录的第一个块: "." (12 字节) + ".." (吃满剩余) */
    uint8_t *buf = kmalloc(fs->block_size);
    if (buf == NULL) {
        (void)ext2_free_block(fs, blk);
        (void)ext2_free_inode(fs, ino, 1);
        return BANIX_ENOMEM;
    }
    memset(buf, 0, fs->block_size);

    struct ext2_dir_hdr h;
    h.inode     = ino;
    h.rec_len   = 12u;
    h.name_len  = 1u;
    h.file_type = EXT2_FT_DIR;
    memcpy(buf, &h, sizeof h);
    buf[EXT2_DIRENT_MIN] = '.';

    h.inode     = (uint32_t)dir->ino;
    h.rec_len   = (uint16_t)(fs->block_size - 12u);
    h.name_len  = 2u;
    h.file_type = EXT2_FT_DIR;
    memcpy(buf + 12, &h, sizeof h);
    buf[12 + EXT2_DIRENT_MIN]     = '.';
    buf[12 + EXT2_DIRENT_MIN + 1] = '.';

    rc = ext2_write_block(fs, blk, buf);
    kfree(buf);
    if (rc != BANIX_OK) {
        (void)ext2_free_block(fs, blk);
        (void)ext2_free_inode(fs, ino, 1);
        return rc;
    }

    struct ext2_inode_disk raw;
    memset(&raw, 0, sizeof raw);
    raw.i_mode        = (uint16_t)(BANIX_S_IFDIR | (mode & 07777u));
    raw.i_uid         = (uint16_t)dir->uid;
    raw.i_gid         = (uint16_t)dir->gid;
    raw.i_links_count = 2;            /* "." 与父目录里的这一项 */
    raw.i_size        = fs->block_size;
    raw.i_blocks      = fs->block_size / 512u;
    raw.i_block[0]    = blk;
    raw.i_atime       = ext2_now_seconds();
    raw.i_ctime       = raw.i_atime;
    raw.i_mtime       = raw.i_atime;

    rc = ext2_raw_inode_write(fs, ino, &raw, 1);
    if (rc != BANIX_OK) {
        (void)ext2_free_block(fs, blk);
        (void)ext2_free_inode(fs, ino, 1);
        return rc;
    }

    rc = ext2_dir_add(dir, name, nl, ino, EXT2_FT_DIR);
    if (rc != BANIX_OK) {
        (void)ext2_free_block(fs, blk);
        (void)ext2_free_inode(fs, ino, 1);
        return rc;
    }

    /* 父目录多了一个子目录 -> 链接数 +1 (对应子目录里的 "..") */
    struct ext2_inode_disk praw;
    rc = ext2_raw_inode(fs, (uint32_t)dir->ino, &praw);
    if (rc == BANIX_OK) {
        praw.i_links_count++;
        rc = ext2_raw_inode_write(fs, (uint32_t)dir->ino, &praw, 0);
        if (rc == BANIX_OK)
            dir->nlink = (int)praw.i_links_count;
    }

    /* 新目录懒进 dcache (VFS 的 mkdir 契约: 只回 int), 下一次 lookup 会挂上 */
    return rc;
}

static int ext2_unlink(struct inode *dir, const char *name)
{
    if (dir == NULL)
        return BANIX_EINVAL;

    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;
    if (!fs->rw)
        return BANIX_EROFS;

    uint32_t nl = 0;
    int rc = ext2_name_ok(name, &nl);
    if (rc != BANIX_OK)
        return rc;

    uint32_t ino = 0;
    rc = ext2_find_ino(dir, name, &ino);
    if (rc != BANIX_OK)
        return rc;

    struct ext2_inode_disk raw;
    rc = ext2_raw_inode(fs, ino, &raw);
    if (rc != BANIX_OK)
        return rc;
    if ((raw.i_mode & BANIX_S_IFMT) == BANIX_S_IFDIR)
        return BANIX_EISDIR;

    rc = ext2_dir_remove(fs, (uint32_t)dir->ino, name, nl);
    if (rc != BANIX_OK)
        return rc;

    if (raw.i_links_count > 0u)
        raw.i_links_count--;

    if (raw.i_links_count == 0u) {
        rc = ext2_truncate_blocks(fs, &raw);
        if (rc != BANIX_OK)
            return rc;
        raw.i_dtime = ext2_now_seconds();
        (void)ext2_raw_inode_write(fs, ino, &raw, 0);
        return ext2_free_inode(fs, ino, 0);
    }

    return ext2_raw_inode_write(fs, ino, &raw, 0);
}

static int ext2_rmdir(struct inode *dir, const char *name)
{
    if (dir == NULL)
        return BANIX_EINVAL;

    struct ext2_fs *fs = dir->priv;
    if (fs == NULL)
        return BANIX_EINVAL;
    if (!ext2_is_dir(dir))
        return BANIX_ENOTDIR;
    if (!fs->rw)
        return BANIX_EROFS;

    uint32_t nl = 0;
    int rc = ext2_name_ok(name, &nl);
    if (rc != BANIX_OK)
        return rc;

    uint32_t ino = 0;
    rc = ext2_find_ino(dir, name, &ino);
    if (rc != BANIX_OK)
        return rc;
    if (ino == EXT2_ROOT_INO)
        return BANIX_EBUSY;

    struct ext2_inode_disk raw;
    rc = ext2_raw_inode(fs, ino, &raw);
    if (rc != BANIX_OK)
        return rc;
    if ((raw.i_mode & BANIX_S_IFMT) != BANIX_S_IFDIR)
        return BANIX_ENOTDIR;

    /* 只能删空目录 (磁盘上的 ".", ".." 之外没有条目) */
    struct inode *victim = NULL;
    rc = ext2_make_inode(fs, ino, &victim);
    if (rc != BANIX_OK)
        return rc;

    struct ext2_empty_ctx ec;
    ec.nonempty = 0;
    rc = ext2_dir_walk(victim, ext2_empty_cb, &ec);
    vfs_inode_put(victim);
    if (rc != BANIX_OK)
        return rc;
    if (ec.nonempty)
        return BANIX_ENOTEMPTY;

    rc = ext2_dir_remove(fs, (uint32_t)dir->ino, name, nl);
    if (rc != BANIX_OK)
        return rc;

    rc = ext2_truncate_blocks(fs, &raw);
    if (rc != BANIX_OK)
        return rc;

    raw.i_links_count = 0;
    raw.i_dtime       = ext2_now_seconds();
    (void)ext2_raw_inode_write(fs, ino, &raw, 0);

    rc = ext2_free_inode(fs, ino, 1);
    if (rc != BANIX_OK)
        return rc;

    /* 父目录少了一个子目录 -> 链接数 -1 */
    struct ext2_inode_disk praw;
    rc = ext2_raw_inode(fs, (uint32_t)dir->ino, &praw);
    if (rc == BANIX_OK && praw.i_links_count > 0u) {
        praw.i_links_count--;
        rc = ext2_raw_inode_write(fs, (uint32_t)dir->ino, &praw, 0);
        if (rc == BANIX_OK)
            dir->nlink = (int)praw.i_links_count;
    }
    return rc;
}

/* ------------------------------------------------------------------ 文件操作
 * 【offset 归属 —— 冻结契约】file->offset 由 fops 自己读、自己推进, VFS 绝不碰。
 * 见 include/kernel/vfs.h 的 struct file_ops 注释。
 */

static int ext2_open(struct inode *in, struct file *f)
{
    if (f == NULL || in == NULL)
        return BANIX_EINVAL;

    struct ext2_fs *fs = in->priv;
    if (fs == NULL)
        return BANIX_EINVAL;

    if (!fs->rw) {
        const uint32_t acc = f->flags & BANIX_O_ACCMODE;

        if (acc != BANIX_O_RDONLY ||
            (f->flags & (BANIX_O_CREAT | BANIX_O_TRUNC)) != 0u)
            return BANIX_EROFS;      /* 只读挂载: 含 /mnt 的内存镜像, 契约不变 */
        return BANIX_OK;
    }

    /* 可写挂载: inode_ops 没有 truncate 槽位, 所以 O_TRUNC 由 open 落地 */
    if ((f->flags & BANIX_O_TRUNC) != 0u && !ext2_is_dir(in)) {
        struct ext2_inode_disk raw;
        int rc = ext2_raw_inode(fs, (uint32_t)in->ino, &raw);
        if (rc != BANIX_OK)
            return rc;

        if (raw.i_size != 0u || raw.i_blocks != 0u) {
            rc = ext2_truncate_blocks(fs, &raw);
            if (rc != BANIX_OK)
                return rc;
            rc = ext2_raw_inode_write(fs, (uint32_t)in->ino, &raw, 0);
            if (rc != BANIX_OK)
                return rc;
        }
        in->size  = 0;
        f->offset = 0;
    }

    return BANIX_OK;
}

/* 普通文件读: 从 f->offset 读, 读多少 f->offset 加多少, 返回字节数 (0 = EOF) */
static long ext2_read(struct file *f, void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    if (n == 0u)
        return 0;
    if (buf == NULL)
        return BANIX_EINVAL;

    struct inode *in = f->inode;
    if (ext2_is_dir(in))
        return BANIX_EISDIR;                       /* 目录走 ext2_dir_fops */

    struct ext2_fs *fs = in->priv;
    if (fs == NULL || in->ino == 0u || in->ino > fs->inodes_count)
        return BANIX_EINVAL;

    struct ext2_inode_disk raw;
    int rc = ext2_raw_inode(fs, (uint32_t)in->ino, &raw);
    if (rc != BANIX_OK)
        return rc;

    long got = ext2_data_read(in, &raw, f->offset, buf, n);
    if (got > 0)
        f->offset += (uint64_t)got;
    return got;
}

/* 目录读: 填一条 struct banix_dirent, f->offset 当条目序号并自增, 返回结构大小 */
static long ext2_dir_read(struct file *f, void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    if (buf == NULL)
        return BANIX_EINVAL;
    if (n < sizeof(struct banix_dirent))
        return BANIX_EINVAL;

    struct vfs_dirent de;
    int rc = ext2_readdir(f->inode, f->offset, &de);
    if (rc == BANIX_ENOENT)
        return 0;                                  /* 目录读完 */
    if (rc != BANIX_OK)
        return rc;

    struct banix_dirent *out = buf;
    memset(out, 0, sizeof *out);                   /* 整块清零: 免把栈垃圾漏给用户态 */
    out->d_ino    = de.ino;
    out->d_type   = de.type;
    out->d_reclen = (uint32_t)sizeof *out;
    out->d_namlen = (uint32_t)strlen(de.name);
    memcpy(out->d_name, de.name, out->d_namlen + 1u);

    f->offset++;                                   /* 目录: offset 是条目序号 */
    return (long)sizeof *out;
}

static long ext2_write(struct file *f, const void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    if (n == 0u)
        return 0;
    if (buf == NULL)
        return BANIX_EINVAL;

    struct inode *in = f->inode;
    if (ext2_is_dir(in))
        return BANIX_EISDIR;

    struct ext2_fs *fs = in->priv;
    if (fs == NULL || in->ino == 0u || in->ino > fs->inodes_count)
        return BANIX_EINVAL;
    if (!fs->rw)
        return BANIX_EROFS;

    struct ext2_inode_disk raw;
    int rc = ext2_raw_inode(fs, (uint32_t)in->ino, &raw);
    if (rc != BANIX_OK)
        return rc;

    /* O_APPEND: 每次写都定位到当前 EOF (POSIX) */
    if ((f->flags & BANIX_O_APPEND) != 0u)
        f->offset = raw.i_size;

    /* 经典 ext2 的 i_size 是 32 位: 越界就诚实拒绝, 而不是截断 */
    if (f->offset > 0xFFFFFFFFull || (uint64_t)n > 0xFFFFFFFFull - f->offset)
        return BANIX_ENOSPC;

    const uint64_t  offset = f->offset;
    const uint8_t  *src    = buf;
    size_t          done   = 0;
    uint32_t        grown  = 0;      /* 本次新建的块数 (数据 + 间接) */

    uint8_t *blkbuf = kmalloc(fs->block_size);
    if (blkbuf == NULL)
        return BANIX_ENOMEM;

    while (done < n) {
        const uint64_t cur  = offset + done;
        const uint64_t lba  = cur / fs->block_size;
        const uint32_t skip = (uint32_t)(cur - lba * fs->block_size);
        size_t chunk = (size_t)(fs->block_size - skip);
        if (chunk > n - done)
            chunk = n - done;

        uint32_t blk = 0;
        rc = ext2_bmap_alloc(fs, &raw, lba, &blk, &grown);
        if (rc != BANIX_OK) { kfree(blkbuf); return rc; }

        /* 读-改-写: 块内这一次没写到的字节必须原样保留 */
        rc = ext2_read_block(fs, blk, blkbuf);
        if (rc != BANIX_OK) { kfree(blkbuf); return rc; }
        memcpy(blkbuf + skip, src + done, chunk);
        rc = ext2_write_block(fs, blk, blkbuf);
        if (rc != BANIX_OK) { kfree(blkbuf); return rc; }

        done += chunk;
    }
    kfree(blkbuf);

    const uint64_t newsize = offset + done;
    if (newsize > (uint64_t)raw.i_size)
        raw.i_size = (uint32_t)newsize;
    raw.i_blocks += grown * (fs->block_size / 512u);
    raw.i_mtime   = ext2_now_seconds();
    raw.i_ctime   = raw.i_mtime;

    rc = ext2_raw_inode_write(fs, (uint32_t)in->ino, &raw, 0);
    if (rc != BANIX_OK)
        return rc;

    in->size  = raw.i_size;
    in->mtime = raw.i_mtime;
    in->ctime = raw.i_ctime;
    f->offset = newsize;
    return (long)done;
}

static long ext2_seek(struct file *f, long off, int whence)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;

    int64_t base;
    switch (whence) {
    case BANIX_SEEK_SET: base = 0; break;
    case BANIX_SEEK_CUR: base = (int64_t)f->offset; break;
    case BANIX_SEEK_END: base = (int64_t)f->inode->size; break;
    default: return BANIX_EINVAL;
    }

    int64_t target;
    if (__builtin_add_overflow(base, (int64_t)off, &target) || target < 0)
        return BANIX_EINVAL;

    f->offset = (uint64_t)target;                  /* 允许超过 size (POSIX); read 会返回 0 */
    return (long)target;
}

/* ------------------------------------------------------------------ 挂载 */

/*
 * 挂载早期 (struct ext2_fs 还没建好) 从来源读一段字节。
 * 之后的一律走 img_read()/ext2_block_ptr(); 这个只在"读超块"那一步用。
 */
static int src_read(const uint8_t *image, struct block_device *dev, uint64_t part_lba,
                    uint64_t off, void *dst, size_t n)
{
    if (dev != NULL) {
        const uint64_t abs = part_lba * (uint64_t)BLOCKDEV_SECTOR_SIZE + off;

        return blockdev_read_bytes(dev, abs, dst, n);
    }

    memcpy(dst, image + off, n);
    return BANIX_OK;
}

/*
 * 挂载核心: 内存镜像与块设备**共用同一条校验链与全部上层 ops**, 唯一区别是 image/dev
 * 二选一。ext2_mount_mem() / ext2_mount_blkdev() 都只是它的薄包装。
 */
static int ext2_mount_core(const void *image, size_t size, struct block_device *dev,
                           uint64_t part_lba, struct inode **out_root,
                           const char **out_fsname)
{
    struct ext2_fs *fs = NULL;

    /* ---- 1) 参数与最小镜像 (1024 引导块 + 1024 超块) ---- */
    if (out_root == NULL || out_fsname == NULL)
        return BANIX_EINVAL;
    if (image == NULL && dev == NULL)
        return BANIX_EINVAL;
    if (size < (size_t)(EXT2_SB_OFFSET + EXT2_SB_SIZE))
        return BANIX_EINVAL;

    const uint8_t *base = image;                   /* 设备模式下为 NULL (不再被解引用) */

    /* ---- 2) 超块: 只读 104 字节 (上面已确认 size 足够) ---- */
    struct ext2_superblock sb;
    {
        int rc = src_read(base, dev, part_lba, EXT2_SB_OFFSET, &sb, sizeof sb);

        if (rc != BANIX_OK)
            return rc;                             /* 设备错误原样上抛 (见 ext2.h) */
    }

    if (sb.s_magic != EXT2_MAGIC)
        return BANIX_EINVAL;
    if (sb.s_rev_level != EXT2_REV_OLD && sb.s_rev_level != EXT2_REV_DYNAMIC)
        return BANIX_EINVAL;                       /* 未知修订版本 */
    if (sb.s_log_block_size > 2u)
        return BANIX_EINVAL;                       /* 只接受 1 KiB / 2 KiB / 4 KiB */

    uint32_t block_size = 1024u << sb.s_log_block_size;

    /* ---- 3) inode 大小 ---- */
    uint32_t inode_size;
    if (sb.s_rev_level == EXT2_REV_OLD) {
        inode_size = EXT2_OLD_INODE_SIZE;          /* rev0 没有 s_inode_size 的语义 */
    } else {
        inode_size = sb.s_inode_size;
        if (inode_size < EXT2_OLD_INODE_SIZE)
            return BANIX_EINVAL;
        if ((inode_size & (inode_size - 1u)) != 0u)
            return BANIX_EINVAL;                   /* 必须是 2 的幂 */
        if (inode_size > block_size)
            return BANIX_EINVAL;                   /* 一个 inode 不可能大于一个块 */
    }

    /* ---- 4) 块数/inode 数与镜像大小自洽 (截断镜像在这里被拒) ---- */
    if (sb.s_blocks_count == 0u || sb.s_blocks_count > EXT2_MAX_BLOCKS)
        return BANIX_EINVAL;
    if (sb.s_inodes_count == 0u || sb.s_inodes_count > EXT2_MAX_INODES)
        return BANIX_EINVAL;
    if ((uint64_t)sb.s_blocks_count * block_size > (uint64_t)size)
        return BANIX_EINVAL;
    if (sb.s_free_blocks_count > sb.s_blocks_count ||
        sb.s_r_blocks_count > sb.s_blocks_count ||
        sb.s_free_inodes_count > sb.s_inodes_count)
        return BANIX_EINVAL;

    /* ---- 5) first_data_block 与块大小必须匹配 ---- */
    uint32_t expect_first = (block_size == 1024u) ? 1u : 0u;
    if (sb.s_first_data_block != expect_first)
        return BANIX_EINVAL;

    /* ---- 6) 每组块数/inode 数必须能被"一个位图块"装下 ---- */
    if (sb.s_blocks_per_group == 0u || sb.s_blocks_per_group > 8u * block_size)
        return BANIX_EINVAL;
    if (sb.s_inodes_per_group == 0u || sb.s_inodes_per_group > 8u * block_size)
        return BANIX_EINVAL;

    /* ---- 7) 不支持的 incompat 特性 (extent / 64 位 / 需日志重放 ...) ---- */
    if ((sb.s_feature_incompat & EXT2_INCOMPAT_UNSUPPORTED) != 0u)
        return BANIX_ENOSYS;

    /* ---- 8) 块组数与组描述符表 ---- */
    uint64_t span = (uint64_t)sb.s_blocks_count - sb.s_first_data_block;
    uint64_t groups = (span + sb.s_blocks_per_group - 1u) / sb.s_blocks_per_group;
    if (groups == 0u || groups > EXT2_MAX_GROUPS)
        return BANIX_EINVAL;
    if ((uint64_t)sb.s_inodes_per_group * groups < (uint64_t)sb.s_inodes_count)
        return BANIX_EINVAL;                       /* inode 表放不下这么多 inode */

    uint64_t gdt_off = ((uint64_t)sb.s_first_data_block + 1u) * block_size;
    uint64_t gdt_bytes = groups * EXT2_GD_SIZE;
    if (gdt_off > (uint64_t)size || gdt_bytes > (uint64_t)size - gdt_off)
        return BANIX_EINVAL;

    fs = kmalloc(sizeof *fs);
    if (fs == NULL)
        return BANIX_ENOMEM;

    fs->image            = base;
    fs->size             = (uint64_t)size;
    fs->block_size       = block_size;
    fs->blocks_count     = sb.s_blocks_count;
    fs->inodes_count     = sb.s_inodes_count;
    fs->inodes_per_group = sb.s_inodes_per_group;
    fs->blocks_per_group = sb.s_blocks_per_group;
    fs->first_data_block = sb.s_first_data_block;
    fs->inode_size       = inode_size;
    fs->groups           = (uint32_t)groups;
    fs->gdt_off          = gdt_off;
    /* 阶段 7: 来源二选一; bounce 惰性分配 (见 ext2_block_ptr) */
    fs->dev              = dev;
    fs->part_lba         = part_lba;
    fs->bounce           = NULL;
    fs->bounce_block     = UINT32_MAX;
    fs->sb               = sb;
    /* 可写 = 设备来源 且 设备带写回调。内存镜像永远只读 (见 img_write)。 */
    fs->rw               = (dev != NULL && dev->write != NULL) ? 1 : 0;

    /* ---- 9) 逐个组描述符: 位图/inode 表块号必须合法且整块在镜像内 ---- */
    uint64_t table_blocks =
        ((uint64_t)sb.s_inodes_per_group * inode_size + block_size - 1u) / block_size;

    /* 按"块"批量读 GDT, 不按"组"读: 一个组描述符只有 32 字节, 逐组读在块设备上
     * 就是每组一次扇区读 —— 2048 MiB 的盘有 1024 个块组, 挂载因此多花约 1.5 s
     * 的 ATA PIO 时间 (实测)。gdt_off 一定块对齐 (见上面 gdt_off 的算法), 所以
     * 一个块里正好装 block_size / EXT2_GD_SIZE 个描述符。 */
    const uint32_t gd_per_blk = block_size / EXT2_GD_SIZE;
    uint32_t       gdt_blk    = (uint32_t)(gdt_off / block_size);
    uint8_t       *gdt_buf    = kmalloc(block_size);

    if (gdt_buf == NULL) {
        kfree(fs);
        return BANIX_ENOMEM;
    }

    for (uint32_t g = 0; g < fs->groups; g++) {
        struct ext2_group_desc gd;

        if ((g % gd_per_blk) == 0u) {
            int rc = ext2_read_block(fs, gdt_blk, gdt_buf);

            if (rc != BANIX_OK) {
                kfree(gdt_buf);
                kfree(fs);
                return rc;
            }
            gdt_blk++;
        }
        memcpy(&gd, gdt_buf + (size_t)(g % gd_per_blk) * EXT2_GD_SIZE, sizeof gd);

        if (check_block(fs, gd.bg_block_bitmap) != BANIX_OK ||
            check_block(fs, gd.bg_inode_bitmap) != BANIX_OK) {
            kfree(gdt_buf);
            kfree(fs);
            return BANIX_EINVAL;
        }
        if (gd.bg_inode_table >= fs->blocks_count ||
            (uint64_t)gd.bg_inode_table + table_blocks > fs->blocks_count ||
            !img_span_ok(fs, (uint64_t)gd.bg_inode_table * block_size,
                         table_blocks * block_size)) {
            kfree(gdt_buf);
            kfree(fs);
            return BANIX_EINVAL;
        }
    }
    kfree(gdt_buf);

    /* ---- 10) 根 inode 必须可读且是目录 ---- */
    struct inode *root = NULL;
    int rc = ext2_make_inode(fs, EXT2_ROOT_INO, &root);
    if (rc != BANIX_OK) {
        kfree(fs);
        return rc;
    }
    if (!ext2_is_dir(root)) {
        vfs_inode_put(root);
        kfree(fs);
        return BANIX_EINVAL;
    }

    *out_root = root;
    *out_fsname = EXT2_FS_NAME;
    return BANIX_OK;
}

/* 从常驻内存的镜像挂载 (Limine 模块 / initramfs / 宿主测试)。 */
int ext2_mount_mem(const void *image, size_t size, struct inode **out_root,
                   const char **out_fsname)
{
    return ext2_mount_core(image, size, NULL, 0, out_root, out_fsname);
}

/*
 * 经块设备挂载 (阶段 7, D1)。见 ext2.h 的契约。
 *
 * 这里只做**来源相关**的换算与校验, 其余 (是否像 ext2 / 畸形判定 / 根 inode 检查)
 * 全部走与内存路径同一条 ext2_mount_core() —— 两条路径的差异被压缩到"谁提供字节"
 * 这一点上, 所以内存路径上已经钉住的行为对设备路径自动成立。
 */
int ext2_mount_blkdev(struct block_device *dev, uint64_t part_lba,
                      struct inode **out_root, const char **out_fsname)
{
    if (dev == NULL || dev->read == NULL)
        return BANIX_EINVAL;                       /* 没有读能力的对象不是挂载来源 */
    if (dev->sector_size != BLOCKDEV_SECTOR_SIZE)
        return BANIX_EINVAL;                       /* 本模块按 512 字节扇区换算 */
    if (dev->sector_count == 0u || part_lba >= dev->sector_count)
        return BANIX_EINVAL;                       /* 分区起点越界 */

    /* 文件系统可见的字节数 = 从 part_lba 到设备末尾 */
    {
        const uint64_t bytes =
            (dev->sector_count - part_lba) * (uint64_t)BLOCKDEV_SECTOR_SIZE;

        if (bytes > (uint64_t)(size_t)-1)
            return BANIX_EINVAL;                   /* 32 位宿主/极端设备: 诚实拒绝 */

        return ext2_mount_core(NULL, (size_t)bytes, dev, part_lba, out_root, out_fsname);
    }
}

/*
 * ------------------------------------------------ 阶段 7 落地记录 (D1, 已完成)
 *
 * 原来的"预留"注释在这里, 现在它已经被实现 (见上):
 *   int ext2_mount_blkdev(struct block_device *dev, uint64_t part_lba,
 *                         struct inode **out_root, const char **out_fsname);
 * 落地方式**就是**当时写下的那句话: 把 img_span_ok()/img_read()/img_le32()/
 * ext2_block_ptr() 接上块设备读; 校验链与上面的 ops 一行未改 (两条路径共用
 * ext2_mount_core())。
 * 与那句话唯一的差别: 现在多了一块**单块 bounce**(ext2_block_ptr 要返回指针),
 * 它的适用约束写在 ext2_block_ptr 的注释里 —— 将来出现"同时持两块"的调用方,
 * 必须先把那里升级, 否则第二块会盖掉第一块。
 * -------------------------------------------------------------------------------
 */
