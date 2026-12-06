/*
 * Banix — exec 的 VFS 镜像来源 (阶段 6)
 *
 * 把 `struct exec_source` 的 read_all 接到 VFS 上: 打开 -> 循环读 -> 关掉,
 * 读进**一块 kmalloc 缓冲**交给调用方 (exec 约定: 成功拿到的缓冲由 exec kfree)。
 *
 * 两个容易踩的点:
 *   1. **失败时绝不写出 *out_buf** (见 exec.h 的契约): exec 只在 read_all 返回 0 时
 *      才认为拿到了缓冲并负责释放; 若失败还写了 out_buf, 调用方要么泄漏要么乱 free。
 *      所以这里所有失败路径都先释放自己的缓冲, 再原样返回负错误码。
 *   2. 路径是**用户态指针**: 一律经 copy_str_from_user 拷进内核栈缓冲再用, 绝不直接解引用。
 *
 * 上限: 一个镜像超过 EXEC_IMAGE_MAX 直接拒 (-BANIX_EMSGSIZE)。这既是防御
 * (畸形文件把内核堆吃光), 也是给"读循环"一个确定的终止条件。
 */

#include "proc.h"              /* exec_source_vfs() 的声明 (避免 -Wmissing-prototypes) */

#include <kernel/exec.h>
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/syscall_k.h>
#include <kernel/vfs.h>

#include <banix/error.h>
#include <banix/fcntl.h>

#include <stddef.h>
#include <stdint.h>

/*
 * 一个可执行镜像的读取上限。
 *
 * 【为什么从 1 MiB 提到 16 MiB】旧值只够装夹具 (ldsotest 27 KB / ldsoecho 35 KB)。
 * 真机实测: `[linux] spawn(/usr/bin/python3) rc=-4` —— -4 是 BANIX_EMSGSIZE,
 * 而 python3 有 ~5.5 MB, 撞的就是上面这条 1 MiB 的线。真实 Linux 二进制都远超 1 MiB
 * (bash ~1.4 MB, cc1 ~30 MB, node ~90 MB), 所以 1 MiB 从来就不是一个可用上限。
 *
 * 16 MiB 覆盖 python3 / bash (以及大部分工具), 同时仍是一个明确的防御上限 ——
 * 它不是"随便放大": 再大 (cc1/node) 需要先解决"整镜像读进内核堆"这个设计本身
 * (mmap 直灌用户段才是正解), 所以这里留一条注释而不是继续调数字。
 * 超限仍然响亮拒绝 (BANIX_EMSGSIZE), 不静默截断 —— 截断的镜像会让 ld.so 解析出
 * 垃圾段表, 那种失败比"明确拒绝"难查一个数量级。
 */
#define EXEC_IMAGE_MAX_LEN  (64u * 1024u * 1024u)   /* 64 MiB: 镜像上限 */
/*
 * 【上限演进 —— 每一次都是被真程序撞破的】
 *    1 MiB -> 16 MiB : `python3` (5.5 MB) 撞破, 报 -4 (BANIX_EMSGSIZE);
 *   16 MiB -> 64 MiB : **`cc1` (~30 MB)** 撞破。真机原文:
 *        sys_exec: cannot load "/usr/bin/cc1" (-4)
 *        gcc: error trying to exec 'cc1': execvp: Invalid argument
 *      cc1 是 gcc 的编译器后端, 是"gcc 真能编译"的最后一道门。
 *
 * ⚠️ 已知代价 (写在这里免得以后误判): 这个上限**不是免费的** ——
 * 镜像是被整份读进**内核堆**的 (exec_read_all_vfs 一次 kmalloc)。
 * 64 MiB 已接近本机内核堆可用上限; 再往上必须改成"边读边灌进用户 vspace"
 * 的流式实现, 而不是继续抬这个数字。
 * 超限时**仍然响亮拒绝**, 不静默截断 —— 截断的镜像会让 ld.so 解析出垃圾段表,
 * 那种失败比明确拒绝难查一个数量级。
 */
#define EXEC_READ_CHUNK     4096u             /* 首次分配的最小容量 */

static int exec_read_all_vfs(const char *path, void **out_buf, size_t *out_size, void *ctx);

void exec_source_vfs(struct exec_source *out)
{
    if (out == NULL)
        return;

    out->read_all = exec_read_all_vfs;
    out->ctx      = NULL;
}

static int exec_read_all_vfs(const char *path, void **out_buf, size_t *out_size, void *ctx)
{
    (void)ctx;

    if (path == NULL || out_buf == NULL || out_size == NULL)
        return BANIX_EINVAL;

    /* ---- 1) 用户态路径 -> 内核栈缓冲 (256B, 与 VFS_PATH_MAX 一致) ---- */
    char kpath[VFS_PATH_MAX];

    int rc = copy_str_from_user(kpath, path, sizeof kpath);

    if (rc != BANIX_OK)
        return rc;                       /* EFAULT: 没打开任何东西, 直接返回 */

    if (kpath[0] == '\0')
        return BANIX_EINVAL;

    /* ---- 2) 打开 ---- */
    int fd = -1;

    rc = vfs_open(kpath, BANIX_O_RDONLY, 0, &fd);
    if (rc != BANIX_OK)
        return rc;

    /* ---- 3) 循环读, 容量翻倍增长 (krealloc 能就地满足时就地返回) ---- */
    uint8_t *buf   = NULL;
    size_t   cap   = 0;
    size_t   total = 0;

    for (;;) {
        if (total == cap) {              /* 满了: 扩容 (或判定超上限) */
            if (cap >= EXEC_IMAGE_MAX_LEN) {
                rc = BANIX_EMSGSIZE;
                goto fail;
            }

            size_t ncap = (cap == 0) ? (size_t)EXEC_READ_CHUNK : cap * 2u;

            if (ncap > (size_t)EXEC_IMAGE_MAX_LEN)
                ncap = (size_t)EXEC_IMAGE_MAX_LEN;

            uint8_t *nb = (buf == NULL) ? (uint8_t *)kmalloc(ncap)
                                        : (uint8_t *)krealloc(buf, ncap);

            if (nb == NULL) {
                rc = BANIX_ENOMEM;
                goto fail;               /* 失败时 krealloc 保证原块仍有效 -> 由 fail 释放 */
            }

            buf = nb;
            cap = ncap;
        }

        long n = vfs_read(fd, buf + total, cap - total);

        if (n < 0) {
            rc = (int)n;
            goto fail;
        }
        if (n == 0)
            break;                       /* EOF */

        total += (size_t)n;
    }

    if (vfs_close(fd) != BANIX_OK)
        kprintf("exec: vfs_close(%d) failed while reading \"%s\"\n", fd, kpath);

    /* 空文件不是可执行镜像: 明确报 -ENOEXEC (而不是"0 字节的成功") */
    if (total == 0) {
        kfree(buf);
        return BANIX_ENOEXEC;
    }

    /* 缩小到实际大小, 省一点堆 (失败也无所谓: 大一点不影响正确性) */
    if (total < cap) {
        uint8_t *smaller = (uint8_t *)krealloc(buf, total);

        if (smaller != NULL)
            buf = smaller;
    }

    /* 到这里才写出结果: 见文件头第 1 点 */
    *out_buf  = buf;
    *out_size = total;

    return BANIX_OK;

fail:
    if (fd >= 0)
        (void)vfs_close(fd);
    if (buf != NULL)
        kfree(buf);

    /* 契约: 失败时不碰 *out_buf / *out_size */
    return rc;
}
