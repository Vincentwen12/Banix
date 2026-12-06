/*
 * Banix — 块设备层的小工具 (阶段 7, D1)。
 *
 * 只做两件事: 参数校验 + 把"按字节/按块"的请求翻译成"按扇区"的 read/write 回调。
 * 真正的搬运在驱动里 (ata.c); 本文件不含任何硬件假设。
 */

#include <kernel/dev/blockdev.h>

#include <banix/error.h>
#include <kernel/kstring.h>     /* memcpy (freestanding: 没有 libc 的 string.h) */

int blockdev_read(struct block_device *dev, uint64_t lba, uint32_t sectors, void *buf)
{
    if (dev == NULL || dev->read == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (dev->sector_size != BLOCKDEV_SECTOR_SIZE)
        return BANIX_EINVAL;
    if (sectors == 0)
        return BANIX_EINVAL;                 /* 空读不是"成功", 是调用方算错了 */
    if (dev->sector_count != 0 && (lba >= dev->sector_count ||
                                   (uint64_t)sectors > dev->sector_count - lba))
        return BANIX_EINVAL;                 /* 越界: 绝不"读到别的扇区" */

    return dev->read(dev, lba, sectors, buf);
}

int blockdev_write(struct block_device *dev, uint64_t lba, uint32_t sectors, const void *buf)
{
    if (dev == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (dev->write == NULL)
        return BANIX_EROFS;                  /* 只读设备 */
    if (dev->sector_size != BLOCKDEV_SECTOR_SIZE)
        return BANIX_EINVAL;
    if (sectors == 0)
        return BANIX_EINVAL;
    if (dev->sector_count != 0 && (lba >= dev->sector_count ||
                                   (uint64_t)sectors > dev->sector_count - lba))
        return BANIX_EINVAL;

    return dev->write(dev, lba, sectors, buf);
}

int blockdev_read_bytes(struct block_device *dev, uint64_t byte_off, void *buf, size_t len)
{
    uint8_t *out = (uint8_t *)buf;

    if (dev == NULL || dev->read == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (dev->sector_size != BLOCKDEV_SECTOR_SIZE)
        return BANIX_EINVAL;
    if (len == 0)
        return BANIX_OK;

    /* 先粗查一遍上界, 免得读了一半才发现越界 (避免"部分写出"的语义) */
    if (dev->sector_count != 0) {
        const uint64_t cap = dev->sector_count * (uint64_t)BLOCKDEV_SECTOR_SIZE;

        if (byte_off >= cap || (uint64_t)len > cap - byte_off)
            return BANIX_EINVAL;
    }

    uint64_t off = byte_off;
    size_t   left = len;

    /* (1) 头部不对齐的那一段: 读它所在的整扇区, 拷贝需要的部分 */
    if ((off & (BLOCKDEV_SECTOR_SIZE - 1u)) != 0u) {
        uint8_t  sector[BLOCKDEV_SECTOR_SIZE];
        const uint32_t skip = (uint32_t)(off & (BLOCKDEV_SECTOR_SIZE - 1u));
        size_t         take = BLOCKDEV_SECTOR_SIZE - skip;
        int            rc;

        if (take > left)
            take = left;

        rc = dev->read(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);
        if (rc != BANIX_OK)
            return rc;

        memcpy(out, sector + skip, take);
        out  += take;
        off  += take;
        left -= take;
    }

    /* (2) 整扇区直读 */
    if (left >= BLOCKDEV_SECTOR_SIZE) {
        const uint32_t whole = (uint32_t)(left / BLOCKDEV_SECTOR_SIZE);
        int            rc    = dev->read(dev, off / BLOCKDEV_SECTOR_SIZE, whole, out);

        if (rc != BANIX_OK)
            return rc;

        {
            const size_t done = (size_t)whole * BLOCKDEV_SECTOR_SIZE;

            out  += done;
            off  += done;
            left -= done;
        }
    }

    /* (3) 尾部零头 */
    if (left != 0) {
        uint8_t sector[BLOCKDEV_SECTOR_SIZE];
        int     rc = dev->read(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);

        if (rc != BANIX_OK)
            return rc;

        memcpy(out, sector, left);
    }

    return BANIX_OK;
}

int blockdev_write_bytes(struct block_device *dev, uint64_t byte_off,
                         const void *buf, size_t len)
{
    const uint8_t *in = (const uint8_t *)buf;

    if (dev == NULL || dev->read == NULL || dev->write == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (dev->sector_size != BLOCKDEV_SECTOR_SIZE)
        return BANIX_EINVAL;
    if (len == 0)
        return BANIX_OK;

    /* 先粗查一遍上界, 免得写了一半才发现越界 */
    if (dev->sector_count != 0) {
        const uint64_t cap = dev->sector_count * (uint64_t)BLOCKDEV_SECTOR_SIZE;

        if (byte_off >= cap || (uint64_t)len > cap - byte_off)
            return BANIX_EINVAL;
    }

    uint64_t off  = byte_off;
    size_t   left = len;

    /* (1) 头部不对齐: 读出该扇区, 改需要的部分, 整扇区写回 */
    if ((off & (BLOCKDEV_SECTOR_SIZE - 1u)) != 0u) {
        uint8_t        sector[BLOCKDEV_SECTOR_SIZE];
        const uint32_t skip = (uint32_t)(off & (BLOCKDEV_SECTOR_SIZE - 1u));
        size_t         take = BLOCKDEV_SECTOR_SIZE - skip;
        int            rc;

        if (take > left)
            take = left;

        rc = dev->read(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);
        if (rc != BANIX_OK)
            return rc;

        memcpy(sector + skip, in, take);

        rc = dev->write(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);
        if (rc != BANIX_OK)
            return rc;

        in   += take;
        off  += take;
        left -= take;
    }

    /* (2) 整扇区直写 */
    if (left >= BLOCKDEV_SECTOR_SIZE) {
        const uint32_t whole = (uint32_t)(left / BLOCKDEV_SECTOR_SIZE);
        int            rc    = dev->write(dev, off / BLOCKDEV_SECTOR_SIZE, whole, in);

        if (rc != BANIX_OK)
            return rc;

        {
            const size_t done = (size_t)whole * BLOCKDEV_SECTOR_SIZE;

            in   += done;
            off  += done;
            left -= done;
        }
    }

    /* (3) 尾部零头: 同样读-改-写 */
    if (left != 0) {
        uint8_t sector[BLOCKDEV_SECTOR_SIZE];
        int     rc = dev->read(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);

        if (rc != BANIX_OK)
            return rc;

        memcpy(sector, in, left);

        rc = dev->write(dev, off / BLOCKDEV_SECTOR_SIZE, 1, sector);
        if (rc != BANIX_OK)
            return rc;
    }

    return BANIX_OK;
}
