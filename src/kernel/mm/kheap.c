/*
 * Banix — 内核堆 (SLOB, 阶段 2)
 *
 * 结构: 空闲链 + 块头 + 就地合并。所有块的块头都是紧贴返回指针前方的 32 字节,
 * 因此 kfree 只需要 ptr - 32 就能拿到全部信息 (magic / size / 链接), 不需要任何
 * 旁路映射表, 也不会因为"用户指针是块中某个偏移"而算错。
 *
 *     +--------------+----------------------+
 *     | block header | payload (返回给调用方)|
 *     | magic size   |                      |
 *     | next  prev   |                      |
 *     +--------------+----------------------+
 *      ^ ptr - 32     ^ ptr
 *
 * 三条路径:
 *   1. 小请求 (needed <= 半页): SLOB 空闲链 first-fit 切块;
 *   2. 大请求 / align >= 4 KiB: "专用连续页"路径, 直接问 PMM 要连续页, magic
 *      记为 PAGE, kfree 时按页归还 PMM;
 *   3. 对齐 (align < 4 KiB): 在 SLOB 块内部就地前移块头, 把前面多余的字节做成
 *      一个前导空闲块回收, 从而让 payload 起点严格对齐。
 *
 * 不变量:
 *   - 每个 payload 至少 16 字节且 16 字节对齐;
 *   - 空闲链按地址升序 (合并需要), 相邻空闲块一律合并;
 *   - 块永不跨页 (每页各自成块);
 *   - HHDM 下"虚拟地址相邻" == "物理地址相邻" (固定偏移), 所以合并安全。
 *   - bytes_used + bytes_free == bytes_total 恒成立。
 *
 * 锁: 所有公开接口用 spin_lock_irqsave (可从中断上下文调用)。临界区只做链操作,
 * 没有阻塞/睡眠。panic 路径不取任何锁 (crashdump 也不调用本模块)。
 */

#include <kernel/kheap.h>

#include <kernel/crashdump.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/paging.h>
#include <kernel/panic.h>
#include <kernel/pmm.h>
#include <kernel/spinlock.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KHEAP_PAGE_SIZE   0x1000ULL
#define KHEAP_HDR_SIZE    32ULL          /* magic + size + next + prev */
#define KHEAP_ALIGN       16ULL          /* 所有 payload 的强制对齐 */
#define KHEAP_MIN_PAYLOAD KHEAP_ALIGN
#define KHEAP_SLOB_MAX    (KHEAP_PAGE_SIZE / 2ULL)   /* > 半页走专用连续页 */

#define KHEAP_MAGIC_FREE 0x424E584946524545ULL   /* "BNXIFREE" */
#define KHEAP_MAGIC_USED 0x424E584955534544ULL   /* "BNXIUSED" */
#define KHEAP_MAGIC_PAGE 0x424E584950414745ULL   /* "BNXIPAGE" */
#define KHEAP_MAGIC_DEAD 0x424E584944454144ULL   /* "BNXIDEAD" (已释放, 抓双释放) */

struct kheap_block {
    uint64_t magic;     /* FREE / USED / PAGE / DEAD */
    uint64_t size;      /* payload 容量 (字节, 不含块头) */
    uint64_t next;      /* 空闲链后继 (虚拟地址); PAGE 块存**物理**页基址 */
    uint64_t prev;      /* 空闲链前驱 (虚拟地址); PAGE 块存**页数** */
};

/* ------------------------------------------------------------------ 状态 */

static spinlock_t g_lock = SPINLOCK_INITIALIZER;

static struct kheap_block *g_free_head;   /* 按地址升序的空闲链 */
static bool     g_initialized;

static uint64_t g_bytes_total;            /* 堆持有的页字节数 */
static uint64_t g_bytes_used;             /* 在外块的 payload 容量之和 */
static uint64_t g_alloc_count;
static uint64_t g_free_count;

/* ------------------------------------------------------------------ 小工具 */

static struct kheap_block *blk_at(uint64_t virt)
{
    return (struct kheap_block *)(uintptr_t)virt;
}

static uint64_t blk_virt(const struct kheap_block *b)
{
    return (uint64_t)(uintptr_t)b;
}

static uint64_t round_up16(size_t size)
{
    uint64_t n = (uint64_t)size;
    if (n > UINT64_MAX - (KHEAP_ALIGN - 1))
        panic("kheap: requested size 0x%llx overflows", (unsigned long long)n);
    return (n + (KHEAP_ALIGN - 1)) & ~(KHEAP_ALIGN - 1);
}

/* 失效大小的请求统一取最小块 (kmalloc(0) 语义: 返回可写的最小块)。 */
static uint64_t normalize_request(size_t size)
{
    uint64_t n = round_up16(size);
    return n == 0 ? KHEAP_MIN_PAYLOAD : n;
}

/* 把当前统计发布到崩溃转储的无锁快照 (仅在 -DCRASHDUMP_PRINT_HEAP=1 时有意义)。 */
static void heap_publish(void)
{
#if CRASHDUMP_PRINT_HEAP
    crashdump_publish_heap(g_bytes_used, g_bytes_total - g_bytes_used, g_alloc_count);
#endif
}

/* ------------------------------------------------------------------ 空闲链 */

static void free_list_remove(struct kheap_block *b)
{
    if (b->prev != 0)
        blk_at(b->prev)->next = b->next;
    else
        g_free_head = b->next != 0 ? blk_at(b->next) : NULL;

    if (b->next != 0)
        blk_at(b->next)->prev = b->prev;

    b->next = 0;
    b->prev = 0;
}

/*
 * 按地址升序插入, 并与地址相邻的前驱/后继空闲块合并。
 * 块在内存里是连续的: 相邻判据 = b 的 payload 结束地址 == 对方块头地址。
 */
static void free_list_insert(struct kheap_block *b)
{
    b->magic = KHEAP_MAGIC_FREE;

    struct kheap_block *prev = NULL;
    struct kheap_block *cur = g_free_head;
    while (cur != NULL && blk_virt(cur) < blk_virt(b)) {
        prev = cur;
        cur = blk_at(cur->next);
    }

    b->prev = prev != NULL ? blk_virt(prev) : 0;
    b->next = cur != NULL ? blk_virt(cur) : 0;
    if (prev != NULL)
        prev->next = blk_virt(b);
    else
        g_free_head = b;
    if (cur != NULL)
        cur->prev = blk_virt(b);

    /* 与后继合并 (b 的 payload 恰好接到后继的块头) */
    if (cur != NULL && blk_virt(b) + KHEAP_HDR_SIZE + b->size == blk_virt(cur)) {
        b->size += KHEAP_HDR_SIZE + cur->size;
        b->next = cur->next;
        if (cur->next != 0)
            blk_at(cur->next)->prev = blk_virt(b);
    }

    /* 与前驱合并 */
    if (prev != NULL && blk_virt(prev) + KHEAP_HDR_SIZE + prev->size == blk_virt(b)) {
        prev->size += KHEAP_HDR_SIZE + b->size;
        prev->next = b->next;
        if (b->next != 0)
            blk_at(b->next)->prev = blk_virt(prev);
    }
}

/* ------------------------------------------------------------------ 扩页 */

/* 向 PMM 要一页, 整页做成一个空闲块并挂进空闲链。失败返回 false (不 panic)。 */
static bool grow_heap(void)
{
    uint64_t phys = pmm_alloc_pages(1);
    if (phys == 0)
        return false;

    uint64_t base = paging_phys_to_virt(phys);
    struct kheap_block *b = blk_at(base);

    b->magic = KHEAP_MAGIC_FREE;
    b->size = KHEAP_PAGE_SIZE - KHEAP_HDR_SIZE;
    b->next = 0;
    b->prev = 0;
    free_list_insert(b);

    g_bytes_total += KHEAP_PAGE_SIZE;
    return true;
}

/* ------------------------------------------------------------------ SLOB 切块 */

/*
 * 在块 b 里切出 payload 起点对齐到 align、容量 >= needed 的块。
 * 切不出来返回 NULL 且**不改动**空闲链 (调用方可以继续试下一个块)。
 *
 * 对齐做法: 把块头前移/后移到 cand - 32 (cand = align_up(payload, align)),
 * 前面空出来的字节若够一个最小空闲块就回收成前导块, 否则放弃 (最多 32 字节)。
 */
static void *carve(struct kheap_block *b, uint64_t needed, uint64_t align)
{
    uint64_t payload = blk_virt(b) + KHEAP_HDR_SIZE;
    uint64_t cand = (payload + (align - 1)) & ~(align - 1);
    uint64_t block_end = payload + b->size;      /* payload 结束 (exclusive) */
    uint64_t gap = cand - payload;

    /* gap 不足以安放前导块时换块 (新页总能满足: payload ≡ 32 mod 4096)。 */
    if (gap != 0 && gap < KHEAP_HDR_SIZE)
        return NULL;
    if (cand + needed > block_end)
        return NULL;

    free_list_remove(b);

    /* 前导部分: 够放最小空闲块就回收; 否则 (gap == 32) 放弃这 32 字节。 */
    if (gap >= KHEAP_HDR_SIZE + KHEAP_MIN_PAYLOAD) {
        b->magic = KHEAP_MAGIC_FREE;
        b->size = gap - KHEAP_HDR_SIZE;
        b->next = 0;
        b->prev = 0;
        free_list_insert(b);
    }

    /* 尾部: 够放最小空闲块就切出去; 否则并入本次分配, 避免出现无法回收的碎片。 */
    uint64_t tail = block_end - (cand + needed);
    if (tail >= KHEAP_HDR_SIZE + KHEAP_MIN_PAYLOAD) {
        struct kheap_block *t = blk_at(cand + needed);
        t->magic = KHEAP_MAGIC_FREE;
        t->size = tail - KHEAP_HDR_SIZE;
        t->next = 0;
        t->prev = 0;
        free_list_insert(t);
    } else {
        needed = block_end - cand;
    }

    struct kheap_block *nb = blk_at(cand - KHEAP_HDR_SIZE);
    nb->magic = KHEAP_MAGIC_USED;
    nb->size = needed;
    nb->next = 0;
    nb->prev = 0;

    return (void *)(uintptr_t)cand;
}

/* first-fit; 找不到就扩一页再来。返回 NULL 表示内存不足。 */
static void *slob_alloc(uint64_t needed, uint64_t align)
{
    for (;;) {
        for (struct kheap_block *b = g_free_head; b != NULL; b = blk_at(b->next)) {
            void *p = carve(b, needed, align);
            if (p != NULL)
                return p;
        }
        if (!grow_heap())
            return NULL;
    }
}

/* ------------------------------------------------------------------ 专用连续页 */

/*
 * 分配 (块头 + 对齐填充 + size) 所需的连续页, 返回严格 align 对齐的 HHDM 虚拟
 * 地址; 块头就放在返回指针正前方 32 字节处 (magic = PAGE)。
 */
static void *page_alloc(uint64_t size, uint64_t align)
{
    uint64_t pages = (KHEAP_HDR_SIZE + align + size + KHEAP_PAGE_SIZE - 1) / KHEAP_PAGE_SIZE;
    if (pages == 0)
        pages = 1;

    uint64_t phys = pmm_alloc_pages(pages);
    if (phys == 0)
        return NULL;

    uint64_t base = paging_phys_to_virt(phys);
    uint64_t aligned = (base + KHEAP_HDR_SIZE + (align - 1)) & ~(align - 1);

    struct kheap_block *h = blk_at(aligned - KHEAP_HDR_SIZE);
    h->magic = KHEAP_MAGIC_PAGE;
    h->size = base + pages * KHEAP_PAGE_SIZE - aligned;   /* 可用 payload 容量 */
    h->next = phys;                                        /* 归还用: 物理页基址 */
    h->prev = pages;                                       /* 归还用: 页数 */

    g_bytes_total += pages * KHEAP_PAGE_SIZE;
    return (void *)(uintptr_t)aligned;
}

/* ------------------------------------------------------------------ 公开接口 */

void kheap_init(void)
{
    if (g_initialized) {
        kprintf("[kheap] warning: kheap_init called twice, ignored\n");
        return;
    }
    if (pmm_highest_phys() == 0)
        panic("kheap: pmm not initialized (pmm_highest_phys() == 0)");

    uint64_t flags = spin_lock_irqsave(&g_lock);
    bool ok = grow_heap();
    spin_unlock_irqrestore(&g_lock, flags);

    if (!ok)
        panic("kheap: cannot allocate the first heap page");

    g_initialized = true;

    struct kheap_stats st;
    kheap_stats(&st);
    kprintf("[kheap] ready: total=%llu used=%llu free=%llu\n",
            (unsigned long long)st.bytes_total,
            (unsigned long long)st.bytes_used,
            (unsigned long long)st.bytes_free);
}

void *kmalloc(size_t size)
{
    if (!g_initialized)
        panic("kheap: kmalloc called before kheap_init()");

    uint64_t needed = normalize_request(size);

    /* 大请求 (> 半页) 走专用连续页路径 (它自己取锁)。 */
    if (needed > KHEAP_SLOB_MAX)
        return kmalloc_aligned(size, KHEAP_PAGE_SIZE);

    uint64_t flags = spin_lock_irqsave(&g_lock);
    void *p = slob_alloc(needed, KHEAP_ALIGN);
    if (p != NULL) {
        g_bytes_used += blk_at((uintptr_t)p - KHEAP_HDR_SIZE)->size;
        g_alloc_count++;
        heap_publish();
    }
    spin_unlock_irqrestore(&g_lock, flags);
    return p;
}

void *kzalloc(size_t size)
{
    if (!g_initialized)
        panic("kheap: kzalloc called before kheap_init()");

    void *p = kmalloc(size);
    if (p == NULL)
        return NULL;

    /* 必须真清: SLOB 块可能是别人刚释放的, 里面还留着旧数据。 */
    memset(p, 0, size);
    return p;
}

void *kmalloc_aligned(size_t size, size_t align)
{
    if (!g_initialized)
        panic("kheap: kmalloc_aligned called before kheap_init()");
    if (align == 0 || (align & (align - 1)) != 0)
        panic("kheap: kmalloc_aligned(align=%llu): alignment must be a power of two",
              (unsigned long long)align);

    uint64_t needed = normalize_request(size);
    uint64_t a = (uint64_t)align;
    if (a < KHEAP_ALIGN)
        a = KHEAP_ALIGN;                 /* 更小的对齐请求天然满足: 一律 16 字节对齐 */

    uint64_t flags = spin_lock_irqsave(&g_lock);

    void *p;
    if (a >= KHEAP_PAGE_SIZE) {
        /* align >= 4 KiB: 走 PMM 连续页, 返回 HHDM 虚拟地址。 */
        p = page_alloc(needed, a);
    } else {
        /* align < 4 KiB: SLOB 内部对齐。 */
        p = slob_alloc(needed, a);
    }

    if (p != NULL) {
        g_bytes_used += blk_at((uintptr_t)p - KHEAP_HDR_SIZE)->size;
        g_alloc_count++;
        heap_publish();
    }
    spin_unlock_irqrestore(&g_lock, flags);
    return p;
}

void kfree(void *ptr)
{
    /*
     * kfree(NULL) 是显式空操作, 且**不计入 free_count**:
     * 只有这样 "alloc_count - free_count" 才精确等于存活分配数 (验收判据)。
     */
    if (ptr == NULL)
        return;
    if (!g_initialized)
        panic("kheap: kfree called before kheap_init()");

    uintptr_t p = (uintptr_t)ptr;
    if ((p & (KHEAP_ALIGN - 1)) != 0)
        panic("kheap: kfree(%p): pointer is not 16-byte aligned", ptr);

    struct kheap_block *h = blk_at((uint64_t)p - KHEAP_HDR_SIZE);
    uint64_t flags = spin_lock_irqsave(&g_lock);
    uint64_t magic = h->magic;

    if (magic == KHEAP_MAGIC_FREE || magic == KHEAP_MAGIC_DEAD)
        panic("kheap: kfree(%p): double free or pointer into a free block "
              "(magic=0x%llx size=%llu)",
              ptr, (unsigned long long)magic, (unsigned long long)h->size);

    if (magic == KHEAP_MAGIC_USED) {
        g_bytes_used -= h->size;
        g_free_count++;
        free_list_insert(h);             /* 内部会置 magic = FREE 并做合并 */
        heap_publish();
        spin_unlock_irqrestore(&g_lock, flags);
        return;
    }

    if (magic == KHEAP_MAGIC_PAGE) {
        uint64_t phys = h->next;
        uint64_t pages = h->prev;
        uint64_t size = h->size;
        h->magic = KHEAP_MAGIC_DEAD;     /* 双释放检出标记 (页归还后可能被复用) */
        g_bytes_used -= size;
        g_bytes_total -= pages * KHEAP_PAGE_SIZE;
        g_free_count++;
        heap_publish();
        spin_unlock_irqrestore(&g_lock, flags);
        pmm_free_pages(phys, pages);
        return;
    }

    panic("kheap: kfree(%p): corrupted block header (magic=0x%llx)",
          ptr, (unsigned long long)magic);
}

void *krealloc(void *ptr, size_t size)
{
    if (ptr == NULL)
        return kmalloc(size);
    if (size == 0) {
        kfree(ptr);
        return NULL;
    }
    if (!g_initialized)
        panic("kheap: krealloc called before kheap_init()");

    uintptr_t p = (uintptr_t)ptr;
    if ((p & (KHEAP_ALIGN - 1)) != 0)
        panic("kheap: krealloc(%p): pointer is not 16-byte aligned", ptr);

    uint64_t needed = normalize_request(size);
    struct kheap_block *h = blk_at((uint64_t)p - KHEAP_HDR_SIZE);

    /* --- 先在锁内判断能否就地满足 --- */
    uint64_t flags = spin_lock_irqsave(&g_lock);
    uint64_t magic = h->magic;
    uint64_t cur = h->size;

    if (magic != KHEAP_MAGIC_USED && magic != KHEAP_MAGIC_PAGE)
        panic("kheap: krealloc(%p): corrupted block header (magic=0x%llx)",
              ptr, (unsigned long long)magic);

    if (cur >= needed) {
        /* 就地缩小: 尾部够放最小空闲块就切出去回收 (SLOB 块才切)。 */
        if (magic == KHEAP_MAGIC_USED) {
            uint64_t tail = cur - needed;
            if (tail >= KHEAP_HDR_SIZE + KHEAP_MIN_PAYLOAD) {
                struct kheap_block *t = blk_at((uint64_t)p + needed);
                h->size = needed;
                t->magic = KHEAP_MAGIC_FREE;
                t->size = tail - KHEAP_HDR_SIZE;
                t->next = 0;
                t->prev = 0;
                free_list_insert(t);
                g_bytes_used -= tail;
                heap_publish();
            }
        }
        spin_unlock_irqrestore(&g_lock, flags);
        return ptr;
    }
    spin_unlock_irqrestore(&g_lock, flags);

    /* --- 需要扩容: 新分配 + 拷贝 + 释放旧的 (失败时保留原块) --- */
    void *np = kmalloc(size);
    if (np == NULL)
        return NULL;

    memcpy(np, ptr, (size_t)(cur < (uint64_t)size ? cur : (uint64_t)size));
    kfree(ptr);
    return np;
}

void kheap_stats(struct kheap_stats *out)
{
    if (out == NULL)
        return;

    if (!g_initialized) {
        out->bytes_total = 0;
        out->bytes_used = 0;
        out->bytes_free = 0;
        out->alloc_count = 0;
        out->free_count = 0;
        return;
    }

    uint64_t flags = spin_lock_irqsave(&g_lock);
    out->bytes_total = g_bytes_total;
    out->bytes_used = g_bytes_used;
    out->bytes_free = g_bytes_total - g_bytes_used;
    out->alloc_count = g_alloc_count;
    out->free_count = g_free_count;
    spin_unlock_irqrestore(&g_lock, flags);
}
