/*
 * Banix IPC — 共享内存 (阶段 2)。本文件是 T7 的重点: 权限 + 生命周期。
 *
 * 语义 (与 task-10 / ipc.h 的说明严格一致):
 *   create(size, rights) : 从 PMM 要 ceil(size/4096) 个**连续页**, 记录 base_phys/
 *                          size/rights/owner。refcount 记的是**当前挂载数**, create
 *                          本身不增加引用 (create 只是造出对象并给出第一个 handle)。
 *   attach(want_rights)  : (want_rights & ~rights) != 0 → -EPERM; zombie 对象 → -ENOENT;
 *                          否则 refcount++, *va = base_phys + g_bootinfo.hhdm_offset。
 *   detach()             : refcount--; 若对象已是 zombie 且 refcount 归零 → 真正释放。
 *   destroy()            : refcount == 0 → 立即释放; 否则只标 zombie 并把释放推迟。
 *
 * 为什么这样能杜绝 use-after-free (三重保险):
 *   1) **zombie 先于释放置位**: 决定"是否释放"的判定和 zombie 标记在同一把对象锁内
 *      完成, 而 attach 一律拒绝 zombie ⇒ 一旦进入释放路径, 就不可能再出现新引用;
 *   2) **物理页在最后一个挂载者 detach 时释放**: 只要还有人 attach 着, 页就不会被
 *      归还 PMM, 所以已拿到的 *va 在 detach 之前始终指向有效内存;
 *   3) **释放顺序固定**: 先 pmm_free_pages, 再在池锁下清 used 回收槽位; 槽位回收后
 *      任何过期 handle 都会在 shm_ref 处失败 (-ENOENT)。
 *
 * 阶段 2 不变量 (见 port.c 的完整说明): 单核 + 无抢占下, 停驻在 hlt 里的等待者之外
 * 只有 ISR 在跑。**ISR 不得调用 create/destroy 这类生命周期接口** (它们会释放页并
 * 回收槽位), 非阻塞的 attach/detach 在 ISR 里是允许的。阶段 3 有调度器后, 这个
 * 约束由"引用计数 + 真正的阻塞唤醒"自然覆盖。
 *
 * 权限: want_rights ⊆ rights 才允许挂载。阶段 2 没有用户地址空间, *va 返回内核 HHDM
 * 地址 (所有域相同); **阶段 3 起改为把物理页映射进调用进程的地址空间**, 签名不变,
 * 调用方只当它是一段可读写内存。
 */

#include <stddef.h>
#include <stdint.h>

#include <kernel/bootinfo.h>    /* g_bootinfo.hhdm_offset: 物理 -> HHDM 虚拟 */
#include <kernel/ipc.h>
#include <kernel/pmm.h>         /* pmm_alloc_pages / pmm_free_pages */
#include <kernel/spinlock.h>

#define IPC_CURRENT_DOMAIN BANIX_DOMAIN_KERNEL
#define IPC_SHM_PAGE_SIZE  4096ull

struct ipc_shm {
    /* ---- 由对象锁 (lock) 保护 ---- */
    spinlock_t lock;
    uint64_t   base_phys;
    uint64_t   size;        /* 向上取整到页后的字节数 */
    uint64_t   pages;
    uint32_t   refcount;    /* 当前挂载数 (不含 create 本身) */
    uint32_t   zombie;      /* 1 = 已 destroy, 不再接受新 attach */
    /* ---- 由池锁 (g_pool_lock) 保护 ---- */
    uint32_t   used;
    /* ---- 创建时定下, 之后只读 ---- */
    uint32_t   rights;
    uint32_t   owner;
};

static struct ipc_shm g_shms[BANIX_IPC_SHM_MAX];
static spinlock_t     g_pool_lock = SPINLOCK_INITIALIZER;

static struct ipc_shm *shm_at(ipc_handle_t h)
{
    if (h == BANIX_HANDLE_INVALID || IPC_HANDLE_TAG(h) != IPC_TAG_SHM)
        return NULL;

    uint32_t idx = IPC_HANDLE_INDEX(h);
    if (idx >= BANIX_IPC_SHM_MAX)
        return NULL;

    return &g_shms[idx];
}

/* 取活着 (含 zombie) 的对象: zombie 仍需要能被 detach, 所以这里只判 used */
static struct ipc_shm *shm_ref(ipc_handle_t h)
{
    struct ipc_shm *s = shm_at(h);
    if (s == NULL)
        return NULL;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);
    int live = (s->used != 0);
    spin_unlock_irqrestore(&g_pool_lock, flags);

    return live ? s : NULL;
}

static int shm_admin_ok(const struct ipc_shm *s)
{
    return (s->owner == IPC_CURRENT_DOMAIN) || ((s->rights & BANIX_RIGHT_ADMIN) != 0);
}

/* 真正释放: 归还页给 PMM, 然后回收池槽位。
   调用前提: 已在对象锁内确认 "zombie 且 refcount == 0" (见文件头的三重保险)。 */
static void shm_release_pages(struct ipc_shm *s, uint64_t phys, uint64_t pages)
{
    pmm_free_pages(phys, pages);

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);
    s->used = 0u;
    spin_unlock_irqrestore(&g_pool_lock, flags);
}

int ipc_shm_create(uint64_t size, uint32_t rights, ipc_handle_t *out)
{
    if (out == NULL)
        return BANIX_EINVAL;
    if (size == 0u)
        return BANIX_EINVAL;
    /* 防御加法回绕: 接近 UINT64_MAX 的 size 直接按"内存不够"处理 */
    if (size > (UINT64_MAX - (IPC_SHM_PAGE_SIZE - 1u)))
        return BANIX_ENOMEM;

    *out = BANIX_HANDLE_INVALID;

    uint64_t pages = (size + IPC_SHM_PAGE_SIZE - 1u) / IPC_SHM_PAGE_SIZE;
    uint64_t phys  = pmm_alloc_pages(pages);
    if (phys == 0u)
        return BANIX_ENOMEM;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);

    int32_t slot = -1;
    for (uint32_t i = 0; i < BANIX_IPC_SHM_MAX; i++) {
        if (g_shms[i].used == 0u) {
            slot = (int32_t)i;
            break;
        }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&g_pool_lock, flags);
        pmm_free_pages(phys, pages);        /* 池满: 把刚要来的页还回去, 不留泄漏 */
        return BANIX_ENOSPC;
    }

    struct ipc_shm *s = &g_shms[(uint32_t)slot];

    spin_lock_init(&s->lock);
    s->base_phys = phys;
    s->size      = pages * IPC_SHM_PAGE_SIZE;
    s->pages     = pages;
    s->refcount  = 0u;                      /* 挂载数, create 不计 */
    s->zombie    = 0u;
    s->rights    = rights;
    s->owner     = IPC_CURRENT_DOMAIN;
    s->used      = 1u;

    spin_unlock_irqrestore(&g_pool_lock, flags);

    *out = IPC_HANDLE_MAKE(IPC_TAG_SHM, (uint32_t)slot);
    return BANIX_OK;
}

int ipc_shm_attach(ipc_handle_t shm, uint32_t want_rights, void **va)
{
    if (va == NULL)
        return BANIX_EINVAL;

    struct ipc_shm *s = shm_ref(shm);
    if (s == NULL)
        return BANIX_ENOENT;

    uint64_t flags = spin_lock_irqsave(&s->lock);

    if (s->zombie) {
        /* 已 destroy: 不再接受新引用, 否则会把"推迟释放"变成悬垂指针 */
        spin_unlock_irqrestore(&s->lock, flags);
        return BANIX_ENOENT;
    }

    /* 权限: 只能申请对象 rights 的子集 */
    if ((want_rights & ~s->rights) != 0u) {
        spin_unlock_irqrestore(&s->lock, flags);
        return BANIX_EPERM;
    }

    s->refcount++;
    uint64_t phys = s->base_phys;

    spin_unlock_irqrestore(&s->lock, flags);

    /* 失败路径绝不写 *va; 成功路径返回 HHDM 虚拟地址 (阶段 3 改为进程映射) */
    *va = (void *)(uintptr_t)(phys + g_bootinfo.hhdm_offset);
    return BANIX_OK;
}

int ipc_shm_detach(ipc_handle_t shm)
{
    struct ipc_shm *s = shm_ref(shm);
    if (s == NULL)
        return BANIX_ENOENT;

    uint64_t phys = 0u;
    uint64_t pages = 0u;
    int release = 0;

    uint64_t flags = spin_lock_irqsave(&s->lock);

    if (s->refcount == 0u) {
        /* 没有挂载可减: 重复 detach (含 zombie 已释放后的残留 handle) */
        spin_unlock_irqrestore(&s->lock, flags);
        return BANIX_EINVAL;
    }

    s->refcount--;
    if (s->zombie && s->refcount == 0u) {
        /* 最后一个持有者走了, 现在才真正释放 */
        release = 1;
        phys  = s->base_phys;
        pages = s->pages;
    }

    spin_unlock_irqrestore(&s->lock, flags);

    if (release)
        shm_release_pages(s, phys, pages);

    return BANIX_OK;
}

int ipc_shm_destroy(ipc_handle_t shm)
{
    struct ipc_shm *s = shm_ref(shm);
    if (s == NULL)
        return BANIX_ENOENT;

    if (!shm_admin_ok(s))
        return BANIX_EPERM;

    uint64_t phys = 0u;
    uint64_t pages = 0u;
    int release = 0;

    uint64_t flags = spin_lock_irqsave(&s->lock);

    if (s->zombie) {
        spin_unlock_irqrestore(&s->lock, flags);
        return BANIX_ENOENT;
    }

    /*
     * 关键顺序: 先把 zombie 置位, 再决定是否立即释放。
     * 若 refcount == 0 就立即释放, 但"释放"这一步在锁外执行 —— 期间若有 ISR 来
     * attach, 它会因为 zombie 已被置位而失败, 于是不可能拿到即将释放的地址。
     */
    if (s->refcount == 0u) {
        release = 1;
        phys  = s->base_phys;
        pages = s->pages;
    }
    s->zombie = 1u;

    spin_unlock_irqrestore(&s->lock, flags);

    if (release)
        shm_release_pages(s, phys, pages);

    return BANIX_OK;
}
