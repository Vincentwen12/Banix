/*
 * Banix — 用户态驱动框架 (阶段 6, P6-6)
 *
 * 提供两个系统调用的实现 (号位见 include/banix/syscall.h):
 *   SYS_drv_register (21): (desc_ptr) -> 0
 *   SYS_drv_call     (22): (name, method, arg, out_ptr) -> 驱动返回值
 * 语义、结构布局、返回值区分规则都冻结在 include/banix/driver.h 的注释里。
 *
 * 本文件只做三件事:
 *   1. 一张静态表 (BANIX_DRV_MAX 项) + 一把 irqsave 自旋锁;
 *   2. 登记时把 desc **整份拷进内核**并逐项校验 (绝不长期持有用户指针);
 *   3. 调用时按名字+方法号查表, 校验通过后跳到该地址空间里的方法入口。
 *
 * 铁律:
 *   - **所有用户态指针一律 copy_from_user / copy_str_from_user**, 非法 -> BANIX_EFAULT;
 *     任何路径都**不 panic** (用户态可以随时乱调, 内核没有理由为此崩掉)。
 *   - **绝不在持锁时调用驱动方法**: 方法是用户代码, 可能跑很久甚至触发缺页;
 *     查完表把入口地址拷出来、解锁、再跳。锁只保护表本身。
 *   - 表里保存的是**方法入口地址**, 不是"内核函数指针"; 因此调用前必须确认
 *     当前 CR3 与登记时的地址空间一致 (见 driver.h 的"调用模型"), 否则就是 #PF。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/driver.h>
#include <banix/error.h>
#include <banix/syscall.h>       /* BANIX_SYS_drv_register / BANIX_SYS_drv_call */

#include <kernel/io.h>           /* intr_save/intr_restore: 关中断读 TCB 的 vspace */
#include <kernel/kprintf.h>
#include <kernel/kstring.h>      /* strcmp */
#include <kernel/paging.h>       /* PTE_USER / PTE_WRITE / PTE_NX */
#include <kernel/sched.h>        /* sched_current() */
#include <kernel/spinlock.h>
#include <kernel/syscall_k.h>    /* syscall_register / copy_*_user */
#include <kernel/vspace.h>       /* VSPACE_* / vspace_query */

/* 内核内登记入口 (见文末说明), 供 selftest / 内核内驱动使用 */
int driver_register_kernel(const char *name, uint32_t version,
                           const uint64_t *methods, uint32_t n_methods);

/*
 * 内核内调用 (与上面配对): name 是**内核字符串**, out_ptr 是**内核指针**,
 * 不做 copy_*_user / 用户半区校验。地址空间一致性规则与 syscall 路径完全一致:
 * 内核内登记的驱动 (vspace==NULL) 只能在同样运行在内核地址空间的上下文里调。
 */
long driver_call_kernel(const char *name, uint64_t method, uint64_t arg, uint64_t out_ptr);

/*
 * 登记者退出时的吊销钩子 (弱符号, 由 reclaim/reap 路径在**销毁 vspace 之前**调用,
 * 见 kernel/reap.h 的顺序要求): 把属于该地址空间的驱动条目**整条清掉**。
 * 这是"从根上消除悬垂 vspace 指针"的那一步 —— 三道闸只是纵深防御。
 * 签名与 Lead 约定的一致; 不用 include reap.h (按仓库既有弱钩子风格)。
 */
void driver_reap_owner(struct vspace *vs);

/* 按 tid 精确吊销 (内核线程登记者没有 vspace, 只能用它) */
void driver_reap_owner_tid(uint32_t tid);

/*
 * driver_init() 的原型**不在本文件重复声明**: 它已经在
 * include/kernel/syscall_k.h 里 (本文件第 36 行就 include 了那个头)。
 * 以前这里有一份本地声明, 被 -Wredundant-decls 判为冗余 —— 那是真冗余, 删。
 * (不要为了"让门禁变绿"而用 #ifndef 把冗余藏起来: 门禁抓的就是重复声明。)
 */

/* 方法原型 (冻结在 driver.h): long method(uint64_t arg, uint64_t out_ptr) */
typedef long (*drv_method_t)(uint64_t arg, uint64_t out_ptr);

/* 查表+校验+跳方法的核心 (定义在下面; syscall 路径与内核内路径共用) */
static long drv_call_core(const char *name, uint64_t method, uint64_t arg,
                          uint64_t out_ptr, int user_out);

/*
 * sched_find_by_id() 的原型**也不在这里**: 它现在 (阶段 7 之后) 已经在
 * include/kernel/sched.h:242 里 (本文件第 34 行 include 了它)。
 * 这里原来写着"不在任何头文件里, 所以本文件自带声明" —— 那条注释**已经过期**,
 * 于是同一份原型在头与本文件各有一份, 被 -Wredundant-decls 抓到。
 * 保留这条注记是为了防止有人照着旧注释再把声明加回来。
 */

struct drv_entry {
    int             used;
    char            name[BANIX_DRV_NAME_MAX];
    uint32_t        version;
    uint32_t        n_methods;
    uint64_t        method[BANIX_DRV_METHODS];
    /*
     * 登记那一刻每个方法页的**物理地址** (页对齐)。只在 vspace != NULL 时有效。
     * 用途: 调用时比对 —— 同一个虚拟地址若已经被重新映射到别的物理页, 说明当前地址
     * 空间不是登记时的那一个 (vspace 指针被 kheap 复用), 必须拒绝 (见 drv_call_core
     * 的第二道闸)。这是对"悬垂 vspace 指针"的纵深防御。
     */
    uint64_t        method_pa[BANIX_DRV_METHODS];
    uint32_t        owner_tid;
    struct vspace  *vspace;      /* 登记时的地址空间; 调用方必须与之相同 */
};

static struct drv_entry g_drivers[BANIX_DRV_MAX];
static spinlock_t       g_drv_lock = SPINLOCK_INITIALIZER;

/* ------------------------------- 小工具 ------------------------------- */

/*
 * 校验一个方法入口地址在给定地址空间里"确实可以跳过去":
 *   vspace == NULL (内核内驱动) 时只要求非 0 —— 那是内核自己的函数指针;
 *   用户态驱动则必须落在用户半区、已映射、带 PTE_USER、且**不是 NX** (不可执行页
 *   跳过去就是 #PF)。校验用 vspace_query, 不解引用。
 * pa_out != NULL 时顺带回传该页的物理地址 (登记时记录下来供调用时比对)。
 */
static int method_ptr_ok(struct vspace *vs, uint64_t ptr, uint64_t *pa_out)
{
    if (pa_out != NULL)
        *pa_out = 0;

    if (ptr == 0u)
        return BANIX_EINVAL;
    if (vs == NULL)
        return BANIX_OK;                    /* 内核内驱动: 直接是内核代码地址 */

    if (ptr < VSPACE_MIN_ADDR || ptr >= VSPACE_USER_TOP)
        return BANIX_EINVAL;

    uint64_t pa = 0;
    uint64_t flags = 0;
    if (vspace_query(vs, ptr, &pa, &flags) != BANIX_OK)
        return BANIX_EINVAL;
    if ((flags & PTE_USER) == 0u)
        return BANIX_EINVAL;
    if ((flags & PTE_NX) != 0u)
        return BANIX_EINVAL;                /* 数据页不能当方法执行 */

    if (pa_out != NULL)
        *pa_out = pa;
    return BANIX_OK;
}

/*
 * out_ptr 检查 (框架替驱动挡掉最明显的错误): 0 = 没有输出参数, 直接放行;
 * 非 0 时必须落在用户半区且映射为 PTE_USER|PTE_WRITE。
 * 注意: 内核**不写** out_ptr, 只是不许驱动拿一个非法指针去撞 —— 那会让用户态
 * 的 bug 变成内核里的 #PF/panic。
 */
static int out_ptr_ok(struct vspace *vs, uint64_t out_ptr)
{
    if (out_ptr == 0u)
        return BANIX_OK;                    /* 无输出参数 */

    if (vs == NULL)
        return BANIX_EFAULT;                /* 内核线程没有用户地址可写 */
    if (out_ptr < VSPACE_MIN_ADDR || out_ptr >= VSPACE_USER_TOP)
        return BANIX_EFAULT;

    uint64_t pa = 0;
    uint64_t flags = 0;
    if (vspace_query(vs, out_ptr, &pa, &flags) != BANIX_OK)
        return BANIX_EFAULT;
    if ((flags & PTE_USER) == 0u || (flags & PTE_WRITE) == 0u)
        return BANIX_EFAULT;

    return BANIX_OK;
}

/* ------------------------------- 登记核心 ------------------------------- */

/*
 * 登记核心 (两条入口共用): 名字已在内核缓冲里、方法表已在内核数组里。
 *   vs  = 登记者的地址空间 (NULL = 内核内驱动, 方法就是内核代码地址)
 * 调用方负责校验 reserved / n_methods 上界 / 名字非空与 NUL 结尾 —— core 只做
 * "方法指针能不能跳" + "查重/占位/写入" 这三件需要锁的事。
 */
static long drv_register_core(const char *name, uint32_t version, uint32_t n_methods,
                              const uint64_t *methods, struct vspace *vs, uint32_t tid)
{
    uint64_t pa_tab[BANIX_DRV_METHODS];
    for (uint32_t i = 0; i < BANIX_DRV_METHODS; i++)
        pa_tab[i] = 0;

    for (uint32_t i = 0; i < n_methods; i++) {
        int rc = method_ptr_ok(vs, methods[i], &pa_tab[i]);
        if (rc != BANIX_OK)
            return (long)rc;                /* 方法指针 0/不可执行/不在用户半区 */
    }

    /* 查重 + 占位 + 写入: 整段在锁内完成, 所以两个同名登记不可能都成功 */
    uint64_t fl = spin_lock_irqsave(&g_drv_lock);

    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++) {
        if (g_drivers[i].used && strcmp(g_drivers[i].name, name) == 0) {
            spin_unlock_irqrestore(&g_drv_lock, fl);
            return BANIX_EEXIST;
        }
    }

    int slot = -1;
    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++) {
        if (!g_drivers[i].used) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&g_drv_lock, fl);
        return BANIX_ENOSPC;                /* 表满 */
    }

    struct drv_entry *e = &g_drivers[slot];
    for (uint32_t i = 0; i < BANIX_DRV_NAME_MAX; i++) {
        e->name[i] = name[i];
        if (name[i] == '\0')
            break;
    }
    e->version   = version;
    e->n_methods = n_methods;
    for (uint32_t i = 0; i < BANIX_DRV_METHODS; i++) {
        e->method[i]    = (i < n_methods) ? methods[i] : 0u;
        e->method_pa[i] = (i < n_methods) ? pa_tab[i] : 0u;
    }
    e->owner_tid = tid;
    e->vspace    = vs;
    e->used      = 1;

    spin_unlock_irqrestore(&g_drv_lock, fl);

    kprintf("[drv] registered \"%s\" methods=%u (slot %d, tid=%lu)\n",
            e->name, (unsigned)e->n_methods, slot, (unsigned long)e->owner_tid);
    return BANIX_OK;
}

/* ------------------------------- 登记 ------------------------------- */

static long sys_drv_register(uint64_t desc_ptr, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct kthread *me = sched_current();

    /*
     * 先把整份 desc 拷进内核栈: 之后所有校验/查找都在内核副本上做,
     * 既不会有"用户改内存导致 TOCTOU", 也不会长期持有用户指针。
     * 非法 desc_ptr -> copy_from_user 回 EFAULT, 直接透传 (绝不 panic)。
     */
    struct banix_driver_desc d;
    int rc = copy_from_user(&d, (const void *)(uintptr_t)desc_ptr, sizeof d);
    if (rc != BANIX_OK)
        return (long)rc;

    /* --- 逐项校验 (先结构自身, 剩下交给 core) --- */
    if (d.name[0] == '\0')
        return BANIX_EINVAL;                /* 名字为空 */

    int terminated = 0;
    for (uint32_t i = 0; i < BANIX_DRV_NAME_MAX; i++) {
        if (d.name[i] == '\0') {
            terminated = 1;
            break;
        }
    }
    if (!terminated)
        return BANIX_EINVAL;                /* 名字过长: 32 字节里没有 NUL */

    if (d.n_methods == 0u || d.n_methods > BANIX_DRV_METHODS)
        return BANIX_EINVAL;

    for (int i = 0; i < 4; i++) {
        if (d.reserved[i] != 0u)
            return BANIX_EINVAL;            /* 保留字段必须为 0 */
    }

    return drv_register_core(d.name, d.version, d.n_methods, d.method,
                             (me != NULL) ? me->vspace : NULL,
                             (me != NULL) ? me->id : 0u);
}

/*
 * 内核内登记 (不经过用户态指针), 供 selftest 与"内核内驱动"使用:
 *   - name/methods 都是内核地址, 于是不经过 copy_*_user;
 *   - vspace 记 NULL, 方法入口按内核代码地址处理 (只要求非 0);
 *   - 之后只有同样运行在内核地址空间 (vspace==NULL) 的上下文才调得动它。
 * 用户态驱动请走 SYS_drv_register, 那条路会逐项做用户指针校验。
 */
int driver_register_kernel(const char *name, uint32_t version,
                           const uint64_t *methods, uint32_t n_methods)
{
    if (name == NULL || name[0] == '\0' || methods == NULL)
        return BANIX_EINVAL;
    if (n_methods == 0u || n_methods > BANIX_DRV_METHODS)
        return BANIX_EINVAL;

    int len = 0;
    while (name[len] != '\0') {
        if (++len >= BANIX_DRV_NAME_MAX)
            return BANIX_EINVAL;            /* 名字过长 */
    }

    struct kthread *me = sched_current();
    return drv_register_core(name, version, n_methods, methods, NULL,
                             (me != NULL) ? me->id : 0u);
}

/*
 * 内核内调用: 与 driver_register_kernel 配对。name / out_ptr 都是内核地址,
 * 所以不经过 copy_*_user; 其余校验 (查表/方法号/地址空间/方法入口) 与 syscall 路径
 * 走**同一个** drv_call_core, 保证两条路的语义不会漂移。
 */
long driver_call_kernel(const char *name, uint64_t method, uint64_t arg, uint64_t out_ptr)
{
    if (name == NULL || name[0] == '\0')
        return BANIX_EINVAL;

    int len = 0;
    while (name[len] != '\0') {
        if (++len >= BANIX_DRV_NAME_MAX)
            return BANIX_EINVAL;            /* 名字过长 (内核侧也要守同一上限) */
    }

    return drv_call_core(name, method, arg, out_ptr, 0);
}

/* ------------------------------- 调用核心 ------------------------------- */

/*
 * 查表 + 校验 + 跳到方法 (两条入口共用)。
 *   name    **内核缓冲里的**名字 (syscall 入口已用 copy_str_from_user 拷好)
 *   user_out != 0 时按"用户态输出指针"校验 out_ptr (syscall 入口);
 *            == 0 时 out_ptr 当作内核指针, 不做用户半区校验 (内核内调用)。
 * 关键点 (与文件头铁律一致):
 *   - 锁内只查表/取入口地址, **绝不在锁内调方法**;
 *   - 方法入口所属地址空间必须与当前 CR3 的相同, 否则 -ENOSYS (跨空间留给阶段 7)。
 */
static long drv_call_core(const char *name, uint64_t method, uint64_t arg,
                          uint64_t out_ptr, int user_out)
{
    struct kthread *me = sched_current();
    struct vspace  *vs = (me != NULL) ? me->vspace : NULL;

    uint64_t entry = 0;
    uint64_t entry_pa = 0;
    uint32_t n_methods = 0;
    uint32_t owner_tid = 0;
    int      found = 0;
    struct vspace *owner_vs = NULL;

    uint64_t fl = spin_lock_irqsave(&g_drv_lock);
    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++) {
        if (g_drivers[i].used && strcmp(g_drivers[i].name, name) == 0) {
            found     = 1;
            n_methods = g_drivers[i].n_methods;
            owner_tid = g_drivers[i].owner_tid;
            owner_vs  = g_drivers[i].vspace;
            if (method < n_methods) {
                entry    = g_drivers[i].method[method];
                entry_pa = g_drivers[i].method_pa[method];
            }
            break;
        }
    }
    spin_unlock_irqrestore(&g_drv_lock, fl);

    if (!found)
        return BANIX_ENOENT;                /* 没有这个名字的驱动 */
    if (method >= n_methods)
        return BANIX_EINVAL;                /* 方法号越界 */

    /*
     * ---------------- 第一道闸: 登记者还活着吗 (生命周期, 不是指针有效性) ----------------
     * 驱动条目属于**登记它的那次进程生命周期**: 登记者一旦被回收, 条目就不再可调用
     * (语义上是 ENOENT: 这个驱动不存在了), 而不是去碰它留下的 vspace 指针。
     *
     * 为什么必须放在 g_drv_lock **外面**:
     *   销毁进程的路径 (reap.c -> driver_reap_owner) 会先持调度器锁再拿 g_drv_lock
     *   (锁序 sched -> drv)。如果这里反过来 "持 g_drv_lock 再调 sched_find_by_id"
     *   (drv -> sched), 两条路径就是经典 ABBA 死锁。所以先解锁, 再查调度器。
     *
     * 为什么关中断读 vspace:
     *   sched_find_by_id() 返回的 TCB 指针在目标被回收后就失效 —— 若在这两步之间被
     *   抢占 (idle 线程顺手回收了它), 读 owner->vspace 就是 use-after-free 读。
     *   关中断让"查 TCB + 读 vspace"成为不可被打断的一小段 (不取任何自旋锁, 所以
     *   不会引入新的锁序问题)。
     */
    uint64_t ifl = intr_save();
    struct kthread *owner = sched_find_by_id(owner_tid);
    struct vspace *owner_now = (owner != NULL) ? owner->vspace : NULL;
    intr_restore(ifl);

    if (owner == NULL || owner_now != owner_vs)
        return BANIX_ENOENT;                /* 登记者已不在 (或已换了地址空间) */

    if (owner_vs != vs)
        return BANIX_ENOSYS;                /* 地址空间不同 (见 driver.h 的调用模型) */

    /*
     * ---------------- 第二/三道闸: 入口地址现在还算不算"原来那个方法" ----------------
     * 方法指针必须仍落在用户半区、已映射、PTE_USER、非 NX (第三道闸, 复用
     * method_ptr_ok), 而且**物理页必须与登记时记录的一致** (第二道闸):
     * 若 vspace 指针被 kheap 复用, 新进程在同一虚拟地址上映射的是**别的物理帧**,
     * 比对就失败 -> 拒绝。这样即便第一道闸被 tid 复用绕过, 也不会跳进新进程的代码。
     */
    uint64_t pa_now = 0;
    int rc = method_ptr_ok(vs, entry, &pa_now);
    if (rc != BANIX_OK)
        return (long)rc;
    if (owner_vs != NULL && (pa_now & ~0xfffull) != (entry_pa & ~0xfffull))
        return BANIX_ENOENT;                /* 同址不同帧: 不是登记时那个地址空间 */

    if (user_out) {
        rc = out_ptr_ok(vs, out_ptr);
        if (rc != BANIX_OK)
            return (long)rc;
    }

    /*
     * 跳之前已经在锁外: 方法是用户代码 (或内核内驱动代码), 可能跑很久;
     * 持锁调用会把整张表连同中断一起冻住。返回值原样透传 —— driver.h 冻结了
     * "非负 = 驱动自己的值, 负 = 内核错误码" 的区分规则。
     */
    drv_method_t fn = (drv_method_t)(uintptr_t)entry;
    return fn(arg, out_ptr);
}

/* ------------------------------- 调用 ------------------------------- */

static long sys_drv_call(uint64_t name_ptr, uint64_t method, uint64_t arg,
                         uint64_t out_ptr, uint64_t a4, uint64_t a5)
{
    (void)a4; (void)a5;

    /* --- 1. 名字: 用户态字符串 -> 内核缓冲 --- */
    char name[BANIX_DRV_NAME_MAX];
    int rc = copy_str_from_user(name, (const char *)(uintptr_t)name_ptr, sizeof name);
    if (rc != BANIX_OK)
        return (long)rc;                    /* 非法指针 -> EFAULT; 无 NUL 会被截断 */
    if (name[0] == '\0')
        return BANIX_ENOENT;

    return drv_call_core(name, method, arg, out_ptr, 1);
}

/* ------------------------------- 初始化 ------------------------------- */

/*
 * 在 kmain 里 (syscall_init() 之后) 调用一次:
 *   1. 清空驱动的静态表;
 *   2. 把 21/22 两个号位挂进系统调用分派表。
 */
void driver_init(void)
{
    uint64_t fl = spin_lock_irqsave(&g_drv_lock);
    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++)
        g_drivers[i].used = 0;
    spin_unlock_irqrestore(&g_drv_lock, fl);

    uint32_t ok = 0;
    if (syscall_register(BANIX_SYS_drv_register, sys_drv_register, "drv_register") == BANIX_OK)
        ok++;
    if (syscall_register(BANIX_SYS_drv_call, sys_drv_call, "drv_call") == BANIX_OK)
        ok++;

    kprintf("[drv] framework ready: abi=%u max=%u methods=%u registered=%u syscalls=%u\n",
            (unsigned)BANIX_DRIVER_ABI_VERSION, (unsigned)BANIX_DRV_MAX,
            (unsigned)BANIX_DRV_METHODS, (unsigned)BANIX_DRV_MAX, (unsigned)ok);
}

/* ------------------------------- 吊销 (生命周期) ------------------------------- */

/*
 * 登记者退出 -> 整条清掉它的驱动条目。
 *
 * **这是从根上消除"悬垂 struct vspace *"的那一步**: 条目根本活不过登记者, 于是
 * 后面不可能再拿一个已释放的 vspace 指针去比较。drv_call_core 的三道闸只是纵深
 * 防御 (万一钩子没接上/时序有洞)。
 *
 * 由 reclaim 路径在**销毁 vspace 之前**调用 (见 kernel/reap.h 的顺序要求);
 * 采用仓库既有的弱钩子风格: reap.c 侧
 *     extern void driver_reap_owner(struct vspace *) __attribute__((weak));
 * 我们这边正常定义, 于是 reap.c 单独编/单独链接也不会因为缺符号而失败。
 *
 * vs != NULL: 清掉所有"登记时用的就是这个地址空间"的条目 (正常路径)。
 * vs == NULL: 内核线程登记者没有 vspace 可传 —— 这时只清**当前线程自己**登记的
 *             条目 (精确做法请用 driver_reap_owner_tid(t->id), 见下)。
 *
 * 锁: 只取 g_drv_lock; 调用方可能正持调度器锁, 所以这里是 sched -> drv 的锁序,
 *     与 drv_call_core 里"解锁后再查调度器"对应, 不会 ABBA。
 * kprintf 放在解锁之后 (控制台自己也有锁, 不在 drv 锁里做 I/O)。
 */
void driver_reap_owner(struct vspace *vs)
{
    uint32_t tid = 0;
    if (vs == NULL) {
        struct kthread *me = sched_current();
        tid = (me != NULL) ? me->id : 0u;
    }

    uint32_t revoked = 0;
    uint64_t fl = spin_lock_irqsave(&g_drv_lock);
    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++) {
        if (!g_drivers[i].used)
            continue;
        int match = (vs != NULL) ? (g_drivers[i].vspace == vs)
                                 : (g_drivers[i].owner_tid == tid);
        if (!match)
            continue;
        g_drivers[i].used = 0;              /* 整条作废 (名字/方法/PA 都不再被信任) */
        revoked++;
    }
    spin_unlock_irqrestore(&g_drv_lock, fl);

    if (revoked > 0)
        kprintf("[drv] revoked %u driver(s) of %s %p\n",
                (unsigned)revoked, (vs != NULL) ? "vspace" : "tid", (void *)vs);
}

/*
 * 按 tid 精确吊销。给 reap.c 用在内核线程 (vspace == NULL) 的收尾路径上:
 * 那种条目只能靠 owner_tid 认领, 否则一次"任何内核线程退出"都会误伤别的内核驱动。
 */
void driver_reap_owner_tid(uint32_t tid)
{
    uint32_t revoked = 0;
    uint64_t fl = spin_lock_irqsave(&g_drv_lock);
    for (uint32_t i = 0; i < BANIX_DRV_MAX; i++) {
        if (g_drivers[i].used && g_drivers[i].owner_tid == tid) {
            g_drivers[i].used = 0;
            revoked++;
        }
    }
    spin_unlock_irqrestore(&g_drv_lock, fl);

    if (revoked > 0)
        kprintf("[drv] revoked %u driver(s) of tid=%lu\n",
                (unsigned)revoked, (unsigned long)tid);
}
