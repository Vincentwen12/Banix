/*
 * Banix IPC — 有名端口 (阶段 2)。
 *
 * 端口 = 按名字登记的端点: create 把名字写入池级名字表, lookup 按名字解析回**同一个**
 * handle (阶段 2 一个端口只有一个 handle, lookup 不产生新引用), close 注销名字并
 * 丢弃队列中未取走的消息, 之后一律 -ENOENT。
 *
 * 队列语义: 深度固定 BANIX_PORT_QUEUE_DEPTH (8) 的环形缓冲; 满时非阻塞发送
 * 立即 -EAGAIN, 阻塞发送在 wait_space 上等 (被 recv 释放空间后唤醒); 空时非阻塞
 * 接收立即 -EAGAIN, 阻塞接收在 wait_data 上等 (被 send 放入消息后唤醒)。
 *
 * seq: 内核在**发送成功**时填一个每对象单调递增的序号 (从 1 开始), 接收方据此
 * 校验 FIFO 顺序。用每对象计数器而不是全局计数器: 验收关心的是"同一端口/队列内
 * 严格递增", 每对象计数没有跨对象共享状态, 也没有原子量竞争点。
 *
 * 阶段 2 不变量 (与槽位复用相关, 必须遵守):
 *   单核 + 无抢占 ⇒ 某个上下文停驻在 hlt 里等待时, 只有 ISR 在跑。
 *   因此 **ISR 不得调用 create/close/destroy/lookup 这类对象生命周期接口**:
 *   它们会取池锁, 而"等待者还挂在自己的链上时槽位就被回收再分配"会破坏等待队列
 *   的链表。正常的收发 (send/recv 非阻塞) 在 ISR 里是允许的, 也是阶段 2 IPC 的
 *   典型用法 (由中断侧满足等待条件)。
 */

#include <stddef.h>
#include <stdint.h>

#include <kernel/ipc.h>
#include <kernel/kstring.h>
#include <kernel/spinlock.h>
#include <kernel/waitqueue.h>

/* 阶段 2 调用方恒为内核域; 阶段 3 起从"当前任务"取。 */
#define IPC_CURRENT_DOMAIN BANIX_DOMAIN_KERNEL

struct ipc_port {
    /* ---- 由对象锁 (lock) 保护 ---- */
    spinlock_t         lock;
    struct ipc_ring    ring;
    struct wait_queue  wait_space;  /* 发送者在此等"有空间" */
    struct wait_queue  wait_data;   /* 接收者在此等"有数据" */
    struct banix_msg   msgs[BANIX_PORT_QUEUE_DEPTH];
    uint64_t           next_seq;    /* 下一个成功发送要填的 seq (每对象单调) */
    uint32_t           refcount;    /* 阶段 2: create=1, close=0 */
    uint32_t           closed;      /* 1 = 已 close, 收发一律 ENOENT */
    /* ---- 由池锁 (g_pool_lock) 保护 ---- */
    uint32_t           used;        /* 槽位占用标志 + 名字表成员标志 */
    /* ---- 创建时定下, 之后只读 ---- */
    uint32_t           rights;
    uint32_t           owner;
    char               name[BANIX_PORT_NAME_MAX];
};

static struct ipc_port g_ports[BANIX_IPC_PORT_MAX];
static spinlock_t      g_pool_lock = SPINLOCK_INITIALIZER;

/* 池锁 → 对象锁 是唯一允许的加锁顺序 (见 ipc.h) */

/* 由 handle 求槽位指针: 只校验类型 tag 与下标范围, 不判是否在用 */
static struct ipc_port *port_at(ipc_handle_t h)
{
    if (h == BANIX_HANDLE_INVALID || IPC_HANDLE_TAG(h) != IPC_TAG_PORT)
        return NULL;

    uint32_t idx = IPC_HANDLE_INDEX(h);
    if (idx >= BANIX_IPC_PORT_MAX)
        return NULL;

    return &g_ports[idx];
}

/* 由 handle 取"确实活着"的端口; 不存在返回 NULL */
static struct ipc_port *port_ref(ipc_handle_t h)
{
    struct ipc_port *p = port_at(h);
    if (p == NULL)
        return NULL;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);
    int live = (p->used != 0);
    spin_unlock_irqrestore(&g_pool_lock, flags);

    return live ? p : NULL;
}

/* 权限判定: 同域自有对象直接放行, 否则需要 ADMIN 位。
   阶段 2 owner 恒为内核域 ⇒ 恒成立; 这里保留判定点是为阶段 3 的权限模型留位。 */
static int port_admin_ok(const struct ipc_port *p)
{
    return (p->owner == IPC_CURRENT_DOMAIN) || ((p->rights & BANIX_RIGHT_ADMIN) != 0);
}

/* 等待条件: 有空间了 (或对象已 close, 让等待者立刻醒来返回 ENOENT) */
static int port_has_space(void *ctx)
{
    struct ipc_port *p = (struct ipc_port *)ctx;
    uint64_t flags = spin_lock_irqsave(&p->lock);
    int ok = p->closed || (ipc_ring_count(&p->ring) < p->ring.depth);
    spin_unlock_irqrestore(&p->lock, flags);
    return ok;
}

/* 等待条件: 有数据了 (或对象已 close) */
static int port_has_data(void *ctx)
{
    struct ipc_port *p = (struct ipc_port *)ctx;
    uint64_t flags = spin_lock_irqsave(&p->lock);
    int ok = p->closed || (ipc_ring_count(&p->ring) > 0u);
    spin_unlock_irqrestore(&p->lock, flags);
    return ok;
}

int ipc_port_create(const char *name, uint32_t rights, ipc_handle_t *out)
{
    if (name == NULL || out == NULL)
        return BANIX_EINVAL;

    *out = BANIX_HANDLE_INVALID;

    size_t len = strlen(name);
    if (len == 0 || len >= BANIX_PORT_NAME_MAX)   /* 含结尾 NUL 必须放得下 */
        return BANIX_EINVAL;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);

    int32_t slot = -1;
    for (uint32_t i = 0; i < BANIX_IPC_PORT_MAX; i++) {
        if (g_ports[i].used == 0u) {
            if (slot < 0)
                slot = (int32_t)i;
            continue;
        }
        /* 已 close 的槽位名字已清空, 不参与重名判定 */
        if (!g_ports[i].closed && strcmp(g_ports[i].name, name) == 0) {
            spin_unlock_irqrestore(&g_pool_lock, flags);
            return BANIX_EBUSY;
        }
    }

    if (slot < 0) {
        spin_unlock_irqrestore(&g_pool_lock, flags);
        return BANIX_ENOSPC;
    }

    struct ipc_port *p = &g_ports[(uint32_t)slot];

    p->rights   = rights;
    p->owner    = IPC_CURRENT_DOMAIN;
    p->refcount = 1u;
    p->closed   = 0u;
    p->next_seq = 1u;
    spin_lock_init(&p->lock);
    ipc_ring_init(&p->ring, p->msgs, BANIX_PORT_QUEUE_DEPTH);
    wait_queue_init(&p->wait_space);
    wait_queue_init(&p->wait_data);
    memset(p->msgs, 0, sizeof p->msgs);   /* 复用槽位时不留旧消息 */
    strncpy(p->name, name, BANIX_PORT_NAME_MAX);
    p->used = 1u;

    spin_unlock_irqrestore(&g_pool_lock, flags);

    *out = IPC_HANDLE_MAKE(IPC_TAG_PORT, (uint32_t)slot);
    return BANIX_OK;
}

int ipc_port_lookup(const char *name, ipc_handle_t *out)
{
    if (name == NULL || out == NULL)
        return BANIX_EINVAL;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);

    for (uint32_t i = 0; i < BANIX_IPC_PORT_MAX; i++) {
        if (g_ports[i].used != 0u && g_ports[i].closed == 0u &&
            strcmp(g_ports[i].name, name) == 0) {
            *out = IPC_HANDLE_MAKE(IPC_TAG_PORT, i);
            spin_unlock_irqrestore(&g_pool_lock, flags);
            return BANIX_OK;
        }
    }

    spin_unlock_irqrestore(&g_pool_lock, flags);
    return BANIX_ENOENT;
}

int ipc_port_send(ipc_handle_t port, const struct banix_msg *msg, uint64_t timeout_ms)
{
    if (msg == NULL)
        return BANIX_EINVAL;

    /*
     * 归一化检查必须在"队满"判断之前: 超长消息无论队列什么状态都该报
     * -EMSGSIZE, 否则会被误报成 -EAGAIN/-ETIMEDOUT, 调用方无法区分"参数错"
     * 与"暂时繁忙"。
     */
    if (msg->size > BANIX_MSG_MAX)
        return BANIX_EMSGSIZE;

    struct ipc_port *p = port_ref(port);
    if (p == NULL)
        return BANIX_ENOENT;

    uint64_t ticks = ipc_ms_to_ticks(timeout_ms);

    for (;;) {
        uint64_t flags = spin_lock_irqsave(&p->lock);

        if (p->closed) {
            spin_unlock_irqrestore(&p->lock, flags);
            return BANIX_ENOENT;
        }

        struct banix_msg *slot = ipc_ring_push_slot(&p->ring);
        if (slot != NULL) {
            *slot = *msg;                     /* 整个 144 字节快照 */
            slot->seq = p->next_seq++;        /* 内核填序号 */
            spin_unlock_irqrestore(&p->lock, flags);
            wait_queue_wake_all(&p->wait_data);   /* 通知接收者 */
            return BANIX_OK;
        }

        spin_unlock_irqrestore(&p->lock, flags);

        if (timeout_ms == BANIX_TIMEOUT_NONBLOCK)
            return BANIX_EAGAIN;

        /* 阻塞等空间; 被 recv 唤醒或超时。1 = 条件满足(回到上面重试) */
        if (wait_event_timeout(&p->wait_space, port_has_space, p, ticks) == 0)
            return BANIX_ETIMEDOUT;
    }
}

int ipc_port_recv(ipc_handle_t port, struct banix_msg *out, uint64_t timeout_ms)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct ipc_port *p = port_ref(port);
    if (p == NULL)
        return BANIX_ENOENT;

    uint64_t ticks = ipc_ms_to_ticks(timeout_ms);

    for (;;) {
        uint64_t flags = spin_lock_irqsave(&p->lock);

        if (p->closed) {
            spin_unlock_irqrestore(&p->lock, flags);
            return BANIX_ENOENT;
        }

        struct banix_msg *slot = ipc_ring_pop_slot(&p->ring);
        if (slot != NULL) {
            *out = *slot;
            spin_unlock_irqrestore(&p->lock, flags);
            wait_queue_wake_all(&p->wait_space);  /* 通知发送者: 有空位了 */
            return BANIX_OK;
        }

        spin_unlock_irqrestore(&p->lock, flags);

        if (timeout_ms == BANIX_TIMEOUT_NONBLOCK)
            return BANIX_EAGAIN;

        if (wait_event_timeout(&p->wait_data, port_has_data, p, ticks) == 0)
            return BANIX_ETIMEDOUT;
    }
}

int ipc_port_close(ipc_handle_t port)
{
    struct ipc_port *p = port_ref(port);
    if (p == NULL)
        return BANIX_ENOENT;

    if (!port_admin_ok(p))
        return BANIX_EPERM;

    /*
     * 顺序: 先在池锁下摘掉槽位与名字 (此后 lookup 立刻 -ENOENT),
     * 再在对象锁下标记 closed 并丢弃队列。
     * 已经拿到指针的等待者会在对象锁里看到 closed ⇒ 返回 -ENOENT, 不会读到垃圾。
     */
    uint64_t pflags = spin_lock_irqsave(&g_pool_lock);
    p->used = 0u;
    p->name[0] = '\0';
    spin_unlock_irqrestore(&g_pool_lock, pflags);

    uint64_t flags = spin_lock_irqsave(&p->lock);
    p->closed   = 1u;
    p->refcount = 0u;
    ipc_ring_init(&p->ring, p->msgs, BANIX_PORT_QUEUE_DEPTH);
    memset(p->msgs, 0, sizeof p->msgs);
    spin_unlock_irqrestore(&p->lock, flags);

    /* 唤醒所有等待者, 让它们立刻看到 closed (而不是等到超时) */
    wait_queue_wake_all(&p->wait_space);
    wait_queue_wake_all(&p->wait_data);

    return BANIX_OK;
}
