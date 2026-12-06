/*
 * Banix IPC — 无名消息队列 FIFO (阶段 2)。
 *
 * 与端口的区别: 没有名字、没有 lookup, 只能靠 handle 引用, 面向多生产者/多消费者。
 * 队列深度由 create(depth) 在运行期决定 (1..BANIX_MQ_DEPTH_MAX), 环形缓冲的存储
 * 固定为 BANIX_MQ_DEPTH_MAX 条 (静态池, 见 ipc.h 里"为什么不用堆"的理由)。
 *
 * 队列语义 / seq / 超时 / 锁约定与 port.c 完全一致, 这里不再重复解释, 只标注差异。
 */

#include <stddef.h>
#include <stdint.h>

#include <kernel/ipc.h>
#include <kernel/kstring.h>
#include <kernel/spinlock.h>
#include <kernel/waitqueue.h>

#define IPC_CURRENT_DOMAIN BANIX_DOMAIN_KERNEL

struct ipc_mq {
    /* ---- 由对象锁 (lock) 保护 ---- */
    spinlock_t         lock;
    struct ipc_ring    ring;
    struct wait_queue  wait_space;  /* 发送者等空位 */
    struct wait_queue  wait_data;   /* 接收者等消息 */
    struct banix_msg   msgs[BANIX_MQ_DEPTH_MAX];
    uint64_t           next_seq;
    uint32_t           refcount;
    uint32_t           closed;
    /* ---- 由池锁 (g_pool_lock) 保护 ---- */
    uint32_t           used;
    /* ---- 创建时定下, 之后只读 ---- */
    uint32_t           rights;
    uint32_t           owner;
};

static struct ipc_mq g_mqs[BANIX_IPC_MQ_MAX];
static spinlock_t    g_pool_lock = SPINLOCK_INITIALIZER;

static struct ipc_mq *mq_at(ipc_handle_t h)
{
    if (h == BANIX_HANDLE_INVALID || IPC_HANDLE_TAG(h) != IPC_TAG_MQ)
        return NULL;

    uint32_t idx = IPC_HANDLE_INDEX(h);
    if (idx >= BANIX_IPC_MQ_MAX)
        return NULL;

    return &g_mqs[idx];
}

static struct ipc_mq *mq_ref(ipc_handle_t h)
{
    struct ipc_mq *q = mq_at(h);
    if (q == NULL)
        return NULL;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);
    int live = (q->used != 0);
    spin_unlock_irqrestore(&g_pool_lock, flags);

    return live ? q : NULL;
}

static int mq_admin_ok(const struct ipc_mq *q)
{
    return (q->owner == IPC_CURRENT_DOMAIN) || ((q->rights & BANIX_RIGHT_ADMIN) != 0);
}

static int mq_has_space(void *ctx)
{
    struct ipc_mq *q = (struct ipc_mq *)ctx;
    uint64_t flags = spin_lock_irqsave(&q->lock);
    int ok = q->closed || (ipc_ring_count(&q->ring) < q->ring.depth);
    spin_unlock_irqrestore(&q->lock, flags);
    return ok;
}

static int mq_has_data(void *ctx)
{
    struct ipc_mq *q = (struct ipc_mq *)ctx;
    uint64_t flags = spin_lock_irqsave(&q->lock);
    int ok = q->closed || (ipc_ring_count(&q->ring) > 0u);
    spin_unlock_irqrestore(&q->lock, flags);
    return ok;
}

int ipc_mq_create(uint32_t depth, ipc_handle_t *out)
{
    if (out == NULL)
        return BANIX_EINVAL;
    if (depth == 0u || depth > BANIX_MQ_DEPTH_MAX)
        return BANIX_EINVAL;

    *out = BANIX_HANDLE_INVALID;

    uint64_t flags = spin_lock_irqsave(&g_pool_lock);

    int32_t slot = -1;
    for (uint32_t i = 0; i < BANIX_IPC_MQ_MAX; i++) {
        if (g_mqs[i].used == 0u) {
            slot = (int32_t)i;
            break;
        }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&g_pool_lock, flags);
        return BANIX_ENOSPC;
    }

    struct ipc_mq *q = &g_mqs[(uint32_t)slot];

    q->rights   = BANIX_RIGHT_ALL;      /* 无名对象, 阶段 2 不细分权限 */
    q->owner    = IPC_CURRENT_DOMAIN;
    q->refcount = 1u;
    q->closed   = 0u;
    q->next_seq = 1u;
    spin_lock_init(&q->lock);
    ipc_ring_init(&q->ring, q->msgs, depth);
    wait_queue_init(&q->wait_space);
    wait_queue_init(&q->wait_data);
    memset(q->msgs, 0, sizeof q->msgs);
    q->used = 1u;

    spin_unlock_irqrestore(&g_pool_lock, flags);

    *out = IPC_HANDLE_MAKE(IPC_TAG_MQ, (uint32_t)slot);
    return BANIX_OK;
}

int ipc_mq_send(ipc_handle_t mq, const struct banix_msg *msg, uint64_t timeout_ms)
{
    if (msg == NULL)
        return BANIX_EINVAL;

    /* 同端口: 超长消息优先于队满判断 */
    if (msg->size > BANIX_MSG_MAX)
        return BANIX_EMSGSIZE;

    struct ipc_mq *q = mq_ref(mq);
    if (q == NULL)
        return BANIX_ENOENT;

    uint64_t ticks = ipc_ms_to_ticks(timeout_ms);

    for (;;) {
        uint64_t flags = spin_lock_irqsave(&q->lock);

        if (q->closed) {
            spin_unlock_irqrestore(&q->lock, flags);
            return BANIX_ENOENT;
        }

        struct banix_msg *slot = ipc_ring_push_slot(&q->ring);
        if (slot != NULL) {
            *slot = *msg;
            slot->seq = q->next_seq++;
            spin_unlock_irqrestore(&q->lock, flags);
            wait_queue_wake_all(&q->wait_data);
            return BANIX_OK;
        }

        spin_unlock_irqrestore(&q->lock, flags);

        if (timeout_ms == BANIX_TIMEOUT_NONBLOCK)
            return BANIX_EAGAIN;

        if (wait_event_timeout(&q->wait_space, mq_has_space, q, ticks) == 0)
            return BANIX_ETIMEDOUT;
    }
}

int ipc_mq_recv(ipc_handle_t mq, struct banix_msg *out, uint64_t timeout_ms)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct ipc_mq *q = mq_ref(mq);
    if (q == NULL)
        return BANIX_ENOENT;

    uint64_t ticks = ipc_ms_to_ticks(timeout_ms);

    for (;;) {
        uint64_t flags = spin_lock_irqsave(&q->lock);

        if (q->closed) {
            spin_unlock_irqrestore(&q->lock, flags);
            return BANIX_ENOENT;
        }

        struct banix_msg *slot = ipc_ring_pop_slot(&q->ring);
        if (slot != NULL) {
            *out = *slot;
            spin_unlock_irqrestore(&q->lock, flags);
            wait_queue_wake_all(&q->wait_space);
            return BANIX_OK;
        }

        spin_unlock_irqrestore(&q->lock, flags);

        if (timeout_ms == BANIX_TIMEOUT_NONBLOCK)
            return BANIX_EAGAIN;

        if (wait_event_timeout(&q->wait_data, mq_has_data, q, ticks) == 0)
            return BANIX_ETIMEDOUT;
    }
}

int ipc_mq_close(ipc_handle_t mq)
{
    struct ipc_mq *q = mq_ref(mq);
    if (q == NULL)
        return BANIX_ENOENT;

    if (!mq_admin_ok(q))
        return BANIX_EPERM;

    uint64_t pflags = spin_lock_irqsave(&g_pool_lock);
    q->used = 0u;
    spin_unlock_irqrestore(&g_pool_lock, pflags);

    uint64_t flags = spin_lock_irqsave(&q->lock);
    q->closed   = 1u;
    q->refcount = 0u;
    ipc_ring_init(&q->ring, q->msgs, q->ring.depth);
    memset(q->msgs, 0, sizeof q->msgs);
    spin_unlock_irqrestore(&q->lock, flags);

    wait_queue_wake_all(&q->wait_space);
    wait_queue_wake_all(&q->wait_data);

    return BANIX_OK;
}
