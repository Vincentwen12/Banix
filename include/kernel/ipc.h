#ifndef BANIX_KERNEL_IPC_H
#define BANIX_KERNEL_IPC_H

#include <stddef.h>     /* NULL (头文件必须自足: 消费者不必先 include stddef.h) */
#include <stdint.h>

#include <banix/ipc.h>      /* struct banix_msg / 权限位 / 池容量上界 / 超时宏 (Lead 冻结, 只读复用) */
#include <banix/types.h>    /* ipc_handle_t / banix_domain_t */
#include <banix/error.h>    /* BANIX_OK / BANIX_* 错误码 */

/*
 * ============================ 内核侧 IPC (阶段 2) ============================
 *
 * 三类对象: 端口 (有名端点) / 消息队列 (无名 FIFO) / 共享内存 (权限 + 生命周期)。
 *
 * ---------------------------- 为什么用静态池, 不用 kmalloc ----------------------------
 * 全部对象都从**静态定长池**里取 (端口 32 / 队列 16 / 共享内存 32), 不用堆:
 *   1. 内核关键路径的 IPC 必须有硬上界、行为可预测 —— 对象数量固定, 满池就是
 *      -BANIX_ENOSPC, 不会出现"堆碎片导致 IPC 某次失败"的不可复现故障;
 *   2. **不让"堆损坏"牵连 IPC**: 崩溃转储/panic 路径与 IPC 都依赖内存安全,
 *      把 IPC 元数据放在 .bss 里, 堆被写坏也不会让 IPC 元数据变成垃圾;
 *   3. 定长池让 handle 可以直接编码成 (类型, 槽位), 不需要额外的句柄表分配。
 * 代价是约 80 KiB 常驻 .bss (端口环 8×144B×32 + 队列环 16×144B×16 是大头),
 * 这在阶段 2 的内存预算里完全可接受。kmalloc 的用途在别处, 不要为了"好看"改。
 *
 * ---------------------------- 端口 vs 消息队列 ----------------------------
 *   - 端口   = **有名端点**: ipc_port_create/lookup 按名字登记与查找, 一个名字
 *              一个端口; 为阶段 3 的"社区驱动发现"准备。close 会注销名字。
 *   - 消息队列 = **无名 FIFO**: 只能靠 handle 引用, 多生产者/多消费者。
 * 两者的队列语义完全一致 (深度有界的环形缓冲, 满/空行为相同)。
 *
 * ---------------------------- 超时语义 (毫秒 → tick) ----------------------------
 * 接口收的是 timeout_ms, 而 wait_event_timeout 以 **tick** 计时。
 * 阶段 2 定时器 100 Hz ⇒ 1 tick = 10 ms, 折算规则见 ipc_ms_to_ticks():
 *   timeout_ms == BANIX_TIMEOUT_NONBLOCK(0)   → 非阻塞: 满/空**立即**返回 -BANIX_EAGAIN, 不登记等待;
 *   timeout_ms == BANIX_TIMEOUT_INFINITE      → 永久等待 (无超时);
 *   其它 > 0 的值                              → 向上取整成 tick, 到期返回 -BANIX_ETIMEDOUT。
 * 阻塞体是 waitqueue 的默认实现 (开中断 hlt 空转 + 每轮重查条件): 阶段 2 没有调度器,
 * 所以**等待条件必须能由中断/ISR 侧或另一段上下文满足**, 否则调用方会一直等到超时。
 * (阶段 3 注册真正的调度阻塞后, 本文件一行都不用改。)
 *
 * ---------------------------- 共享内存: 阶段 2 的诚实说明 ----------------------------
 * 阶段 2 没有用户地址空间, 因此 ipc_shm_attach() 返回的是 **HHDM 虚拟地址**
 * (base_phys + g_bootinfo.hhdm_offset), 所有域看到的都一样。
 * **阶段 3 起改为把物理页映射进调用进程的地址空间**, 返回值语义从"内核 HHDM 地址"
 * 变成"进程内可用的用户虚拟地址"; 接口签名不变, 调用方只当它是一段可读写内存。
 *
 * ---------------------------- 生命周期: zombie (杜绝 use-after-free) ----------------------------
 * 共享内存的 refcount 记的是**当前挂载数** (成功 attach 的次数, create 本身不计):
 *   attach → refcount++, detach → refcount--。
 *   destroy 时若 refcount > 0 → 只标记 zombie (对象不再接受新 attach), **不释放物理页**;
 *   真正释放推迟到"最后一个挂载者 detach 使 refcount 归零"的那一刻。
 * 这样任何已 attach 的地址在其 detach 之前始终有效, 不存在"destroy 完别人还在写"的
 * use-after-free; zombie 之后 attach 一律失败, 所以 refcount 归零后不可能再出现新引用。
 * 决策与 refcount 的判定在同一把对象锁内完成, 且"释放物理页 → 回收槽位"的顺序固定。
 *
 * ---------------------------- handle 编码 ----------------------------
 *   bit[31:24] = 类型 tag (1=端口, 2=队列, 3=共享内存), bit[23:0] = 槽位下标 + 1。
 *   低位 +1 保证 **handle 0 永不出现** (BANIX_HANDLE_INVALID), 类型 tag 让
 *   把端口 handle 传给队列接口这种情况能直接返回 -BANIX_ENOENT 而不是误命中。
 *
 * ---------------------------- 错误约定 ----------------------------
 * IPC 全是可恢复路径, **本模块不调用 panic、不调用 kprintf**:
 *   参数非法 (含 msg/out/va 为 NULL, 名字为空或过长, depth 越界) → -BANIX_EINVAL
 *   消息 size > BANIX_MSG_MAX                                   → -BANIX_EMSGSIZE
 *                                 (归一化检查, 排在"队满"判断**之前**)
 *   handle/名字不存在, 对象已 close/destroy(zombie)             → -BANIX_ENOENT
 *   非阻塞且队满/队空                                            → -BANIX_EAGAIN
 *   带超时但等到期                                               → -BANIX_ETIMEDOUT
 *   权限不足 (shm attach 越权)                                   → -BANIX_EPERM
 *   名字已被占用                                                 → -BANIX_EBUSY
 *   池满                                                         → -BANIX_ENOSPC
 *   PMM 要不到连续页                                             → -BANIX_ENOMEM
 *
 * ---------------------------- 锁约定 ----------------------------
 * 每个对象一把自己的 spinlock_t (保护队列/refcount/zombie/seq), 池级槽位与名字表
 * 由每个池自己的一把锁保护。加锁顺序恒定: **池锁 → 对象锁**, 绝不反向;
 * 全部使用 irqsave 变体 (对象可能被中断路径触碰, 见 spinlock.h 的规则 1)。
 * 调用方**不得在持有自旋锁时调用本文件的任何接口** (阻塞路径要开中断并 hlt)。
 * ========================================================================
 */

/* ---------------------------- 冻结接口 (签名不得改) ---------------------------- */

/* 有名端口: 创建一个名字唯一的端口。名字为空或 >= BANIX_PORT_NAME_MAX → -EINVAL;
   重名 → -EBUSY; 池满 → -ENOSPC。成功时 *out 填 handle。 */
int ipc_port_create(const char *name, uint32_t rights, ipc_handle_t *out);

/* 按名字查找, 返回**同一个** handle (不存在 → -ENOENT)。
   阶段 2 一个端口只有一个 handle, lookup 只是把名字解析成它, 不产生新引用。 */
int ipc_port_lookup(const char *name, ipc_handle_t *out);

int ipc_port_send(ipc_handle_t port, const struct banix_msg *msg, uint64_t timeout_ms);
int ipc_port_recv(ipc_handle_t port, struct banix_msg *out, uint64_t timeout_ms);

/* 注销名字并销毁端口 (丢弃队列中未取走的消息)。之后 lookup/收发一律 -ENOENT。 */
int ipc_port_close(ipc_handle_t port);

/* 无名 FIFO: depth 必须 1..BANIX_MQ_DEPTH_MAX, 否则 -EINVAL。 */
int ipc_mq_create(uint32_t depth, ipc_handle_t *out);
int ipc_mq_send(ipc_handle_t mq, const struct banix_msg *msg, uint64_t timeout_ms);
int ipc_mq_recv(ipc_handle_t mq, struct banix_msg *out, uint64_t timeout_ms);
int ipc_mq_close(ipc_handle_t mq);

/* 共享内存: size 字节 (向上取整到 4 KiB 页), 从 PMM 要连续页。
   attach: (want_rights & ~rights) != 0 → -EPERM; 成功时 *va = HHDM 虚拟地址。
   detach: 递减挂载数; destroy: refcount 为 0 立即释放, 否则标记 zombie 延后释放。 */
int ipc_shm_create(uint64_t size, uint32_t rights, ipc_handle_t *out);
int ipc_shm_attach(ipc_handle_t shm, uint32_t want_rights, void **va);
int ipc_shm_detach(ipc_handle_t shm);
int ipc_shm_destroy(ipc_handle_t shm);

/* ==================== 以下为内部实现细节 (非冻结 ABI) ====================
 * 只有 src/kernel/ipc/{port,mqueue,shm}.c 使用; 外部代码请只用上面的函数。
 */

/* handle 编码: bit[31:24] 类型 tag, bit[23:0] 槽位下标 + 1 (0 恒为无效 handle) */
#define IPC_TAG_PORT 0x01u
#define IPC_TAG_MQ   0x02u
#define IPC_TAG_SHM  0x03u

#define IPC_HANDLE_MAKE(tag, idx) \
    ((ipc_handle_t)(((uint32_t)(tag) << 24) | (((uint32_t)(idx) + 1u) & 0x00ffffffu)))
#define IPC_HANDLE_TAG(h)   ((uint32_t)(h) >> 24)
#define IPC_HANDLE_INDEX(h) ((((uint32_t)(h)) & 0x00ffffffu) - 1u)

/* 阶段 2 定时器频率: 100 Hz ⇒ 1 tick = 10 ms (与 arch-int 的 timer 一致) */
#define IPC_TICK_HZ 100u

/*
 * 毫秒 → tick (向上取整)。刻意用除法+取余而不是 (ms+9)/10, 避免 ms 接近
 * UINT64_MAX 时加法回绕:
 *   NONBLOCK(0) → 0;  INFINITE → UINT64_MAX (wait_event_timeout 的无限语义);
 *   1..9 ms → 1 tick; 10 ms → 1; 11 ms → 2; 依此类推。
 */
static inline uint64_t ipc_ms_to_ticks(uint64_t ms)
{
    if (ms == BANIX_TIMEOUT_NONBLOCK)
        return 0;
    if (ms == BANIX_TIMEOUT_INFINITE)
        return UINT64_MAX;

    uint64_t whole = ms / 10u;
    return (ms % 10u) ? whole + 1u : whole;
}

/* 消息环: 定长环形缓冲, 存储由对象自己提供 (端口 8 条 / 队列最多 16 条)。
   head 是出队下标, count 是当前条数。所有读写都在对象锁内进行。 */
struct ipc_ring {
    struct banix_msg *buf;
    uint32_t depth;
    uint32_t head;
    uint32_t count;
};

static inline void ipc_ring_init(struct ipc_ring *r, struct banix_msg *buf, uint32_t depth)
{
    r->buf   = buf;
    r->depth = depth;
    r->head  = 0;
    r->count = 0;
}

static inline uint32_t ipc_ring_count(const struct ipc_ring *r)
{
    return r->count;
}

/* 取"待填充"的槽位并把条数 +1; 满则返回 NULL。必须在对象锁内调用:
   这样消费者不可能在我们填完之前就把这个槽位取走。 */
static inline struct banix_msg *ipc_ring_push_slot(struct ipc_ring *r)
{
    if (r->count >= r->depth)
        return NULL;

    uint32_t idx = (r->head + r->count) % r->depth;
    r->count++;
    return &r->buf[idx];
}

/* 取"已出队"的槽位并把条数 -1; 空则返回 NULL。调用方应在锁内立刻拷走内容。 */
static inline struct banix_msg *ipc_ring_pop_slot(struct ipc_ring *r)
{
    if (r->count == 0)
        return NULL;

    struct banix_msg *m = &r->buf[r->head];
    r->head = (r->head + 1u) % r->depth;
    r->count--;
    return m;
}

#endif /* BANIX_KERNEL_IPC_H */
