/*
 * Banix — 稳定内核 API 边界的实现 (include/banix/api.h)
 *
 * 这里只做两件事:
 *   1. 把内核各子系统的函数指针装进一张**只读**表, 供内核内部 / 将来的内核模块调用;
 *   2. 提供版本与大小的协商入口。
 *
 * 这张表的意义在于"边界": 调用方只依赖 include/banix/api.h 里声明的形状,
 * 不直接 include 各子系统的内部头文件。于是子系统内部重构时, 只要表不变,
 * 调用方就不用改。
 *
 * 演进规则见头文件: 只能追加, 不得重排/删除/复用槽位。
 */

#include <banix/api.h>

#include <kernel/ipc.h>
#include <kernel/irq.h>
#include <kernel/kheap.h>
#include <kernel/paging.h>
#include <kernel/pmm.h>
#include <kernel/timer.h>

/*
 * 适配器: pmm 的冻结接口是 pmm_stats(struct pmm_stats *), 而 API 表里希望是一个
 * 无参数的取值函数。加一层薄包装比改 pmm 的接口更稳 (接口已冻结, 别的队友在依赖它)。
 */
static uint64_t api_pmm_free_page_count(void)
{
    struct pmm_stats s;
    pmm_stats(&s);
    return s.free_pages;
}

static const struct banix_kernel_api g_api = {
    /* ---- 版本协商头 ---- */
    .version = BANIX_API_VERSION,
    .size    = (uint32_t)sizeof(struct banix_kernel_api),

    /* ---- 时间 ---- */
    .timer_ms    = timer_ms,
    .timer_ticks = timer_ticks,

    /* ---- 内存 ---- */
    .kmalloc              = kmalloc,
    .kfree                = kfree,
    .pmm_free_page_count  = api_pmm_free_page_count,

    /* ---- IPC: 端口 ---- */
    .port_create = ipc_port_create,
    .port_lookup = ipc_port_lookup,
    .port_send   = ipc_port_send,
    .port_recv   = ipc_port_recv,
    .port_close  = ipc_port_close,

    /* ---- IPC: 消息队列 ---- */
    .mq_create = ipc_mq_create,
    .mq_send   = ipc_mq_send,
    .mq_recv   = ipc_mq_recv,
    .mq_close  = ipc_mq_close,

    /* ---- IPC: 共享内存 ---- */
    .shm_create  = ipc_shm_create,
    .shm_attach  = ipc_shm_attach,
    .shm_detach  = ipc_shm_detach,
    .shm_destroy = ipc_shm_destroy,

    /* ---- 中断 ---- */
    .irq_register  = irq_register,
    .irq_using_apic = irq_using_apic,
};

const struct banix_kernel_api *banix_api_get(void)
{
    return &g_api;
}

int banix_api_check(struct banix_kernel_api *api)
{
    if (api == NULL)
        return BANIX_EINVAL;

    /* 版本不同就明确拒绝, 绝不按旧布局去解释新结构 */
    if (api->version != BANIX_API_VERSION)
        return BANIX_ENOSYS;

    /* 连协商头都放不下 -> 调用方给的不是本结构 */
    if (api->size < 8)
        return BANIX_EFAULT;

    /*
     * 回填: 告诉调用方内核实际支持的版本与可用大小。
     * 注意**只写这两个头字段** —— 调用方的结构可能比内核的小,
     * 写其它字段就越界了。收缩 size 正是为此。
     */
    api->version = BANIX_API_VERSION;
    if (api->size > (uint32_t)sizeof(struct banix_kernel_api))
        api->size = (uint32_t)sizeof(struct banix_kernel_api);

    return BANIX_OK;
}
