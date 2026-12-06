#ifndef BANIX_API_H
#define BANIX_API_H

#include <stddef.h>
#include <stdint.h>
#include <banix/version.h>
#include <banix/types.h>
#include <banix/error.h>
#include <banix/ipc.h>

/*
 * 稳定的内核 API 边界。
 *
 * 这是**内核侧的调用契约** (同一地址空间内), 因此函数参数可以用指针 ——
 * 与 include/banix/ipc.h 的"跨地址空间只用 handle"规则不矛盾, 两者面向不同消费者:
 *   - api.h   : 内核内部 / 将来的内核模块, 直接函数调用;
 *   - ipc.h   : 用户进程与用户态驱动, 经 syscall 传递固定布局结构。
 *
 * 版本协商:
 *   调用方填 version = 自己编译时用的 BANIX_API_VERSION, size = sizeof(自己那份结构),
 *   然后调用 banix_api_check()。内核会:
 *     - 若 version 不受支持 -> 返回 BANIX_ENOSYS;
 *     - 否则回填内核实际支持的 version, 并把 size 收缩为 min(调用方 size, 内核 sizeof),
 *       这样旧调用方永远不会被内核写入超出自己结构范围的字节。
 *
 * 演进规则 (硬性):
 *   1. 只能在末尾追加函数指针;
 *   2. 不得重排、不得删除、不得复用已废弃的槽位 (改成 NULL 保留占位);
 *   3. 任何布局变化必须提升 BANIX_API_VERSION。
 */

struct banix_kernel_api {
    /* ---- 版本协商头 (调用方填, 内核回填) ---- */
    uint32_t version;
    uint32_t size;

    /* ---- 以下只允许追加 ---- */

    /* 时间 */
    uint64_t (*timer_ms)(void);
    uint64_t (*timer_ticks)(void);

    /* 内存 */
    void  *(*kmalloc)(size_t size);
    void   (*kfree)(void *p);
    uint64_t (*pmm_free_page_count)(void);

    /* IPC: 端口 */
    int (*port_create)(const char *name, uint32_t rights, ipc_handle_t *out);
    int (*port_lookup)(const char *name, ipc_handle_t *out);
    int (*port_send)(ipc_handle_t p, const struct banix_msg *msg, uint64_t timeout_ms);
    int (*port_recv)(ipc_handle_t p, struct banix_msg *out, uint64_t timeout_ms);
    int (*port_close)(ipc_handle_t p);

    /* IPC: 消息队列 */
    int (*mq_create)(uint32_t depth, ipc_handle_t *out);
    int (*mq_send)(ipc_handle_t q, const struct banix_msg *msg, uint64_t timeout_ms);
    int (*mq_recv)(ipc_handle_t q, struct banix_msg *out, uint64_t timeout_ms);
    int (*mq_close)(ipc_handle_t q);

    /* IPC: 共享内存 */
    int (*shm_create)(uint64_t size, uint32_t rights, ipc_handle_t *out);
    int (*shm_attach)(ipc_handle_t h, uint32_t want_rights, void **va);
    int (*shm_detach)(ipc_handle_t h);
    int (*shm_destroy)(ipc_handle_t h);

    /* 中断 */
    int (*irq_register)(uint64_t gsi, void (*fn)(uint64_t vector, void *ctx), void *ctx);
    int (*irq_using_apic)(void);
};

/* 取内核的 API 函数表。返回的指针在整个内核生命周期内有效。 */
const struct banix_kernel_api *banix_api_get(void);

/* 版本/大小协商。成功返回 BANIX_OK 并回填 version/size; 失败返回负错误码。 */
int banix_api_check(struct banix_kernel_api *api);

#endif /* BANIX_API_H */
