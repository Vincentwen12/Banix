#ifndef BANIX_TYPES_H
#define BANIX_TYPES_H

#include <stdint.h>

/*
 * 跨边界使用的定宽类型与 handle。
 *
 * 铁律: 边界上**只用 handle, 不用裸指针**。指针只在同一地址空间内才有意义,
 * 一旦将来有用户态进程, 裸指针就是信息泄漏与提权口子。
 */

typedef uint32_t banix_handle_t;

/* IPC 对象句柄 (端口 / 消息队列 / 共享内存共用一套编号空间) */
typedef banix_handle_t ipc_handle_t;

#define BANIX_HANDLE_INVALID 0u

/* 域 (将来的进程/驱动宿主)。阶段 2 没有用户态, 恒为内核域。 */
typedef uint32_t banix_domain_t;
#define BANIX_DOMAIN_KERNEL 0u

/* 资源上界。都在 include/banix/ipc.h 里按对象类型给出具体值。 */

#endif /* BANIX_TYPES_H */
