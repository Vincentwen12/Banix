#ifndef BANIX_IPC_H
#define BANIX_IPC_H

#include <stdint.h>
#include <banix/version.h>
#include <banix/types.h>
#include <banix/error.h>

/*
 * 用户态驱动 / 进程可见的 IPC ABI。
 *
 * 这是**跨地址空间**的契约, 因此:
 *   - 全部定宽整数, 无位域, 无编译器相关填充;
 *   - 只用 handle, 不用指针;
 *   - 布局改变必须提升 BANIX_IPC_ABI_VERSION。
 *
 * 阶段 2 尚无用户态, 本头文件先作为内核内部与自测的规范定义;
 * 阶段 3 起经 syscall 原样暴露给用户进程。
 */

/* 固定 144 字节: size(4) + type(4) + seq(8) + data(128)。
   seq 由内核在发送成功时填入单调序号, 接收方据此校验顺序与丢包。 */
struct banix_msg {
    uint32_t size;                 /* data 中有效字节数, <= BANIX_MSG_MAX */
    uint32_t type;                 /* 调用方自定义的消息类型 */
    uint64_t seq;                  /* 内核填充 */
    uint8_t  data[BANIX_MSG_MAX];
};

/* 权限位。attach/创建时按位校验, 语义是"允许做什么"而不是"对象是什么"。 */
#define BANIX_RIGHT_READ     (1u << 0)
#define BANIX_RIGHT_WRITE    (1u << 1)
#define BANIX_RIGHT_TRANSFER (1u << 2)   /* 允许把 handle 转交他人 */
#define BANIX_RIGHT_ADMIN    (1u << 3)   /* 允许 close/destroy 他人创建的对象 */
#define BANIX_RIGHT_ALL      (BANIX_RIGHT_READ | BANIX_RIGHT_WRITE | \
                              BANIX_RIGHT_TRANSFER | BANIX_RIGHT_ADMIN)

/* 资源上界 (静态池容量, 决定了内核 .bss 占用) */
#define BANIX_PORT_NAME_MAX    32u
#define BANIX_PORT_QUEUE_DEPTH 8u    /* 每个端口的消息环深度 */
#define BANIX_IPC_PORT_MAX     32u
#define BANIX_IPC_MQ_MAX       16u
#define BANIX_MQ_DEPTH_MAX     16u
#define BANIX_IPC_SHM_MAX      32u

/* 超时语义: 0 = 非阻塞; 0xffff... = 永久等待 (无调度器时为 hlt 空转) */
#define BANIX_TIMEOUT_NONBLOCK 0ull
#define BANIX_TIMEOUT_INFINITE 0xffffffffffffffffull

#endif /* BANIX_IPC_H */
