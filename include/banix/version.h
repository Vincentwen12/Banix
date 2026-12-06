#ifndef BANIX_VERSION_H
#define BANIX_VERSION_H

/*
 * Banix 对外 (跨边界) 的版本与上限常量。
 *
 * 版本规则:
 *   - 任何结构体布局变化都必须提升对应版本号;
 *   - 函数表/结构体**只允许追加**, 不得重排、不得复用已废弃字段;
 *   - 调用方必须带上自己期望的 version 与 size, 内核按 min(size, sizeof) 处理,
 *     版本不匹配就明确拒绝, 绝不按旧布局去读新结构。
 */

#define BANIX_API_VERSION      1u   /* include/banix/api.h 的函数表版本 */
#define BANIX_IPC_ABI_VERSION  1u   /* include/banix/ipc.h 的消息/端口 ABI 版本 */
#define BANIX_DRIVER_ABI_VERSION 1u /* include/banix/driver.h 的驱动接口版本 */

/* 单条消息的最大负载。改这个值等于改 struct banix_msg 的布局 -> 必须提升 IPC 版本 */
#define BANIX_MSG_MAX          128u

#endif /* BANIX_VERSION_H */
