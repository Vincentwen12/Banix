#ifndef BANIX_DRIVER_H
#define BANIX_DRIVER_H

#include <stdint.h>
#include <banix/version.h>
#include <banix/types.h>
#include <banix/ipc.h>

/*
 * 用户态驱动接口 (为社区驱动做准备)。
 *
 * 设计意图: 驱动是一个**独立的地址空间实体**, 只通过 IPC 与内核打交道。
 *   - 内核为该驱动创建一个 control 端口 (ipc_port_create), 驱动一侧持有其 handle;
 *   - 驱动的 probe/attach/detach 由内核在合适的时机调用;
 *   - 设备中断、热插拔等异步事件以消息形式投递到 control 端口;
 *   - 驱动要读写硬件, 通过共享内存 (ipc_shm_*) 而不是裸物理地址。
 *
 * 阶段 2 尚无用户态, 本结构先作为"接口形状"的规范定义并被内核自测引用;
 * 阶段 3 起驱动宿主进程按此结构注册。
 */

enum banix_driver_class {
    BANIX_DRV_CLASS_UNKNOWN = 0,
    BANIX_DRV_CLASS_BLOCK   = 1,
    BANIX_DRV_CLASS_NET     = 2,
    BANIX_DRV_CLASS_INPUT   = 3,
    BANIX_DRV_CLASS_DISPLAY = 4,
    BANIX_DRV_CLASS_BUS     = 5,
};

/* control 端口上的标准消息类型 (type 字段取值) */
#define BANIX_DRIVER_MSG_REGISTER 1u   /* 驱动 -> 内核: 宣告自身就绪 */
#define BANIX_DRIVER_MSG_PROBE_OK 2u   /* 驱动 -> 内核: 探测到设备 */
#define BANIX_DRIVER_MSG_IRQ      3u   /* 内核 -> 驱动: 有中断待处理, data[0..3] = GSI */
#define BANIX_DRIVER_MSG_SHUTDOWN 4u   /* 内核 -> 驱动: 请卸载 */

struct banix_driver_ops {
    uint32_t version;              /* 填 BANIX_DRIVER_ABI_VERSION */
    uint32_t size;                 /* 填 sizeof(struct banix_driver_ops) */
    char     name[BANIX_PORT_NAME_MAX];  /* 固定数组而非指针: 跨边界不用裸指针 */
    uint32_t driver_class;
    uint32_t reserved;             /* 对齐保留, 只读必须为 0 */

    /* 探测硬件。返回 BANIX_OK 表示认领该设备。 */
    int (*probe)(void);
    /* 驱动获得 control 端口句柄, 开始工作。 */
    int (*attach)(ipc_handle_t control_port);
    /* 卸载前的收尾。 */
    int (*detach)(void);
    /* control 端口收到消息时回调; rights 为该驱动持有此端口的权限位。 */
    int (*on_message)(const struct banix_msg *msg, uint32_t rights);
};

/* =====================================================================================
 * 阶段 6: 用户态驱动**方法表**登记 (SYS_drv_register = 21 / SYS_drv_call = 22)
 * =====================================================================================
 *
 * 与上面的 struct banix_driver_ops 的关系:
 *   ops   = 阶段 2 定义的"驱动生命周期回调"形状 (probe/attach/detach/on_message),
 *           面向**内核调用驱动**的模型 (control 端口 + 异步消息)。
 *   desc  = 阶段 6 实际落地的"方法表登记": 驱动把自己的若干**方法入口地址**交给内核,
 *           调用方用 (名字, 方法号, 参数) 去调 —— 这是本阶段真正跑通的那条链路。
 *   两者不冲突: desc 是"同步方法调用"的 ABI, ops 留给将来的设备模型。
 *
 * ---------------------------- 结构布局 (冻结) ----------------------------
 *   offset 0    name[32]
 *   offset 32   version
 *   offset 36   n_methods
 *   offset 40   method[8]      (8 字节对齐, 无填充)
 *   offset 104  reserved[4]
 *   sizeof == 120
 * 48 位/64 位都是定宽类型 + 固定数组, 因此**跨地址空间布局一致**; 改任何字段都必须
 * 提升 include/banix/version.h 的 BANIX_DRIVER_ABI_VERSION。
 *
 * ------------------- 驱动返回值 vs 内核错误码 (关键约定) -------------------
 *   SYS_drv_call 的返回值落在同一个 %rax 里, 两类来源必须能区分:
 *     - **负值 = 内核查表/参数错误的错误码** (BANIX_ENOENT 名字不存在 /
 *       BANIX_EINVAL 方法号越界或指针非法 / BANIX_EFAULT 用户指针不可读 /
 *       BANIX_ENOSYS 跨地址空间调用 —— 见下), 一律来自 include/banix/error.h。
 *     - **非负值 = 驱动方法自己的返回值**, 内核原样透传, 不做任何解释。
 *   推论 (硬性): **驱动方法必须返回 >= 0**; 方法内部的失败要通过 out_ptr 里的
 *   状态字段报告, 或者由驱动自己约定"负数语义" —— 但那样调用方就分不清是内核
 *   拒了还是驱动报错。框架不做仲裁, 这条约定是双方唯一的判据。
 *
 * ---------------------------- 调用模型 (阶段 6 的边界) ----------------------------
 *   方法在**登记它的那个地址空间**里执行: 内核查表后直接调到 method[i]。
 *   因此本阶段只允许**同一个地址空间**内的调用 (即驱动自己进程调自己的方法,
 *   或内核自测登记的"内核内驱动"); 调用方与登记者的地址空间不同 -> -BANIX_ENOSYS,
 *   而不是跳进一个不属于当前 CR3 的地址 (那必然是 #PF)。
 *   跨地址空间的同步调用要等阶段 7 的"按 pid 调用/唤醒+等待应答"机制; 在那之前
 *   跨进程可使用的是阶段 2 就有的 IPC (control 端口 + 消息)。
 *
 *   方法签名约定: long method(uint64_t arg, uint64_t out_ptr)
 *     arg     调用方自定义的解释 (方法号决定语义)
 *     out_ptr 输出缓冲区**用户态地址**; 0 表示没有输出参数。
 *             内核**自己不写**它, 但会在非 0 时替驱动把最明显的错误挡住
 *             (必须在用户半区且映射为 PTE_USER|PTE_WRITE), 不合法 -> -BANIX_EFAULT。
 *
 *   方法里不要执行系统调用: 它是内核在 ring0 里间接调起来的 (阶段 6 没有独立的
 *   驱动线程上下文), 重入系统调用属于未定义行为。
 *
 * ------------------- 条目生命周期 (冻结) 与三道闸 -------------------
 *   **驱动条目属于登记它的那次进程生命周期**: 登记者被回收, 条目即作废。
 *   调用时依次检查 (任一不满足就返回负错误码, 且**绝不跳进方法**):
 *     1. 名字在表里, 且 方法号 < n_methods          -> 否则 ENOENT / EINVAL;
 *     2. 登记者还在 (按 owner_tid 查调度器), 且它的 vspace 仍是登记时那个
 *                                                  -> 否则 ENOENT;
 *        (所以"登记者退出后再调"是 **ENOENT** —— 语义是"这个驱动不存在了", 而不是
 *         "地址空间不匹配"; 判据是**生命周期**, 不是那个可能悬垂的 vspace 指针)
 *     3. 调用方 vspace 与登记者的相同              -> 否则 ENOSYS (跨空间留阶段 7);
 *     4. 方法页仍映射为 PTE_USER、非 NX, 且**物理帧与登记时记录的一致**
 *                                                  -> 否则 EINVAL / ENOENT。
 *   第 2/4 条是对"`struct vspace *` 被 kheap 复用"的纵深防御: 复用会让
 *   owner_vs == vs 意外成立, 而新进程在同一虚拟地址上映射的是别的物理帧 ——
 *   物理帧比对能识别出来。
 *   **根上的做法是注销**: reclaim 路径在销毁 vspace 之前调用弱钩子
 *   `driver_reap_owner(struct vspace *vs)` (见 kernel/driver/driver.c), 把该地址空间
 *   的条目整条清掉, 于是根本不存在悬垂指针。内核线程 (vspace == NULL) 的条目用
 *   `driver_reap_owner_tid(uint32_t tid)` 精确吊销。
 * ===================================================================================== */

#define BANIX_DRV_MAX      8      /* 内核同时登记的驱动数上限 */
#define BANIX_DRV_NAME_MAX 32     /* 驱动名字节数 (含结尾 NUL) */
#define BANIX_DRV_METHODS  8      /* 每个驱动的方法数上限 */

struct banix_driver_desc {
    char     name[BANIX_DRV_NAME_MAX];      /* 必须以 NUL 结尾 (第 31 字节仍是 NUL) */
    uint32_t version;                       /* 建议填 BANIX_DRIVER_ABI_VERSION; 内核记录不强校验 */
    uint32_t n_methods;                     /* <= BANIX_DRV_METHODS, 且 > 0 */
    uint64_t method[BANIX_DRV_METHODS];     /* 方法入口 (用户态虚拟地址, 不得为 0) */
    uint32_t reserved[4];                   /* 必须全 0 (将来扩展用, 现在非 0 一律拒绝) */
};

/* 阶段 6 只做"一个驱动两个方法"的最小示例; 方法号由各驱动自己发布 (0 起, 连续)。
 * 时间服务 (user/drv/time_srv.c) 占用下面两个号, 作为跨模块引用的规范值。 */
#define BANIX_TIME_METHOD_GET_TICKS    0u
#define BANIX_TIME_METHOD_GET_UPTIME_MS 1u

#endif /* BANIX_DRIVER_H */
