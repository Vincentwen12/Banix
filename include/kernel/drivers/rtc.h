#ifndef BANIX_KERNEL_DRIVERS_RTC_H
#define BANIX_KERNEL_DRIVERS_RTC_H

/*
 * Banix — CMOS/MC146818 RTC 驱动 (阶段 6)。
 *
 * 端口与寄存器布局:
 *   0x70 = 索引端口 (写寄存器号; bit7 是 NMI-disable, 本驱动**始终写 0**,
 *          绝不动 NMI 使能位 —— 顺手改它会把整机的 NMI 关掉, 而且完全静默)
 *   0x71 = 数据端口
 *
 * 四个必须处理对的点 (任何一个漏了都会读出**偶尔错**的时间, 这是最难查的一类 bug):
 *   1. 更新进行中 (UIP, 状态寄存器 A 的 bit7): 更新周期约 2ms, 期间寄存器内容会
 *      逐字节变化。必须在读之前等 UIP 清零, 而且**带上限** —— 有些平台/虚拟机
 *      UIP 可能一直置位, 死等就是挂死内核。
 *   2. 跨秒撕裂: 即使 UIP 干净, 读到一半也可能跨过一次更新。经典做法是
 *      **连续读两遍并比较**, 不一致就整段重读 (同样带上限)。
 *   3. BCD vs 二进制: 状态寄存器 B 的 bit2 (DM)。DM=1 才是二进制, DM=0 是 BCD
 *      (老式默认)。绝不能假设二进制。
 *   4. 12/24 小时: 状态寄存器 B 的 bit1 (24h)。12 小时制下小时寄存器的 **bit7
 *      是 PM 标志** (BCD 模式下也如此), 必须先取走 bit7 再做 BCD 转换。
 *
 * 全文件零 panic: 任何异常都返回**负错误码** (见 include/banix/error.h), 由调用方
 * 决定要不要重试或降级。所有等待/重试都是有限次的常量上界。
 *
 * 不做 cli/sti 保护: UIP 检查 + 双读比对已经能保证一致性 (中断本身不会改 CMOS),
 * 而且不用特权指令意味着整个读取路径可以在宿主机上用假寄存器完整单测。
 */

#include <stdbool.h>
#include <stdint.h>

/* ------------------------------- 端口与寄存器 ------------------------------- */

#define RTC_CMOS_INDEX_PORT 0x70u
#define RTC_CMOS_DATA_PORT  0x71u

#define RTC_REG_SECOND      0x00u
#define RTC_REG_MINUTE      0x02u
#define RTC_REG_HOUR        0x04u
#define RTC_REG_WEEKDAY     0x06u   /* 1..7, CMOS 约定 1 = 星期日 */
#define RTC_REG_DAY         0x07u
#define RTC_REG_MONTH       0x08u
#define RTC_REG_YEAR        0x09u   /* 两位年 */
#define RTC_REG_STATUS_A    0x0Au
#define RTC_REG_STATUS_B    0x0Bu
#define RTC_REG_CENTURY     0x32u   /* 世纪寄存器: 有就用, 没有就靠两位年推断 */

/* 状态寄存器 A */
#define RTC_STATUS_A_UIP    0x80u   /* bit7: Update In Progress */

/* 状态寄存器 B */
#define RTC_STATUS_B_24HOUR 0x02u   /* bit1: 1 = 24 小时制, 0 = 12 小时制 */
#define RTC_STATUS_B_DM     0x04u   /* bit2: 1 = 二进制, 0 = BCD */

/* 12 小时制下小时寄存器的 bit7 = PM */
#define RTC_HOUR_PM_FLAG    0x80u

/* ------------------------------- 上界 (全部有限, 绝不死循环) -------------------------------
 * 用 #ifndef 包起来是**故意的**: 宿主机单元测试用 -D 把它们调到很小, 就能在毫秒级断言
 * "超时路径确实有界并且会返回", 而不必真的转一万圈。
 */
#ifndef RTC_UIP_MAX_POLLS
#define RTC_UIP_MAX_POLLS     10000u   /* 等 UIP 清零的最大轮询次数 */
#endif
#ifndef RTC_READ_MAX_ATTEMPTS
#define RTC_READ_MAX_ATTEMPTS 16u      /* 双读比对的最大尝试次数 */
#endif

/* ------------------------------- 数据 ------------------------------- */

struct rtc_time {
    uint16_t year;     /* 完整 4 位年, 例如 2026 */
    uint8_t  month;    /* 1..12 */
    uint8_t  day;      /* 1..31 */
    uint8_t  hour;     /* 0..23 —— **始终归一化成 24 小时制**, 12 小时制已在驱动内换算 */
    uint8_t  minute;   /* 0..59 */
    uint8_t  second;   /* 0..59 */
    uint8_t  weekday;  /* 1..7 (CMOS 约定 1 = 星期日), 设备给什么就原样带出 */
};

/* ------------------------------- 低层访问 (宿主机单测的替换点) -------------------------------
 * 与 pci.c 的 pci_config_read32/write32 同一套路: **weak** 定义。内核里用的就是下面
 * 这个真实实现; 宿主机单元测试提供一个强符号, 就能把整块 CMOS 换成假寄存器表,
 * 从而在不碰硬件的情况下把 BCD/12-24/UIP/双读重试的全部逻辑跑一遍。
 */
uint8_t rtc_cmos_read(uint8_t reg);

/* ------------------------------- 接口 ------------------------------- */

/*
 * 读当前时间。成功返回 BANIX_OK (0) 并填满 *out; 失败返回负错误码:
 *   -BANIX_EINVAL      out == NULL, 或读到的字段明显非法 (月/日/时/分/秒越界)
 *   -BANIX_ETIMEDOUT   UIP 在 RTC_UIP_MAX_POLLS 次内没有清零,
 *                      或双读始终不一致 (超过 RTC_READ_MAX_ATTEMPTS 次)
 * 绝不 panic, 绝不无界循环。out 在返回错误时内容未定义。
 */
int rtc_read(struct rtc_time *out);

/*
 * 读当前时间并换算成 Unix 时间戳 (自 1970-01-01T00:00:00Z 起的秒数)。
 * 纯整数运算, 不用浮点, 不依赖 libc。
 * 错误码同 rtc_read(), 另外:
 *   -BANIX_EINVAL   时间早于 1970 (无法用无符号时间戳表达)
 */
int rtc_unix_time(uint64_t *out);

#endif /* BANIX_KERNEL_DRIVERS_RTC_H */
