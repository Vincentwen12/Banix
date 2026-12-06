/*
 * Banix — CMOS/MC146818 RTC 驱动 (阶段 6)。
 *
 * 实现要点与"为什么这么做"见 include/kernel/drivers/rtc.h 的头部注释。这里只强调
 * 三条贯穿全文件的纪律:
 *   1. **零 panic**: 任何异常路径都返回负错误码;
 *   2. **零无界循环**: 每个等待/重试都有一个常量上界, 用完就返回超时;
 *   3. **不确定就不返回时间**: 双读不一致、字段越界, 一律报错而不是把可疑值交出去。
 */

#include <kernel/drivers/rtc.h>
#include <kernel/io.h>
#include <kernel/kprintf.h>

#include <banix/error.h>

#include <stddef.h>

/* ------------------------------- 低层访问 (weak) ------------------------------- */

/*
 * 读一个 CMOS 寄存器: 先把寄存器号写到 0x70, 再从 0x71 读数据。
 * 写索引时**必须**清掉 bit7 (NMI disable): 置位会关掉 NMI, 而这不是本驱动的权限。
 * 调用方传进来的 reg 一律是 7 位以内的寄存器号。
 */
__attribute__((weak))
uint8_t rtc_cmos_read(uint8_t reg)
{
    outb(RTC_CMOS_INDEX_PORT, (uint8_t)(reg & 0x7Fu));
    return inb(RTC_CMOS_DATA_PORT);
}

/* ------------------------------- 内部工具 ------------------------------- */

/* BCD -> 二进制; binary 为真表示设备已经是二进制, 原样返回。 */
static uint8_t rtc_decode_reg(uint8_t raw, bool binary)
{
    if (binary)
        return raw;

    return (uint8_t)(((raw >> 4) * 10u) + (raw & 0x0Fu));
}

/*
 * 等 UIP 清零。返回 BANIX_OK / -BANIX_ETIMEDOUT。
 * 上界是 RTC_UIP_MAX_POLLS: 更新周期约 2ms, 一万次端口读远超它; 真跑满一万次说明
 * 这块 RTC 的状态位不可信 (或者根本没有 RTC), 此时报超时比继续等下去安全得多。
 */
static int rtc_wait_not_updating(void)
{
    uint32_t i;

    for (i = 0; i < RTC_UIP_MAX_POLLS; i++) {
        if ((rtc_cmos_read(RTC_REG_STATUS_A) & RTC_STATUS_A_UIP) == 0u)
            return BANIX_OK;
    }

    kprintf("[rtc] warning: status A UIP stayed set for %u polls, giving up\n",
            (unsigned)RTC_UIP_MAX_POLLS);
    return BANIX_ETIMEDOUT;
}

/* 一次完整快照 (寄存器原始字节)。状态 B 一起取, 这样"两遍比对"也覆盖了模式位。 */
struct rtc_snapshot {
    uint8_t second;
    uint8_t minute;
    uint8_t hour;
    uint8_t weekday;
    uint8_t day;
    uint8_t month;
    uint8_t year;
    uint8_t century;
    uint8_t status_b;
};

static void rtc_snapshot_take(struct rtc_snapshot *s)
{
    s->second   = rtc_cmos_read(RTC_REG_SECOND);
    s->minute   = rtc_cmos_read(RTC_REG_MINUTE);
    s->hour     = rtc_cmos_read(RTC_REG_HOUR);
    s->weekday  = rtc_cmos_read(RTC_REG_WEEKDAY);
    s->day      = rtc_cmos_read(RTC_REG_DAY);
    s->month    = rtc_cmos_read(RTC_REG_MONTH);
    s->year     = rtc_cmos_read(RTC_REG_YEAR);
    s->century  = rtc_cmos_read(RTC_REG_CENTURY);
    s->status_b = rtc_cmos_read(RTC_REG_STATUS_B);
}

static bool rtc_snapshot_equal(const struct rtc_snapshot *a, const struct rtc_snapshot *b)
{
    return a->second   == b->second
        && a->minute   == b->minute
        && a->hour     == b->hour
        && a->weekday  == b->weekday
        && a->day      == b->day
        && a->month    == b->month
        && a->year     == b->year
        && a->century  == b->century
        && a->status_b == b->status_b;
}

/*
 * 把一份快照解码成 struct rtc_time。返回 BANIX_OK 或 -BANIX_EINVAL (字段越界)。
 * 顺序很重要: 12 小时制的 PM 标志必须在 BCD 转换**之前**取走 (bit7 是标志位,
 * 参与 BCD 解码会把 0x80 当成高位数字, 直接算出 80+ 点的假时间)。
 */
static int rtc_decode_snapshot(const struct rtc_snapshot *s, struct rtc_time *out)
{
    const bool binary = (s->status_b & RTC_STATUS_B_DM) != 0u;
    const bool h24    = (s->status_b & RTC_STATUS_B_24HOUR) != 0u;

    uint8_t  hour_raw = s->hour;
    bool     pm       = false;

    if (!h24) {
        pm = (hour_raw & RTC_HOUR_PM_FLAG) != 0u;
        hour_raw = (uint8_t)(hour_raw & (uint8_t)~RTC_HOUR_PM_FLAG);
    }

    uint8_t hour = rtc_decode_reg(hour_raw, binary);
    if (!h24) {
        /* 12 小时制: 12 AM -> 0 点, 12 PM -> 12 点, 其余 PM 加 12 */
        if (hour == 12u)
            hour = 0u;
        if (pm)
            hour = (uint8_t)(hour + 12u);
    }

    const uint8_t  yy = rtc_decode_reg(s->year, binary);
    const uint8_t  cc = rtc_decode_reg(s->century, binary);
    const uint16_t year = (cc >= 19u && cc <= 99u)
                        ? (uint16_t)((uint16_t)cc * 100u + yy)
                        : (uint16_t)((yy < 70u) ? (2000u + yy) : (1900u + yy));

    const uint8_t month  = rtc_decode_reg(s->month, binary);
    const uint8_t day    = rtc_decode_reg(s->day, binary);
    const uint8_t minute = rtc_decode_reg(s->minute, binary);
    const uint8_t second = rtc_decode_reg(s->second, binary);

    /* 越界检查: 与其把可疑时间交出去, 不如报 -EINVAL 让调用方知道这块 RTC 不可信。 */
    if (month < 1u || month > 12u || day < 1u || day > 31u ||
        hour > 23u || minute > 59u || second > 59u) {
        kprintf("[rtc] error: decoded field out of range (y=%u m=%u d=%u %u:%u:%u)\n",
                (unsigned)year, (unsigned)month, (unsigned)day,
                (unsigned)hour, (unsigned)minute, (unsigned)second);
        return BANIX_EINVAL;
    }

    out->year    = year;
    out->month   = month;
    out->day     = day;
    out->hour    = hour;
    out->minute  = minute;
    out->second  = second;
    out->weekday = s->weekday;

    return BANIX_OK;
}

/* 公历 -> 儒略日数 (自 1970-01-01 起的天数)。纯整数, 不引入 libc, 不用浮点。 */
static int64_t rtc_days_from_civil(int64_t y, int m, int d)
{
    /* Howard Hinnant 的 days_from_civil: 纯整数, 不用浮点, 1970-01-01 为 0。 */
    y -= (m <= 2) ? 1 : 0;

    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);                        /* [0, 399] */
    const unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1); /* [0, 365] */
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;         /* [0, 146096] */

    return era * 146097 + (int64_t)doe - 719468;
}

/* ------------------------------- 对外接口 ------------------------------- */

int rtc_read(struct rtc_time *out)
{
    uint32_t attempt;

    if (out == NULL)
        return BANIX_EINVAL;

    for (attempt = 0; attempt < RTC_READ_MAX_ATTEMPTS; attempt++) {
        struct rtc_snapshot a;
        struct rtc_snapshot b;
        int rc;

        rc = rtc_wait_not_updating();
        if (rc != BANIX_OK)
            return rc;
        rtc_snapshot_take(&a);

        rc = rtc_wait_not_updating();
        if (rc != BANIX_OK)
            return rc;
        rtc_snapshot_take(&b);

        if (rtc_snapshot_equal(&a, &b))
            return rtc_decode_snapshot(&a, out);

        /* 两遍不一致 = 中间跨过一次更新 (或读到了抖动), 整段重来。 */
    }

    kprintf("[rtc] warning: two consecutive reads disagreed %u times, giving up\n",
            (unsigned)RTC_READ_MAX_ATTEMPTS);
    return BANIX_ETIMEDOUT;
}

int rtc_unix_time(uint64_t *out)
{
    struct rtc_time t;
    int rc;

    if (out == NULL)
        return BANIX_EINVAL;

    rc = rtc_read(&t);
    if (rc != BANIX_OK)
        return rc;

    const int64_t days = rtc_days_from_civil((int64_t)t.year, (int)t.month, (int)t.day);
    if (days < 0)
        return BANIX_EINVAL;   /* 1970 之前无法用无符号时间戳表达 */

    *out = (uint64_t)days * 86400ull
         + (uint64_t)t.hour * 3600ull
         + (uint64_t)t.minute * 60ull
         + (uint64_t)t.second;

    return BANIX_OK;
}
