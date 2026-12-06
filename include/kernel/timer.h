#ifndef BANIX_KERNEL_TIMER_H
#define BANIX_KERNEL_TIMER_H

#include <stdint.h>

/*
 * Banix — PIT 定时器 (阶段 2)
 *
 * 实现: 8254 通道 0、模式 3 (方波)、二进制计数。
 *   divisor = round(1193182 / hz)      (1193182 Hz 是 PIT 的输入时钟)
 *   100 Hz -> 11932 -> 实际 99.998 Hz, 足够"约 100 Hz"的验收口径。
 *
 * 中断线: ISA IRQ0 -> (ACPI ISO) GSI 2 -> 向量 0x20 + GSI。
 * 必须经 acpi_isa_irq_to_gsi() 取 GSI: QEMU 的 MADT 带一条 IRQ0->GSI2 覆盖,
 * 直接编到 GSI0 会得到"配置全对、定时器永不 tick"。
 * 向量号的最终折算交给 irq_vector_of_gsi() (它会区分 APIC/PIC 两条路径)。
 *
 * 时间基准: g_ticks 由 tick 处理函数用 atomic64_fetch_add 自增, **始终递增**,
 * 与打印无关。处理函数在中断上下文执行, 因此**不打印** ——
 * 100 Hz 每秒 100 行会淹掉串口日志, 也会让 boottest 的"日志不再增长即收尾"
 * 永远不触发。需要观察 tick 时由调用方自己轮询 timer_ticks(), 或用下面的一次性
 * 钩子 (钩子里也要自己限流)。
 *
 * 时序: timer_init() 必须在 irq_init() 之后 (需要已装配好的中断控制器与
 * irq_using_apic() 的结果)、intr_enable() 之前 (初始化期间不产生中断)。
 */

void timer_init(uint32_t hz);

/* 自启动以来的 tick 数 (单调递增, 无符号回绕差仍是 64 位, 够用几个世纪)。 */
uint64_t timer_ticks(void);

/* tick 数折算成毫秒 (hz 未初始化时返回 0)。 */
uint64_t timer_ms(void);

/* 当前配置的频率 (Hz); 未初始化时 0。 */
uint32_t timer_hz(void);

/*
 * 可选的一次性观察钩子: 每个 tick 在自增之后调用, 参数是自增后的 tick 数。
 * 传 NULL 取消。钩子里不得调用可能加锁/打印的函数 (它在中断上下文里跑);
 * 默认不注册任何钩子。
 */
void timer_set_tick_hook(void (*fn)(uint64_t ticks));

#endif /* BANIX_KERNEL_TIMER_H */
