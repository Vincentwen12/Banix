#ifndef BANIX_KERNEL_SMP_H
#define BANIX_KERNEL_SMP_H

/*
 * Banix — SMP bring-up (阶段 10, 第一刀)。
 *
 * 目标很窄, 也很明确: **把 AP 真的启动起来并停在已知状态**, 而不是立刻让它们
 * 参与调度。AP 的启动交给 Limine 的 MP 协议 (limine_mp_request): 引导器负责
 * INIT/SIPI/长模式/trampoline, 我们只提供一个 64 位入口。
 *
 * 为什么这一段值得先做:
 *   - 它把"多核到底有没有起来"变成一行可验收的串口证据
 *     (`[smp] cpu N online`), 不需要改动调度器就成立;
 *   - 它暴露出真正需要多核改造的地方 (per-CPU current / 运行队列 / IPI),
 *     这些是下一步, 不会假装已经完成。
 */

#include <stdint.h>

/* 启动 AP 并等它们报到。返回 0 = 全部上线 (或本来就单核)。 */
int smp_init(void);

/* 引导器报告的 CPU 总数 (含 BSP); 没有 MP 响应时为 1。 */
uint32_t smp_cpu_count(void);

/* 已经跑到 smp_ap_main() 的 AP 数 (不含 BSP)。 */
uint32_t smp_ap_online(void);

#endif /* BANIX_KERNEL_SMP_H */
