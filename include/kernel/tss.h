#ifndef BANIX_KERNEL_TSS_H
#define BANIX_KERNEL_TSS_H

#include <stdint.h>

/*
 * Banix TSS 接口 (阶段 2 建立, 阶段 3 补 rsp0 setter)。
 *
 * 为什么需要 TSS:
 *   长模式下 CPU 不再用 TSS 做任务切换, 但**双重故障备用栈**(IST) 与
 *   **特权级切换时的内核栈**(rsp0) 仍然依赖它:
 *     - #DF 门带非 0 IST 索引时, CPU 无条件切到该 IST 栈再压异常帧。若 #DF
 *       发生时正在用的栈本身就是坏的 (这正是双重故障的常见成因), 不切栈就必然
 *       三重故障复位, 现场全丢 —— 所以 #DF 用 IST1;
 *     - **从 ring 3 进 ring 0 时, CPU 从 TSS.rsp0 取内核栈顶**。rsp0 为 0 就是
 *       一次 #DF/三重故障, 因此阶段 4 起每次切到用户线程之前都必须更新它。
 *
 * tss_init() 的声明仍然留在 idt.h (它由 idt_init() 调用, 属于那条初始化链),
 * 这里只放"运行期需要主动改 TSS"的接口。
 */

/*
 * 设置 ring0 栈顶 (TSS.rsp0)。
 *
 * 调用时机 (硬性): 调度器在**每次切换前**用目标线程的内核栈顶调用它 ——
 * 从用户态进来的中断/异常只会看到"上一个线程留下的" rsp0, 因此必须在切走之前
 * 就把新值写好。内核线程也设置成自己的栈顶 (无害, 且便于诊断)。
 *
 * 注意: rsp0 是**栈顶**(高地址), 不是栈底; 栈向下生长。
 */
void tss_set_rsp0(uint64_t rsp0);

/* 读取当前 rsp0 (仅诊断/自测用)。 */
uint64_t tss_get_rsp0(void);

#endif /* BANIX_KERNEL_TSS_H */
