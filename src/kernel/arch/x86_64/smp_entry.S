/* Banix — AP (Application Processor) 入口桩。
 *
 * Limine 的 MP 协议把 AP 以**长模式 + 与 BSP 相同的 CR3** 启动, 中断关闭,
 * 然后按 `limine_goto_address` 的原型调用:
 *
 *     void (*goto_address)(struct limine_mp_info *);
 *
 * 注意: RDI 是 **mp_info 指针**, 不是 extra_argument —— 我们自己的参数在
 * `limine_mp_info.extra_argument` (x86_64 布局: processor_id 0, lapic_id 4,
 * reserved 8, goto_address 16, extra_argument 24)。
 *
 * extra_argument 指向 `struct smp_ap_boot`, 其第一个字段是 stack_top (见 smp.c)。
 * AP 必须立刻换到自己的栈: 引导器给的栈不属于内核。
 */

.section .text
.global smp_ap_entry
.type smp_ap_entry, @function
smp_ap_entry:
    cli
    movq 24(%rdi), %rdi             /* mp_info->extra_argument */
    movq %rdi, %r12                 /* 保留 boot 参数 (callee-saved) */
    movq 0(%rdi), %rsp              /* struct smp_ap_boot.stack_top */
    xorl %ebp, %ebp                 /* 干净的帧指针链 */
    movq %r12, %rdi
    call smp_ap_main                /* noreturn: 报到后停住 */

.Lap_hang:
    cli
    hlt
    jmp .Lap_hang
.size smp_ap_entry, . - smp_ap_entry

.section .note.GNU-stack, "", @progbits
