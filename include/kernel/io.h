#ifndef BANIX_KERNEL_IO_H
#define BANIX_KERNEL_IO_H

#include <stdint.h>

/*
 * x86-64 底层 I/O、控制寄存器、MSR、MMIO 与中断开关。
 * 全部是 static inline + 内联汇编, 不依赖任何库, 也不依赖 SSE。
 *
 * 阶段 2 新增: 16/32 位端口 I/O、MSR、CR0/2/3/4、MMIO 读写、cpu_relax、中断开关。
 * 中断开关刻意分成三组以配合自旋锁:
 *   intr_disable()/intr_enable()  —— 简单粗暴, 会丢掉原来的 IF 状态
 *   intr_save()/intr_restore()    —— 保存并精确还原, spin_lock_irqsave 用的就是这组
 */

/* ------------------------------------------------------------------ 端口 I/O */

static inline void outb(uint16_t port, uint8_t value)
{
    __asm__ volatile ("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void outw(uint16_t port, uint16_t value)
{
    __asm__ volatile ("outw %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint16_t inw(uint16_t port)
{
    uint16_t value;
    __asm__ volatile ("inw %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void outl(uint16_t port, uint32_t value)
{
    __asm__ volatile ("outl %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint32_t inl(uint16_t port)
{
    uint32_t value;
    __asm__ volatile ("inl %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

/* 向 0x80 端口写一个字节: 老式 ISA 设备常用于造出约 1us 的延迟 */
static inline void io_wait(void)
{
    outb(0x80, 0);
}

/* ------------------------------------------------------------------ MMIO
 * LAPIC (0xFEE00000) 与 IOAPIC (0xFEC00000) 都通过内存映射寄存器访问,
 * 地址本身先经 HHDM 转成虚拟地址再传进来。
 * 必须 volatile, 否则 -O2 会把重复读合并掉 (寄存器读有副作用)。
 */

static inline uint32_t mmio_read32(uint64_t virt_addr)
{
    return *(volatile uint32_t *)(uintptr_t)virt_addr;
}

static inline void mmio_write32(uint64_t virt_addr, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)virt_addr = value;
}

static inline uint64_t mmio_read64(uint64_t virt_addr)
{
    return *(volatile uint64_t *)(uintptr_t)virt_addr;
}

static inline void mmio_write64(uint64_t virt_addr, uint64_t value)
{
    *(volatile uint64_t *)(uintptr_t)virt_addr = value;
}

/* ------------------------------------------------------------------ MSR */

static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void wrmsr(uint32_t msr, uint64_t value)
{
    __asm__ volatile ("wrmsr"
                      : /* 无输出 */
                      : "c"(msr), "a"((uint32_t)(value & 0xffffffffu)), "d"((uint32_t)(value >> 32)));
}

/* 常用 MSR 号 */
#define MSR_IA32_APIC_BASE  0x0000001Bu
#define MSR_IA32_EFER       0xC0000080u

/* ------------------------------------------------------------------ 控制寄存器 */

static inline uint64_t read_cr0(void)
{
    uint64_t v; __asm__ volatile ("mov %%cr0, %0" : "=r"(v)); return v;
}
static inline void write_cr0(uint64_t v)
{
    __asm__ volatile ("mov %0, %%cr0" : : "r"(v) : "memory");
}
static inline uint64_t read_cr2(void)
{
    uint64_t v; __asm__ volatile ("mov %%cr2, %0" : "=r"(v)); return v;
}
static inline uint64_t read_cr3(void)
{
    uint64_t v; __asm__ volatile ("mov %%cr3, %0" : "=r"(v)); return v;
}
static inline void write_cr3(uint64_t v)
{
    __asm__ volatile ("mov %0, %%cr3" : : "r"(v) : "memory");
}
static inline uint64_t read_cr4(void)
{
    uint64_t v; __asm__ volatile ("mov %%cr4, %0" : "=r"(v)); return v;
}
static inline void write_cr4(uint64_t v)
{
    __asm__ volatile ("mov %0, %%cr4" : : "r"(v) : "memory");
}

/* ------------------------------------------------------------------ 中断开关 */

static inline void intr_disable(void)
{
    __asm__ volatile ("cli" : : : "memory");
}

static inline void intr_enable(void)
{
    __asm__ volatile ("sti" : : : "memory");
}

static inline int intr_enabled(void)
{
    uint64_t flags;
    __asm__ volatile ("pushfq; popq %0" : "=r"(flags));
    return (flags & (1ULL << 9)) != 0;      /* RFLAGS.IF */
}

/* 关中断并返回此前的 RFLAGS, 供 intr_restore 精确还原 */
static inline uint64_t intr_save(void)
{
    uint64_t flags;
    __asm__ volatile ("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

static inline void intr_restore(uint64_t flags)
{
    /* 只还原 IF: 直接 popfq 会把其它标志位也一起改掉, 在异常处理路径上很危险 */
    if (flags & (1ULL << 9))
        __asm__ volatile ("sti" : : : "memory");
    else
        __asm__ volatile ("cli" : : : "memory");
}

static inline void cpu_halt(void)
{
    __asm__ volatile ("hlt");
}

/* 自旋等待提示: 降低超线程/乱序执行下的总线与功耗压力 */
static inline void cpu_relax(void)
{
    __asm__ volatile ("pause" : : : "memory");
}

#endif /* BANIX_KERNEL_IO_H */
