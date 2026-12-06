/*
 * Banix — SMP bring-up (阶段 10, 第一刀)。
 *
 * 分工: Limine 的 MP 协议负责真正的硬件动作 (INIT-SIPI、长模式、trampoline、
 * 共享 CR3), 我们负责:
 *   1. 声明 limine_mp_request (必须在 .limine_requests 段里, 引导器才看得到);
 *   2. 给每个 AP 一块自己的栈 (Limine 的栈不能当我们内核栈用);
 *   3. 设 goto_address/extra_argument, 等它们报到;
 *   4. 报到后 **park** (cli; hlt), 不碰调度器。
 *
 * 为什么 AP 先 park 而不是直接参与调度: 现有调度器是单核假设 (全局 g_current /
 * 单个 runqueue / 全局 g_sched_lock)。让 AP 抢着跑只会把锁竞争变成随机崩溃。
 * 先把"能起来、能报到、能验收"钉死, per-CPU 化是下一步。
 */

#include <stddef.h>
#include <stdint.h>

#include <kernel/bootinfo.h>
#include <kernel/gdt.h>
#include <kernel/kprintf.h>
#include <kernel/pmm.h>
#include <kernel/smp.h>
#include <kernel/timer.h>

#include <limine.h>

#define SMP_MAX_AP       15u
#define SMP_STACK_PAGES  4u          /* 16 KiB / AP: 入口只用一点, 留余量 */
#define SMP_START_MS     3000u

/* 必须放在 .limine_requests 段; 少了 used 段会被 --gc-sections 丢掉。 */
__attribute__((used, section(".limine_requests")))
static volatile struct limine_mp_request g_mp_request = {
    .id       = LIMINE_MP_REQUEST_ID,
    .revision = 0,
    .response = NULL,
    .flags    = 0,
};

/*
 * AP 入口参数。**字段顺序是 ABI**: smp_entry.S 直接读偏移 0 当栈顶。
 */
struct smp_ap_boot {
    uint64_t stack_top;
    uint64_t index;
    uint64_t apic_id;
};

static struct smp_ap_boot g_ap[SMP_MAX_AP];
static volatile uint32_t g_cpu_total;     /* 含 BSP; 无 MP 响应时 1 */
static volatile uint32_t g_ap_online;

/* 定义在 smp_entry.S */
void smp_ap_entry(void);

/* 由 smp_entry.S call 进来; 不返回。 */
void smp_ap_main(struct smp_ap_boot *boot);

static uint64_t smp_alloc_stack(void)
{
    const uint64_t pa = pmm_alloc_pages(SMP_STACK_PAGES);

    if (pa == 0)
        return 0;
    return pa + g_bootinfo.hhdm_offset + (uint64_t)SMP_STACK_PAGES * 4096ull;
}

void smp_ap_main(struct smp_ap_boot *boot)
{
    /*
     * 段寄存器在新 CPU 上仍是引导器留下的状态。lgdt + 重装 CS/DS 是幂等的,
     * 直接复用 BSP 的 GDT (TSS 由 BSP 装, AP 只跑 ring 0, 不需要自己的 TSS)。
     */
    gdt_init();

    (void)__atomic_add_fetch(&g_ap_online, 1u, __ATOMIC_SEQ_CST);

    kprintf("[smp] cpu %lu online (apic id %lu, rsp=0x%lx)\n",
            (unsigned long)boot->index,
            (unsigned long)boot->apic_id,
            (unsigned long)boot->stack_top);

    for (;;) {
        __asm__ __volatile__("cli; hlt");
    }
}

uint32_t smp_cpu_count(void)
{
    return g_cpu_total;
}

uint32_t smp_ap_online(void)
{
    return g_ap_online;
}

int smp_init(void)
{
    struct limine_mp_response *r = g_mp_request.response;
    uint32_t n = 0;

    g_cpu_total = 1;
    g_ap_online = 0;

    if (r == NULL) {
        kprintf("[smp] no MP response from bootloader; single cpu\n");
        return 0;
    }

    if (r->cpu_count == 0u) {
        kprintf("[smp] MP response with cpu_count=0; single cpu\n");
        return 0;
    }

    g_cpu_total = (uint32_t)r->cpu_count;

    kprintf("[smp] %lu cpu(s) reported, bsp physical id=%lu\n",
            (unsigned long)r->cpu_count, (unsigned long)r->bsp_lapic_id);

    if (r->cpus == NULL) {
        kprintf("[smp] MP response has no cpu table; single cpu\n");
        return 0;
    }

    for (uint64_t i = 0; i < r->cpu_count && n < SMP_MAX_AP; i++) {
        struct limine_mp_info *ci = r->cpus[i];
        uint64_t              top;

        if (ci == NULL)
            continue;
        if (ci->lapic_id == r->bsp_lapic_id)      /* 自己 */
            continue;

        top = smp_alloc_stack();
        if (top == 0) {
            kprintf("[smp] out of memory for cpu %lu stack\n",
                    (unsigned long)i);
            break;
        }

        g_ap[n].stack_top = top;
        g_ap[n].index     = n;
        g_ap[n].apic_id   = ci->lapic_id;

        kprintf("[smp] starting ap %u (lapic %u, stack top=0x%lx)\n",
                (unsigned)n, (unsigned)ci->lapic_id, (unsigned long)top);

        ci->extra_argument = (uint64_t)(uintptr_t)&g_ap[n];
        ci->goto_address   = (limine_goto_address)(uintptr_t)&smp_ap_entry;
        kprintf("[smp] ap %u armed\n", (unsigned)n);
        n++;
    }

    if (n == 0u) {
        kprintf("[smp] single cpu: nothing to start\n");
        return 0;
    }

    {
        const uint64_t deadline = timer_ms() + SMP_START_MS;

        kprintf("[smp] waiting for %u AP(s), now=%lu ms, deadline=%lu ms\n",
                (unsigned)n, (unsigned long)timer_ms(),
                (unsigned long)deadline);

        while (g_ap_online < n && timer_ms() < deadline)
            __asm__ __volatile__("pause");

        kprintf("[smp] wait done: online=%u, now=%lu ms\n",
                (unsigned)g_ap_online, (unsigned long)timer_ms());
    }

    kprintf("[smp] online %u/%u AP(s), total cpus=%u\n",
            (unsigned)g_ap_online, (unsigned)n, (unsigned)g_cpu_total);

    return (g_ap_online == n) ? 0 : 1;
}
