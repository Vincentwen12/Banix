/*
 * Banix — 异常表 / fixup 查表 (阶段 7)
 *
 * 契约与记录格式见 include/kernel/extable.h。这里只强调实现上的四个要点:
 *
 *   1. **本实现依赖"符号扩展", 而危险的方向是"零扩展"**。两个偏移相对记录自身, 记录在
 *      .ex_table 段里 (排在 .text 之后), 所以相对 .text 里的访存指令**偏移是负的**。
 *        - `(int64_t)e->fault_off` -> 正确 (这里就是这么写的);
 *        - `(uint64_t)e->fault_off` -> **也正确**: C 会先把 int32_t 符号扩展成 int64_t,
 *          负偏移仍是负的 (只是回绕成一个很大的 uint64), 加回基址照样落在正确地址上。
 *          它只是"没写清楚意图", 不是 bug;
 *        - `(uint32_t)e->fault_off` -> **坏**: 零扩展把 -4082 变成 4294963214,
 *          加基址后跑到 +4 GiB 之外 -> **永不命中**, 而症状只是"缺页依然 panic", 极难看出来。
 *      【这句措辞的由来】曾经这里写的是"写成 `(uint64_t)` 会得到巨大正数" —— 那是**错的**
 *      (上面第二条), 会把危险的方向指错: 它警告的写法是安全的, 真正的零扩展没被点名。
 *      它是被 crash-dump 的一次"等价变异体"逼出来的: 变异体 A 用 `(uint64_t)off`, 结果
 *      **仍然全绿** —— 差一点被误判成"向量无牙"; 换成真正会坏的 `(uint32_t)off` 才立刻变红。
 *      所以本文件的宿主机测试 (build\extable-it) 现在专门有一条**零扩展变异体**, 断言它必须红。
 *   2. **记录地址取的是记录自身** (`&__ex_table_start[i]`), 不是段首 —— 差一点点
 *      就全表错位 (extable_check() 就是为了把这种错误在启动时打成显式 panic)。
 *   3. 查表**不取锁、不分配**: 它在 #PF 处理函数 (ISR 上下文、IF=0) 里被调用。
 *   4. 段边界符号 `__ex_table_start/__ex_table_end` 与镜像跨度
 *      `__kernel_start/__kernel_end` 都由 linker.ld 提供, 本文件**绝不定义**它们。
 */

#include <kernel/extable.h>

#include <banix/error.h>
#include <kernel/kprintf.h>
#include <kernel/panic.h>

#include <stddef.h>
#include <stdint.h>

/* linker.ld 提供 (分别框住 .ex_table 与整个内核镜像)。 */
extern const struct extable_entry __ex_table_start[];
extern const struct extable_entry __ex_table_end[];
extern const char __kernel_start[];
extern const char __kernel_end[];

/* 段内的字节数; end < start (理论上不该发生) 时按 0 处理。 */
static size_t ex_bytes(void)
{
    uintptr_t s = (uintptr_t)(const void *)__ex_table_start;
    uintptr_t e = (uintptr_t)(const void *)__ex_table_end;
    return (e > s) ? (size_t)(e - s) : 0;
}

/* 一条记录里某个相对偏移解析出来的绝对地址 (符号扩展是关键, 见文件头第 1 条)。 */
static uint64_t ex_resolve(const struct extable_entry *e, int32_t off)
{
    return (uint64_t)(uintptr_t)e + (uint64_t)(int64_t)off;
}

int extable_lookup(uint64_t fault_rip, uint64_t *fixup_out)
{
    size_t bytes = ex_bytes();
    size_t n = bytes / sizeof(struct extable_entry);

    for (size_t i = 0; i < n; i++) {
        const struct extable_entry *e = &__ex_table_start[i];

        if (ex_resolve(e, e->fault_off) != fault_rip)
            continue;

        if (fixup_out != NULL)
            *fixup_out = ex_resolve(e, e->fixup_off);
        return BANIX_OK;
    }

    return BANIX_ENOENT;             /* 宏本身是负数: 不要写 -BANIX_ENOENT */
}

uint32_t extable_count(void)
{
    return (uint32_t)(ex_bytes() / sizeof(struct extable_entry));
}

uint32_t extable_check(void)
{
    uintptr_t s = (uintptr_t)(const void *)__ex_table_start;
    uintptr_t e = (uintptr_t)(const void *)__ex_table_end;
    uint64_t klo = (uint64_t)(uintptr_t)__kernel_start;
    uint64_t khi = (uint64_t)(uintptr_t)__kernel_end;

    /* (a) 边界顺序与 8 字节整除: 不整除说明段里混进了别的东西 (或 .balign 丢了)。 */
    if (e < s)
        panic("extable: __ex_table_end (0x%llx) < __ex_table_start (0x%llx)",
              (unsigned long long)e, (unsigned long long)s);
    if (((e - s) % sizeof(struct extable_entry)) != 0)
        panic("extable: .ex_table size %llu is not a multiple of %llu "
              "(a mis-aligned fixup table is worse than none)",
              (unsigned long long)(e - s),
              (unsigned long long)sizeof(struct extable_entry));

    size_t n = (size_t)(e - s) / sizeof(struct extable_entry);

    if (n == 0) {
        /* 阶段性情形: 汇编侧的 fixup 登记还没落盘 -> 表是空的。不 panic。 */
        kprintf("extable: warning: empty fixup table (no fixups registered yet)\n");
        return 0;
    }

    for (size_t i = 0; i < n; i++) {
        const struct extable_entry *rec = &__ex_table_start[i];

        /* (c) 偏移 0 意味着"指向记录自身", 必然是错的 (正常记录两个都非 0)。 */
        if (rec->fault_off == 0)
            panic("extable: record %lu has fault_off == 0 (points at itself)", (unsigned long)i);
        if (rec->fixup_off == 0)
            panic("extable: record %lu has fixup_off == 0 (points at itself)", (unsigned long)i);

        uint64_t fa = ex_resolve(rec, rec->fault_off);
        uint64_t fx = ex_resolve(rec, rec->fixup_off);

        /* (b) 两个地址都必须落在内核镜像跨度内。 */
        if (fa < klo || fa >= khi)
            panic("extable: record %lu fault address 0x%llx outside kernel image "
                  "[0x%llx, 0x%llx)", (unsigned long)i,
                  (unsigned long long)fa, (unsigned long long)klo, (unsigned long long)khi);
        if (fx < klo || fx >= khi)
            panic("extable: record %lu fixup address 0x%llx outside kernel image "
                  "[0x%llx, 0x%llx)", (unsigned long)i,
                  (unsigned long long)fx, (unsigned long long)klo, (unsigned long long)khi);
    }

    kprintf("extable: %lu fixup record(s) verified\n", (unsigned long)n);
    return (uint32_t)n;
}
