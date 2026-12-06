#ifndef BANIX_KERNEL_ATOMIC_H
#define BANIX_KERNEL_ATOMIC_H

#include <stdint.h>

/*
 * ============================ 原子操作 (阶段 2) ============================
 *
 * 实现策略: 一律使用 GCC 的 __atomic_* 内建函数, **不手写内联汇编**。
 * 依据 (Lead 已实测, 阶段 1 旗标下):
 *   __atomic_fetch_add / __atomic_compare_exchange_n / __atomic_exchange_n
 *   会生成**内联的** lock xaddq / lock xaddl / lock cmpxchgq / xchg ——
 *   - 0 处 SSE / MMX 指令 (与 -mgeneral-regs-only -mno-sse 兼容);
 *   - 0 处对外部 __atomic_* 的调用, 所以**不需要链接 libatomic**。
 *   因此本文件全部是 static inline, 不产生任何 .o 级符号, 也不需要 .c 实现。
 *
 * 内存序约定:
 *   load / store    : __ATOMIC_SEQ_CST   (x86 上退化为普通 mov, 无额外代价)
 *   fetch_add / sub : __ATOMIC_SEQ_CST   (lock xadd)
 *   cmpxchg         : __ATOMIC_SEQ_CST   (lock cmpxchg)
 * 单核内核当前的真实原子性只靠"指令不被打断 + 必要时关中断"就够, 但统一用
 * SEQ_CST 可以让阶段 3+ 的 SMP 到来时不必回头改本文件; 在 x86 上代价近乎为零。
 *
 * 使用须知:
 *   - 原子变量必须通过本文件的函数访问, 不要直接读 .v 做算术 (会把锁前缀丢掉);
 *   - atomic64_t / atomic32_t 都是"裸结构体", 没有初始化函数: 静态零初始化即可
 *     (v 为 0), 局部变量请显式赋 0, 例如 `atomic64_t c = { 0 };`。
 * ========================================================================
 */

/* ------------------------------ 64 位原子量 ------------------------------ */

typedef struct { volatile int64_t v; } atomic64_t;

static inline int64_t atomic64_load(const atomic64_t *a)
{
    return __atomic_load_n(&a->v, __ATOMIC_SEQ_CST);
}

static inline void atomic64_store(atomic64_t *a, int64_t value)
{
    __atomic_store_n(&a->v, value, __ATOMIC_SEQ_CST);
}

/* 返回**加之前**的旧值 (与 Linux atomic64_fetch_add 一致) */
static inline int64_t atomic64_fetch_add(atomic64_t *a, int64_t delta)
{
    return __atomic_fetch_add(&a->v, delta, __ATOMIC_SEQ_CST);
}

/* 返回**减之前**的旧值 */
static inline int64_t atomic64_fetch_sub(atomic64_t *a, int64_t delta)
{
    return __atomic_fetch_sub(&a->v, delta, __ATOMIC_SEQ_CST);
}

/*
 * 比较并交换。返回值语义 (刻意与"返回旧值"区分, 请照此使用):
 *   1 = *a 原值等于 expect, 已原子地写成 desired (交换发生);
 *   0 = 原值不等于 expect, *a 保持不变。
 * 注意: 本函数**不**返回旧值; 需要旧值请先 atomic64_load()。
 */
static inline int atomic64_cmpxchg(atomic64_t *a, int64_t expect, int64_t desired)
{
    int64_t expected = expect;
    return __atomic_compare_exchange_n(&a->v, &expected, desired, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 1 : 0;
}

/* ------------------------------ 32 位原子量 ------------------------------ */
/* 冻结接口里的 "32 位版 atomic_t": 命名用 atomic32_t, 避免和可能存在的
 * 其它头文件里的 atomic_t 类型名冲突; 语义与 atomic64_* 完全对应。 */

typedef struct { volatile int32_t v; } atomic32_t;

static inline int32_t atomic32_load(const atomic32_t *a)
{
    return __atomic_load_n(&a->v, __ATOMIC_SEQ_CST);
}

static inline void atomic32_store(atomic32_t *a, int32_t value)
{
    __atomic_store_n(&a->v, value, __ATOMIC_SEQ_CST);
}

static inline int32_t atomic32_fetch_add(atomic32_t *a, int32_t delta)
{
    return __atomic_fetch_add(&a->v, delta, __ATOMIC_SEQ_CST);
}

static inline int32_t atomic32_fetch_sub(atomic32_t *a, int32_t delta)
{
    return __atomic_fetch_sub(&a->v, delta, __ATOMIC_SEQ_CST);
}

static inline int atomic32_cmpxchg(atomic32_t *a, int32_t expect, int32_t desired)
{
    int32_t expected = expect;
    return __atomic_compare_exchange_n(&a->v, &expected, desired, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 1 : 0;
}

#endif /* BANIX_KERNEL_ATOMIC_H */
