#ifndef BANIX_KERNEL_SELFTEST_H
#define BANIX_KERNEL_SELFTEST_H

/*
 * 阶段 2 自测套件 (src/kernel/selftest.c)。
 *
 * 场景由 Limine cmdline 的 `banix.selftest=<mode>` 选择:
 *     all | none | fault-div0 | fault-pf
 *
 * 调用时机: kmain 在**开中断之后**调用 (timer 子测试需要 tick 真的在走)。
 * 在 fault-* 场景下本函数不会返回 —— 它会触发异常并进入崩溃转储。
 */
void selftest_run(void);

#endif /* BANIX_KERNEL_SELFTEST_H */
