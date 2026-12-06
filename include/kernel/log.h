/* include/kernel/log.h -- Banix 运行期日志门控 (quiet by default).
 *
 * 【为什么要有这个头】
 * 内核里有一批**每次 exec 都刷**的 kprintf (elf: / [interp] / [auxv] / exec/elf: /
 * sys_spawn: / [LX] exit / linux: syscall nr=... not implemented)。它们对**开发**
 * 是证据, 对**使用**是刷屏 —— 用户原话: "把这些日志显示关闭"。
 * 之前全仓没有 verbose/quiet 开关 (grep 零命中), 这些是**无条件 kprintf**,
 * 所以只能给它们加门控, 而不是去删掉(删掉就丢了排障证据)。
 *
 * 【怎么开回来】
 *   Limine cmdline 加 `banix.verbose=1` 即可 (不需要重新编译)。
 *   例: build.ps1 -Cmdline "banix.selftest=all banix.verbose=1"
 *
 * 【默认值】
 *   0 = 安静。只保留: selftest 结果 / init: 关键行 / [ext2root] mounted /
 *   [idt] 异常与 panic / 崩溃转储 / 以及**用户程序自己的输出**。
 *
 * 【为什么不复用 selftest.c:710 的 static cmdline_value()】
 *   它是 static, 提升成公共 API 会牵动 selftest.c 的既有结构; 这里自己扫一遍
 *   30 行的代价远小于跨文件重构的风险 (本阶段纪律: 不引入无关改动)。
 */
#ifndef BANIX_KERNEL_LOG_H
#define BANIX_KERNEL_LOG_H

#include <kernel/kprintf.h>

/* 0 = 安静 (默认), 非 0 = 打印上面那批逐次 exec / 逐号位 的诊断行。 */
extern int g_banix_verbose;

/* 从 g_bootinfo.cmdline 里读 `banix.verbose=<n>`；必须在 bootinfo_init()
 * 之后、任何 KTRACE 真正可能被触发之前调用 (kmain.c 里紧跟 bootinfo_init)。 */
void banix_log_init(void);

/* 逐次 exec / 逐号位 的诊断输出: 默认不打印。 */
#define KTRACE(...)                                     \
    do {                                                \
        if (g_banix_verbose)                            \
            kprintf(__VA_ARGS__);                       \
    } while (0)

#endif /* BANIX_KERNEL_LOG_H */
