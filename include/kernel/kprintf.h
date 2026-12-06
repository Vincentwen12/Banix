#ifndef BANIX_KERNEL_KPRINTF_H
#define BANIX_KERNEL_KPRINTF_H

#include <stdarg.h>

/*
 * 内核格式化输出。输出到所有已注册的 console sink。
 *
 * 支持的转换: %c %s %d %i %u %x %X %o %p %%
 * 支持的修饰: 'l' / 'll' / 'z' 长度, 以及 %0<宽度> 零填充。
 *
 * 无堆分配: 先格式化进 1024 字节的栈缓冲 (超长截断且保证 NUL 结尾), 再一次性广播。
 */
void kvprintf(const char *fmt, va_list ap);
void kprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* BANIX_KERNEL_KPRINTF_H */
