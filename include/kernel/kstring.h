#ifndef BANIX_KERNEL_KSTRING_H
#define BANIX_KERNEL_KSTRING_H

#include <stddef.h>

/*
 * -nostdlib 下 GCC 仍可能为结构体赋值、数组初始化、大块拷贝生成
 * memset/memcpy 调用, 所以这些符号必须由内核自己提供。
 *
 * 本文件对应的 kstring.c 必须用 -fno-builtin 编译: 否则 GCC 会把
 * memset 的实现本体识别成"库调用"而再次生成对 memset 的调用, 造成无限递归。
 */

void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int   memcmp(const void *a, const void *b, size_t n);

size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
char  *strcpy(char *dst, const char *src);
char  *strncpy(char *dst, const char *src, size_t n);

#endif /* BANIX_KERNEL_KSTRING_H */
