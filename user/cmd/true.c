/*
 * Banix — true: 什么都不做, 立刻以退出码 0 结束。
 *
 * 它是最小的用户态可执行体, 因此被用来验证**最短的外部命令路径**:
 *   内核加载 .bex -> 进入 Ring 3 -> _start -> main -> 一次 exit 系统调用。
 * 没有字符串、没有循环、没有额外的系统调用, 所以一旦它失败, 问题必然在
 * 加载器/入口/退出这条链上, 而不会混进命令自身的逻辑。
 *
 * 这里刻意走 banix_exit(0), 而不是"return 0 让 start.S 兜底调 exit":
 * start.S 的兜底路径 (见 user/lib/start.S 第 4 步) 是 ABI 保证, 但它属于另一条
 * 代码路径; 用显式 exit 才能让 true 精确地只验证"一次 exit 就能干净结束进程"。
 */

#include <stdint.h>

#include <banix/syscall.h>

#include "../lib/syscall.h"

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    banix_exit(0);
}
