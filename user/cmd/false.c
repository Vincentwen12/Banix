/*
 * Banix — false: 什么都不做, 立刻以退出码 1 结束。
 *
 * 它是 `&&` / `||` 的**判决性断言工具**:
 *     false && echo no      # 必须一个字都不打
 *     false || echo yes     # 必须打 yes
 *     false; echo $?        # 必须打 1
 * 这些断言只依赖"退出码 1"这一件事, 所以本命令刻意不做任何别的事 —— 没有字符串,
 * 没有循环, 没有文件打开, 一次 exit 就能结束。它与 user/cmd/true.c 是一对。
 *
 * 走 sh_util.h 的 sh_exit 出口 (宿主机测试能把它换成"记录退出码"), 与其余命令一致。
 */

#include <stdint.h>

#include "sh_util.h"

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    sh_exit(1);
}
