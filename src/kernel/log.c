/* src/kernel/log.c -- 见 include/kernel/log.h 的设计说明。
 *
 * 只做一件事: 从 Limine cmdline 里解析 `banix.verbose=<n>`, 存进 g_banix_verbose。
 * 刻意**不**依赖 selftest.c 的 static cmdline_value(), 也**不**打印任何东西
 * (安静开关自己不该出声)。
 */
#include <kernel/log.h>
#include <kernel/bootinfo.h>

#include <stddef.h>          /* NULL (内核里不隐式带; 上一版因此编译失败) */

int g_banix_verbose = 0;        /* 默认安静 —— 用户要求"把这些日志显示关闭" */

/*
 * 在 cmdline 里找 key (含结尾 '='), 找到就返回其后的十进制值; 找不到返回 -1。
 * 手写而不是 strstr/strtol: 内核里可用的是 kstring.h 那一套, 这里只处理
 * ASCII 数字, 顺带避免依赖更多模块的符号。
 */
static int cmdline_int(const char *cmd, const char *key)
{
    if (cmd == NULL || key == NULL)
        return -1;

    const char *p = cmd;
    while (*p != '\0') {
        /* 只在"词首"匹配, 免得 banix.notverbose= 之类误命中 */
        if ((p == cmd || p[-1] == ' ') && p[0] == key[0]) {
            const char *a = p;
            const char *b = key;
            while (*b != '\0' && *a == *b) {
                a++;
                b++;
            }
            if (*b == '\0') {
                int v = 0;
                int seen = 0;
                while (*a >= '0' && *a <= '9') {
                    v = v * 10 + (*a - '0');
                    a++;
                    seen = 1;
                    if (v > 1000000)
                        v = 1000000;        /* 防溢出: 这个值只当开关用 */
                }
                if (seen)
                    return v;
            }
        }
        p++;
    }
    return -1;
}

void banix_log_init(void)
{
    int v = cmdline_int(g_bootinfo.cmdline, "banix.verbose=");

    if (v > 0)
        g_banix_verbose = v;
    /* 显式 banix.verbose=0 / 缺省: 保持安静 */
}
