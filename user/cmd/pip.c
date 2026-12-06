/*
 * Banix — `pip` 原生入口 (阶段 9 补丁)。
 *
 * 为什么需要这个包装而不是直接跑 /usr/bin/pip:
 *   /usr/bin/pip 是 `#!/usr/bin/python3` 脚本, 而内核的 exec 只认 .bex 和 ELF,
 *   **不解析 shebang**。于是 `pip` 在 guest 里永远 "not found" / cannot load,
 *   即使 python3-pip 已经装好 (真机: BANIX_PIP_OK 22.0.2)。
 *
 * 做法: 把参数原样转发给 `/usr/bin/python3 -m pip ...`, 阻塞等它退出,
 * 退出码原样返回。这样交互 shell 里 `pip --version` / `pip install x` 都能用。
 *
 * 无参数时不转发:
 *   `python3 -m pip` 在 TCG 下要十几秒才吐出 pip 的 usage, 而 usage 本身对
 *   "我只想确认 pip 在不在" 没什么信息量。这里直接给一屏短帮助并立刻返回;
 *   要看完整帮助用 `pip help` (那才会真的启动 python3)。
 *
 * 注意: 走 bash 时 (`bash -c 'pip ...'`) 仍然会命中 /usr/bin/pip 这个
 * shebang 脚本 —— 那是内核 exec 的已知边界, 用 `python3 -m pip` 即可。
 */
#include <stdint.h>

#include <banix/syscall.h>

#include "sh_util.h"

#define STDOUT_FD 1

/*
 * 无参数时的短帮助。故意不启动 python3: 交互 shell 里 `pip` 必须**立刻**有反应,
 * 否则看起来像卡死 (真机复现: fork 后 10~30 s 无输出)。
 */
static const char k_usage[] =
    "pip (Banix wrapper) -> python3 -m pip\n"
    "usage : pip <command> [options]\n"
    "common: install  uninstall  list  show  freeze  check  config  search  cache  help\n"
    "try   : pip --version   |   pip help   |   pip list\n"
    "note  : each real command starts python3, first output may take 10-30 s.\n";

int main(int argc, char **argv)
{
    static char *args[64];
    int n = 0;

    if (argc <= 1) {
        /* exit 1 与 pip 自身 "no command" 的行为一致。 */
        (void)sh_write(STDOUT_FD, k_usage, sizeof(k_usage) - 1u);
        return 1;
    }

    args[n++] = "python3";
    args[n++] = "-m";
    args[n++] = "pip";

    for (int i = 1; i < argc && n < 63; i++)
        args[n++] = argv[i];
    args[n] = NULL;

    int64_t rc = sh_spawn("/usr/bin/python3", args, NULL);

    if (rc < 0) {
        return 1;
    }
    return (int)(rc & 0xff);
}
