# Banix

一个**从零编写的 x86-64 操作系统**（UEFI + Limine 引导，不是 Linux 的分支、不含任何 Linux 源码），
目标是**跑真实 Linux 用户态程序**：
磁盘可写、网络通、`python3` / `bash` / `gcc` / `curl` 能直接用。

当前能做的事：

- 从 ext2 磁盘启动完整 Ubuntu 用户态（`/usr/bin`），根目录可写、跨重启持久；
- 内核自带网络栈：ARP / IPv4 / ICMP / UDP + DNS / TCP 客户端 / socket 层；
- Linux 系统调用 ABI：guest 里的 `python3` 能 `getaddrinfo` 解析域名并跑完 HTTP；
- 自带的原生 `.bex` shell：`cd` / `pwd` / `echo` / `exit` / `help`、管道、重定向。

---

## 这个项目是怎么写出来的

Banix 的内核、用户态程序、构建脚本与自检体系，是**在 DeepSeek harness（DeepSeek 的编码智能体）
驱动下逐阶段写成的**：人负责定目标、定验收标准，智能体负责实现、自检、修回归。

后期（交互调试、盯 QEMU 串口、看 diff）主要用 **BananaGUI** 辅助：

- BananaGUI — https://github.com/Vincentwen12/BananaGUI

一句话：**代码主要由 AI 写，把关靠"真机串口证据 + 人"**。后面的「验收」章节就是这个原则的落地方式：
所有结论都必须能落到 QEMU 串口的完整行或行前缀上，不做子串匹配、不靠"看起来对"。

---

## 30 秒上手

前置（**仓库里只放源码，装不下的载荷都不入库**，见下节）：

- Windows + PowerShell 5.1；
- QEMU（默认 `D:\qemu`，可在 `build.ps1` 顶部改）；
- OVMF 固件 `OVMF_CODE.fd` / `OVMF_VARS.fd`（默认从 `D:\qemu\share` 取）；
- x86_64-elf 交叉工具链，放在 `x86_elf_windows\bin`。

```powershell
.\build.cmd shell
```

`shell` 是**一个动词干完全部事情**：

1. 编译内核、用户程序、ESP、可启动镜像；
2. 挂 `build\rootfs.img` 作为第二块 IDE 盘（Ubuntu 用户态）；
3. 挂 `virtio-net` 网卡（QEMU user-net：guest `10.0.2.15`，网关 `10.0.2.2`，DNS `10.0.2.3`）；
4. 进串口交互控制台，guest 里直接是 shell 提示符。

进入 guest 后（`PATH` 默认就是 `/bin:/usr/bin`，直接敲即可）：

```
banix:/$ pip --version
banix:/$ python3 -V
banix:/$ gcc --version
banix:/$ curl -sI http://example.com
```

退出 QEMU：`Ctrl-A`，然后按 `X`。

> `pip` 是 Banix 提供的 `.bex` 包装（转发给 `python3 -m pip`）。真正的原因：
> `/usr/bin/pip` 是带 `#!` 的脚本，而内核 exec 不解析 shebang。
> 在 **bash 里**请用 `python3 -m pip`。

> 没有 `build\rootfs.img` 会直接报错并提示先跑：
> `powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1`

---

## 仓库里有什么

| 内容 | 入库 | 说明 |
|---|---|---|
| `src/` `include/` `user/` | ✅ | 内核源码、头文件、`.bex` 用户态程序 |
| `build.ps1` `build.cmd` `limine.conf` `linker.ld` | ✅ | 构建入口、引导配置、链接脚本 |
| `tools/*.ps1` `tools/rootfs/*` | ✅ | 自检与 rootfs 构建脚本（含 `fs_manifest.txt` 清单） |
| `limine-binary/` | ✅ | Limine 12.9.0 引导器（x64 EFI + Windows 工具，5 MB） |
| `x86_elf_windows/` | ❌ 2.8 GB | x86_64-elf 交叉工具链；自行准备，或改 `build.ps1` 指向已有路径 |
| `tools/rootfs/debs/`、`tools/rootfs/rootfs/` | ❌ ~1.9 GB | Ubuntu 的 `.deb` 和解包后的用户态；由 `tools/rootfs/build_rootfs.ps1` 重新下载生成 |
| `build/` | ❌ | 构建产物：内核 ELF、`banix.img`、日志 |
| `docs/` | ❌ | 专题设计文档，本机保留，不随仓库发布 |
| `OVMF_CODE.fd` `OVMF_VARS.fd` | ❌ | 从 QEMU 安装目录复制的固件副本 |

只 clone 源码就能编译内核和原生 shell；但 `.\build.cmd shell`（跑 Ubuntu 用户态）
需要 `build\rootfs.img`，缺了会**直接报错并提示**先跑：

```powershell
powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
```

这一步会联网下载 Ubuntu 24.04 的包（约 1.9 GB），首次较慢。

---

## 常用命令

| 命令 | 作用 |
|---|---|
| `.\build.cmd` | 只构建（默认 cmdline 是 `banix.selftest=all`，跑全量自检） |
| `.\build.cmd shell` | **交互 + 磁盘 + 网卡 + shell 提示符**（最常用） |
| `.\build.cmd fs -Interactive` | 交互 + 磁盘，**没有网卡** |
| `.\build.cmd run` | headless 跑 60 秒，打印过滤后的串口日志 |
| `.\build.cmd fs -Selftest linuxfs -TimeoutSec 90` | 定向自检（需要磁盘） |
| `.\build.cmd -Selftest all` | 全量自检（烧进镜像，下次启动跑） |
| `.\build.cmd run -Smp 4 -Selftest smp` | SMP 验收：4 个 CPU，3 个 AP 必须 online |
| `tools\net-selftest.ps1` | 内核侧网络验收（ARP/ICMP/DNS/HTTP/socket） |
| `tools\linuxnet-selftest.ps1` | guest 里真实 `python3` 联网验收 |
| `tools\rootfs\build_rootfs.ps1` | 重建 Ubuntu rootfs 镜像 |

`build.cmd` 和 `build.ps1` 参数完全一致，只是绕开执行策略。所有 `-Tag <名字>`
的产物都在 `build\<名字>\`，可以边跑虚拟机边构建另一个镜像。

### 自检模式（`-Selftest <name>`）

`none` 是"什么都不跑"（安静启动、不进用户态）；留空或未知名字跑全量 `all`。

定向模式（需要磁盘或网卡，**故意不放进 `all`**）：

```
user abi shell exec linux linuxdyn linuxfs rwfs net linuxnet fork demand fault
```

---

## guest 里到底有什么

### 多核（SMP）

现在已经能真正把 AP 拉起来了（Limine MP 协议，不是自己写 trampoline）：

```powershell
.\build.cmd run -Smp 4 -Selftest smp
```

真机串口证据：

```
[smp] 4 cpu(s) reported, bsp lapic id=0
[smp] cpu 0 online (apic id 1, ...)
[smp] cpu 1 online (apic id 2, ...)
[smp] cpu 2 online (apic id 3, ...)
[smp] online 3/3 AP(s), total cpus=4
selftest smp: PASS
```

**现状要说清楚**：AP 会带着自己的内核栈跑到 `smp_ap_main()`，打印一行报到后 **park（`cli; hlt`）**。
调度器仍然是单核假设（全局 `g_current` / 单个 runqueue），所以不要让 AP 参与调度 ——
这是下一阶段的事（per-CPU current、per-CPU 运行队列、IPI、跨核唤醒）。

### 两个世界：`.bex` 和 Ubuntu ELF

这是最容易踩的坑，**先看这张表**：

| 路径 | 来源 | 内容 |
|---|---|---|
| `/bin` | initramfs（tmpfs） | Banix 自带程序：`shell.bex`、`cat.bex`、`ls.bex` … |
| `/usr/bin` | **ext2 磁盘的 `/bin`** | Ubuntu：`bash`、`python3`、`curl`、`wget`、`gcc`、`node`、`npm` |
| `/usr` | ext2 磁盘 | Ubuntu 的 `/usr` |
| `/etc`、`/lib`、`/lib64` | ext2 磁盘 | 配置、动态库、`ld-linux-x86-64.so.2` |
| `/tmp`、`/root`、`/var`、`/home`、`/dev` | tmpfs overlay | 可写 |

挂载表在 `src/kernel/fs/ext2root.c` 的 `k_disk_mounts`。

**所以：**

- 原生 shell 的 `PATH` 默认是 **`/bin:/usr/bin`**，`bash` / `python3` / `gcc` / `curl` / `wget` / `pip` 直接就能敲；
- `.bex` 在前，所以 `ls` / `cat` 仍优先用 Banix 自带程序（smoke 脚本行为不变）；
- 也可以用绝对路径：`/usr/bin/bash -c '...'`。

### `pip` 已经装好（Python 3.10.4 / pip 22.0.2）

镜像里已经包含 `python3-pip`，并额外提供了 `/bin/pip.bex` 包装
（`user/cmd/pip.c`，转发给 `/usr/bin/python3 -m pip`）。真机验证：

```
banix:/$ pip --version
pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)
```

注意三点：
- **原生 shell 里直接敲 `pip`**（走 `.bex` 包装）；**bash 里**用
  `python3 -m pip`，因为 `/usr/bin/pip` 是 `#!` 脚本，内核 exec 不解析 shebang；
- **`pip` 不带参数时不会启动 python3**：包装直接打印一屏短帮助并马上返回
  （`pip help` 才启动 python3）。不带参数真的去跑 `python3 -m pip` 会先静默
  十几秒，再吐 pip 自己的 usage，交互上像是卡死；
- 每个真实命令都要启动 python3（TCG 单核下首次输出约 10~30 秒），
  敲完等提示符回来即可，不是死机；
- `pip install` 走 HTTPS。TLS 由用户态的 `libssl` 完成，但本内核的 socket 层
  只覆盖常用路径；如果遇到卡住/`ENOSYS`，那是网络栈的已知边界，不是 pip 没装。

需要别的包时：把包名加进 `packages.txt` 重建 rootfs（见
[装一个软件包](#c-装一个-ubuntu-软件包)）。

### 为什么有网卡了 `curl` 还是不通

`build.ps1 fs -Interactive` **不挂网卡**。要么用 `build.ps1 shell`，
要么显式加 `-Net`。判断标准是串口里有没有这两行：

```
[virtio-net] ready (legacy): queue=256 mac=52:54:00:12:34:56
[net] link up ip=10.0.2.15 gw=10.0.2.2 (static, qemu user-net)
```

### 交互式 bash 的限制

直接敲 `bash` 进交互模式**不保证好用**：`bash -i` 需要真 tty + job control
（`setpgid` / `tcsetpgrp` / `SIGTTIN`），这部分未实现。可靠用法是每条命令
`bash -c '...'`。

网络也只在 TCP **客户端主动打开**这一层：没有 `listen` / `accept`，
`sendmsg` / `recvmsg` 仍是 `ENOSYS`（`send` / `recv` 走 `sendto` / `recvfrom`，正常程序不受影响）。

---

## 目录结构

```
src/kernel/            内核
  kmain.c              启动顺序：paging -> sched -> vfs -> syscall -> selftest
  selftest.c           全部自检（st_xxx）与 cmdline 分发
  arch/x86_64/         GDT/IDT/页表/syscall 入口
  sched/               线程与调度器
  vfs/ + fs/           VFS、tmpfs、initramfs、ext2（可写）
  net/                 ARP / IPv4 / ICMP / UDP / DNS / TCP / socket
  drivers/             pci / rtc / virtio-net
  linux/               Linux 系统调用 ABI
  exec/                exec / fork / spawn / waitpid
include/               公共头（banix/ 是稳定的用户态 ABI 头）
user/                  用户态：init.c、shell.c、cmd/*.c（编译成 .bex）
tools/                 自检脚本、pyrun、rootfs 构建
```

---

## 扩展指南

### A. 加一个内核自检

1. 在 `src/kernel/selftest.c` 写 `static int st_foo(void)`，失败返回非 0；
2. 在 `selftest_run()` 里加一条分发：

```c
if (str_eq(val, "foo")) {
    report("foo", st_foo());
    goto summary;
}
```

3. 需要磁盘 / 网卡 / fork 的自检**不要**放进默认的全量链；
4. 写一个 `tools\foo-selftest.ps1`，用完整**行前缀**做断言（见"验收"）。

### B. 加一个 `.bex` 命令

```c
/* user/cmd/hello.c */
#include <stdint.h>
#include <banix/syscall.h>
#include "../lib/syscall.h"

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    const char *s = "hello from a .bex program\n";
    banix_write(1, s, 27);
    return 0;
}
```

在 `build.ps1` 的 `$userBexPrograms` 里加一行：

```powershell
[pscustomobject]@{ Name = 'hello'; Sources = @('cmd/hello.c') },
```

重建后，guest 里：

```
banix:/$ hello          # /bin/hello.bex 由 PATH 搜索到
```

用户程序只用 `include/banix/syscall.h` 里的 `banix_*` 原生 ABI，不依赖 libc。
`user/cmd/echo.c` 是最小完整示例。

### C. 装一个 Ubuntu 软件包

1. 编辑 `tools\rootfs\packages.txt`，一行一个包名（依赖会递归下载）；
2. 重建镜像：

```powershell
powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
```

3. 脚本会下载 `.deb`、解包、生成 `/etc/ld.so.cache`、按 `fs_manifest.txt`
   组装 ext2 并自检。细节见 `tools\rootfs\README.md`。

注意：镜像大小 ≈ guest 的磁盘占用。**超过 457 MiB 就不会再作为 Limine
module 加载**，只能当 ATA 磁盘用（`build.ps1 fs` / `shell` 正是这么挂的）。

### D. 加一个驱动

内核源文件是**目录递归收集**的，新加 `.c` 不需要改构建列表。

1. 头文件放 `include/kernel/drivers/foo.h`，实现放 `src/kernel/drivers/foo.c`；
2. 提供 `int foo_init(void)`，失败返回负错误码，**不要 panic**；
3. 在 `kmain.c` 里按依赖顺序调用它（参考 `virtio_net_init()` 在
   `pci_init()` 之后、`irq_init()` 之前）；
4. 如果要给用户态提供方法，用驱动程序框架：

```c
#include <kernel/syscall_k.h>

driver_register_kernel("foo", 1u, n_methods, methods);   /* 内核内登记 */
driver_call_kernel("foo", method, arg, out_ptr);         /* 调用 */
```

用户态对应 `BANIX_SYS_drv_register` / `BANIX_SYS_drv_call`。
完整范例见 `src/kernel/driver/driver.c` 与 `user/drv/time_srv.c`。

### E. 加一个 Linux 系统调用号位

1. `include/banix/linux.h` 加号位与常量；
2. `src/kernel/linux/linux_syscall.c` 的 `switch` 里实现，返回
   `-(long)LINUX_EXXX`；
3. 参数从用户态来的一定走 `copy_from_user` / `copy_str_from_user`；
4. 用 `tools\linuxnet-selftest.ps1` 那种"真实程序跑通"的方式验收，不要只测返回值。

---

## 验收：为什么不能只匹配关键字

本项目的硬规则：

- **证据必须是真机串口输出**，完整行或行前缀，不做子串匹配
  （历史上 `hi` 匹配到了 `highest=`，直接造成假 PASS）；
- 会改变调度 / 进 Ring 3 / 需要磁盘或网卡的模式，**只做定向自检**，
  不进 `all`；
- QEMU 退出码为超时是正常的（内核不关机），判定看 token 和日志。

日志位置：`build\gate\pyrun-<tag>.log`。

---

## 排障表

| 现象 | 原因 | 解决 |
|---|---|---|
| 启动后停在日志，没有提示符 | cmdline 是 `selftest=none` 或 `all` 末尾直接退出，压根不进交互 shell | `build.ps1 shell` |
| `sh: python3: not found` | 旧镜像/旧 shell 的 `PATH` 没有 `/usr/bin` | 用当前构建；或手动 `PATH=/bin:/usr/bin` |
| `pip: not found` | 旧镜像里没有 `pip` 包装 | 重建（`packages.txt` 已含 `python3-pip`）；bash 里用 `python3 -m pip` |
| `curl: Network is unreachable` | 这次启动没挂网卡 | `build.ps1 shell` 或 `-Net` |
| `bash -i` 行为异常 | 没有 tty/job control | 用 `bash -c '...'` |
| `-NoBuild` 之后 `image missing` | 换 tag 后该 tag 从没构建过 | 用同一个 `-Tag` 先构建 |
| 构建动不了 / 第二次构建报错 | 共享 `build\obj` 被并行构建清掉 | 每个并行构建用不同 `-Tag` |
| `TX poll timed out` | 中断关闭时自旋等 virtio TX | 已知已修（`vn_relax`）；复现请贴日志 |

---

## 约定（改代码前先看）

- **PowerShell 脚本纯 ASCII、无 BOM**：换到 GBK/ANSI 代码页会解析错；
- **注释统一用中文**，术语首次出现给英文原名（`VFS`、`inode`、`page fault`），不写纯英文注释块；
- 传给 GNU 工具的路径用 `/`；
- 并行构建必须 `-Tag <owner>`；
- 新增自检失败要**响亮失败**，不要静默跳过；
- 文档与实现漂移时，以真机串口日志为准。

---

## 更多文档

本机 `docs\` 下另有四份专题设计文档，记录取舍与踩过的坑，**不随本仓库发布**：

- `docs/networking.md` — 网络分层、验收命令、三个已修根因；
- `docs/linux-abi.md` / `docs/linux-abi-l1.md` — Linux ABI 与 L1 用户态；
- `docs/writable-root.md` — 可写 ext2 根与 overlay。

仓库内可直接读的只有这一份：

- `tools/rootfs/README.md` — rootfs 构建器与加包流程。
