# Banix

> **本项目的代码由 AI 生成。** 内核、用户态程序、构建脚本与自检体系均为 AI 编写
> （DeepSeek harness 驱动，人工负责定义目标与验收标准），后期交互调试使用 BananaGUI。
> 所有结论以 QEMU 串口日志为准，详见文末「关于」。

Banix 是一个从零实现的 x86-64 操作系统，使用 UEFI + Limine 引导。它不是 Linux 的分支，也不包含 Linux 内核源码。

系统从 ext2 磁盘加载 Ubuntu 用户态程序（`bash`、`python3`、`gcc`、`curl`），根目录可写且跨重启保留。内核侧实现了 ARP / IPv4 / ICMP / UDP / DNS / TCP 与 socket 层，并提供足以支撑常规程序的 Linux 系统调用 ABI，因此 guest 内的 `python3` 可以完成域名解析与 HTTP 请求。另有一套原生 `.bex` 程序（`ls`、`cat`、`echo` 等，支持管道与重定向）作为基础工具。

## 构建

### 依赖

| 依赖 | 说明 |
|---|---|
| Windows + PowerShell 5.1 | 构建与运行脚本环境 |
| QEMU | 默认安装于 `D:\qemu`，路径见 `build.ps1` 顶部 |
| OVMF 固件 | `OVMF_CODE.fd` / `OVMF_VARS.fd`，默认取自 `D:\qemu\share` |
| x86_64-elf 工具链 | 置于 `x86_elf_windows\bin` |

后两项不随仓库提供，见「仓库内容」。

### rootfs

`build\rootfs.img` 不入库，首次构建前需生成：

```powershell
powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
```

脚本联网下载 Ubuntu 24.04 软件包（约 1.9 GB），解包后组装 ext2 镜像。缺少该文件时 `build.cmd shell` 会报错并提示。

### 命令

| 命令 | 作用 |
|---|---|
| `.\build.cmd` | 构建。默认 cmdline 为 `banix.selftest=all` |
| `.\build.cmd shell` | 构建并以交互方式启动：磁盘 + 网卡 + shell 提示符 |
| `.\build.cmd fs -Interactive` | 交互启动，挂磁盘，不挂网卡 |
| `.\build.cmd run` | 无界面运行 60 秒并输出过滤后的串口日志 |
| `.\build.cmd -Selftest <name>` | 将自检模式写入镜像 cmdline |
| `.\build.cmd fs -Selftest linuxfs -TimeoutSec 90` | 定向自检（需磁盘） |
| `.\build.cmd run -Smp 4 -Selftest smp` | 4 CPU 启动验收 |
| `tools\net-selftest.ps1` | 内核侧网络验收（ARP / ICMP / DNS / HTTP / socket） |
| `tools\linuxnet-selftest.ps1` | guest 内 `python3` 联网验收 |
| `tools\rootfs\build_rootfs.ps1` | 重建 Ubuntu rootfs 镜像 |

`build.cmd` 与 `build.ps1` 参数一致，前者用于绕开执行策略。带 `-Tag <名字>` 的产物位于 `build\<名字>\`，支持并行构建。

## 运行

```powershell
.\build.cmd shell
```

该命令依次完成：编译内核与用户程序、生成 ESP 与可启动镜像、将 `build\rootfs.img` 作为第二块 IDE 盘挂载、挂载 `virtio-net` 网卡（QEMU user-net，guest `10.0.2.15`，网关 `10.0.2.2`，DNS `10.0.2.3`）、进入串口交互控制台。

guest 内 `PATH` 为 `/bin:/usr/bin`：

```
banix:/$ python3 -V
banix:/$ gcc --version
banix:/$ curl -sI http://example.com
```

退出 QEMU：按 `Ctrl-A`，再按 `X`。

## 文件系统布局

| 路径 | 来源 |
|---|---|
| `/bin` | initramfs，Banix 原生 `.bex` 程序 |
| `/usr`、`/usr/bin`、`/etc`、`/lib`、`/lib64` | ext2 磁盘（Ubuntu 文件系统） |
| `/tmp`、`/root`、`/var`、`/home`、`/dev` | tmpfs，可写 |

挂载表定义于 `src/kernel/fs/ext2root.c` 的 `k_disk_mounts`。`/bin` 优先于 `/usr/bin`，因此 `ls`、`cat` 使用原生实现；Ubuntu 程序可直接调用，也可用绝对路径（`/usr/bin/bash -c '...'`）。

## Python 与 pip

镜像包含 `python3-pip`（Python 3.10.4，pip 22.0.2），并提供 `/bin/pip.bex`（`user/cmd/pip.c`）转发至 `/usr/bin/python3 -m pip`：

```
banix:/$ pip --version
pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)
```

- 原生 shell 中可直接执行 `pip`；bash 中需使用 `python3 -m pip`，因为 `/usr/bin/pip` 是 `#!` 脚本，而内核 exec 不解析 shebang。
- `pip` 不带参数时只打印帮助，不启动 python3。
- TCG 单核下启动 python3 首次输出需 10~30 秒。
- `pip install` 走 HTTPS，TLS 由用户态 libssl 完成；内核 socket 层仅覆盖常用路径，部分请求可能返回 `ENOSYS`。

新增软件包：编辑 `tools\rootfs\packages.txt` 后重建 rootfs。

## 多核

AP 通过 Limine MP 协议启动：

```powershell
.\build.cmd run -Smp 4 -Selftest smp
```

```
[smp] 4 cpu(s) reported, bsp lapic id=0
[smp] cpu 0 online (apic id 1, ...)
[smp] cpu 1 online (apic id 2, ...)
[smp] cpu 2 online (apic id 3, ...)
[smp] online 3/3 AP(s), total cpus=4
selftest smp: PASS
```

AP 在自有内核栈上执行 `smp_ap_main()`，打印报到信息后 park（`cli; hlt`）。调度器目前为单核实现（全局 `g_current`、单一运行队列），AP 不参与调度。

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

## 自检

自检模式由内核 cmdline 控制，默认 `banix.selftest=all`。

| 模式 | 说明 |
|---|---|
| `all` 或留空 | 全量自检 |
| `none` | 不执行自检，也不进入交互 shell |
| `user abi shell exec linux linuxdyn linuxfs rwfs net linuxnet fork demand fault` | 定向自检 |

会改变调度、进入 Ring 3 或依赖磁盘 / 网卡的模式仅用于定向自检，不纳入 `all`。

新增自检：在 `src/kernel/selftest.c` 添加 `static int st_foo(void)`，于 `selftest_run()` 中分发。失败必须返回非 0，不得静默跳过。

## 验收规则

- 断言对象为串口输出的完整行或行前缀，不做子串匹配。历史问题：`hi` 曾匹配到 `highest=`，造成误判 PASS。
- 判定依据为日志中的 token，而非 QEMU 退出码。内核不关机，超时退出属正常现象。
- 日志位于 `build\gate\pyrun-<tag>.log`。

## 已知限制

- `bash -i` 不可用：缺少 tty 与 job control（`setpgid`、`tcsetpgrp`、`SIGTTIN`）。请使用 `bash -c '...'`。
- 网络仅支持 TCP 客户端主动连接，无 `listen` / `accept`；`sendmsg` / `recvmsg` 返回 `ENOSYS`，`send` / `recv` 走 `sendto` / `recvfrom`。
- 调度器为单核实现，AP 启动后 park。
- ext2 镜像超过 457 MiB 后不再作为 Limine module 加载，只能作为 ATA 磁盘挂载。
- 内核 exec 不解析 shebang。

## 扩展

**新增 `.bex` 命令**：在 `user/cmd/` 添加源文件，于 `build.ps1` 的 `$userBexPrograms` 注册：

```powershell
[pscustomobject]@{ Name = 'hello'; Sources = @('cmd/hello.c') },
```

程序只使用 `include/banix/syscall.h` 的 `banix_*` ABI，不依赖 libc。最小示例见 `user/cmd/echo.c`。

**新增驱动**：头文件放 `include/kernel/drivers/`，实现放 `src/kernel/drivers/`（源文件按目录递归收集，无需修改构建列表）。提供 `int foo_init(void)`，失败返回负错误码。在 `kmain.c` 中按依赖顺序调用，参考 `virtio_net_init()` 位于 `pci_init()` 之后、`irq_init()` 之前。向用户态暴露方法时使用 `driver_register_kernel()` / `driver_call_kernel()`，用户态对应 `BANIX_SYS_drv_register` / `BANIX_SYS_drv_call`，范例见 `src/kernel/driver/driver.c` 与 `user/drv/time_srv.c`。

**新增 Linux 系统调用**：在 `include/banix/linux.h` 添加号位与常量，在 `src/kernel/linux/linux_syscall.c` 的 `switch` 中实现，返回 `-(long)LINUX_EXXX`。用户态参数必须经 `copy_from_user` / `copy_str_from_user` 拷贝。验收使用真实程序，不单测返回值。

## 排障

| 现象 | 原因 | 解决 |
|---|---|---|
| 启动后停在日志，无提示符 | cmdline 为 `selftest=none`，或 `all` 结束后不进入交互 shell | `build.ps1 shell` |
| `sh: python3: not found` | 旧镜像或旧 shell 的 `PATH` 缺少 `/usr/bin` | 使用当前构建，或手动设置 `PATH=/bin:/usr/bin` |
| `pip: not found` | 旧镜像缺少 pip 包装 | 重建（`packages.txt` 已含 `python3-pip`）；bash 中用 `python3 -m pip` |
| `curl: Network is unreachable` | 本次启动未挂网卡 | `build.ps1 shell` 或加 `-Net` |
| `bash -i` 行为异常 | 无 tty / job control | 使用 `bash -c '...'` |
| `-NoBuild` 后报 `image missing` | 该 tag 从未构建 | 先用同一 `-Tag` 构建 |
| 并行构建报错 | 共享 `build\obj` 被其他构建清理 | 每个并行构建使用不同 `-Tag` |
| `TX poll timed out` | 中断关闭时自旋等待 virtio TX | 已修（`vn_relax`）；复现请附日志 |

## 仓库内容

| 内容 | 入库 | 说明 |
|---|---|---|
| `src/` `include/` `user/` | 是 | 内核源码、头文件、`.bex` 用户态程序 |
| `build.ps1` `build.cmd` `limine.conf` `linker.ld` | 是 | 构建入口、引导配置、链接脚本 |
| `tools/` | 是 | 自检脚本与 rootfs 构建器（含 `fs_manifest.txt` 清单） |
| `limine-binary/` | 是 | Limine 12.9.0（x64 EFI 与 Windows 工具） |
| `x86_elf_windows/` | 否，2.8 GB | x86_64-elf 工具链，需自行准备或修改 `build.ps1` |
| `tools/rootfs/debs/`、`tools/rootfs/rootfs/` | 否，约 1.9 GB | Ubuntu 软件包与解包结果，由 `build_rootfs.ps1` 生成 |
| `build/` | 否 | 构建产物 |
| `docs/` | 否 | 专题设计文档 |
| `OVMF_CODE.fd` `OVMF_VARS.fd` | 否 | 固件副本 |

## 约定

- PowerShell 脚本纯 ASCII、无 BOM，换到 GBK / ANSI 代码页会解析失败。
- 注释统一用中文，术语首次出现给出英文原名（`VFS`、`inode`、`page fault`）。
- 传给 GNU 工具的路径使用 `/`。
- 并行构建必须使用 `-Tag <owner>`。
- 自检失败必须显著报错，不得静默跳过。
- 文档与实现冲突时，以真机串口日志为准。

## 专题文档

`docs\` 下另有四份文档，记录设计取舍与已修问题，不随仓库发布：

- `docs/networking.md`：网络分层、验收命令、已修根因
- `docs/linux-abi.md`、`docs/linux-abi-l1.md`：Linux ABI 与 L1 用户态
- `docs/writable-root.md`：可写 ext2 根与 overlay

仓库内可读的只有 `tools/rootfs/README.md`（rootfs 构建器与加包流程）。

## 关于

代码由 AI 编写：前期使用 DeepSeek harness 按阶段推进，人工定义目标与验收标准；后期交互调试使用 BananaGUI。所有验收以 QEMU 串口日志为准。
