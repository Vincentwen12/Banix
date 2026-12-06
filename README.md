# Banix

> **本项目的代码由 AI 生成。** 内核、用户态程序、构建脚本与自检体系均由 AI 编写
> （DeepSeek harness 驱动，人工负责目标与验收标准），后期交互调试使用 BananaGUI。
> 详见文末「致谢」。

Banix 是一个从零实现的 x86-64 操作系统，使用 UEFI + Limine 引导。它不是 Linux 的分支，不含 Linux 内核源码。
目标是在自有内核上直接运行未经修改的 Ubuntu 用户态程序。

## 特性

- **引导**：UEFI + Limine 12.9.0，4 级页表，从 ext2 磁盘启动。
- **用户态**：运行 Ubuntu 24.04 的 `bash`、`python3`、`gcc`、`curl`、`wget`、`node`，ELF 由磁盘上的 `ld-linux` 动态加载。
- **文件系统**：VFS、tmpfs、initramfs、可写 ext2；根目录修改跨重启保留。
- **网络**：ARP、IPv4、ICMP、UDP、DNS、TCP 客户端与 socket 层，未引入外部协议栈。
- **系统调用**：Linux x86-64 ABI，足以支撑 `python3` 的 `getaddrinfo` 与 HTTP 请求；另有原生 `.bex` ABI。
- **进程**：fork、exec、waitpid、信号、管道、重定向。
- **多核**：按 Limine MP 协议启动 AP；调度器目前为单核实现。

## 快速开始

### 依赖

| 项 | 说明 |
|---|---|
| Windows + PowerShell 5.1 | 构建与运行脚本环境 |
| QEMU | 默认 `D:\qemu`，路径在 `build.ps1` 顶部 |
| OVMF 固件 | `OVMF_CODE.fd`、`OVMF_VARS.fd`，默认取自 `D:\qemu\share` |
| x86_64-elf 工具链 | 置于 `x86_elf_windows\bin` |

后两项不随仓库提供，需自行准备，见「仓库内容」。

### 准备 rootfs

`build\rootfs.img` 不入库，首次运行前生成：

```powershell
powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
```

脚本下载 Ubuntu 24.04 软件包（约 1.9 GB），解包后组装 ext2 镜像。

### 构建与运行

```powershell
.\build.cmd shell
```

依次完成：编译内核与用户程序、生成 ESP 与可启动镜像、将 `build\rootfs.img` 作为第二块 IDE 盘挂载、挂载 `virtio-net` 网卡（QEMU user-net：guest `10.0.2.15`，网关 `10.0.2.2`，DNS `10.0.2.3`）、进入串口交互控制台。

退出 QEMU：按 `Ctrl-A`，再按 `X`。

常用命令：

| 命令 | 作用 |
|---|---|
| `.\build.cmd` | 仅构建，cmdline 默认 `banix.selftest=all` |
| `.\build.cmd shell` | 交互启动，磁盘 + 网卡 |
| `.\build.cmd fs -Interactive` | 交互启动，仅磁盘 |
| `.\build.cmd run` | 无界面运行 60 秒并输出串口日志 |
| `.\build.cmd -Selftest <name>` | 指定自检模式 |
| `.\build.cmd run -Smp 4 -Selftest smp` | 4 CPU 启动验收 |
| `tools\rootfs\build_rootfs.ps1` | 重建 Ubuntu rootfs |

`build.cmd` 与 `build.ps1` 参数一致，前者用于绕开执行策略。带 `-Tag <名字>` 的产物位于 `build\<名字>\`，可并行构建。

## 使用

guest 内 `PATH` 为 `/bin:/usr/bin`：

```
banix:/$ python3 -V
banix:/$ gcc --version
banix:/$ curl -sI http://example.com
```

| 路径 | 来源 |
|---|---|
| `/bin` | initramfs，原生 `.bex` 程序（`ls`、`cat`、`echo`、`sh`） |
| `/usr`、`/usr/bin`、`/etc`、`/lib`、`/lib64` | ext2 磁盘（Ubuntu 根文件系统） |
| `/tmp`、`/root`、`/var`、`/home`、`/dev` | tmpfs，可写 |

`/bin` 优先于 `/usr/bin`，因此 `ls`、`cat` 使用原生实现；Ubuntu 程序可直接调用或使用绝对路径（`/usr/bin/bash -c '...'`）。挂载表定义于 `src/kernel/fs/ext2root.c` 的 `k_disk_mounts`。

`python3-pip`（Python 3.10.4，pip 22.0.2）已安装，另有 `/bin/pip.bex`（`user/cmd/pip.c`）转发至 `/usr/bin/python3 -m pip`：

```
banix:/$ pip --version
pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)
```

- bash 内需使用 `python3 -m pip`：`/usr/bin/pip` 是 `#!` 脚本，内核 exec 不解析 shebang。
- `pip` 不带参数时只打印帮助，不启动 python3。
- 启动 python3 在 TCG 单核下首次输出需 10~30 秒。
- `pip install` 走 HTTPS，TLS 由用户态 libssl 完成；部分路径可能返回 `ENOSYS`。

新增软件包：编辑 `tools\rootfs\packages.txt` 后重建 rootfs。注意 ext2 镜像超过 457 MiB 后不再作为 Limine module 加载，只能作为 ATA 磁盘挂载。

## 架构

```
src/kernel/
  kmain.c       启动顺序：paging -> sched -> vfs -> syscall -> selftest
  selftest.c    自检（st_xxx）与 cmdline 分发
  arch/x86_64/  GDT / IDT / 页表 / syscall 入口
  sched/        线程与调度器
  vfs/ + fs/    VFS、tmpfs、initramfs、ext2
  net/          ARP / IPv4 / ICMP / UDP / DNS / TCP / socket
  drivers/      pci / rtc / virtio-net
  linux/        Linux 系统调用 ABI
  exec/         exec / fork / spawn / waitpid
include/        公共头（banix/ 为用户态 ABI）
user/           用户态：init.c、shell.c、cmd/*.c，编译为 .bex
tools/          自检脚本、pyrun、rootfs 构建
```

## 多核

AP 按 Limine MP 协议启动：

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

AP 在自有内核栈上执行 `smp_ap_main()`，打印报到信息后 park（`cli; hlt`）。调度器为单核实现（全局 `g_current`、单一运行队列），AP 不参与调度。

## 自检

自检模式由内核 cmdline 控制，默认 `banix.selftest=all`。

| 模式 | 说明 |
|---|---|
| `all` 或留空 | 全量自检 |
| `none` | 不执行自检，也不进入交互 shell |
| `user abi shell exec linux linuxdyn linuxfs rwfs net linuxnet fork demand fault` | 定向自检 |

会改变调度、进入 Ring 3 或依赖磁盘 / 网卡的模式只做定向自检，不纳入 `all`。

新增自检：在 `src/kernel/selftest.c` 添加 `static int st_foo(void)`，于 `selftest_run()` 中分发。失败必须返回非 0，不得静默跳过。

## 验收规则

- 断言对象为串口输出的完整行或行前缀，不做子串匹配。历史问题：`hi` 曾匹配到 `highest=`，造成误判 PASS。
- 判定依据是日志中的 token，不是 QEMU 退出码。内核不关机，超时退出属正常现象。
- 日志位于 `build\gate\pyrun-<tag>.log`。

## 已知限制

- `bash -i` 不可用：缺少 tty 与 job control（`setpgid`、`tcsetpgrp`、`SIGTTIN`），请使用 `bash -c '...'`。
- 网络只支持 TCP 客户端主动连接，无 `listen` / `accept`；`sendmsg` / `recvmsg` 返回 `ENOSYS`，`send` / `recv` 走 `sendto` / `recvfrom`。
- 调度器为单核实现，AP 启动后 park。
- 内核 exec 不解析 shebang。

## 开发

**新增 `.bex` 命令**：在 `user/cmd/` 添加源文件，于 `build.ps1` 的 `$userBexPrograms` 注册：

```powershell
[pscustomobject]@{ Name = 'hello'; Sources = @('cmd/hello.c') },
```

程序只使用 `include/banix/syscall.h` 的 `banix_*` ABI，不依赖 libc；最小示例见 `user/cmd/echo.c`。

**新增驱动**：头文件放 `include/kernel/drivers/`，实现放 `src/kernel/drivers/`（源文件按目录递归收集，无需修改构建列表）。提供 `int foo_init(void)`，失败返回负错误码，在 `kmain.c` 中按依赖顺序调用。向用户态暴露方法时使用 `driver_register_kernel()` / `driver_call_kernel()`，用户态对应 `BANIX_SYS_drv_register` / `BANIX_SYS_drv_call`，范例见 `src/kernel/driver/driver.c` 与 `user/drv/time_srv.c`。

**新增 Linux 系统调用**：在 `include/banix/linux.h` 添加号位与常量，在 `src/kernel/linux/linux_syscall.c` 的 `switch` 中实现，返回 `-(long)LINUX_EXXX`。用户态参数必须经 `copy_from_user` / `copy_str_from_user` 拷贝，验收须使用真实程序而非单测返回值。

## 排障

| 现象 | 原因 | 解决 |
|---|---|---|
| 启动后停在日志，无提示符 | cmdline 为 `selftest=none`，或自检结束后不进入交互 shell | 使用 `build.cmd shell` |
| `sh: python3: not found` | 旧镜像的 `PATH` 缺少 `/usr/bin` | 使用当前构建，或手动设置 `PATH` |
| `pip: not found` | 旧镜像缺少 pip 包装 | 重建；bash 中用 `python3 -m pip` |
| `curl: Network is unreachable` | 未挂网卡 | `build.cmd shell` 或加 `-Net` |
| `bash -i` 行为异常 | 无 tty / job control | 使用 `bash -c '...'` |
| `-NoBuild` 后报 `image missing` | 该 tag 从未构建 | 先用同一 `-Tag` 构建 |
| 并行构建互相干扰 | 共享 `build\obj` 被其他构建清理 | 每个构建使用不同 `-Tag` |
| `TX poll timed out` | 中断关闭时自旋等待 virtio TX | 已修（`vn_relax`），复现请附日志 |

## 约定

- PowerShell 脚本纯 ASCII、无 BOM。
- 注释统一用中文，术语首次出现给出英文原名（`VFS`、`inode`、`page fault`）。
- 传给 GNU 工具的路径使用 `/`。
- 并行构建必须带 `-Tag <owner>`。
- 自检失败必须显著报错，不得静默跳过。
- 文档与实现冲突时，以真机串口日志为准。

## 仓库内容

| 内容 | 入库 | 说明 |
|---|---|---|
| `src/` `include/` `user/` `tools/` | 是 | 源码、头文件、用户态程序、脚本 |
| `build.ps1` `build.cmd` `limine.conf` `linker.ld` | 是 | 构建入口与引导配置 |
| `limine-binary/` | 是 | Limine 12.9.0（x64 EFI 与 Windows 工具） |
| `x86_elf_windows/` | 否，2.8 GB | x86_64-elf 交叉工具链 |
| `tools/rootfs/debs/`、`tools/rootfs/rootfs/` | 否，约 1.9 GB | Ubuntu 软件包与解包结果 |
| `build/` | 否 | 构建产物 |
| `docs/` | 否 | 专题设计文档 |

## 致谢

代码由 AI 生成：前期以 DeepSeek harness 按阶段推进，人工负责定义目标与验收标准；后期交互调试使用 BananaGUI。所有验收以 QEMU 串口日志为准。

专题文档 `docs\` 记录网络分层、Linux ABI 与可写根的设计取舍，不随仓库发布。
