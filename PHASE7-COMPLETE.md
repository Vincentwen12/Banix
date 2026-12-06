# 阶段 7 收口：UNIX 进程与内存模型

> 本文件是阶段 7 的**终点记录**：验收结果、交付内容、发现的缺陷与处置、
> 明确推迟的项、以及复现/续做路径。所有"已验证"的说法都附**证据出处**。

---

## 1. 验收结论（可归属）

```
run-gate.ps1（整轮 5 套件）:
  phase4  4/4   user / uaccess / abi / reverse
  phase5  3/3   vfs / all / reverse
  phase3  5/5   all / sched / preempt-off / yield-on / reverse-none
  phase2  3/3   all / fault-div0 / fault-pf
  phase7  7/7   fault / demand / fork / pipe / shell / regress / quiet
  = 22/22 全绿

tree fingerprint before == after:
  15a911970ff6e1546a95e5e12bafdd0cfc5231153e4f4648d248416d0adef1e8
  （round-10 口径：src/include/user + build.ps1 + limine.conf）
  gate: every suite passed on this revision

树构建：
  build.ps1 -> exit 0 · 门禁 polarity = none · undefined symbols: none
  build\banix.elf 948152 B · build\banix.img 67108864 B · 13 个 .bex · qemu 0
```

一份**中途被外部杀掉**的整轮（`aborted-round-*`）**未被采信** —— 它没有收尾指纹比对
⇒ 不可归属。重跑前确认树静止（近 10 分钟 `src/include/user` 改动 = 0）。

---

## 2. 阶段 7 交付的能力（均已真机验证）

| 能力 | 真机证据 |
|---|---|
| **真缺页处理 + fixup 表** | `[pf] recovered rip=0xffffffff800032b6` · `uaccess_copy_asm(unmapped) -> -8 (want -8); fixups 0 -> 1` · `ex_table entries=6` · `kernel_panic=0` |
| **按需分页 + 栈自动增长** | `[pf] demand: faults=4 user_resolved=4`（此前预映射时为 `faults=0`） |
| **`fork` / `wait`(251) / `getppid`(29) / envp** | 子返回 0、父得 tid；`wait` 拿到**裸退出码 7**；二次 wait → `-ECHILD(-6)`；**父子同 VA 不同物理页**（隔离证据） |
| **用户错误不再打死内核** | `[idt] user exception 0x06 (#UD) -> SIGSEGV (no panic)` ×4 → `exited with 139`；越界写同样 139 |
| **管道 `\|`** | `cat /etc/motd \| wc -c` → **21** |
| **`;` / `&&` / `\|\|` / `$?`** | `one` · `two` · `and-ok` · `or-ok` · `status=1` |
| **变量 / 引号** | `var=hello` · `quoted=hello world` |
| **输入重定向 `<`** | `wc -c < /etc/motd` → **21** |
| **PATH 查找 + 未知命令** | `sh: nosuchcmd_xyz: not found` · `rc=127` |
| **阶段 2–6 不回归** | 上述 22/22 中的 phase2–6 全部 ALL PASSED |

ABI 为 **5**（`BANIX_SYS_MAX 29`；新增 `fork 28`、`getppid 29`；`wait 251` 转正；
唯一保留空洞为 `exec_elf 250`）。

相关新增/改动文件（接口层）：
`include/kernel/{extable.h,pf.h,vspace.h,sched.h,reap.h,syscall_k.h,vfs.h}`
`include/banix/syscall.h` · `linker.ld`（`.ex_table`）· `src/kernel/mm/{pf.c,extable.c,vspace.c,pmm.c}`
`src/kernel/exec/{fork.c,proc.c}` · `src/kernel/sched/sched.c` · `src/kernel/syscall/{syscall.c,uaccess.c}`
`src/kernel/arch/x86_64/{uaccess_copy.S,fork_entry.S,user_entry.S}` · `user/shell.c` ·
`user/cmd/{wc,head,grep,false,p7test}.c`

---

## 3. 阶段 7 修掉的 11 项真缺陷

| # | 缺陷 | 症状 | 处置 |
|---|---|---|---|
| 1 | `$UFLAGS` 缺 SSE 抑制旗标 | 重写后的 shell 编出 8 条 SSE，而内核不置 `CR4.OSFXSR` ⇒ Ring 3 一条 `movq %rax,%xmm0` 就是 #UD；**每条 Ring3 路径最后都跑 shell ⇒ 5 套件全红** | 补 `-mgeneral-regs-only -mno-mmx -mno-sse -mno-sse2 -mno-80387`；14 个 ELF 现零 SSE |
| 2 | Ring 3 异常把内核 panic | 把 #1 从"一个程序死"放大成"整机停机" | `idt.c` 按 `r->cs` RPL 分流：用户态 → SIGSEGV/139；**保留 `#DF/#MC/NMI` 例外**（iretq 会三连故障 = 重启） |
| 3 | `pmm.c` 没有任何互斥 | ISR 落在"挑位但未标记"之间 ⇒ 同页双分配，而 `bitmap_mark` 幂等 ⇒ **静默** | `g_pmm_lock` + `spin_lock_irqsave`（13 处）；变异体实测 `nested_same=4` → 0 |
| 4 | `brk`/栈**预映射** | `demand` 场景 `faults=0`（按需分页从未发生） | `sys_brk` 只登记 `VMA_ANON`；三处栈加载器只映射顶页 + 登记 `VMA_STACK` |
| 5 | `kprintf` 不认识的转换说明**吃掉**后续参数 | 打出 `-2147332550` 之类垃圾 ⇒ **看起来像功能失败，其实是打印假象** | 扫完整条说明；不认识也消费参数；`%-16s` 现受支持 |
| 6 | `build.ps1 -Clean` 删掉整个 `build/` | 会摧毁 `build/gate/`（全部验收证据）与所有 harness | 只删构建输出，保留并打印清单 |
| 7 | `exception 0x` 反向判据过宽 | 一个**以制造异常为目的**的场景被禁止出现异常字样 ⇒ 正确实现不可能通过 | 改为禁 `panic:`/`CRASH DUMP` + 禁 panic 契约形式 + **正向**断言 `kernel_panic=0` |
| 8 | 我的 `%-16s` 格式串 | 打印假象的来源 | 改为 `%s` |
| 9 | **fatal 条件的判定次序** | P2 变异体先段错误、**零 FAIL 输出** ⇒ 诊断全丢 | 先判 fatal 再碰可能已释放的对象 |
| 10 | **`fs_getcwd` 把成功长度当错误码** | `getcwd` **报成功但用户缓冲从未被写**（用户可见） | 守卫改 `if (rc < 0)`（**只信符号**，长度现场 `strlen` 重算）+ 注释更正（原文与守卫互相矛盾） |
| 11 | **fork 的 fd 表深拷贝使 pipe 引用被多减**（根因见下） | `pipe_write` 在**已释放的 pipe** 上取锁 ⇒ 单核 IF=0 永久自旋、无 panic、日志冻结 | `file_ops->clone_ref` 钩子（唯一拷贝点 `fdtable_copy_range`）；`refs`/`readers`/`writers` **三张脸一起补**；`pipe_unref` 下溢改为**命名 panic** |

### 阶段 7 的根因（#11）—— 完整证据链

```
pipe() 造 2 个 file (读端/写端)          refs = 2      <- 按"端"计数
shell fork 两次 (fd 表深拷贝)            每个孩子各拿两端各一份副本
   => 引用同一 pipe 的 file 对象 = 6
6 个对象各关闭一次 => 各 unref 一次      refs 第 2 次就归零 => kfree(p)
剩下 4 个对象继续 read/write/close      => 在已释放的 pipe 上取 spin_lock
```
已释放页首 = kheap 空闲链 `next`（非零）⇒ `xchg` 永读回非零 ⇒ **无持有者却永远自旋**。
与冻结寄存器逐条吻合：
```
RIP=ffffffff8001f768 (spin_lock_irqsave+0x28, 自旋等待)   RDI=ffff800000045000
RAX=1   RFL=0x2 (IF=0)   HLT=0 (忙等)   CPL=0   无 panic
栈回溯: rsp+0x00 -> pipe_write+0x3f ; rsp+0x50 -> fs_write.part.0+0x4b
反汇编: pipe_write+0x31 mov 0x28(%rdi),%rbx (f->priv)
        pipe_write+0x39 call spin_lock_irqsave   <-- 冻结点
```
锁地址物理 `0x45000` **远在内核映像物理基址 `0x19c1f000` 之下** ⇒ 不是任何静态锁，
而是 PMM 发出的早期动态页 ⇒ 与 UAF 一致。

---

## 4. 本阶段"坏掉的仪器"（4 例）与由此确立的纪律

| 仪器 | 症状 |
|---|---|
| `EFAULT` 字面量匹配 | 内核打的是 `-8` ⇒ **任何正确实现都不可能通过** |
| `fixups=(\d+)` 取全文第一个匹配 | 命中的是 before 行的 `0` ⇒ 专门证明 fixup 的维度**永远显示未覆盖** |
| `free_pages` 单指标判泄漏 | 分不出"kheap SLOB 页容量保留（掉一次）"与"真泄漏（每轮掉）" ⇒ 把正常行为判成缺陷 |
| 期望行要求**相邻** | 内核每次 spawn 外部命令都插 `sys_spawn`/`sys_exec`/`[fork]` 行 ⇒ 正确实现不可能通过 |

**本阶段确立的仪器/断言纪律（全部来自真实事故）：**

1. **判决性**：断言必须能被错误实现违反；
2. **反向用例**：断言必须能被正确实现满足、被**错误测试数据**违反；
3. **变异测试**：每个变异体**只能改你要模拟的那一件事**，且必须**非等价**；
4. **断言关系而不是常量**（如 `pmm calls == 1 + 新建页表页数`）——常量会被重构打破，关系不会；
5. **一个不会失败的检查比没有检查更糟**（交叉 nm 读 PE 静默返回空、`ParseFile` 干净 ≠ 可运行、
   **`build/scratch-p5fs` 自 ABI 2 起编不过 ⇒ 它报过的绿是历史的**）；
6. **先验证仪器再用它读数**：那条标记真的编进这个镜像了吗？无插桩时症状仍在同一处吗？
7. **"红的断言" ≠ "可诊断的断言"**：消息里指错计数等于把缺陷诊断到别处；
8. **fatal 判定必须早于"再碰可能已释放的对象"**，否则段错误吞掉全部诊断；
9. **读任何证据前先确认它属于哪一次运行**（指纹/manifest，**永不使用墙钟排序**）；
10. **"最后一行日志" ≠ "冻结点"**：前者由打印路径决定，后者要**抓寄存器**。

---

## 5. 明确推迟的项（不在阶段 7 范围内）

**功能类**
- **COW + 页引用计数**（当前 fork 是急切实拷贝）
- **`mmap` / `mprotect`**
- **作业控制**：tty 行规程、前台进程组、`SIGINT`、**`SIGPIPE`**（当前管道读端全关返回 `EPIPE`）
- **信号处理**：`sigaction` / 掩码 / 排队（当前只有默认动作）
- ~~**块设备 + 可写 ext2**~~ —— **阶段 8 已解决**：磁盘 ext2 以 rw 挂载到
  `/usr /usr/bin /lib /lib64 /etc`，create/write/unlink/mkdir/rmdir 落盘且跨重启保留
  （同盘两次启动计数 1→2）。设计、限制与复现见 **`docs/writable-root.md`**。
  内存镜像 `/mnt` 仍只读（`fs->rw` 判定 + `img_write` 对 `dev == NULL` 直接 `EROFS`）。
- **网络数据面**：virtio-net 起得来，但**0 个包**；无 TCP/IP、无 socket
- **SMP**（只跑 `-smp 1`）
- **多用户**：root-only，无账号/权限模型
- **Linux ABI 层**（`include/banix/abi.h` 不存在）⇒ **跑不了真实 Linux 二进制**
- **自举**：无工具链、无 libc（~~无可写根~~ —— 阶段 8 已提供可写且持久化的
  ext2 根，见 `docs/writable-root.md`；仍缺工具链与 libc）

**工程/仪器类（已知、已记录，不阻塞正确性）**
- `(a)` **复活 `build/scratch-p5fs`**：删 `fixed/` 影子头（ABI 2）+ 刷新 `line 507` 的 ABI 钉值，
  然后报"还有多少条旧期望失效"；**复活前不要相信它报的任何绿**；
  判决测试已在同目录 `build/scratch-p5fs/getcwd_path_test.c`（窄 harness，编真实 `fs.c`，
  从注册表按号位 16 取 `static fs_getcwd`）。
- **`console_in_poll_line`**：`NULL`/空队列/缓冲太小都返回**正数**而非 `-EINVAL`/`-EAGAIN`
  （站点 `console_in.c:170/176/182`，契约见 `console.h:62-63`）—— **同族第二例**，
  已被 `build/vfs-it/it_main.c:1538-1565` 钉成 `known_defect`。
- **`tools/p7-shell-smoke.sh` 头部的 `pwd` 期望**：`/` 是**正确要求**、当前**未满足修好前**；
  头部应写成"REQUIREMENT `/` —— as of this revision NOT met"，并说明验收脚本**刻意不断言**这一行
  （裸 `/` 会匹配半份日志 = 教科书式假通过）。`init: shell exited with code 3` 一条在这条路径上
  **结构性不存在**（该路径由内核侧 `st_shell` 启动，真实行为
  `[shell] spawn(shell, argv=[/bin/p7-smoke.sh]) rc=3 setup_ok=1`）。
- **`run-gate.ps1:349-353`**：只从 `$Root\build` 扫 `pN-*.log`，而 `phase6/7` 写 `build\gate`
  ⇒ 该复制步骤对 phase6/7 **一直是空操作**（**证据命名不完整，不影响审计结论**）。

**并行化工程（被打断，属"效率"不属"正确性"）**
- `run-gate.ps1`：逐场景 `cmdline` 回显 · 抽出 `build/gate/fingerprint.ps1`（**单一实现**）·
  `-Only`/`-Tag` 透传；
- `build/gate/run-shard.ps1`：私有树 + junction 三重断言 + **"不许有化石"** + **跑后复验**
  （运行期间漂移 ⇒ 表不可归属）；
- 4 路分片（墙钟预计 6–7 分钟 vs 串行 22–25 分钟），需先过
  **"私有树跑一个 shard 与串行跑同一项逐行一致"**。

---

## 6. 复现与续做

**构建**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Banix\build.ps1
# 诊断构建（默认关闭；带 trace 的表不具验收含义）:
#   $env:BANIX_DIAG = 'SCHED_FIRSTRUN_TRACE,BANIX_EXEC_TRACE,TRAMP_TRACE'
#   $env:BANIX_SH_TRACE = '1'
```

**整轮验收（5 套件，约 22–25 分钟）**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Banix\build\gate\run-gate.ps1
# 单套件: -Suite phase7      场景子集: -Suite phase7 -Only fault,demand
```

**单场景直跑（不构建、不杀任何 QEMU）**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Banix\tools\boottest.ps1 `
  -ImagePath <只读镜像副本> -SerialLog <自己的目录>\x.log `
  -Expect "[limine] base revision : ,selftest shell: PASS" -TimeoutSec 90 -SettleSec 0
# 不要传 -Screendump（会写共享 build\menu.ppm）；不要传 -ReapStaleQemu
```

**冻结期硬约束（本阶段血的教训）**
- `build.ps1` **没有输出目录参数** ⇒ 它覆盖**那一棵树**的 `build\banix.img`
  ⇒ **运行期间绝不许重建**（在活动 VM 底下换盘 = 该轮不可归属，且大概率是"看起来正常"的 FAIL）；
- **同一棵树内严格串行 `build → boot → 下一个 build`**；并行只跨树；
- `tools\*.ps1` 与 `build/gate\*.ps1` **在指纹内**（必改 6 之后）
  ⇒ **任何 gate 脚本的写入都必须在"无人跑 gate"时进行**，否则那一轮按设计 `GATE_EXIT=3`。

---

## 7. 一句话总结

**阶段 7 让 Banix 第一次具备 UNIX 的内存与进程语义**：真缺页 + fixup、按需分页、
`fork`/`wait`、用户错误不再打死内核，以及一条**能跑的 UNIX 化 shell**（管道、`;`/`&&`/`||`、
`$?`、变量、引号、`<`、PATH）—— 全部有真机证据，且阶段 2–6 不回归。

**它还不是一个能用的系统**：没有网络数据面、没有可写持久存储、单核、单用户、
跑不了真实 Linux 程序，而自举还很远。

定稿日期：2026-10-03
