#ifndef BANIX_KERNEL_INIT_PROC_H
#define BANIX_KERNEL_INIT_PROC_H

#include <kernel/bootinfo.h>

/*
 * ============================ 首个用户态进程 (阶段 4) ============================
 *
 * 由 kmain 在**开中断且自测之后**调用 (boot 线程上下文)。
 * 它做四件事:
 *   1. 按 **path 后缀** 在 Limine 模块里找 init 可执行文件
 *      (不依赖模块顺序 —— 顺序会随 limine.conf 的编辑而变, 后缀不会);
 *   2. 建一个新地址空间, 把镜像装进去 (失败则销毁新地址空间, 旧状态毫发无损);
 *   3. 映射用户栈并起一个用户态线程 (kthread_create_user);
 *   4. **join 等它结束**, 打印退出码, 然后把控制权交回 kmain (它会 kthread_exit)。
 *
 * 为什么在这里 join: boot 线程是普通的可 join 线程, 阻塞等待会真睡眠
 * (阶段 3 的 kthread_join 已经验证过), 因此 init 跑的时候 boot 不占 CPU。
 * 这也正是"父线程不是 idle"的关键 —— 见 include/kernel/reap.h 的注释。
 *
 * 模块缺失时的行为(分级, 绝不 panic):
 *   - 缺可执行文件   -> 打印警告并返回, 系统继续 (只是没有用户态);
 *   - 镜像损坏       -> 打印 elf_load 的错误码并返回;
 *   - 地址空间/线程创建失败 -> 打印原因并返回。
 * 后续阶段 (5/6) 会在同一个函数里先解包 initramfs、再挂 ext2, 最后才拉起用户程序;
 * 匹配一律走 path 后缀, 不依赖顺序。
 * ==============================================================================
 */

struct limine_file;

/* 按 path 后缀查找模块; 找不到返回 NULL (大小写敏感, 与 limine.conf 一致)。 */
struct limine_file *init_find_module(const char *suffix);

/*
 * 把 Limine 的模块地址统一成内核可直接解引用的虚拟地址。
 * Limine (开了 HHDM) 给的是 HHDM 虚拟地址; 若看起来是物理地址则补 hhdm_offset。
 * 所有读模块内容的地方都必须走它, 不要各自解引用 m->address。
 */
const void *init_module_bytes(const struct limine_file *m);

/*
 * 装载并运行首个用户态进程, 等它结束。
 * 返回:
 *   >= 0        用户进程的退出码 (正常情况下 0)
 *   < 0         没能跑起来 —— 模块缺失/镜像损坏/地址空间或线程创建失败,
 *               具体错误码见 include/banix/error.h
 * 无论成功失败都**绝不 panic**: 内核态必须始终能继续跑下去。
 * 自测 (`selftest.c` 的 user/abi 模式) 会用返回值断言退出码为 0,
 * 所以它既是启动路径也是验收路径 —— 只有一处实现, 不会漂移。
 */
int kernel_exec_init(void);

#endif /* BANIX_KERNEL_INIT_PROC_H */
