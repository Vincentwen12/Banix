#ifndef BANIX_KERNEL_EXEC_H
#define BANIX_KERNEL_EXEC_H

#include <stddef.h>
#include <stdint.h>

#include <kernel/elf.h>     /* struct elf_image: 被 exec_image_info 内嵌, 需要完整定义 */

/* 目标地址空间 (定义在 kernel/vspace.h)。这里只前置声明: exec 核心只需要它的指针,
 * 不必把页表相关的头拉进来, 也就避免了头文件之间的相互包含。 */
struct vspace;

/*
 * ============================ exec 内核核心 (阶段 6) ============================
 *
 * 目标: 让 SYS_exec / SYS_spawn 完全**不必知道可执行格式**。这里有两个解耦点:
 *
 *   1) 格式注册表 —— 每个格式提供 (probe, load) 两个回调, 按注册顺序探测, 第一个
 *      认识镜像的胜出。exec_init() 的注册顺序是 **.bex 优先, 然后 ELF**
 *      (自研格式优先: 将来 .bex 加了新特性也不会被 ELF 的兼容路径抢走)。
 *
 *   2) 镜像来源回调 (struct exec_source) —— exec 核心**只认字节流**, 不认文件系统。
 *      阶段 6 的真实 read_all 由 VFS 侧注入 (读文件到内核缓冲); 在没有 VFS 的
 *      宿主机测试里换成假的。于是本模块与 VFS 之间零依赖。
 *
 * ---------------------------- 统一加载契约 (两个格式都必须满足) ----------------------------
 *   成功时: vs 里已经有全部段**以及用户栈**; *entry / *user_sp / *brk 填好。
 *     *user_sp 就是 user_enter() 要的初始 %rsp —— 栈区间最上面那一页的起始地址
 *     (不是区间上界! 见 banix/bex.h 的栈契约与阶段 4 的 cr2==栈顶 现场)。
 *     **两条加载路径给出的 user_sp 完全相同**, 所以 user/lib/start.S 不需要知道
 *     自己是被哪个格式加载的。
 *   用户栈在成功时是**已清零**的: 那一页全 0 恰好就是 "argc=0 / argv={NULL} /
 *     envp={NULL}" 的默认布局 (见 banix/bex.h)。要摆真 argv 的调用方 (SYS_spawn)
 *     从 *user_sp 往上写。
 *   栈大小与映射: 栈区都是 [VSPACE_STACK_TOP - size, VSPACE_STACK_TOP) (bex 用镜像里的
 *     stack_size, 默认 64 KiB; ELF 用 VSPACE_STACK_MAX)。但**只把栈顶那一页立即映射**
 *     (VSPACE_STACK_TOP_PAGE —— user_enter 的初始 RSP 就指向它), 其余只登记 VMA_STACK,
 *     页由首次访问的 #PF 补 (阶段 7)。旧文本写的"VSPACE_STACK_PAGES 页"是预映射时代的
 *     说法, 那个宏已经删除 —— 别照着旧说法把栈改回预映射。
 *
 * ---------------------------- 失败与清理语义 (重要) ----------------------------
 *   - exec_load_image() / exec_load_path() **绝不 panic**, 所有解析错误都走负错误码。
 *   - 失败时 exec 保证**把自己映射的东西全部撤掉** (unmap + 归还 PMM)。
 *   - 唯一的例外: 某个格式的 probe 已经认出镜像、它的 load **返回成功**之后, 如果
 *     再往后的步骤失败 (只有 ELF 适配器映射栈这一步可能), 那些**格式装载器自己的**
 *     映射会留在 vs 里 —— ELF 适配器 (src/kernel/exec/exec.c 里的 ex_elf_load) 没有
 *     unload 接口, 而我们不能越权去猜它的页。
 *     因此: **失败时调用方应当 vspace_destroy(vs)** (若这个 vs 就是为本程序新建的);
 *     本模块只保证"我映射的页全有或全无"。
 *     成功之后 vs 的所有权仍然属于调用方 (本模块从不销毁 vs)。
 * ==================================================================================
 */

/* 可执行格式。name 只用于诊断; probe 返回 **0 = 认识**, 非 0 = 不认识;
 * load 返回 0 = 成功, 负错误码 = 失败。 */
struct exec_format {
    const char *name;
    int  (*probe)(const void *img, size_t size);
    int  (*load) (const void *img, size_t size, struct vspace *vs,
                  uint64_t *entry, uint64_t *user_sp, uint64_t *brk,
                  struct elf_image *elf_out);
};

/*
 * ---- L1b: 装载结果的完整快照 (PT_INTERP 需要) ----
 *
 * 为什么需要它: `struct elf_image` 只在 ELF 装载器内部产生, 而 exec 层的调用方
 * (proc.c 的 spawn/exec) 必须知道 has_interp / interp_entry / interp_base / main_phdr
 * 才能决定"从哪进、摆不摆 auxv"; 而镜像缓冲在 exec_load_path 内部读完即 kfree,
 * 调用方**拿不到字节**, 所以 e_phnum/e_phentsize 也只能在这里解析后带出去。
 *
 * 不变量: 非 ELF (bex) 时 elf 全体为 0 且 main_phnum == 0 ⇒ has_interp == false。
 */
struct exec_image_info {
    struct elf_image elf;             /* 装载器原样带出; has_interp == false 时全 0 */
    uint16_t         main_phnum;      /* 主程序 ELF 头的 e_phnum (ELF64 偏移 0x38) */
    uint16_t         main_phentsize;  /* e_phentsize (0x36); 必须等于 56 */
};

/* 注册表容量 (bex + elf + 两个备用槽; 满了会打印一行警告并忽略) */
#define EXEC_MAX_FORMATS 4

/*
 * 追加一个格式 (顺序 = 探测顺序)。幂等: 同一个格式指针或同名格式重复注册会被忽略。
 * name/probe/load 任一为 NULL 则忽略 (只打印一行警告)。初始化阶段调用一次即可。
 */
void exec_register_format(const struct exec_format *fmt);

/* 注册内置格式, 顺序: "bex" -> "elf"。可重复调用 (幂等)。 */
void exec_init(void);

/* 已注册格式数 / 第 i 个格式名 (越界返回 NULL)。诊断与自测用。 */
uint32_t exec_format_count(void);
const char *exec_format_name_at(uint32_t i);

/*
 * 只探测, 不装载: 返回认识该镜像的格式名, 都不认识返回 NULL。
 * 便宜 (只跑各格式的 probe) —— 供"先看看能不能执行"之类的查询用。
 * img == NULL / size == 0 返回 NULL。
 */
const char *exec_probe_only(const void *img, size_t size);

/*
 * 探测 + 装载。
 *   img/size  内核虚拟地址上的整份镜像字节
 *   vs        目标地址空间 (调用方保证非 NULL; 本函数不创建也不销毁它)
 *   成功返回 0, 并填 entry/user_sp/brk (任一可为 NULL) 与 *fmt_out (格式名, 可为 NULL)。
 *   img == NULL / size == 0 / vs == NULL -> -BANIX_EINVAL
 *   没有格式认识这个镜像            -> -BANIX_ENOEXEC
 *   认识了但装载失败                -> 该格式的负错误码 (不再尝试后面的格式:
 *      "认出来了但坏了"不该被当成别的格式重新解释)
 *   *fmt_out 在返回前总是先被清成 NULL, 失败时不会留下过期的格式名。
 */
int exec_load_image(const void *img, size_t size, struct vspace *vs,
                    uint64_t *entry, uint64_t *user_sp, uint64_t *brk,
                    const char **fmt_out, struct exec_image_info *info_out);

/*
 * 镜像来源抽象 —— 这就是与 VFS 解耦的地方。
 *   read_all(path, &buf, &size, ctx):
 *     成功返回 0, 并把**内核缓冲**与长度写进 out_buf/out_size;
 *     失败返回负错误码, 且**不得**写出 out_buf (读失败时 exec 不会释放任何东西)。
 *   缓冲的释放约定: **由 exec 负责 kfree()** (成功与失败路径都会释放),
 *   所以实现方必须用 kmalloc 分配。
 */
struct exec_source {
    int (*read_all)(const char *path, void **out_buf, size_t *out_size, void *ctx);
    void *ctx;
};

/*
 * 从来源读一份镜像并装载 (exec_load_image 之上的一层便利封装)。
 *   src/path/vs 任一为 NULL -> -BANIX_EINVAL
 *   read_all 失败 -> 原样返回它的错误码 (不探测、不装载、不释放任何缓冲)
 *   读回来是空缓冲 (buf == NULL 或 size == 0) -> -BANIX_ENOEXEC (坏镜像)
 *   其余同 exec_load_image; 缓冲无论成功失败都会被 kfree。
 */
int exec_load_path(const struct exec_source *src, const char *path,
                   struct vspace *vs, uint64_t *entry, uint64_t *user_sp,
                   uint64_t *brk, const char **fmt_out,
                   struct exec_image_info *info_out);

#endif /* BANIX_KERNEL_EXEC_H */
