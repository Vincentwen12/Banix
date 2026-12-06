/*
 * Banix — 首个用户态进程 (阶段 4)
 *
 * 见 include/kernel/init_proc.h 的契约说明。这里只补充两处实现上的取舍:
 *
 * 1. **模块地址的虚拟/物理问题**: Limine (base revision ≥ 3, 且我们开了 HHDM) 给出的
 *    `limine_file.address` 是 **HHDM 虚拟地址**。但"协议说它是虚拟的"这件事不该
 *    靠记忆 —— 所以这里做了一个防御性判断: 若该地址看起来不在 HHDM 区间内, 就当作
 *    物理地址加上 hhdm_offset 再试。判断失败宁可打印清楚也不要拿野指针去解析
 *    (拿野指针去 elf_load 会得到一堆莫名其妙的 -ENOEXEC, 极难排查)。
 *
 * 2. **用户栈的清零校验**: 栈页虽然由 PMM 保证已清零, 但"用户栈初值是垃圾"是那种
 *    只会在用户程序行为诡异时才暴露的问题。所以这里在装载阶段就显式查一次:
 *    通过 paging_query_page() 取到物理页, 再用 HHDM 别名读几个字节断言为 0。
 *    顺带也就验证了 query 这条路是可用的。
 */

#include <kernel/init_proc.h>

#include <banix/error.h>

#include <kernel/elf.h>
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/paging.h>
#include <kernel/sched.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>

#include <limine.h>          /* struct limine_file 的完整定义 (模块访问要用) */

#include <stddef.h>
#include <stdint.h>

/* 阶段 4 的可执行文件后缀(limine.conf 里的 module_path 以它结尾) */
#define INIT_MODULE_SUFFIX "init.elf"

static int ends_with(const char *s, const char *suffix)
{
    size_t ls, lf;

    if (s == NULL || suffix == NULL)
        return 0;

    ls = 0; while (s[ls] != '\0') ls++;
    lf = 0; while (suffix[lf] != '\0') lf++;

    if (lf == 0 || lf > ls)
        return 0;

    for (size_t i = 0; i < lf; i++) {
        if (s[ls - lf + i] != suffix[i])
            return 0;
    }
    return 1;
}

/*
 * 把 Limine 给的模块地址统一成内核可直接解引用的虚拟地址。
 * 正常情况它已经是 HHDM 虚拟地址; 否则按物理地址补上 hhdm_offset。
 *
 * 非 static: vfs_bringup.c 也要用它 (initramfs / ext2 两个模块), 放在这里是为了
 * 让"模块地址怎么解释"只有一处实现 —— 两处各写一份迟早会不一致。
 */
const void *init_module_bytes(const struct limine_file *m)
{
    uintptr_t a = (uintptr_t)m->address;
    uint64_t  hhdm = g_bootinfo.hhdm_offset;

    if (g_bootinfo.hhdm_available && hhdm != 0 && a < hhdm) {
        /* 看起来是物理地址: 用 HHDM 别名访问 */
        return (const void *)(uintptr_t)((uint64_t)a + hhdm);
    }
    return (const void *)a;
}

struct limine_file *init_find_module(const char *suffix)
{
    if (!g_bootinfo.modules_available || g_bootinfo.modules == NULL)
        return NULL;

    for (uint64_t i = 0; i < g_bootinfo.module_count; i++) {
        struct limine_file *m = g_bootinfo.modules[i];
        if (m != NULL && ends_with(m->path, suffix))
            return m;
    }
    return NULL;
}

/* 用户栈页初值必须为 0 的显式校验 (见文件头注释第 2 点)。 */
static int check_stack_zeroed(struct vspace *vs, uint64_t stack_base, uint64_t bytes)
{
    for (uint64_t off = 0; off < bytes; off += 4096) {
        uint64_t pa = 0, flags = 0;

        if (paging_query_page(vs->pml4_phys, stack_base + off, &pa, &flags)
                != BANIX_OK) {
            kprintf("init: stack page @0x%lx not mapped\n",
                    (unsigned long)(stack_base + off));
            return -1;
        }
        {
            const uint8_t *alias = (const uint8_t *)(uintptr_t)
                                   paging_phys_to_virt(pa);
            for (size_t k = 0; k < 64; k++) {
                if (alias[k] != 0) {
                    kprintf("init: stack page @0x%lx is not zeroed (byte %lu = 0x%x)\n",
                            (unsigned long)(stack_base + off), (unsigned long)k,
                            (unsigned)alias[k]);
                    return -1;
                }
            }
        }
    }
    return 0;
}

int kernel_exec_init(void)
{
    struct limine_file *mod;
    struct vspace      *vs;
    struct elf_image    img;
    const void         *bytes;
    uint64_t            stack_base;
    uint64_t            user_sp;
    struct fdtable     *ufds = NULL;
    uint32_t            tid;
    int                 rc;
    int                 code = -1;

    /* 不在冻结头里 (P4-3 导出): 把用户程序的初始 program break 告诉 syscall 层。
     * 不调用也不会挂 —— syscall.c 有一条"从镜像区间末端推导"的兜底路径 —— 但显式
     * 传一次更准确, 也免得那份兜底逻辑被当成正常路径。 */
    extern void syscall_set_initial_brk(uint32_t tid, uint64_t brk);

    mod = init_find_module(INIT_MODULE_SUFFIX);
    if (mod == NULL) {
        kprintf("init: no \"%s\" module found - staying in kernel mode\n",
                INIT_MODULE_SUFFIX);
        return BANIX_ENOENT;
    }

    bytes = init_module_bytes(mod);
    kprintf("init: module \"%s\" size=%lu at 0x%lx\n",
            mod->path ? mod->path : "(null)",
            (unsigned long)mod->size, (unsigned long)(uintptr_t)bytes);

    vs = vspace_create_user();
    if (vs == NULL) {
        kprintf("init: vspace_create_user() failed (out of pages)\n");
        return BANIX_ENOMEM;
    }

    rc = elf_load(bytes, (size_t)mod->size, vs, &img);
    if (rc != BANIX_OK) {
        /* 失败时必须销毁刚建的新地址空间, 否则每试一次泄漏一整棵页表 */
        kprintf("init: elf_load failed (%d) - not starting user mode\n", rc);
        vspace_destroy(vs);
        return rc;
    }
    kprintf("init: elf loaded entry=0x%lx brk=0x%lx..0x%lx\n",
            (unsigned long)img.entry, (unsigned long)img.brk_start,
            (unsigned long)img.brk_end);

    /*
     * 用户栈: **只立即映射"进入 Ring 3 必需的那一页"**, 其余登记 VMA_STACK, 页由
     * 首次访问的 #PF 补 (阶段 7 的按需分页; 见 vspace.h 的 VMA 说明)。
     *
     * 【必须让初始 RSP 落在**已映射**的那一页里】用户程序第一条指令就是
     * `argc = (%rsp)`(见 user/lib/start.S)。若把 RSP 设成 VSPACE_STACK_TOP,
     * 那正好是映射区间的**上界(不含)**, 于是第一条指令立刻 #PF —— 现场是
     * `cr2 == 栈顶 && cs == 0x53`, 看起来像"栈没映射", 实则是差一页的边界错误。
     * 所以固定映射最上面那一页 [VSPACE_STACK_TOP-4096, VSPACE_STACK_TOP), 并把 RSP
     * 设成它的**起始**地址 (16 字节对齐, 且足够放初始布局)。
     * **契约 "初始 RSP = VSPACE_STACK_TOP - 4096" 一个字都不能变。**
     *
     * 栈的**合法范围**是整段 [VSPACE_STACK_TOP - VSPACE_STACK_MAX, VSPACE_STACK_TOP):
     * 落在里面的未映射页由缺页补 (补出来的是 pmm 清零过的新页), 越过栈区底就不属于
     * 任何 VMA -> SIGSEGV。栈向下增长的"上限"因此从 8 页扩到了 64 KiB。
     */
    stack_base = VSPACE_STACK_TOP - 4096ull;
    rc = vspace_map_range(vs, stack_base, 4096ull, PTE_USER | PTE_WRITE);
    if (rc != BANIX_OK) {
        kprintf("init: mapping the user stack page failed (%d)\n", rc);
        vspace_destroy(vs);
        return rc;
    }

    rc = vspace_vma_add(vs, VSPACE_STACK_TOP - VSPACE_STACK_MAX, VSPACE_STACK_TOP,
                        PTE_USER | PTE_WRITE, VMA_STACK);
    if (rc != BANIX_OK) {
        kprintf("init: registering the user stack VMA failed (%d)\n", rc);
        vspace_destroy(vs);
        return rc;
    }

    if (check_stack_zeroed(vs, stack_base, 4096ull) != 0) {
        vspace_destroy(vs);
        return BANIX_EINVAL;
    }

    /*
     * 写好 SysV 进程入口布局: [argc][argv[0]=NULL][envp=NULL]。
     * 三处都在最上面那一页之内, 所以不需要额外映射。
     * 阶段 4 没有参数, 因此三个 qword 全是 0; 阶段 6 的 SYS_spawn 会在同一位置
     * 摆真正的 argv, 而 start.S 的读取方式不用改 —— 这就是"先把这个契约钉死"的原因。
     */
    user_sp = VSPACE_STACK_TOP - 4096ull;
    {
        uint64_t pa = 0, fl = 0;
        uint64_t *slot;

        if (paging_query_page(vs->pml4_phys, user_sp, &pa, &fl) != BANIX_OK) {
            kprintf("init: cannot query the initial stack page\n");
            vspace_destroy(vs);
            return BANIX_EINVAL;
        }
        slot = (uint64_t *)(uintptr_t)paging_phys_to_virt(pa);
        slot[0] = 0;      /* argc */
        slot[1] = 0;      /* argv[0] = NULL */
        slot[2] = 0;      /* envp[0] = NULL */
    }

    /*
     * 用户线程需要**自己的** fd 表与 cwd。
     *
     * 这是很容易漏的一步: sched.c 给每个新线程都把 fds/cwd 置 NULL, 而
     * vfs_bringup() 只装了 **boot 线程**那一份。少了这里, init 的
     * write(1, ...) 会一路失败到 EBADF —— 而 init 不检查 write 的返回值,
     * 于是它照样 exit(0), 内核侧 "selftest user: PASS" 也照打, 只是**用户程序
     * 的输出一个字节都没有**。这种"进程跑成功了但什么都没说"最难查, 所以这里
     * 既补上, 也打一行日志作为"确实装了"的证据。
     *
     * dup_stdio 会逐项 file->refcount++ 与 inode->refcount++ (vfs.h 的契约),
     * 所以 boot 线程之后退出、销毁自己的表, 也不会影响 init 还在用的 0/1/2。
     *
     * **必须在 init 被调度之前装好**: 关抢占 -> 建线程 -> 挂上 -> 开抢占。
     * 关抢占期间我们不会阻塞, 所以新线程不可能在我们赋值之前跑起来。
     */
    rc = vfs_fdtable_create(&ufds);
    if (rc != BANIX_OK || ufds == NULL) {
        kprintf("init: vfs_fdtable_create() failed (%d) - not starting user mode\n", rc);
        vspace_destroy(vs);
        return rc;
    }

    rc = vfs_fdtable_dup_stdio(sched_current()->fds, ufds);
    if (rc != BANIX_OK) {
        kprintf("init: dup_stdio failed (%d) - not starting user mode\n", rc);
        vfs_fdtable_destroy(ufds);
        vspace_destroy(vs);
        return rc;
    }

    sched_set_preemption(0);

    tid = kthread_create_user("init", img.entry, user_sp, vs);
    if (tid == KTHREAD_ID_INVALID) {
        sched_set_preemption(1);
        kprintf("init: kthread_create_user() failed\n");
        vfs_fdtable_destroy(ufds);
        vspace_destroy(vs);          /* vs 还没交给任何线程, 由这里回收 */
        return BANIX_ENOMEM;
    }

    {
        struct kthread *t = sched_find_by_id(tid);
        if (t == NULL) {
            sched_set_preemption(1);
            kprintf("init: cannot find the new thread %u\n", (unsigned)tid);
            vfs_fdtable_destroy(ufds);
            vspace_destroy(vs);
            return BANIX_ENOENT;
        }
        t->fds = ufds;
        /* cwd 用 boot 线程的 "/" (多取一份引用: 两个线程各持一份) */
        t->cwd = sched_current()->cwd;
        if (t->cwd != NULL)
            vfs_dentry_get(t->cwd);
    }

    sched_set_preemption(1);

    /* 初始 program break: elf_load 已把各段末端对齐到 2 MiB (见 elf.h) */
    syscall_set_initial_brk(tid, img.brk_end);

    kprintf("init: started tid=%u entry=0x%lx user_sp=0x%lx brk=0x%lx fds=0/1/2\n",
            (unsigned)tid, (unsigned long)img.entry,
            (unsigned long)user_sp, (unsigned long)img.brk_end);

    /* boot 线程阻塞等它结束 (真睡眠; 期间 CPU 让给别人) */
    if (kthread_join(tid, &code) != BANIX_OK) {
        kprintf("init: kthread_join(%u) failed\n", (unsigned)tid);
        return BANIX_ENOENT;
    }

    kprintf("init: exited with code %d\n", code);
    return code;
}
