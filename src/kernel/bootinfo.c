/*
 * Banix — Limine 启动信息采集 (framebuffer / memmap / HHDM / RSDP / ...)。
 *
 * 设计约束:
 *  - 所有 Limine 请求都必须位于 .limine_requests_start 与 .limine_requests_end
 *    标记之间, 且每个请求带 __attribute__((used)) + volatile, 否则链接器
 *    (或优化器) 会把它丢掉, bootloader 就看不到请求了。
 *  - 每一个 response 指针都要判 NULL。缺失时置 available = false, dump 打印
 *    "unavailable"; 任何情况下都不许空指针解引用。
 *  - 全部结果写进全局 g_bootinfo, 之后 dump 只读它, 不再碰 Limine 的指针
 *    (字符串除外: 它们指向 bootloader 内存, 阶段 0/1 内有效)。
 */

#include <kernel/bootinfo.h>
#include <kernel/kprintf.h>
#include <kernel/panic.h>

#include <stddef.h>

#include <limine.h>

/* 我们请求的 Limine base revision。协议表的语义随它变化, 不要随手改。 */
#define BANIX_LIMINE_BASE_REVISION 6

/* 阶段 0/1 给内核要的栈大小: 64 KiB。 */
#define BANIX_STACK_SIZE 65536

/* ------------------------------------------------------------------ */
/* Limine 请求区                                                       */
/* ------------------------------------------------------------------ */

/*
 * 请求区起始标记 (必须第一个)。
 * 注意: 这里必须写明数组类型 —— 省略类型的写法 (`static volatile
 * LIMINE_REQUESTS_START_MARKER;`) 会被 GCC 判为 "expected identifier or '('
 * before '{' token", 因为带初始化列表的声明不能没有声明符。
 */
__attribute__((used, section(".limine_requests_start")))
static volatile uint64_t limine_requests_start[4] = LIMINE_REQUESTS_START_MARKER;

/* base revision 请求。Limine 支持时把 [2] 置 0, 不支持时写成它支持的最高版本。 */
__attribute__((used, section(".limine_requests")))
static volatile uint64_t limine_base_revision[3] =
    LIMINE_BASE_REVISION(BANIX_LIMINE_BASE_REVISION);

__attribute__((used, section(".limine_requests")))
static volatile struct limine_bootloader_info_request bootloader_info_request = {
    .id = LIMINE_BOOTLOADER_INFO_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_executable_cmdline_request executable_cmdline_request = {
    .id = LIMINE_EXECUTABLE_CMDLINE_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_firmware_type_request firmware_type_request = {
    .id = LIMINE_FIRMWARE_TYPE_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_stack_size_request stack_size_request = {
    .id = LIMINE_STACK_SIZE_REQUEST_ID,
    .revision = 0,
    .response = NULL,
    .stack_size = BANIX_STACK_SIZE,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_hhdm_request hhdm_request = {
    .id = LIMINE_HHDM_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_framebuffer_request framebuffer_request = {
    .id = LIMINE_FRAMEBUFFER_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_memmap_request memmap_request = {
    .id = LIMINE_MEMMAP_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_rsdp_request rsdp_request = {
    .id = LIMINE_RSDP_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_executable_address_request executable_address_request = {
    .id = LIMINE_EXECUTABLE_ADDRESS_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_date_at_boot_request date_at_boot_request = {
    .id = LIMINE_DATE_AT_BOOT_REQUEST_ID,
    .revision = 0,
    .response = NULL,
};

/*
 * 模块 (limine.conf 的 module_path: boot():/boot/init.elf)。
 * 阶段 4 靠它把用户态 init 交给内核。
 *
 * 我们没有内部模块, 所以 internal_module_count / internal_modules 显式写 0/NULL
 * (这两个字段是请求结构体的一部分, 写明而不是省略, 免得 -Wmissing-field-initializers
 * 报错、也让意图一目了然)。外部模块由 limine.conf 的 module_path 提供。
 */
__attribute__((used, section(".limine_requests")))
static volatile struct limine_module_request module_request = {
    .id = LIMINE_MODULE_REQUEST_ID,
    .revision = 0,
    .response = NULL,
    .internal_module_count = 0,
    .internal_modules = NULL,
};

/* 请求区结束标记 (必须最后一个)。 */
__attribute__((used, section(".limine_requests_end")))
static volatile uint64_t limine_requests_end[2] = LIMINE_REQUESTS_END_MARKER;

/* ------------------------------------------------------------------ */
/* 全局结果                                                            */
/* ------------------------------------------------------------------ */

/* 未显式初始化 -> 进 .bss, 由 entry.S 清零。 */
struct boot_info g_bootinfo;

/* ------------------------------------------------------------------ */
/* 实现                                                                */
/* ------------------------------------------------------------------ */

/*
 * 把结构体每个字段都恢复成确定的安全默认值。
 * 刻意逐个赋值而不是靠 {0}: 这样不会依赖编译器对 -Wmissing-field-initializers
 * 的宽容度, 也保证 dump 时字符串指针永远不是 NULL。
 */
static void boot_info_reset(struct boot_info *bi)
{
    bi->base_revision = BANIX_LIMINE_BASE_REVISION;
    bi->base_revision_ok = false;

    bi->bootloader_name = "unknown";
    bi->bootloader_version = "unknown";
    bi->cmdline = "";

    bi->firmware_type_available = false;
    bi->firmware_type = 0;

    bi->hhdm_available = false;
    bi->hhdm_offset = 0;

    bi->fb_available = false;
    bi->fb_count = 0;
    bi->fb_address = NULL;
    bi->fb_width = 0;
    bi->fb_height = 0;
    bi->fb_pitch = 0;
    bi->fb_bpp = 0;
    bi->fb_memory_model = 0;
    bi->fb_red_mask_size = 0;
    bi->fb_red_mask_shift = 0;
    bi->fb_green_mask_size = 0;
    bi->fb_green_mask_shift = 0;
    bi->fb_blue_mask_size = 0;
    bi->fb_blue_mask_shift = 0;

    bi->memmap_available = false;
    bi->memmap_entry_count = 0;
    bi->memmap_usable_bytes = 0;
    bi->memmap_entries = NULL;

    bi->rsdp_available = false;
    bi->rsdp_address = NULL;

    bi->exec_addr_available = false;
    bi->exec_physical_base = 0;
    bi->exec_virtual_base = 0;

    bi->date_available = false;
    bi->date_at_boot = 0;

    bi->modules_available = false;
    bi->module_count = 0;
    bi->modules = NULL;
}

void bootinfo_init(void)
{
    struct boot_info *bi = &g_bootinfo;

    boot_info_reset(bi);

    /*
     * base revision: 这是唯一"不通过就没法继续"的请求。
     * 若 Limine 不支持 revision 6, 其他 response 的布局/语义都不再有保证,
     * 与其带着错误的假设继续跑, 不如立刻 panic 让串口日志说清楚原因。
     */
    if (!LIMINE_BASE_REVISION_SUPPORTED(limine_base_revision))
        panic("Limine base revision %u is not supported",
              (unsigned)BANIX_LIMINE_BASE_REVISION);
    bi->base_revision_ok = true;

    /* --- bootloader 自报信息 (可选) --- */
    const struct limine_bootloader_info_response *bl =
        bootloader_info_request.response;
    if (bl != NULL) {
        if (bl->name != NULL)
            bi->bootloader_name = bl->name;
        if (bl->version != NULL)
            bi->bootloader_version = bl->version;
    }

    /* --- 内核命令行 (可选) --- */
    const struct limine_executable_cmdline_response *cmd =
        executable_cmdline_request.response;
    if (cmd != NULL && cmd->cmdline != NULL)
        bi->cmdline = cmd->cmdline;

    /* --- 固件类型 (可选) --- */
    const struct limine_firmware_type_response *fw =
        firmware_type_request.response;
    if (fw != NULL) {
        bi->firmware_type_available = true;
        bi->firmware_type = fw->firmware_type;
    }

    /* --- HHDM (可选) --- */
    const struct limine_hhdm_response *hhdm = hhdm_request.response;
    if (hhdm != NULL) {
        bi->hhdm_available = true;
        bi->hhdm_offset = hhdm->offset;
    }

    /* --- framebuffer (可选; 只保存第 0 个的详细信息) --- */
    const struct limine_framebuffer_response *fbresp = framebuffer_request.response;
    if (fbresp != NULL) {
        bi->fb_available = true;
        bi->fb_count = fbresp->framebuffer_count;

        /* response 存在不代表数组存在: 两级指针都要判 NULL。 */
        if (fbresp->framebuffers != NULL && fbresp->framebuffer_count > 0) {
            const struct limine_framebuffer *fb = fbresp->framebuffers[0];
            if (fb != NULL) {
                bi->fb_address = fb->address;
                bi->fb_width = fb->width;
                bi->fb_height = fb->height;
                bi->fb_pitch = fb->pitch;
                bi->fb_bpp = fb->bpp;
                bi->fb_memory_model = fb->memory_model;
                bi->fb_red_mask_size = fb->red_mask_size;
                bi->fb_red_mask_shift = fb->red_mask_shift;
                bi->fb_green_mask_size = fb->green_mask_size;
                bi->fb_green_mask_shift = fb->green_mask_shift;
                bi->fb_blue_mask_size = fb->blue_mask_size;
                bi->fb_blue_mask_shift = fb->blue_mask_shift;
            }
        }
    }

    /* --- 内存映射: 统计条目数与 USABLE 总量, 并把条目数组暴露给 PMM --- */
    const struct limine_memmap_response *mm = memmap_request.response;
    if (mm != NULL && mm->entries != NULL) {
        bi->memmap_available = true;
        bi->memmap_entry_count = mm->entry_count;

        /*
         * 直接把 Limine 的条目指针数组交出去 (不拷贝)。bootinfo_init 之所以
         * 要求在 kmain 最早期调用, 正是为了让使用方在 bootloader 可回收内存
         * 被覆盖之前读走 memmap。PMM 在 bootinfo_init 之后立刻 pmm_init()。
         *
         * 这里的 cast 只加"不能改写条目"的 const 限定: Limine 声明的是
         * struct limine_memmap_entry **, 而 boot_info 暴露的是 const 版本。
         * 我们只读不写, 因此安全。
         */
        bi->memmap_entries = (const struct limine_memmap_entry **)mm->entries;

        uint64_t usable = 0;
        for (uint64_t i = 0; i < mm->entry_count; i++) {
            const struct limine_memmap_entry *e = mm->entries[i];
            if (e == NULL)
                continue;
            if (e->type == LIMINE_MEMMAP_USABLE)
                usable += e->length;
        }
        bi->memmap_usable_bytes = usable;
    }

    /* --- RSDP (可选: 无 ACPI 的机器上拿不到) --- */
    const struct limine_rsdp_response *rsdp = rsdp_request.response;
    if (rsdp != NULL && rsdp->address != NULL) {
        bi->rsdp_available = true;

        /*
         * !! 关键正确性点, 不要"顺手修" !!
         *
         * 我们请求的是 base revision 6。在这个 revision 下, Limine 返回的
         * RSDP address 已经是 HHDM 虚拟地址; 只有 base revision 3 才返回
         * 物理地址。
         *
         * 因此这里绝对不能再给它加 bi->hhdm_offset —— 那会得到一个双重
         * 偏移的错误指针 (而且 ACPI 表头校验会失败)。物理地址到虚拟地址的
         * 转换已经由 bootloader 做完了。
         */
        bi->rsdp_address = rsdp->address;
    }

    /* --- 内核可执行文件的重定位信息 (可选) --- */
    const struct limine_executable_address_response *ea =
        executable_address_request.response;
    if (ea != NULL) {
        bi->exec_addr_available = true;
        bi->exec_physical_base = ea->physical_base;
        bi->exec_virtual_base = ea->virtual_base;
    }

    /* --- 启动时刻的 Unix 时间戳 (可选) --- */
    const struct limine_date_at_boot_response *dab = date_at_boot_request.response;
    if (dab != NULL) {
        bi->date_available = true;
        bi->date_at_boot = dab->timestamp;
    }

    /*
     * --- 模块列表 (limine.conf 的 module_path) ---
     * 阶段 4 把用户态 init 作为模块交给内核。没有模块是完全正常的状态
     * (阶段 0-3 的镜像就没有), 因此只置 modules_available=false, 绝不 panic。
     */
    const struct limine_module_response *mod = module_request.response;
    if (mod != NULL && mod->modules != NULL && mod->module_count > 0) {
        bi->modules_available = true;
        bi->module_count = mod->module_count;
        bi->modules = mod->modules;
    }
}

static const char *firmware_type_name(uint64_t type)
{
    switch (type) {
    case LIMINE_FIRMWARE_TYPE_X86BIOS: return "X86BIOS";
    case LIMINE_FIRMWARE_TYPE_EFI32:   return "EFI32";
    case LIMINE_FIRMWARE_TYPE_EFI64:   return "EFI64";
    case LIMINE_FIRMWARE_TYPE_SBI:     return "SBI";
    default:                           return "unknown";
    }
}

/*
 * 输出格式契约 (阶段 1 的验收脚本靠这里的记号做断言, 不要改动这些词):
 *   framebuffer / memmap / HHDM / RSDP  —— 大小写敏感, 必须逐字出现。
 *
 * 每个子系统在 response 缺失时都打印 "... unavailable", 方便一眼看出是哪台
 * 机器/哪种固件没提供什么。
 */
void bootinfo_dump(void)
{
    const struct boot_info *bi = &g_bootinfo;

    kprintf("[limine] base revision : %u (%s)\n",
            (unsigned)bi->base_revision,
            bi->base_revision_ok ? "ok" : "UNSUPPORTED");
    kprintf("[limine] bootloader    : %s %s\n",
            bi->bootloader_name, bi->bootloader_version);
    kprintf("[limine] cmdline       : %s\n",
            (bi->cmdline != NULL && bi->cmdline[0] != '\0') ? bi->cmdline : "(empty)");

    if (bi->firmware_type_available)
        kprintf("[limine] firmware type : %s\n",
                firmware_type_name(bi->firmware_type));
    else
        kprintf("[limine] firmware type : unavailable\n");

    if (bi->hhdm_available)
        kprintf("[HHDM] offset          : 0x%016llx\n",
                (unsigned long long)bi->hhdm_offset);
    else
        kprintf("[HHDM] offset          : unavailable\n");

    if (bi->fb_available) {
        kprintf("[framebuffer] count    : %llu\n",
                (unsigned long long)bi->fb_count);
        if (bi->fb_count > 0) {
            kprintf("[framebuffer] 0: %llux%llu pitch=%llu bpp=%u model=%u "
                    "masks R%u@%u G%u@%u B%u@%u address %p\n",
                    (unsigned long long)bi->fb_width,
                    (unsigned long long)bi->fb_height,
                    (unsigned long long)bi->fb_pitch,
                    (unsigned)bi->fb_bpp,
                    (unsigned)bi->fb_memory_model,
                    (unsigned)bi->fb_red_mask_size,
                    (unsigned)bi->fb_red_mask_shift,
                    (unsigned)bi->fb_green_mask_size,
                    (unsigned)bi->fb_green_mask_shift,
                    (unsigned)bi->fb_blue_mask_size,
                    (unsigned)bi->fb_blue_mask_shift,
                    bi->fb_address);
        }
    } else {
        kprintf("[framebuffer] unavailable\n");
    }

    if (bi->memmap_available)
        kprintf("[memmap] entries=%llu usable=%llu MiB (%llu bytes)\n",
                (unsigned long long)bi->memmap_entry_count,
                (unsigned long long)(bi->memmap_usable_bytes >> 20),
                (unsigned long long)bi->memmap_usable_bytes);
    else
        kprintf("[memmap] unavailable\n");

    if (bi->rsdp_available)
        kprintf("[RSDP] address         : %p\n", bi->rsdp_address);
    else
        kprintf("[RSDP] address         : unavailable\n");

    if (bi->exec_addr_available)
        kprintf("[exec] phys=0x%016llx virt=0x%016llx\n",
                (unsigned long long)bi->exec_physical_base,
                (unsigned long long)bi->exec_virtual_base);
    else
        kprintf("[exec] unavailable\n");

    if (bi->date_available)
        kprintf("[date] at boot         : %lld\n",
                (long long)bi->date_at_boot);
    else
        kprintf("[date] at boot         : unavailable\n");

    /*
     * 模块列表。init_proc.c 按 path 的**后缀** (init.elf) 找用户程序, 所以这里
     * 必须打印**完整** path —— Limine 给的是配置文件里那条 module_path 的路径
     * 字符串, 视版本可能带 "boot():/..." 卷前缀, 后缀匹配因此不受影响。
     * 没有模块时打印 "[module] none", 不是错误。
     */
    if (bi->modules_available && bi->module_count > 0) {
        for (uint64_t i = 0; i < bi->module_count; i++) {
            const struct limine_file *f = bi->modules[i];
            if (f == NULL) {
                kprintf("[module] %llu: (null entry)\n",
                        (unsigned long long)i);
                continue;
            }
            const char *path = f->path;
            if (path == NULL)
                path = "(no path)";
            kprintf("[module] %llu: %s size=%llu\n",
                    (unsigned long long)i, path,
                    (unsigned long long)f->size);
        }
    } else {
        kprintf("[module] none\n");
    }
}
