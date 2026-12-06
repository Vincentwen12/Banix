/*
 * Banix — ACPI MADT (APIC) 解析: RSDP -> RSDT/XSDT -> "APIC" 表。
 *
 * 目的只有一个: 给阶段 2 的中断子系统提供 "ISA IRQ -> GSI" 的映射和 IOAPIC /
 * LAPIC 的**物理**地址。8259 PIC 回退路径不依赖本文件。
 *
 * 为什么 ISO (Interrupt Source Override) 必须解析 (不是可选项):
 *   QEMU `-M pc` 的 MADT 里带一条 `bus 0, source 0 (ISA IRQ0) -> GSI2, flags 0` 的
 *   覆盖项。若不解析, 就会把 PIT 的中断编到 GSI0; 而 QEMU 上 PIT 接的是 GSI2,
 *   GSI0 是空的 —— 现象是"配置看起来完全正确, 定时器永远不 tick", 极难排查。
 *
 * !! 地址空间的关键正确性点, 不要"顺手修" !!
 *
 *   g_bootinfo.rsdp_address 在 base revision 6 下 **已经是 HHDM 虚拟地址**,
 *   绝对不要再加 hhdm_offset —— 那会得到双重偏移的错误指针, 而且 ACPI 表头
 *   校验必然失败 (读到的全是垃圾, 表现为 madt_ok = false 回退 PIC)。
 *   只有 base revision 3 才返回物理地址。这里的处理方式就是直接当指针用。
 *
 *   相反, 本文件**输出**的 lapic_phys / ioapics[].phys 是物理地址 (MADT 里
 *   本来就那么存), 使用方访问 MMIO 前需自行加 g_bootinfo.hhdm_offset。
 *
 * 健壮性契约: 全程只读 + 限幅, 任何失败路径都只是 madt_ok = false 并清空结构,
 * 绝不 panic —— 上层会回退到 PIC 路径。
 */

#include <kernel/acpi.h>
#include <kernel/bootinfo.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>

/*
 * madt.c 的诊断打印很克制: 失败时最多两行, 成功时一行 summary。
 * 这条对现场排障的长期价值远大于日志噪音 —— 阶段 2 里 "madt=0" 的唯一线索
 * 就是这些行。任何情况下都只打印, 不 panic。
 */

#include <stddef.h>

/* ------------------------------------------------------------------ */
/* ACPI 表结构 (只用到头部, 字段顺序即内存布局)                          */
/* ------------------------------------------------------------------ */

#define ACPI_RSDP_SIGNATURE   "RSD PTR "
#define ACPI_RSDP_SIG_LEN     8
#define ACPI_RSDP_V1_LEN      20     /* rev0/1: 签名+校验和+OEMID+rev+RSDT */
#define ACPI_RSDP_V2_LEN      36     /* rev2+: 追加 length/xsdt/扩展校验和 */
#define ACPI_RSDP_REV_2       2

#define ACPI_SDT_HEADER_LEN   36
#define ACPI_MADT_SIGNATURE   "APIC"

/* RSDT/XSDT 条目数组的起始偏移 */
#define ACPI_SDT_ENTRIES_OFF  36

/*
 * 限幅: RSDT/XSDT 理论长度是 32 位, 但真实机器上最多几百字节。
 * 4 KiB 足够容纳任何合理的表目录 (1024 个 XSDT 表项), 同时保证我们
 * 绝不会因为一个被破坏的 length 字段去读到表外几百 MB 的地方。
 */
#define ACPI_MAX_SDT_LEN      4096u

/* MADT 里我们关心的记录类型与最小长度 */
#define MADT_TYPE_LAPIC       0
#define MADT_TYPE_IOAPIC      1
#define MADT_TYPE_ISO         2
#define MADT_LAPIC_MIN_LEN    8   /* type,len,acpi_id,apic_id,flags(4) */
#define MADT_IOAPIC_MIN_LEN   12  /* type,len,id,reserved,addr(4),gsi_base(4) */
#define MADT_ISO_MIN_LEN      10  /* type,len,bus,source,gsi(4),flags(2) */

/*
 * MADT 头部的定长区 (ACPI 6.x 表 5.19):
 *   偏移 36: Local APIC Address (4 字节, 物理地址)
 *   偏移 40: flags              (4 字节, bit0 = PCAT_COMPAT)
 * 记录区从偏移 44 开始 —— 注意不是 36! 把记录区当成从 36 开始会读错整张表。
 * 另外: LAPIC 地址在**头部**, 不在 type 0 记录里; type 0 记录只有
 * ACPI ID / APIC ID / flags, 没有地址。抄错了会得到 lapic_phys == 0
 * (恰好是 ACPI processor id) 这种"看着像解析成功"的坏结果。
 */
#define MADT_HEADER_LAPIC_ADDR_OFF  36
#define MADT_HEADER_FLAGS_OFF       40
#define MADT_ENTRIES_OFF            44
#define MADT_HEADER_LEN             44

/* 表项长度合理上限: 记录长度字段只有 1 字节, 天然上限 255, 不可能读出表外;
 * 这里保留一个显式上限只是为了说明"越界不可能发生"。 */
#define MADT_ENTRY_MAX_LEN    255u
_Static_assert(MADT_ENTRY_MAX_LEN < 256u,
               "MADT 记录长度字段是 1 字节, 显式上限必须与之自洽");

/* ------------------------------------------------------------------ */
/* 内部状态                                                            */
/* ------------------------------------------------------------------ */

/* 未显式初始化 -> .bss, 由 entry.S 清零。 */
static struct acpi_info g_acpi;

static void acpi_clear(struct acpi_info *ai)
{
    /*
     * 刻意逐个字段清零而不是靠编译器对 -Wmissing-field-initializers 的宽容度:
     * 以后往结构里加字段时, 这里漏一个的风险比 {0} 更显眼 (少了就编译报错/看得到)。
     */
    ai->madt_ok = false;
    ai->lapic_phys = 0;
    ai->madt_flags = 0;
    ai->lapic_flags = 0;
    ai->rsdp_revision = 0;

    ai->ioapic_count = 0;
    for (uint32_t i = 0; i < ACPI_MAX_IOAPICS; i++) {
        ai->ioapics[i].id = 0;
        ai->ioapics[i].phys = 0;
        ai->ioapics[i].gsi_base = 0;
    }

    ai->iso_count = 0;
    for (uint32_t i = 0; i < ACPI_MAX_ISOS; i++) {
        ai->isos[i].bus = 0;
        ai->isos[i].source = 0;
        ai->isos[i].gsi = 0;
        ai->isos[i].flags = 0;
    }

    ai->dropped_ioapics = 0;
    ai->dropped_isos = 0;
}

/* ------------------------------------------------------------------ */
/* 小工具                                                              */
/* ------------------------------------------------------------------ */

static bool sig_eq(const char *p, const char *sig, size_t n)
{
    return memcmp(p, sig, n) == 0;
}

/* 8 位字节和 == 0 即校验通过 (RSDP 20 字节 / 后续字节; ACPI 表头 36 字节)。 */
static bool checksum8_ok(const uint8_t *p, size_t n)
{
    uint8_t sum = 0;
    for (size_t i = 0; i < n; i++)
        sum = (uint8_t)(sum + p[i]);
    return sum == 0;
}

/* 诊断用: 返回某段字节的 8 位和 (不判 0, 直接把和打出来)。 */
static uint8_t checksum8_sum(const uint8_t *p, size_t n)
{
    uint8_t sum = 0;
    for (size_t i = 0; i < n; i++)
        sum = (uint8_t)(sum + p[i]);
    return sum;
}

/* 32 位小端读取 (MADT 与 ACPI 表都是小端)。 */
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/* ------------------------------------------------------------------ */
/* MADT 记录解析                                                       */
/* ------------------------------------------------------------------ */

/* 遍历状态: 记录区扫描过程中需要少量跨记录的簿记。 */
struct madt_walk {
    bool lapic_seen;                /* 已经取过第一条 type 0 的 flags */
};

/*
 * type 0: Processor Local APIC。
 * 按 ACPI 规范, 这条记录里**没有** LAPIC 基地址 (地址在 MADT 头部, 见下),
 * 记录布局是: type(1) len(1) acpi_processor_id(1) apic_id(1) flags(4)。
 * 本阶段只留第一条记录的 flags 供上层判断处理器是否 enabled。
 */
static void madt_parse_lapic(struct acpi_info *ai, struct madt_walk *w,
                             const uint8_t *e, uint8_t len)
{
    if (len < MADT_LAPIC_MIN_LEN)
        return;                     /* 记录被截断: 忽略这一条, 不影响其余解析 */

    if (!w->lapic_seen) {
        w->lapic_seen = true;
        ai->lapic_flags = (uint8_t)rd32(e + 4);
    }
}

/* type 1: IOAPIC。id / 物理地址 / GSI 起点, 最多记 ACPI_MAX_IOAPICS 个。 */
static void madt_parse_ioapic(struct acpi_info *ai, const uint8_t *e, uint8_t len)
{
    if (len < MADT_IOAPIC_MIN_LEN)
        return;

    if (ai->ioapic_count >= ACPI_MAX_IOAPICS) {
        ai->dropped_ioapics++;
        return;
    }

    uint32_t i = ai->ioapic_count++;
    ai->ioapics[i].id       = e[2];
    ai->ioapics[i].phys     = rd32(e + 4);
    ai->ioapics[i].gsi_base = rd32(e + 8);
}

/* type 2: Interrupt Source Override —— 定时器能不能 tick 全看这里。 */
static void madt_parse_iso(struct acpi_info *ai, const uint8_t *e, uint8_t len)
{
    if (len < MADT_ISO_MIN_LEN)
        return;

    if (ai->iso_count >= ACPI_MAX_ISOS) {
        ai->dropped_isos++;
        return;
    }

    uint32_t i = ai->iso_count++;
    ai->isos[i].bus    = e[2];
    ai->isos[i].source = e[3];
    ai->isos[i].gsi    = rd32(e + 4);
    /* 原始 flags 原样保存 (低 2 位 polarity, 高 2 位 trigger),
     * 由 acpi_isa_irq_flags() 交给 arch-int 解释, 这里不做任何归一化。 */
    ai->isos[i].flags  = rd16(e + 8);
}

/*
 * 遍历一整张 MADT 的记录区 (从偏移 44 到 header.length)。
 * header.length 在进入本函数前已经过限幅。
 */
static void madt_parse(struct acpi_info *ai, const uint8_t *madt, uint32_t len)
{
    const uint8_t *end = madt + len;
    const uint8_t *e   = madt + MADT_ENTRIES_OFF;

    /* 记录区之前还有 8 字节定长头部 (36 字节表头 + LAPIC 地址 + flags)。
     * 调用方已保证 len >= MADT_HEADER_LEN, 这里再兜一次。 */
    if (len < MADT_HEADER_LEN)
        return;

    /* LAPIC 基地址/flags 在头部, 不在任何记录里。 */
    ai->lapic_phys = rd32(madt + MADT_HEADER_LAPIC_ADDR_OFF);
    ai->madt_flags = madt[MADT_HEADER_FLAGS_OFF];   /* bit0 = PCAT_COMPAT */

    struct madt_walk w = { .lapic_seen = false };

    while (e + 2 <= end) {
        uint8_t type = e[0];
        uint8_t elen = e[1];

        /*
         * elen < 2 会让指针原地打转 -> 死循环, 这是唯一的"病态长度";
         * elen 是 uint8_t, 天然 <= 255, 不可能越出记录区太多, 这里再用
         * e + elen > end 精确截断。
         */
        if (elen < 2)
            return;
        if (e + elen > end)
            return;

        switch (type) {
        case MADT_TYPE_LAPIC:  madt_parse_lapic(ai, &w, e, elen); break;
        case MADT_TYPE_IOAPIC: madt_parse_ioapic(ai, e, elen);    break;
        case MADT_TYPE_ISO:    madt_parse_iso(ai, e, elen);       break;
        default: break;         /* NMI / LAPIC override / x2APIC / ... 本阶段用不到 */
        }

        e += elen;
    }
}

/*
 * 诊断辅助: 把最多 8 张表 (32 字节) 的签名拼成一行, 供 "找不到 MADT" 时打印。
 * 缓冲区刻意做小、放栈上 —— 这段代码自身绝不能成为崩溃源。
 */
static void sigs_append(char *dst, size_t cap, const char *sig, bool *more)
{
    size_t cur = strlen(dst);
    if (cur + 5 >= cap) {
        *more = true;
        return;
    }
    memcpy(dst + cur, sig, 4);
    dst[cur + 4] = ' ';
    dst[cur + 5] = '\0';
}

/*
 * 从 RSDT/XSDT 头部读长度并限幅, 然后把每个表项当 ACPI 表头扫描签名。
 * 返回 true 表示找到并解析了 MADT。
 *
 * entry_size: revision >= 2 用 XSDT (8 字节表项), 否则 RSDT (4 字节)。
 */
static bool scan_sdt_for_madt(struct acpi_info *ai, const uint8_t *sdt,
                              uint32_t entry_size)
{
    uint32_t total = rd32(sdt + 4);

    /*
     * 比一个 36 字节表头还短 -> 结构本身就不成立, 直接失败。
     * 不能"限幅放大": 那种表连表项数组都没有, 把它当 4 KiB 去读只会读到表外。
     */
    if (total < ACPI_SDT_HEADER_LEN) {
        kprintf("[acpi] fail: sdt len=%u < %u\n",
                (unsigned)total, (unsigned)ACPI_SDT_HEADER_LEN);
        return false;
    }
    if (total > ACPI_MAX_SDT_LEN) {
        /*
         * 表目录长度不合理。这里选择"限幅继续"而不是直接失败: 前 4 KiB 里的
         * 表项仍可能包含 MADT, 而 4 KiB 之外的指针我们绝不触碰。
         */
        kprintf("[acpi] warn: sdt len=%u clamped to %u\n",
                (unsigned)total, (unsigned)ACPI_MAX_SDT_LEN);
        total = ACPI_MAX_SDT_LEN;
    }

    uint32_t nent = (total - ACPI_SDT_ENTRIES_OFF) / entry_size;
    char sigs[40];
    sigs[0] = '\0';
    bool more = false;
    uint32_t dumped = 0;

    for (uint32_t off = ACPI_SDT_ENTRIES_OFF;
         off + entry_size <= total;
         off += entry_size) {

        uint32_t tbl_phys;

        if (entry_size == 8) {
            uint64_t v = (uint64_t)rd32(sdt + off) |
                         ((uint64_t)rd32(sdt + off + 4) << 32);
            if (v > 0xffffffffull)
                continue;           /* 本内核物理地址只有 32 位可用, 跳过 */
            tbl_phys = (uint32_t)v;
        } else {
            tbl_phys = rd32(sdt + off);
        }

        if (tbl_phys == 0)
            continue;

        /*
         * RSDT/XSDT 里的表项是**物理**地址 (和 RSDP 不同 —— RSDP 由 Limine
         * 直接给了 HHDM 虚拟地址)。所以这里必须自己加 hhdm_offset 才能读。
         */
        const uint8_t *tbl =
            (const uint8_t *)(uintptr_t)((uint64_t)tbl_phys +
                                         g_bootinfo.hhdm_offset);

        if (dumped < 8) {
            sigs_append(sigs, sizeof(sigs), (const char *)tbl, &more);
            dumped++;
        }

        if (!sig_eq((const char *)tbl, ACPI_MADT_SIGNATURE, 4))
            continue;

        /*
         * MADT 的 length 必须落在合理范围: 至少装下 44 字节定长头部, 且不超过
         * 限幅上限。超出范围说明 length 字段是垃圾 —— 直接跳过这张表, 而不是
         * "限幅后继续": 校验和要按声明长度算, 限幅后算出来的和没有意义, 而且
         * 也不能保证被限幅的那 4 KiB 都在 MADT 之内。
         */
        uint32_t mlen = rd32(tbl + 4);
        if (mlen < MADT_HEADER_LEN || mlen > ACPI_MAX_SDT_LEN) {
            kprintf("[acpi] fail: madt len=%u out of range (phys=0x%lx)\n",
                    (unsigned)mlen, (unsigned long)tbl_phys);
            continue;
        }

        /*
         * MADT 也要过**整表**校验和 (按 length 求和判 0, 与 XSDT/RSDT 同一规则)。
         * 缺了这一步会"接受一张被破坏的表, 然后解析出一个没有 IOAPIC、没有 ISO
         * 的空表" —— 上层看到 madt_ok=true 就以为 APIC 可用, 结果既没有 ISO 覆盖
         * 也没有 IOAPIC 地址, 定时器照样不 tick。宁可 madt_ok=false 明确回退 PIC。
         */
        if (!checksum8_ok(tbl, (size_t)mlen)) {
            kprintf("[acpi] fail: madt cksum len=%u sum=%02x (phys=0x%lx)\n",
                    (unsigned)mlen, (unsigned)checksum8_sum(tbl, mlen),
                    (unsigned long)tbl_phys);
            continue;
        }

        madt_parse(ai, tbl, mlen);
        return true;
    }

    kprintf("[acpi] fail: no MADT among %u tables (%u bytes), sigs: %s%s\n",
            (unsigned)nent, (unsigned)total, sigs, more ? "..." : "");
    return false;
}

/* ACPI 2.0+ 的 RSDP 校验: 表头 20 字节和与 1.0 相同的 8 位和, 另外
 * length 覆盖的前 36 字节也要和为 0。 */
static bool rsdp_ext_checksum_ok(const uint8_t *r)
{
    uint32_t len = rd32(r + 20);
    if (len < ACPI_RSDP_V1_LEN || len > ACPI_RSDP_V2_LEN)
        return false;
    return checksum8_ok(r, (size_t)len);
}

/* ------------------------------------------------------------------ */
/* 公共接口                                                            */
/* ------------------------------------------------------------------ */

void acpi_init(void)
{
    struct acpi_info *ai = &g_acpi;

    /* 先清空: 无论后面哪一步失败, 对外暴露的都是一个确定的全零结构。 */
    acpi_clear(ai);

    /*
     * ---- 取 RSDP ----
     *
     * g_bootinfo.rsdp_address 在 base revision 6 下 **已经是 HHDM 虚拟地址**,
     * 绝对不要再加 hhdm_offset (双重偏移 -> 读到垃圾 -> 校验失败 -> 白白回退 PIC)。
     * 见 bootinfo.c 里同一处的注释。所以这里直接当指针用, 不做任何转换。
     */
    if (!g_bootinfo.rsdp_available || g_bootinfo.rsdp_address == NULL) {
        kprintf("[acpi] fail: no RSDP from bootloader\n");
        return;
    }

    const uint8_t *rsdp = (const uint8_t *)g_bootinfo.rsdp_address;

    /* ---- 校验 RSDP ----
     * 先签名后校验和: 签名之前不解引用任何偏移超过 8 的字段, 因为那块内存
     * 未必是 RSDP (Limine 给错了也说不定)。 */
    if (!sig_eq((const char *)rsdp, ACPI_RSDP_SIGNATURE, ACPI_RSDP_SIG_LEN)) {
        kprintf("[acpi] fail: rsdp sig='%c%c%c%c' at %p\n",
                rsdp[0], rsdp[1], rsdp[2], rsdp[3], (const void *)rsdp);
        return;
    }

    uint8_t revision = rsdp[15];

    /* 前 20 字节校验和必须为 0 (rev0/1 与 rev2+ 都要求)。 */
    if (!checksum8_ok(rsdp, ACPI_RSDP_V1_LEN)) {
        kprintf("[acpi] fail: rsdp cksum (rev=%u)\n", (unsigned)revision);
        return;
    }

    bool use_xsdt = false;

    if (revision >= ACPI_RSDP_REV_2) {
        /* rev2+: 20 字节和 与 扩展 (length 覆盖) 校验和都必须通过。
         * 这条也顺带限幅了后面的 xsdt_address 读取。 */
        if (!rsdp_ext_checksum_ok(rsdp)) {
            kprintf("[acpi] fail: rsdp ext cksum (rev=%u len=%u)\n",
                    (unsigned)revision, (unsigned)rd32(rsdp + 20));
            return;
        }
        use_xsdt = true;
    }

    ai->rsdp_revision = revision;

    /*
     * ---- RSDT / XSDT ----
     * rev0/1 的 RSDT 地址在 offset 16, rev2+ 的 XSDT 地址在 offset 24。
     * 两者形状相同 (signature + length + 表项数组), 只有表项宽度不同。
     */
    const uint8_t *sdt;
    uint32_t entry_size;

    if (use_xsdt) {
        uint64_t xsdt = (uint64_t)rd32(rsdp + 24) |
                        ((uint64_t)rd32(rsdp + 28) << 32);
        if (xsdt == 0 || xsdt > 0xffffffffull) {
            /* 刻意不用 %llx: 内核 kprintf 支持, 但宿主自测里 GCC 会拿主机 printf
             * 校验格式串 (MinGW 的 printf 不吃 %ll), 用 %lx + 显式截断两边都干净。 */
            kprintf("[acpi] fail: xsdt phys=0x%lx (rev=%u)\n",
                    (unsigned long)(uint32_t)xsdt, (unsigned)revision);
            return;
        }
        sdt = (const uint8_t *)(uintptr_t)(xsdt + g_bootinfo.hhdm_offset);
        entry_size = 8;
    } else {
        uint32_t rsdt = rd32(rsdp + 16);
        if (rsdt == 0) {
            kprintf("[acpi] fail: rsdt phys=0 (rev=%u)\n", (unsigned)revision);
            return;
        }
        sdt = (const uint8_t *)(uintptr_t)((uint64_t)rsdt + g_bootinfo.hhdm_offset);
        entry_size = 4;
    }

    /*
     * 表目录头校验: 签名 + **整张表**的 8 位和。
     *
     * !! 这里踩过坑, 不要改回"只校验 36 字节表头" !!
     * ACPI 规范与 QEMU 的 acpi_table_end() 都是对 header.Length 指定的**整张表**
     * 计算校验和 (QEMU: acpi_checksum(table, table_len), table_len 含表项数组)。
     * 只对前 36 字节求和会得到非 0 (实测 QEMU -M pc 上是 0xe2), 于是把一张完全
     * 合法的 XSDT 判成坏的 -> madt_ok=false -> 白白回退 PIC -> 定时器不 tick。
     *
     * 顺序: 先校验签名, 再读 Length, 再按 Length 求和 —— 顺序反了会对一张
     * 根本不是表的内存做大范围求和。
     */
    const char *want = use_xsdt ? "XSDT" : "RSDT";
    if (!sig_eq((const char *)sdt, want, 4)) {
        kprintf("[acpi] fail: sdt sig='%c%c%c%c' want %s\n",
                sdt[0], sdt[1], sdt[2], sdt[3], want);
        return;
    }

    uint32_t tlen = rd32(sdt + 4);
    if (tlen < ACPI_SDT_HEADER_LEN || tlen > ACPI_MAX_SDT_LEN) {
        /*
         * 表目录自身的 length 必须"能装下 36 字节表头 + 至少一个表项", 而且不
         * 离谱。32 位 length 字段出现的垃圾值 (如 0xffffffff) 一律判坏 ——
         * 对一张表目录来说, 这个字段不可能正当的超出几 KiB。
         */
        kprintf("[acpi] fail: %s len=%u out of range\n", want, (unsigned)tlen);
        return;
    }
    if (!checksum8_ok(sdt, (size_t)tlen)) {
        kprintf("[acpi] fail: %s cksum len=%u sum=%02x\n",
                want, (unsigned)tlen, (unsigned)checksum8_sum(sdt, tlen));
        return;
    }

    /* ---- 找 MADT 并解析 ---- */
    if (!scan_sdt_for_madt(ai, sdt, entry_size))
        return;                     /* 诊断行由 scan_sdt_for_madt 打印 */

    /*
     * 只有真的解析到 MADT 才置位。MADT 存在但没有 type 0 记录的情况也算
     * "解析成功", 只是 lapic_phys == 0 —— arch-int 需自行判断有没有 LAPIC。
     */
    ai->madt_ok = true;

    /* 一行 success summary: 定时器排障最需要看到的就是最后这个 IRQ0->GSI。 */
    kprintf("[acpi] madt ok: rev=%u lapic=0x%lx ioapics=%lu isos=%lu irq0->gsi=%lu\n",
            (unsigned)revision, (unsigned long)ai->lapic_phys,
            (unsigned long)ai->ioapic_count, (unsigned long)ai->iso_count,
            (unsigned long)acpi_isa_irq_to_gsi(0));
}

const struct acpi_info *acpi_get(void)
{
    return &g_acpi;
}

uint32_t acpi_isa_irq_to_gsi(uint32_t isa_irq)
{
    const struct acpi_info *ai = &g_acpi;

    for (uint32_t i = 0; i < ai->iso_count && i < ACPI_MAX_ISOS; i++) {
        if (ai->isos[i].source == isa_irq)
            return ai->isos[i].gsi;
    }

    /* 无覆盖: ISA 线与 GSI 一一对应。 */
    return isa_irq;
}

const uint16_t *acpi_isa_irq_flags(uint32_t isa_irq)
{
    struct acpi_info *ai = &g_acpi;

    for (uint32_t i = 0; i < ai->iso_count && i < ACPI_MAX_ISOS; i++) {
        if (ai->isos[i].source == isa_irq)
            return &ai->isos[i].flags;
    }

    return NULL;
}
