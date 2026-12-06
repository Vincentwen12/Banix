/* Banix — 用户态程序链接脚本 (阶段 4)
 *
 * 这份脚本的唯一目标是产出"内核 elf.c 一定接受"的静态 ELF64。它同时被
 * build.ps1 的三条门禁复核 (ET_EXEC / 无 PT_INTERP / 无 PT_DYNAMIC)。
 *
 * 与内核的契约 (src/kernel/elf/elf.c):
 *   - 镜像基址 = include/kernel/vspace.h 的 VSPACE_IMAGE_BASE = 0x400000;
 *   - **每个** PT_LOAD 的 p_vaddr 必须 4 KiB 对齐;
 *   - p_memsz != 0 (elf.c 跳过 p_memsz == 0 的段) 且 p_filesz <= p_memsz;
 *   - 段之间不得重叠 (加载器按页判重叠), 所以两段之间的过渡必须落在页边界;
 *   - 入口必须落在某个 PF_X 段内;
 *   - PT_INTERP / PT_DYNAMIC 一律 -BANIX_ENOEXEC —— 静态链接是硬要求。
 *
 * 【为什么**不**写 PHDRS 块 —— 这是实测踩过的坑, 别"顺手加回去"】
 * 如果显式声明 `data PT_LOAD FLAGS(6)`, 而这个用户程序恰好没有任何 .data/.bss
 * (阶段 4 的 init 就是这样), ld 仍然会照声明输出一个**空** PT_LOAD:
 *     LOAD  off 0xb0  vaddr 0x0  filesz 0  memsz 0  RW
 * 它的 p_vaddr == 0 既不页对齐也不在用户区间内。当前 elf.c 因为先判
 * `p_memsz == 0 -> continue` 而恰好跳过它, 但这是"靠顺序侥幸", 一旦加载器把
 * 对齐/区间检查挪到前面, 整个镜像就会变成 -ENOEXEC, 且现场只看到一句
 * "PT_LOAD p_vaddr 0x0 is not 4 KiB aligned", 很难联想到是链接脚本的空段。
 * 让 ld **按段权限自动生成** PT_LOAD 就没有这个问题: 没有数据的程序只得到
 * 一个 R+E 段, 有 .data/.bss 的程序才多出一个 RW 段 (下面的 . = ALIGN(0x1000)
 * 保证那个段的 p_vaddr 一定页对齐)。
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

SECTIONS
{
    . = 0x400000;

    .text : {
        *(.text .text.*)
    }

    .rodata : {
        *(.rodata .rodata.*)
    }

    /* 数据段从下一页开始。这不是"好看": elf.c 硬性要求 p_vaddr 4 KiB 对齐,
       而且按页判段重叠 —— 两段必须各自占整数页, 中间不能有半页交错。 */
    . = ALIGN(0x1000);

    .data : {
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        *(.got.plt .got.plt.*)
    }

    /* BSS 不占文件字节, 靠 p_memsz - p_filesz 表达 (加载器显式清零)。
       __bss_start/__bss_end 供 lib/start.S 自己再清一遍, 二者不冲突。 */
    . = ALIGN(8);
    __bss_start = .;
    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    }
    __bss_end = .;

    /* 显式丢弃: 静态用户程序里出现这些节就说明链接方式错了。
       (丢弃 .note* 后连 PT_GNU_STACK 都不会生成; 另外 -z noexecstack 也已经
        显式声明了栈不可执行。) */
    /DISCARD/ : {
        *(.interp)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
        *(.hash)
        *(.gnu.hash)
        *(.gnu.version*)
        *(.rela*)
        *(.rel*)
        *(.eh_frame*)
        *(.note .note.*)
    }
}
