/* Banix kernel linker script (Limine protocol, x86_64 higher half).
 *
 * NOTE: this file is intentionally pure ASCII. Comments and messages must stay
 * ASCII everywhere in the build inputs and scripts, because the host shells may
 * decode text using a legacy code page, and any non-ASCII byte shows up as
 * mojibake (or breaks parsing outright) in that case.
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

PHDRS
{
    limine_requests PT_LOAD FLAGS(0x06); /* read + write */
    text            PT_LOAD FLAGS(0x05); /* read + execute */
    rodata          PT_LOAD FLAGS(0x04); /* read only */
    data            PT_LOAD FLAGS(0x06); /* read + write */
}

SECTIONS
{
    /* Must live inside the topmost 2 GiB: required by both -mcmodel=kernel and
       the Limine protocol. */
    . = 0xffffffff80000000;

    /* Virtual start/end of the kernel image.
       pmm uses these to reserve the whole image span (not just the first page),
       and paging uses them to know how much to map. The 64 KiB BSP stack and the
       static IPC pools live in .bss, so they are part of the span as well. */
    __kernel_start = .;

    /* Limine requests must sit between the start and end markers; the order of
       these three is not interchangeable. */
    . = ALIGN(8);
    .limine_requests : {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :limine_requests

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .text : {
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .rodata : {
        *(.rodata .rodata.*)
    } :rodata

    .note.gnu.build-id : {
        *(.note.gnu.build-id)
    } :rodata

    /* Phase 7: __ex_table -- fixup records for user-memory accesses.
       Each 8-byte record says "if the load/store at X faults, resume at Y"; the
       page-fault handler consults this table before deciding to panic (see
       include/kernel/extable.h). It is read-only data and must be inside the
       kernel image span so that it stays mapped. The two symbols bracket the
       section exactly -- extable_check() verifies every entry against them at
       boot, because an off-by-4 in an entry means "never matches" (a silent
       failure that looks like "the fault handler is broken"). */
    . = ALIGN(8);
    .ex_table : {
        __ex_table_start = .;
        KEEP(*(.ex_table))
        KEEP(*(.ex_table.*))
        __ex_table_end = .;
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : {
        *(.data .data.*)
        *(.got .got.*)
        *(.got.plt .got.plt.*)
    } :data

    /* C++ global constructor table. There are no global constructors today, so an
       empty table is fine; it is reserved here so that allowing a little C++ later
       does not require touching the linker script again. */
    .init_array : {
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
    } :data

    /* .bss must be the last thing in :data, otherwise the binary gets padded with
       a large amount of useless zeros. */
    .bss : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)

        /* Our own BSP stack (64 KiB), deliberately placed INSIDE
           __bss_start..__bss_end: entry.S zeroes the whole .bss range in one go,
           which also clears the stack, so no extra code is needed.
           Switching to our own stack means that from the very first C instruction
           the stack already lies inside the kernel image mapping, so rebuilding the
           page tables and loading CR3 does not have to care about which virtual
           address range the bootloader happened to put its stack in. */
        . = ALIGN(16);
        __bsp_stack_bottom = .;
        . += 64K;
        __bsp_stack_top = .;

        . = ALIGN(16);
        __bss_end = .;
    } :data

    /* Must come after .bss: the span has to cover the stack and the static IPC
       pools inside .bss, otherwise pmm under-reserves and paging under-maps. */
    __kernel_end = .;

    /* Discard sections that can cause trouble on some hosts. */
    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}
