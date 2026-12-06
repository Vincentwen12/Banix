#include <kernel/serial.h>
#include <kernel/io.h>

#define COM1 0x3F8

void serial_init(void)
{
    outb(COM1 + 1, 0x00);   /* 关闭全部串口中断 */
    outb(COM1 + 3, 0x80);   /* LCR.DLAB = 1, 以便写除数 */
    outb(COM1 + 0, 0x01);   /* 除数低字节 = 1 */
    outb(COM1 + 1, 0x00);   /* 除数高字节 = 0  ->  115200 bps */
    outb(COM1 + 3, 0x03);   /* 8 位数据, 无校验, 1 位停止 (8N1) */
    outb(COM1 + 2, 0xC7);   /* 使能并清空 FIFO, 阈值 14 字节 */
    outb(COM1 + 4, 0x0B);   /* DTR | RTS | OUT2 */
}

static void serial_putc_raw(char c)
{
    /* LSR bit5 = THR 空, 表示可以写入下一个字节 */
    while ((inb(COM1 + 5) & 0x20) == 0)
        ;
    outb(COM1 + 0, (uint8_t)c);
}

void serial_putc(char c)
{
    /* 终端把 \n 当"换行并回到行首", 串口只发 \n 会呈现阶梯状 */
    if (c == '\n')
        serial_putc_raw('\r');
    serial_putc_raw(c);
}

void serial_write(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        serial_putc(s[i]);
}

static void serial_sink_write(const char *s, size_t n)
{
    serial_write(s, n);
}

static const console_sink_t serial_sink = { .write = serial_sink_write };

const console_sink_t *serial_console_sink(void)
{
    return &serial_sink;
}
