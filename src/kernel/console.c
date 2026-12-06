#include <kernel/console.h>
#include <kernel/serial.h>

#define MAX_SINKS 4

static const console_sink_t *sinks[MAX_SINKS];
static size_t sink_count;

int console_register(const console_sink_t *sink)
{
    if (sink == NULL || sink->write == NULL)
        return -1;
    if (sink_count >= MAX_SINKS)
        return -1;
    sinks[sink_count++] = sink;
    return 0;
}

void console_init(void)
{
    sink_count = 0;
    /* 串口是阶段 0/1 唯一且必须最先可用的输出通道 */
    (void)console_register(serial_console_sink());
}

void console_write(const char *s, size_t n)
{
    for (size_t i = 0; i < sink_count; i++)
        sinks[i]->write(s, n);
}
