/*
 * Banix — 阶段 7 用户态 shell (UNIX 化)
 *
 * ============================ 它是什么 ============================
 * 阶段 6 的 shell 只能算"脚本执行器": 一行一条命令 + 一个重定向, 没有管道,
 * 没有 && / ||, 没有变量, 没有 PATH。阶段 7 把它补成一个够用的 UNIX shell:
 *
 *   list    := and_or ((';' | '\n') and_or)*
 *   and_or  := pipeline (('&&' | '||') pipeline)*
 *   pipeline:= simple ('|' simple)*
 *   simple  := (assignment | word)+ redirect*
 *   redirect:= '>' file | '>>' file | '<' file        (从左到右应用, 可多个)
 *
 * 变量: `NAME=value` 赋值, 展开 `$NAME` / `${NAME}` / `$?`。
 * **不做**命令替换 / 算术 / 数组 / 通配符 / `~` 展开 —— 这些是阶段 8+ 的事,
 * 这里明确不支持 (写清楚比"看起来支持其实不支持"安全得多)。
 *
 * ============================ 必须保留的阶段 6 行为 ============================
 *   1. **脚本模式绝不读键盘**: `sh <script>` 只从脚本文件读。无头验收的全部基础。
 *   2. CRLF 容忍 ('\r' 直接丢)、末行没有 '\n' 也执行、超长行报错且绝不越界。
 *   3. **回显/退格由内核 console_in_push 完成**, shell 不重复回显;
 *      交互模式遇到 EAGAIN 就 sched_yield() 让出 CPU 再重试。
 *   这些是 build/spawn-it 与 tools/p6-shell-smoke.sh 的既有断言, 一条都不能丢。
 *
 * ============================ 阶段 7 删掉的两处"优雅降级" ============================
 * 阶段 6 在这里留过两条死代码, 已删除 (注释与实现矛盾本身就是缺陷):
 *   - "SYS_spawn 不支持 argv 就退回 argv==NULL 重试": 现在内核真支持 argv, 而且
 *     管道/重定向一律走 fork+exec, 不再有"降级重试"这条路径;
 *   - "dup2 不可用就不重定向地跑": dup2(号位 27) 已经落盘且是重定向的硬需求,
 *     缺失时**明确失败**远比静默改变语义安全。
 *
 * ============================ 管道: 父进程必须关闭两端 ============================
 * 这是管道最经典的 bug, 也是本文件最该被 review 的 10 行:
 *   - 父进程 fork 完所有孩子后**立刻关闭全部管道端点**。少关一个写端, 读端就
 *     **永远等不到 EOF** (`cat | wc` 直接挂死);
 *   - 孩子在 exec 之前也要关掉自己不需要的端点 (否则同样会拖住 EOF)。
 * 见 exec_pipeline() 里标了 [关键] 的两段。宿主机测试对调用序列有断言, 并且
 * 有一个变异构建 (-DSH_MUT_TASK54_LEAK_WRITE_END) 故意不关写端, 用来证明那条
 * 断言真的会变红。
 *
 * ============================ 退出码与 EPIPE (阶段 7 的已知差异) ============================
 *   - 退出码: Banix 原生**裸退出码**(见 include/banix/syscall.h 顶部)。所以
 *     wait 拿到的 status 直接就是子进程 exit 的值, 不做 `<<8` 编码。
 *   - **阶段 7 不实现 SIGPIPE**。管道读端全关时 `SYS_write` 返回 `BANIX_EPIPE`
 *     (宏本身就是负数 -22; 在它前面再加一个负号会变成 +22 —— 阶段 6 那 5 个极性
 *     bug 就是这么来的, 所以本文件连同帮助文本里一律只写 `BANIX_EPIPE`)。
 *     由各命令自己处理 (head 收到就正常 exit(0), 见 user/cmd/head.c 与 --help)。
 *     这是与 POSIX 的明确差异, 不是遗漏。
 *
 * 没有 libc: 字符串/整数/tokenize 全在本文件 (static) 与 cmd/sh_util.h 里。
 * 所有系统调用都经 sh_* 出口, 于是宿主机测试能用假 syscall 层把 main() 真正跑起来
 * (见 build/scratch-shell/shell_test.c)。
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include "cmd/sh_util.h"

/* ========================================================================== */
/* 系统调用出口: fork/wait/exec/pipe (阶段 7)                                  */
/* ========================================================================== */
/*
 * sh_util.h 里已有 write/open/read/close/chdir/getcwd/stat/spawn/dup/dup2/yield/exit。
 * 阶段 7 需要 fork/wait/exec/pipe, 但 **sh_util.h 不在本次写盘范围内**, 所以这里
 * 用同样的写法自带原型 + weak 真实实现 (宿主机测试给强定义覆盖)。
 * 【建议】将来把这四个搬进 sh_util.h, 与其余出口放一起。
 */
int64_t sh_pipe(int fds[2]);
int64_t sh_fork(void);
int64_t sh_wait(int *status);
int64_t sh_exec(const char *path, char *const argv[], char *const envp[]);

#ifndef SH_UTIL_SYSCALL_DECL_ONLY

__attribute__((weak)) int64_t sh_pipe(int fds[2])
{
    return banix_syscall6(BANIX_SYS_pipe, (uint64_t)(uintptr_t)fds, 0, 0, 0, 0, 0);
}

__attribute__((weak)) int64_t sh_fork(void)
{
    return banix_syscall6(BANIX_SYS_fork, 0, 0, 0, 0, 0, 0);
}

__attribute__((weak)) int64_t sh_wait(int *status)
{
    return banix_syscall6(BANIX_SYS_wait, (uint64_t)(uintptr_t)status, 0, 0, 0, 0, 0);
}

__attribute__((weak)) int64_t sh_exec(const char *path, char *const argv[], char *const envp[])
{
    return banix_syscall6(BANIX_SYS_exec,
                          (uint64_t)(uintptr_t)path,
                          (uint64_t)(uintptr_t)argv,
                          (uint64_t)(uintptr_t)envp,
                          0, 0, 0);
}

#endif /* SH_UTIL_SYSCALL_DECL_ONLY */

/* ABI 钉值: 号位被悄悄改了就在编译期暴露 (写死不写数字)。 */
_Static_assert(BANIX_SYS_pipe == 14u, "ABI: pipe 号位 14");
_Static_assert(BANIX_SYS_exec == 23u, "ABI: exec 号位 23");
_Static_assert(BANIX_SYS_fork == 28u, "ABI: fork 号位 28");
_Static_assert(BANIX_SYS_wait == 251u, "ABI: wait 号位 251");

/* ========================================================================== */
/* 上限                                                                        */
/* ========================================================================== */

#define STDOUT_FD 1
#define STDERR_FD 2
#define STDIN_FD  0

#define MAX_LINE     512u   /* 行长上限 (阶段 6 是 256; 阶段 7 的管道行更长) */
#define MAX_ARGS     64u    /* 单条命令的参数上限 */
#define MAX_PIPE     8u     /* 一条管道最多几段 */
#define MAX_REDIRS   8u     /* 单条命令最多几个重定向 (从左到右应用) */
#define MAX_TOKS     256u   /* 一行最多几个 token (含操作符) */
#define MAX_PATH     256u
#define MAX_VARS     24u
#define MAX_VAR_NAME 32u
#define MAX_VAR_VALUE 96u

#define TOKBUF_SIZE  4096u  /* 原始 token 文本 (引号/转义已处理, 变量未展开) */
#define ARGBUF_SIZE  8192u  /* 展开后的参数文本 (变量展开可能比原文长) */

#define PROMPT "banix$ "

#define SH_EXIT_OK       0
#define SH_EXIT_ERR      1
#define SH_EXIT_SYNTAX   2
#define SH_EXIT_NOTFOUND 127
#define SH_EXIT_NOEXEC   126

/* ========================================================================== */
/* 全局状态                                                                    */
/* ========================================================================== */

static char g_linebuf[MAX_LINE];
static char g_tokbuf[TOKBUF_SIZE];
static char g_argbuf[ARGBUF_SIZE];
static uint64_t g_argoff;

/* `exit` 要从最深处的内建命令把"立刻退出"传到 main */
static int g_should_exit;
static int g_exit_code;

/* `$?`: 上一条 and-or 链的退出码 */
static int g_last_status;

struct var {
    char name[MAX_VAR_NAME];
    char value[MAX_VAR_VALUE];
    int  used;
};

static struct var g_vars[MAX_VARS];

/* ========================================================================== */
/* 输出 (输入回显由内核 console_in 负责, 这里绝不重复回显)                     */
/* ========================================================================== */

/* 写满 len 字节。短写必须循环; 内核返回 0 表示毫无进展, 直接断开免得死循环。 */
static int64_t write_all(int fd, const char *buf, uint64_t len)
{
    uint64_t done = 0;

    while (done < len) {
        uint64_t chunk = len - done;
        int64_t  n;

        if (chunk > 4096u)
            chunk = 4096u;

        n = sh_write(fd, buf + done, chunk);
        if (n < 0)
            return n;
        if (n == 0)
            return -1;

        done += (uint64_t)n;
    }

    return (int64_t)done;
}

static void out_buf(int fd, const char *s, uint64_t n)
{
    if (n > 0u)
        (void)write_all(fd, s, n);
}

static void out_s(int fd, const char *s)
{
    out_buf(fd, s, sh_strlen(s));
}

static void out_c(int fd, char c)
{
    out_buf(fd, &c, 1u);
}

/* `sh: <a><b><c><d>` + 换行。逐段写, 不做拼接缓冲区 (也就不会越界)。 */
static void err_line(const char *a, const char *b, const char *c, const char *d)
{
    out_s(STDERR_FD, "sh: ");
    if (a != NULL) out_s(STDERR_FD, a);
    if (b != NULL) out_s(STDERR_FD, b);
    if (c != NULL) out_s(STDERR_FD, c);
    if (d != NULL) out_s(STDERR_FD, d);
    out_c(STDERR_FD, '\n');
}

/* ========================================================================== */
/* 变量                                                                        */
/* ========================================================================== */

static const char *var_get(const char *name)
{
    for (int i = 0; i < (int)MAX_VARS; i++) {
        if (g_vars[i].used && sh_streq(g_vars[i].name, name))
            return g_vars[i].value;
    }
    return "";                                  /* 未定义 = 空串 (POSIX 语义) */
}

static void var_set(const char *name, const char *value)
{
    if (name[0] == '\0')
        return;

    for (int i = 0; i < (int)MAX_VARS; i++) {
        if (g_vars[i].used && sh_streq(g_vars[i].name, name)) {
            (void)sh_copy(g_vars[i].value, sizeof g_vars[i].value, value);
            return;
        }
    }

    for (int i = 0; i < (int)MAX_VARS; i++) {
        if (!g_vars[i].used) {
            g_vars[i].used = 1;
            (void)sh_copy(g_vars[i].name, sizeof g_vars[i].name, name);
            (void)sh_copy(g_vars[i].value, sizeof g_vars[i].value, value);
            return;
        }
    }
    /* 变量表满: 静默丢弃会把"没生效"藏起来, 所以明确报错。 */
    err_line("assignment: too many variables (max ", "24", ")", NULL);
}

/* 合法的变量名: [A-Za-z_][A-Za-z0-9_]* */
static int is_name_start(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int is_name_char(char c)
{
    return is_name_start(c) || (c >= '0' && c <= '9');
}

/* `NAME=value` -> 1 (name/value 拷进调用方缓冲)。否则 0。 */
static int split_assignment(const char *word, char *name, uint64_t ncap,
                            const char **value_out)
{
    uint64_t i = 0;

    if (!is_name_start(word[0]))
        return 0;

    while (word[i] != '\0' && word[i] != '=') {
        if (!is_name_char(word[i]) || i + 1u >= ncap)
            return 0;
        name[i] = word[i];
        i++;
    }
    if (word[i] != '=')
        return 0;

    name[i] = '\0';
    *value_out = &word[i + 1u];
    return 1;
}

/* ========================================================================== */
/* 分词 (引号 / 转义 / 操作符)                                                 */
/* ========================================================================== */

enum tok_kind {
    TK_WORD = 0,
    TK_PIPE,
    TK_AND,
    TK_OR,
    TK_SEMI,
    TK_GT,
    TK_GTGT,
    TK_LT
};

struct token {
    const char *text;
    uint8_t     kind;
};

static struct token g_toks[MAX_TOKS];
static int          g_ntoks;
static int          g_tokpos;

/*
 * 字面美元符的哨兵: 分词阶段把 '\$' 与单引号里的 '$' 换成它, 展开阶段再还原成 '$'。
 * 不然 "\$HOME" 会在第二阶段被当成变量展开 —— 那是错的 (转义就是"别动它")。
 */
#define LIT_DOLLAR 0x01

/* 追加一个 token (文本已拷贝到 g_tokbuf)。满了返回 0。 */
static int push_tok(int kind, uint64_t off)
{
    if (g_ntoks >= (int)MAX_TOKS)
        return 0;
    g_toks[g_ntoks].text = &g_tokbuf[off];
    g_toks[g_ntoks].kind = (uint8_t)kind;
    g_ntoks++;
    return 1;
}

/*
 * 把一行切成 token。返回 0 成功, 负数 = 语法错误。
 *   - 空格/TAB 分隔; 操作符 | && || ; > >> < 单独成 token (未加引号时);
 *   - '...' 完全字面 (含 '$' 与操作符); "..." 里允许变量展开, 操作符不再是操作符;
 *   - '\' 转义下一个字符 (\<space> \" \' \\ \$ 以及任何字符);
 *   - 行首(可带前导空格)的 '#' 是注释。
 * **不做变量展开** —— 展开必须发生在执行每条命令的那一刻, 否则 `false; echo $?`
 * 里的 $? 会拿到执行前的旧值 (那是最典型的 $? 错法)。
 */
static int tokenize(const char *line)
{
    const char *p = line;
    uint64_t    off = 0;

    g_ntoks = 0;
    g_tokpos = 0;

    while (*p != '\0') {
        while (sh_is_space(*p))
            p++;
        if (*p == '\0')
            break;

        /* 操作符 (未加引号时才有机会走到这里) */
        if (*p == '|' || *p == '&' || *p == ';' || *p == '>' || *p == '<') {
            int kind;

            if (*p == '|') {
                kind = (*++p == '|') ? (p++, TK_OR) : TK_PIPE;
            } else if (*p == '&') {
                if (*++p != '&')
                    return -2;                  /* 不支持 '&' (后台执行) */
                p++;
                kind = TK_AND;
            } else if (*p == ';') {
                p++;
                kind = TK_SEMI;
            } else if (*p == '>') {
                if (*++p == '>') {
                    p++;
                    kind = TK_GTGT;
                } else {
                    kind = TK_GT;
                }
            } else {
                p++;
                kind = TK_LT;
            }

            if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                return -3;                      /* 缓冲满 */
            /* 操作符不带文本, 但仍然占一个字节: 免得下一个词改写它的指针目标 */
            g_tokbuf[off++] = '\0';
            if (!push_tok(kind, off - 1u))
                return -3;
            continue;
        }

        if (*p == '#' && g_ntoks == 0)
            break;                              /* 注释行 */

        /* 普通词: 处理引号与转义, 直到未加引号的分隔符 */
        {
            const uint64_t start = off;
            int in_dq = 0;                      /* "..." 内 */
            int in_sq = 0;                      /* '...' 内 */

            while (*p != '\0') {
                if (in_sq) {
                    if (*p == '\'') {
                        in_sq = 0;
                        p++;
                        continue;
                    }
                    if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                        return -3;
                    g_tokbuf[off++] = (*p == '$') ? (char)LIT_DOLLAR : *p;
                    p++;
                    continue;
                }

                if (in_dq) {
                    if (*p == '"') {
                        in_dq = 0;
                        p++;
                        continue;
                    }
                    if (*p == '\\') {
                        p++;
                        if (*p == '\0')
                            break;
                        if (*p == '$')
                            g_tokbuf[off++] = (char)LIT_DOLLAR;   /* 双引号里 \$ 也字面 */
                        else if (off + 1u < (uint64_t)TOKBUF_SIZE)
                            g_tokbuf[off++] = *p;
                        p++;
                        continue;
                    }
                    if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                        return -3;
                    g_tokbuf[off++] = *p++;
                    continue;
                }

                if (sh_is_space(*p) || *p == '|' || *p == '&' ||
                    *p == ';' || *p == '>' || *p == '<')
                    break;

                if (*p == '\'') {
                    in_sq = 1;
                    p++;
                    continue;
                }
                if (*p == '"') {
                    in_dq = 1;
                    p++;
                    continue;
                }
                if (*p == '\\') {
                    p++;
                    if (*p == '\0')
                        break;
                    if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                        return -3;
                    g_tokbuf[off++] = (*p == '$') ? (char)LIT_DOLLAR : *p;
                    p++;
                    continue;
                }

                if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                    return -3;
                g_tokbuf[off++] = *p++;
            }

            if (in_sq || in_dq)
                return -1;                      /* 引号没闭合 */

            /*
             * **NUL 必须占一个位置 (off++)**: 只写不推进的话, 下一个词的首字节会
             * 正好覆盖这个 NUL, 相邻的词就连成一串 ("echo hello" 变成
             * argv[0] == "echohello"), 连内建命令都认不出来。
             */
            if (off + 1u >= (uint64_t)TOKBUF_SIZE)
                return -3;
            g_tokbuf[off++] = '\0';
            if (!push_tok(TK_WORD, start))
                return -3;
        }
    }

    return 0;
}

/* ========================================================================== */
/* 变量展开                                                                    */
/* ========================================================================== */

/* 往 g_argbuf 里追加 bytes; 放不下返回 0 (调用方把它当"截断", 绝不越界)。 */
static int arg_append(const char *s, uint64_t n)
{
    if (g_argoff + n + 1u > (uint64_t)ARGBUF_SIZE)
        return 0;
    for (uint64_t i = 0; i < n; i++)
        g_argbuf[g_argoff + i] = s[i];
    g_argoff += n;
    g_argbuf[g_argoff] = '\0';
    return 1;
}

static int arg_append_c(char c)
{
    return arg_append(&c, 1u);
}

static int arg_append_u64(uint64_t v)
{
    char     tmp[24];
    int      n = 0;

    if (v == 0u) {
        tmp[n++] = '0';
    } else {
        char rev[24];
        int  r = 0;
        while (v > 0u && r < (int)sizeof rev) {
            rev[r++] = (char)('0' + (int)(v % 10u));
            v /= 10u;
        }
        while (r > 0)
            tmp[n++] = rev[--r];
    }
    return arg_append(tmp, (uint64_t)n);
}

/*
 * 展开一个原始 token (分词产物) 到 g_argbuf, 返回新词的起始指针。
 *   $NAME / ${NAME} -> 变量值 (未定义 = 空);  $? -> 上一条的退出码;
 *   LIT_DOLLAR      -> 字面 '$'。
 * **不做字段切分**: 变量值里即使有空格也仍是一个参数 (阶段 7 的明确简化)。
 * 返回值永远是 NUL 结尾的 (arg_append 每次追加后都会补 NUL), 且不越界。
 */
static const char *expand_word(const char *raw)
{
    const uint64_t start = g_argoff;

    while (*raw != '\0') {
        if ((unsigned char)*raw == LIT_DOLLAR) {
            (void)arg_append_c('$');
            raw++;
            continue;
        }

        if (*raw != '$') {
            (void)arg_append_c(*raw);
            raw++;
            continue;
        }

        raw++;                                  /* 跳过 '$' */
        if (*raw == '?') {
            raw++;
            (void)arg_append_u64((uint64_t)(int64_t)g_last_status);
            continue;
        }
        if (*raw == '{') {
            char     name[MAX_VAR_NAME];
            uint64_t n = 0;
            raw++;
            while (*raw != '\0' && *raw != '}' && n + 1u < (uint64_t)sizeof name)
                name[n++] = *raw++;
            name[n] = '\0';
            if (*raw == '}')
                raw++;
            (void)arg_append(var_get(name), sh_strlen(var_get(name)));
            continue;
        }
        if (is_name_start(*raw)) {
            char     name[MAX_VAR_NAME];
            uint64_t n = 0;
            while (is_name_char(*raw) && n + 1u < (uint64_t)sizeof name)
                name[n++] = *raw++;
            name[n] = '\0';
            (void)arg_append(var_get(name), sh_strlen(var_get(name)));
            continue;
        }

        (void)arg_append_c('$');                /* 裸 '$' 原样保留 */
    }

    /*
     * **必须给这个词留一个 NUL, 并让偏移停在它之后**:
     * arg_append 每次都把 NUL 写在"当前末尾"上 —— 而那个位置正是下一个词的起点,
     * 会被下一个词的首字节覆盖。少这一句, 相邻的词会连成一串 (argv[0] 变成
     * "echohellofromshell..."), 连内建命令都认不出来。
     */
    (void)arg_append_c('\0');

    return &g_argbuf[start];
}

/* ========================================================================== */
/* 解析: simple / pipeline                                                     */
/* ========================================================================== */

struct redir {
    uint8_t     kind;                           /* TK_GT / TK_GTGT / TK_LT */
    const char *path;
};

struct simple {
    const char  *argv[MAX_ARGS + 1];
    int          argc;
    struct redir redirs[MAX_REDIRS];
    int          nredirs;
};

static struct simple g_segs[MAX_PIPE];
static int           g_nsegs;

static const struct token *cur_tok(void)
{
    return (g_tokpos < g_ntoks) ? &g_toks[g_tokpos] : NULL;
}

static int tok_is(int kind)
{
    const struct token *t = cur_tok();
    return (t != NULL && (int)t->kind == kind);
}

/*
 * 收集一条 simple 命令 (assignment/word + redirect*), 直到遇到 '|' / '&&' / '||'
 * / ';' / 行尾。返回值: 0 成功; 正数 = 错误退出码 (语法错误)。
 * 赋值在执行命令**之前**落到 shell 的变量表里 (持续生效 —— 见文件头对简化的说明)。
 */
static int collect_simple(struct simple *s)
{
    char name[MAX_VAR_NAME];

    s->argc = 0;
    s->nredirs = 0;

    for (;;) {
        const struct token *t = cur_tok();

        if (t == NULL || t->kind == TK_PIPE || t->kind == TK_AND ||
            t->kind == TK_OR || t->kind == TK_SEMI)
            break;

        if (t->kind == TK_GT || t->kind == TK_GTGT || t->kind == TK_LT) {
            const uint8_t kind = t->kind;
            g_tokpos++;
            if (!tok_is(TK_WORD)) {
                err_line("syntax error: redirection needs a file name", NULL, NULL, NULL);
                return SH_EXIT_SYNTAX;
            }
            if (s->nredirs >= (int)MAX_REDIRS) {
                err_line("syntax error: too many redirections", NULL, NULL, NULL);
                return SH_EXIT_SYNTAX;
            }
            s->redirs[s->nredirs].kind = kind;
            s->redirs[s->nredirs].path = expand_word(cur_tok()->text);
            s->nredirs++;
            g_tokpos++;
            continue;
        }

        /* WORD: 先看是不是赋值 (只有还没出现命令词时才算) */
        {
            const char *raw = cur_tok()->text;
            const char *value = NULL;
            char        rawcopy[256];

            /*
             * 赋值左值必须是"字面名字=...", 所以这里先看**原始** token:
             * 变量展开只发生在等号右边 (POSIX: `A=$B` 才有意义, `$X=1` 不是赋值)。
             */
            if (s->argc == 0 && sh_copy(rawcopy, sizeof rawcopy, raw) &&
                split_assignment(rawcopy, name, sizeof name, &value)) {
                g_tokpos++;
                var_set(name, expand_word(value));      /* 右值允许 $VAR 展开 */
                continue;
            }
        }

        if (s->argc >= (int)MAX_ARGS) {
            err_line("syntax error: too many arguments", NULL, NULL, NULL);
            return SH_EXIT_SYNTAX;
        }
        s->argv[s->argc++] = expand_word(cur_tok()->text);
        g_tokpos++;
    }

    s->argv[s->argc] = NULL;

    if (s->argc == 0 && s->nredirs > 0) {
        err_line("syntax error: redirection without a command", NULL, NULL, NULL);
        return SH_EXIT_SYNTAX;
    }
    return 0;
}

/* 解析一条管道到 g_segs。返回 0 或错误退出码。 */
static int parse_pipeline(void)
{
    g_nsegs = 0;

    for (;;) {
        int rc;

        if (g_nsegs >= (int)MAX_PIPE) {
            err_line("syntax error: pipeline too long (max 8)", NULL, NULL, NULL);
            return SH_EXIT_SYNTAX;
        }
        rc = collect_simple(&g_segs[g_nsegs]);
        if (rc != 0)
            return rc;
        g_nsegs++;

        if (tok_is(TK_PIPE)) {
            if (g_nsegs == 1 && g_segs[0].argc == 0) {
                err_line("syntax error: '|' without a command", NULL, NULL, NULL);
                return SH_EXIT_SYNTAX;
            }
            g_tokpos++;
            continue;
        }
        break;
    }

    if (g_segs[0].argc == 0 && g_nsegs == 1 && g_segs[0].nredirs == 0)
        return SH_EXIT_OK;                      /* 纯赋值 / 空行 */

    return 0;
}

/* 短路时跳过一条管道 (只扫描不执行、不展开)。 */
static void skip_pipeline(void)
{
    while (g_tokpos < g_ntoks) {
        const uint8_t k = g_toks[g_tokpos].kind;

        if (k == TK_AND || k == TK_OR || k == TK_SEMI)
            break;
        g_tokpos++;
    }
}

/* ========================================================================== */
/* 外部命令的 PATH 解析                                                        */
/* ========================================================================== */

static int exists_regular(const char *path)
{
    struct banix_stat st;

    if (sh_stat(path, &st) != 0)
        return 0;

    return BANIX_S_ISREG(st.st_mode) ? 1 : 0;
}

/*
 * 命令名 -> 可 exec 的路径。
 *   1) 含 '/' -> 原样当路径; 失败再试补 ".bex";
 *   2) 否则在 $PATH (默认 "/bin", 冒号分隔) 的每个目录里试 <dir>/<name> 与
 *      <dir>/<name>.bex。
 * 返回 1 = 找到 (out 是路径), 0 = 没找到。
 */
static int resolve_command(const char *name, char *out, uint64_t cap)
{
    char        cand[MAX_PATH];
    char        path_copy[MAX_VAR_VALUE];
    const char *path;
    uint64_t    i = 0;

    if (sh_has_char(name, '/')) {
        if (exists_regular(name))
            return sh_copy(out, cap, name);
        if (!sh_ends_with(name, ".bex") &&
            sh_build_path(cand, sizeof cand, name, ".bex", NULL) &&
            exists_regular(cand))
            return sh_copy(out, cap, cand);
        return 0;
    }

    path = var_get("PATH");
    if (path[0] == '\0')
        path = "/bin";
    if (!sh_copy(path_copy, sizeof path_copy, path))
        return 0;

    while (path_copy[i] != '\0') {
        char dir[MAX_PATH];
        uint64_t d = 0;

        while (path_copy[i] != '\0' && path_copy[i] != ':') {
            if (d + 1u < (uint64_t)sizeof dir)
                dir[d++] = path_copy[i];
            i++;
        }
        dir[d] = '\0';
        if (path_copy[i] == ':')
            i++;

        {
            const char *sep = (d > 0u && dir[d - 1u] == '/') ? "" : "/";

            if (sh_build_path(cand, sizeof cand, dir, sep, name) && exists_regular(cand))
                return sh_copy(out, cap, cand);

            /* 同一个候选再试补 ".bex" (initramfs 里的可执行就是 *.bex)。 */
            if (!sh_ends_with(name, ".bex") && sh_build_path(cand, sizeof cand, dir, sep, name)) {
                char with_ext[MAX_PATH];

                if (sh_build_path(with_ext, sizeof with_ext, cand, ".bex", NULL) &&
                    exists_regular(with_ext))
                    return sh_copy(out, cap, with_ext);
            }
        }
    }

    return 0;
}

/* ========================================================================== */
/* 内建命令                                                                    */
/* ========================================================================== */

static int is_builtin(const char *name)
{
    return sh_streq(name, "cd") || sh_streq(name, "exit") ||
           sh_streq(name, "pwd") || sh_streq(name, "echo") ||
           sh_streq(name, "help");
}

static int builtin_pwd(int out_fd)
{
    char cwd[MAX_PATH];

    const int64_t n = sh_getcwd(cwd, sizeof cwd);
    if (n < 0) {
        err_line("pwd: ", banix_strerror((int)n), NULL, NULL);
        return SH_EXIT_ERR;
    }

    out_s(out_fd, cwd);
    out_c(out_fd, '\n');
    return SH_EXIT_OK;
}

static int builtin_cd(const char *const argv[], int argc)
{
    const char *dir = (argc > 1) ? argv[1] : "/";
    const int64_t rc = sh_chdir(dir);

    if (rc < 0) {
        err_line("cd: ", dir, ": ", banix_strerror((int)rc));
        return SH_EXIT_ERR;
    }

    return SH_EXIT_OK;
}

/* 参数之间恰好一个空格, 末尾一个换行 (与 user/cmd/echo.c 的语义一致, 便于断言) */
static int builtin_echo(const char *const argv[], int argc, int out_fd)
{
    for (int i = 1; i < argc; i++) {
        if (i > 1)
            out_c(out_fd, ' ');
        out_s(out_fd, argv[i]);
    }
    out_c(out_fd, '\n');
    return SH_EXIT_OK;
}

static int builtin_help(int out_fd)
{
    out_s(out_fd, "builtins: cd [dir] | pwd | echo [args...] | exit [code] | help\n");
    out_s(out_fd, "grammar : list ; and_or && || ; pipeline a | b | c ; redirect > >> <\n");
    out_s(out_fd, "vars    : NAME=value, $NAME, ${NAME}, $?; PATH search (default /bin:/usr/bin)\n");
    out_s(out_fd, "quotes  : 'literal'  \"$expand\"  \\escape\n");
    out_s(out_fd, "note    : no SIGPIPE in phase 7 -- a write to a closed pipe returns\n");
    out_s(out_fd, "          BANIX_EPIPE; head exits 0 when it sees that.\n");
    return SH_EXIT_OK;
}

/* 十进制整数 (允许前导 '-'); 非法返回 0。 */
static int parse_int(const char *s, int *out)
{
    int     neg = 0;
    int     any = 0;
    int64_t v = 0;

    if (*s == '-') {
        neg = 1;
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        any = 1;
        v = v * 10 + (*s - '0');
        if (v > 1000000000)
            v = 1000000000;                         /* 限制一下, 免得溢出 */
        s++;
    }
    if (!any || *s != '\0')
        return 0;

    *out = neg ? -(int)v : (int)v;
    return 1;
}

static int builtin_exit(const char *const argv[], int argc)
{
    int code = g_last_status;                       /* exit 无参 = 上一条的退出码 */

    if (argc > 1 && !parse_int(argv[1], &code)) {
        err_line("exit: ", argv[1], ": numeric argument required", NULL);
        code = SH_EXIT_SYNTAX;
    }

    g_should_exit = 1;
    g_exit_code = code;
    return code;
}

/* 在**父进程**里跑内建命令 (cd/exit/变量赋值必须影响 shell 自身)。 */
static int run_builtin(const struct simple *s)
{
    if (sh_streq(s->argv[0], "pwd"))
        return builtin_pwd(STDOUT_FD);
    if (sh_streq(s->argv[0], "cd"))
        return builtin_cd(s->argv, s->argc);
    if (sh_streq(s->argv[0], "echo"))
        return builtin_echo(s->argv, s->argc, STDOUT_FD);
    if (sh_streq(s->argv[0], "help"))
        return builtin_help(STDOUT_FD);
    if (sh_streq(s->argv[0], "exit"))
        return builtin_exit(s->argv, s->argc);

    return SH_EXIT_ERR;                             /* 不可达 */
}

/* ========================================================================== */
/* 重定向                                                                      */
/* ========================================================================== */

static int redir_open(const struct redir *r)
{
    if (r->kind == TK_LT)
        return (int)sh_open(r->path, (int)BANIX_O_RDONLY, 0u);

    {
        int flags = BANIX_O_CREAT | BANIX_O_WRONLY;

        flags |= (r->kind == TK_GTGT) ? (int)BANIX_O_APPEND : (int)BANIX_O_TRUNC;
        return (int)sh_open(r->path, flags, 0644u);
    }
}

/*
 * 在**孩子**里应用重定向 (exec 之前): 直接占住 0/1 号, 不需要保存/恢复。
 * 多个重定向从左到右应用; 同一个目标 fd 被后一个覆盖时, 关掉前一个 fd 免得漏。
 * 失败返回 -1 (错误已打到 fd 2)。
 */
static int apply_redirs_child(const struct simple *s)
{
    int cur[2] = { -1, -1 };                        /* 分别记录 0/1 上装的是谁 */

    for (int i = 0; i < s->nredirs; i++) {
        const struct redir *r = &s->redirs[i];
        const int target = (r->kind == TK_LT) ? STDIN_FD : STDOUT_FD;
        const int fd = redir_open(r);

        if (fd < 0) {
            err_line(r->path, ": ", banix_strerror(fd), NULL);
            return -1;
        }
        {
            const int64_t d = sh_dup2(fd, target);

            if (d < 0) {
                err_line(r->path, ": dup2: ", banix_strerror((int)d), NULL);
                (void)sh_close(fd);
                return -1;
            }
        }
        if (cur[target] >= 0)
            (void)sh_close(cur[target]);
        cur[target] = fd;
    }

    return 0;
}

/*
 * 在**父进程**里为内建命令临时应用重定向: 保存被覆盖的 0/1, 用完恢复。
 * 失败时把已经改过的恢复原样并返回 -1 (绝不留下半套重定向)。
 */
static int apply_redirs_parent(const struct simple *s, int saved[2])
{
    int cur[2];

    saved[0] = -1;
    saved[1] = -1;
    cur[0] = -1;
    cur[1] = -1;

    for (int i = 0; i < s->nredirs; i++) {
        const struct redir *r = &s->redirs[i];
        const int target = (r->kind == TK_LT) ? STDIN_FD : STDOUT_FD;
        int fd;

        if (saved[target] < 0) {
            const int64_t d = sh_dup(target);
            if (d < 0) {
                err_line("redirect: dup failed: ", banix_strerror((int)d), NULL, NULL);
                goto fail;
            }
            saved[target] = (int)d;
        }

        fd = redir_open(r);
        if (fd < 0) {
            err_line(r->path, ": ", banix_strerror(fd), NULL);
            goto fail;
        }
        if (sh_dup2(fd, target) < 0) {
            err_line(r->path, ": dup2 failed", NULL, NULL);
            (void)sh_close(fd);
            goto fail;
        }
        if (cur[target] >= 0)
            (void)sh_close(cur[target]);
        cur[target] = fd;
    }

    return 0;

fail:
    for (int t = 0; t < 2; t++) {
        if (cur[t] >= 0)
            (void)sh_close(cur[t]);
        if (saved[t] >= 0) {
            (void)sh_dup2(saved[t], t + STDIN_FD);
            (void)sh_close(saved[t]);
            saved[t] = -1;
        }
    }
    return -1;
}

static void restore_redirs_parent(const int saved[2])
{
    for (int t = 0; t < 2; t++) {
        if (saved[t] >= 0) {
            (void)sh_dup2(saved[t], t + STDIN_FD);
            (void)sh_close(saved[t]);
        }
    }
}

/* ========================================================================== */
/* 管道诊断开关 (必须在第一个使用点之前定义)                                    */
/* ========================================================================== */

/*
 * == 阶段 7 真机死锁的现场诊断开关 (默认关闭, 不编入产物) ==
 *
 * `-DSH_TRACE_PIPE` 时, 父进程与每个孩子都会往 **stderr(fd 2)** 打一串单行标记
 * (前缀 `SHP `=父进程, `SHC `=孩子)。它们会和内核的 `sys_fork` / `sys_exec` 行
 * 交错出现在串口上, 于是"某个孩子卡在哪一步"变成可直接读出来的事实 —— 这正是
 * `cat /etc/motd | wc -c` 那次挂死缺的东西: 日志最后一行是 cat 的 exec, 而 tid=4
 * 一次都没进 exec, 光看内核行无法区分"没被 fork 出来" / "没被调度" /
 * "卡在 dup2/close/stat 上" / "卡在 wait 上"。
 *
 * 【宏必须定义在所有使用点之前】—— 它同时被 run_child_segment (较前) 与
 * exec_pipeline (较后) 使用, 所以整块放在这里; 未开启时也要有一条**空宏**, 否则
 * 残留的调用点会变成 implicit declaration (两种构建都必须零警告)。
 */
#if defined(SH_TRACE_PIPE)
static void shp_trace(const char *tag, int v)
{
    char   buf[96];
    size_t n = 0;

    while (*tag != '\0' && n < sizeof buf - 12u)
        buf[n++] = *tag++;
    if (v >= 0) {
        char   num[12];
        size_t k = 0;

        buf[n++] = '=';
        do {
            num[k++] = (char)('0' + (v % 10));
            v /= 10;
        } while (v != 0 && k < sizeof num);
        while (k > 0)
            buf[n++] = num[--k];
    }
    buf[n++] = '\n';
    (void)sh_write(2, buf, n);
}
#define SHP(msg, v) shp_trace(msg, (v))
#else
#define SHP(msg, v) ((void)0)
#endif

/* ========================================================================== */
/* 外部命令: fork + exec                                                       */
/* ========================================================================== */

/* 执行一个**已经解析好**的路径; exec 成功不返回, 失败打错误码并以 126 结束。 */
static __attribute__((noreturn)) void exec_with_path(const char *path, const struct simple *s)
{
    const int64_t r = sh_exec(path, (char *const *)s->argv, (char *const *)NULL);

    err_line(s->argv[0], ": exec: ", banix_strerror((int)r), NULL);
    sh_exit(SH_EXIT_NOEXEC);
}

/*
 * 管道孩子的入口: 自己解析路径。
 * (管道的每一段都在孩子里解析: 这是 POSIX 的观察行为, 而且各段可能带着不同的
 *  变量赋值前缀。单条外部命令则走 run_external —— 它在**父进程**里先解析,
 *  找不到就不 fork, 报错更直接。)
 */
static __attribute__((noreturn)) void exec_or_die(const struct simple *s)
{
    char path[MAX_PATH];

    if (!resolve_command(s->argv[0], path, sizeof path)) {
        err_line(s->argv[0], ": not found", NULL, NULL);
        sh_exit(SH_EXIT_NOTFOUND);
    }

    exec_with_path(path, s);
}

/*
 * 在**孩子**里跑一段 (管道的一段): dup2 好管道端点, 关掉全部原始端点, 应用
 * 重定向, 然后要么 exec (外部命令) 要么跑内建并以它的退出码结束。
 */
static __attribute__((noreturn)) void run_child_segment(int i, int pipes[][2], int nsegs)
{
    SHP("SHC seg start", i);

    if (i > 0) {
        SHP("SHC dup2 stdin seg", i);
        if (sh_dup2(pipes[i - 1][0], STDIN_FD) < 0)
            sh_exit(SH_EXIT_ERR);
    }
    if (i < nsegs - 1) {
        SHP("SHC dup2 stdout seg", i);
        if (sh_dup2(pipes[i][1], STDOUT_FD) < 0)
            sh_exit(SH_EXIT_ERR);
    }

    /* 关掉所有原始管道端点: 不关就拖住 EOF (读者永远等不到结尾)。 */
    for (int j = 0; j < nsegs - 1; j++) {
        (void)sh_close(pipes[j][0]);
        (void)sh_close(pipes[j][1]);
    }
    SHP("SHC original pipes closed seg", i);

    if (apply_redirs_child(&g_segs[i]) < 0)
        sh_exit(SH_EXIT_ERR);

    if (is_builtin(g_segs[i].argv[0])) {
        SHP("SHC builtin (no exec) seg", i);
        sh_exit(run_builtin(&g_segs[i]) & 0xff);
    }

    SHP("SHC exec seg", i);
    exec_or_die(&g_segs[i]);                        /* 不返回 */
}

/* 一个孩子都没 fork 时 (fork 失败) 的收尾: 关掉还开着的端点。 */
static void close_pipes(int pipes[][2], int n)
{
    for (int j = 0; j < n; j++) {
        (void)sh_close(pipes[j][0]);
        (void)sh_close(pipes[j][1]);
    }
}

/* 等一个特定的孩子; 拿到它的裸退出码写进 *status_out。 */
static int wait_for_child(int64_t tid, int *status_out)
{
    int64_t got;

    if (status_out != NULL)
        *status_out = 0;

    for (;;) {
        int status = 0;
        got = sh_wait(&status);
        if (got < 0)
            return (int)got;                        /* ECHILD 等 */
        if (status_out != NULL && got == tid)
            *status_out = status;
        if (got == tid)
            return 0;
    }
}

/*
 * 单条外部命令: **父进程先解析路径** -> fork -> 孩子在 exec 前应用重定向 ->
 * 父进程 wait。
 * 为什么先解析: 命令不存在时能在 fork 之前就报 `sh: xxx: not found` 并返回 127,
 * 不浪费一个孩子, 也让"找不到"这件事由父进程直接决定 (exit code 126/127 语义
 * 不依赖孩子跑没跑起来)。
 */
static int run_external(const struct simple *s)
{
    char     path[MAX_PATH];
    int      status = 0;
    int64_t  pid;

    if (!resolve_command(s->argv[0], path, sizeof path)) {
        err_line(s->argv[0], ": not found", NULL, NULL);
        return SH_EXIT_NOTFOUND;
    }

    pid = sh_fork();

    if (pid < 0) {
        err_line("fork: ", banix_strerror((int)pid), NULL, NULL);
        return SH_EXIT_ERR;
    }

    if (pid == 0) {
        if (apply_redirs_child(s) < 0)
            sh_exit(SH_EXIT_ERR);
        exec_with_path(path, s);                    /* 不返回 */
    }

    {
        const int rc = wait_for_child(pid, &status);

        if (rc < 0) {
            err_line("wait: ", banix_strerror(rc), NULL, NULL);
            return SH_EXIT_ERR;
        }
    }

    return status & 0xff;
}

/* ========================================================================== */
/* 执行一条管道                                                                */
/* ========================================================================== */

static int exec_pipeline(void)
{
    int pipes[MAX_PIPE > 1 ? MAX_PIPE - 1 : 1][2];
    int64_t tids[MAX_PIPE];
    int     status_last = 0;

    /* 单段 */
    if (g_nsegs == 1) {
        const struct simple *s = &g_segs[0];

        if (s->argc == 0)
            return SH_EXIT_OK;                      /* 纯赋值: collect 阶段已生效 */

        /* 内建命令 (没有管道) 在父进程里跑: cd/exit 必须影响 shell 自身。 */
        if (is_builtin(s->argv[0])) {
            int saved[2];
            int rc;

            if (apply_redirs_parent(s, saved) < 0)
                return SH_EXIT_ERR;
            rc = run_builtin(s);
            restore_redirs_parent(saved);
            return rc;
        }

        return run_external(s);
    }

    /*
     * 多段: cd/exit 在管道里没有意义 (它们只影响子进程, 用户会以为生效了),
     * 与其静默无效, 不如明确报错。
     */
    for (int i = 0; i < g_nsegs; i++) {
        const struct simple *s = &g_segs[i];

        if (s->argc > 0 && (sh_streq(s->argv[0], "cd") || sh_streq(s->argv[0], "exit"))) {
            err_line(s->argv[0], ": cannot be used in a pipeline", NULL, NULL);
            return SH_EXIT_SYNTAX;
        }
    }

    for (int j = 0; j < g_nsegs - 1; j++) {
        const int64_t r = sh_pipe(pipes[j]);

        if (r < 0) {
            err_line("pipe: ", banix_strerror((int)r), NULL, NULL);
            close_pipes(pipes, j);
            return SH_EXIT_ERR;
        }
        SHP("SHP pipe", j);
    }

    /*
     * [关键·顺序] **先把 N 段全部 fork 出来**, 之后父进程才关端点、才 wait。
     *
     * 反过来 (fork 一段就 wait) 是管道最经典的死锁: 上游读过半就开始往管道里写,
     * 而**下游的读者还没被 fork 出来**, 于是写满管道缓冲后上游阻塞、父进程又在
     * 等这个永远不结束的孩子 —— 双方都停, 机器没有任何输出。真机现场就是它:
     *   `cat /etc/motd | wc -c` -> 左侧 cat 起来了, 右侧 wc 从未被 exec。
     * 所以这条顺序不是风格问题, 是正确性 (见 run_tests.ps1 里对应的变异体)。
     */
    for (int i = 0; i < g_nsegs; i++) {
        SHP("SHP fork seg", i);
        const int64_t pid = sh_fork();

        if (pid < 0) {
            err_line("fork: ", banix_strerror((int)pid), NULL, NULL);
            /* 已经 fork 出来的孩子会自己跑完; 这里关掉端点并回收它们。 */
            close_pipes(pipes, g_nsegs - 1);
            for (int k = 0; k < i; k++) {
                int st = 0;
                (void)wait_for_child(tids[k], &st);
            }
            return SH_EXIT_ERR;
        }

        if (pid == 0)
            run_child_segment(i, pipes, g_nsegs);       /* 不返回 */

        tids[i] = pid;
        SHP("SHP forked pid", (int)pid);

#ifdef SH_MUT_TASK64_FORK_THEN_WAIT
        /*
         * 变异构建 (仅宿主测试): 故意退化成"fork 一段就 wait" —— 也就是真机死锁的
         * 现场。宿主测试的顺序断言 (第 1 次 wait 之前必须已经 fork 了 N 次) 必须变红。
         */
        {
            int st = 0;

            SHP("SHP (mutant) wait seg", i);
            (void)wait_for_child(pid, &st);
            if (i == g_nsegs - 1)
                status_last = st;
        }
#endif
    }

    /*
     * [关键] 父进程关闭**全部**管道端点。
     * 少关任何一个写端 -> 下游读端永远等不到 EOF (`cat | wc` 挂死)。
     * 变异构建 SH_MUT_TASK54_LEAK_WRITE_END 会故意跳过写端的关闭, 用来证明
     * 宿主机测试里"父进程关了两端"的断言真的有效 (那条测试会变红)。
     */
    for (int j = 0; j < g_nsegs - 1; j++) {
        (void)sh_close(pipes[j][0]);
#ifndef SH_MUT_TASK54_LEAK_WRITE_END
        (void)sh_close(pipes[j][1]);
#endif
    }
    SHP("SHP all pipes closed nsegs", g_nsegs);

#ifndef SH_MUT_TASK64_FORK_THEN_WAIT
#ifdef SH_MUT_TASK64_WAIT_IN_ORDER
    /* 变异构建 (仅宿主测试): 变回"按 tid 逐个等" —— 见下面正常路径的注释 */
    for (int i = 0; i < g_nsegs; i++) {
        int st = 0;
        int rc;

        SHP("SHP wait seg", i);
        rc = wait_for_child(tids[i], &st);

        if (rc < 0) {
            err_line("wait: ", banix_strerror(rc), NULL, NULL);
            return SH_EXIT_ERR;
        }
        if (i == g_nsegs - 1)
            status_last = st;
    }
#else
    /*
     * [等待全部孩子] 收满 N 次, 按 tid 归位。
     *
     * 为什么**不能**按 tid 逐个等: `SYS_wait(251)` 的语义是"**任意一个**孩子"
     * (见 proc.c 的注释: 回收条件只有 parent_id == 自己 && state == KT_DEAD),
     * 不是 waitpid 那种"只等指定 pid"。如果最后一段先退出、并被前一次的 wait 收走,
     * 再按 tid 去等它就会拿到 **ECHILD** —— 那一段的退出码就再也拿不回来了, 管道
     * 还会被误判成失败。所以这里按"收满 N 个"来驱动, 谁先出来都不影响结果。
     */
    {
        int statuses[MAX_PIPE];
        int done[MAX_PIPE];
        int reaped = 0;
        int stray  = 0;

        for (int i = 0; i < g_nsegs; i++) {
            statuses[i] = 0;
            done[i]     = 0;
        }

        while (reaped < g_nsegs) {
            int           st  = 0;
            const int64_t got = sh_wait(&st);
            int           matched = 0;

            if (got < 0) {
                err_line("wait: ", banix_strerror((int)got), NULL, NULL);
                return SH_EXIT_ERR;
            }

            for (int k = 0; k < g_nsegs; k++) {
                if (done[k] == 0 && tids[k] == got) {
                    statuses[k] = st;
                    done[k]     = 1;
                    reaped++;
                    matched     = 1;
                    break;
                }
            }

            /*
             * 收到了不属于本管道的 tid: SYS_wait 只回收 parent_id == 自己的孩子,
             * 所以这不该发生 —— 但不设上限的话就会变成一个永不退出的循环。有界失败。
             */
            if (matched == 0 && ++stray > g_nsegs) {
                err_line("wait: unexpected child tid", NULL, NULL, NULL);
                return SH_EXIT_ERR;
            }
        }

        status_last = statuses[g_nsegs - 1];        /* 管道 = 最后一段的退出码 */
        SHP("SHP status_last", status_last);
    }
#endif
#endif

    return status_last & 0xff;
}

/* 一条 and-or 链: pipeline (('&&' | '||') pipeline)* */
static int exec_andor(void)
{
    int rc = parse_pipeline();

    if (rc != 0)
        return rc;

    rc = exec_pipeline();
    g_last_status = rc;                 /* $? 在执行下一条命令之前就更新 */

    for (;;) {
        const struct token *t = cur_tok();
        int op;

        if (t == NULL || (t->kind != TK_AND && t->kind != TK_OR))
            break;
        op = (int)t->kind;
        g_tokpos++;

        /* `a &&` / `a && && b` / `a || | b`: 操作符后面必须真的跟一条管道 */
        {
            const struct token *nxt = cur_tok();

            if (nxt == NULL || nxt->kind == TK_AND || nxt->kind == TK_OR ||
                nxt->kind == TK_SEMI || nxt->kind == TK_PIPE) {
                err_line("syntax error: unexpected ", (op == TK_AND) ? "&&" : "||",
                         " without a command", NULL);
                return SH_EXIT_SYNTAX;
            }
        }

        if (op == TK_AND && rc != 0) {
            skip_pipeline();
            continue;
        }
        if (op == TK_OR && rc == 0) {
            skip_pipeline();
            continue;
        }

        rc = parse_pipeline();
        if (rc != 0)
            return rc;
        rc = exec_pipeline();
        g_last_status = rc;
    }

    return rc;
}

/* 顶层: and_or ((';' | '\n') and_or)* —— 这里只有 ';' (换行在模式层切行) */
static int exec_line_tokens(void)
{
    int rc = SH_EXIT_OK;

    for (;;) {
        rc = exec_andor();
        g_last_status = rc;

        if (g_should_exit)
            return rc;

        if (tok_is(TK_SEMI)) {
            g_tokpos++;
            continue;
        }
        if (g_tokpos >= g_ntoks)
            return rc;

        /* 解析器没消费完却不是 ';' -> 语法错误 (例如 `a && && b`) */
        err_line("syntax error near unexpected token", NULL, NULL, NULL);
        return SH_EXIT_SYNTAX;
    }
}

static int run_line(const char *line)
{
    const int t = tokenize(line);

    if (t == -1) {
        err_line("syntax error: unterminated quote", NULL, NULL, NULL);
        return SH_EXIT_SYNTAX;
    }
    if (t == -2) {
        err_line("syntax error: '&' is not supported (no background jobs)", NULL, NULL, NULL);
        return SH_EXIT_SYNTAX;
    }
    if (t == -3) {
        err_line("syntax error: line too complex (token buffer full)", NULL, NULL, NULL);
        return SH_EXIT_SYNTAX;
    }

    if (g_ntoks == 0)
        return SH_EXIT_OK;                          /* 空行 / 注释行 */

    g_argoff = 0;

    return exec_line_tokens();
}

/* ========================================================================== */
/* 模式 1: 脚本                                                               */
/* ========================================================================== */

/* 文件最后一行没有 '\n' 也要执行; 超长行报错并丢弃该行的多余部分 (绝不越界)。 */
static int run_script(const char *path)
{
    const int64_t fd = sh_open(path, (int)BANIX_O_RDONLY, 0u);

    if (fd < 0) {
        err_line(path, ": ", banix_strerror((int)fd), NULL);
        return SH_EXIT_ERR;
    }

    uint64_t len = 0;
    int      overflow = 0;
    int      rc = SH_EXIT_OK;
    char     buf[128];

    for (;;) {
        const int64_t n = sh_read((int)fd, buf, sizeof buf);

        if (n == BANIX_EAGAIN) {
            (void)sh_sched_yield();
            continue;
        }
        if (n < 0) {
            err_line(path, ": read: ", banix_strerror((int)n), NULL);
            rc = SH_EXIT_ERR;
            break;
        }
        if (n == 0)
            break;                                  /* EOF */

        for (int64_t i = 0; i < n; i++) {
            const char c = buf[i];

            if (c == '\r')
                continue;                           /* CRLF: 丢掉 '\r' */

            if (c == '\n') {
                if (overflow) {
                    err_line(path, ": line too long (max ",
                             "511 chars)", NULL);
                    rc = SH_EXIT_ERR;
                } else {
                    g_linebuf[len] = '\0';
                    rc = run_line(g_linebuf);
                }
                len = 0;
                overflow = 0;

                if (g_should_exit)
                    goto done;
                continue;
            }

            if (len + 1u >= MAX_LINE) {
                overflow = 1;                       /* 丢字符, 但不越界 */
                continue;
            }
            g_linebuf[len++] = c;
        }
    }

    /* 结尾没有换行的最后一行照样执行 */
    if (!g_should_exit && !overflow && len > 0u) {
        g_linebuf[len] = '\0';
        rc = run_line(g_linebuf);
    }

done:
    (void)sh_close((int)fd);
    return rc;
}

/* ========================================================================== */
/* 模式 2: 交互                                                               */
/* ========================================================================== */

/*
 * 逐字节读 fd 0。回显/退格擦除由内核 console_in_push 做完, 所以这里:
 *   - 不再回显;
 *   - 退格只在自己的行缓冲里删一个字符 (保持缓冲与屏幕一致);
 *   - 内核的 console 读会"分段睡眠 + 重新 poll", 超时才回 EAGAIN, 于是这里
 *     让出 CPU 后重试即可, 不会把 CPU 跑满。
 */
static int run_interactive(void)
{
    int rc = SH_EXIT_OK;

    /*
     * 一次性提示. 这是 Banix 自己的 .bex shell (PATH 默认 /bin), 而真实 Ubuntu
     * 用户态在 ext2 磁盘上, 挂载点是 /usr/bin. 没有这两行, 用户看到
     * "sh: python3: not found" 会以为程序没装 —— 这个误解在坐标轴上出现过多次.
     * 只提示入口, 不改变任何行为 (脚本模式不会走到这里).
     */
    out_s(STDOUT_FD,
          "Banix native shell (.bex). builtins: cd pwd echo exit help\n"
          "PATH=/bin:/usr/bin  (Linux programs: bash python3 gcc curl wget pip)\n"
          "try: pip --version   |   bash -c 'python3 -V'\n"
          "quit: Ctrl-A then X\n");

    for (;;) {
        uint64_t len = 0;

        /*
         * 提示符 = "<cwd> banix$ " —— 让 `cd` 的效果**立刻可见**。
         * 旧版只打固定串 `banix$ `, 所以 cd 之后提示符毫无变化, 看起来像"cd 没生效"。
         *
         * sh_getcwd 成功时返回写入长度(含 NUL, 恒 >= 1), 失败返回负错误码。
         * 只在 n > 0 时打路径; 失败就退回不含路径的 PROMPT —— 绝不显示半个路径,
         * 也不因为取目录失败而让提示符消失(否则用户会以为 shell 挂了)。
         */
        {
            char          cwdbuf[256];
            const int64_t cn = sh_getcwd(cwdbuf, sizeof cwdbuf);

            out_s(STDOUT_FD, "banix:");
            if (cn > 0)
                out_s(STDOUT_FD, cwdbuf);
            out_s(STDOUT_FD, "$ ");
        }

        for (;;) {
            char          c = '\0';
            const int64_t n = sh_read(STDIN_FD, &c, 1u);

            if (n == BANIX_EAGAIN) {
                (void)sh_sched_yield();
                continue;
            }
            if (n < 0) {
                err_line("stdin: ", banix_strerror((int)n), NULL, NULL);
                return SH_EXIT_ERR;
            }
            if (n == 0) {                           /* EOF: 正常收尾 */
                out_c(STDOUT_FD, '\n');
                return rc;
            }

            if (c == '\r')
                continue;                           /* 回车归一 (内核通常已归一) */

            if (c == '\n')
                break;                              /* 内核已回显换行, 不重复打 */

            if (c == '\b' || c == 0x7F) {           /* 内核已回显 "\b \b" */
                if (len > 0u)
                    len--;
                continue;
            }

            if (len + 1u >= MAX_LINE)
                continue;                           /* 行满: 静默丢弃 (内核已回显) */
            g_linebuf[len++] = c;
        }

        g_linebuf[len] = '\0';
        rc = run_line(g_linebuf);

        if (g_should_exit)
            return rc;
    }
}

/* ========================================================================== */

static void shell_init(void)
{
    g_should_exit = 0;
    g_exit_code = SH_EXIT_OK;
    g_last_status = 0;
    g_argoff = 0;

    for (int i = 0; i < (int)MAX_VARS; i++)
        g_vars[i].used = 0;

    /*
     * PATH: /bin 在前 (原生 .bex 不被磁盘上的同名 ELF 抢走, p6/p7 smoke 的
     * 行为逐字不变), /usr/bin 在后 (Ubuntu 用户态: bash/python3/gcc/curl/...).
     *
     * 只写 /bin 是历史遗留: 那时磁盘还不存在, 结果用户每敲一个 Linux 程序都是
     * "not found" —— 看起来像程序没装, 实际是 PATH 没覆盖 /usr/bin.
     */
    var_set("PATH", "/bin:/usr/bin");
}

/*
 * argc/argv/envp 由 user/lib/start.S 按 SysV 进程入口布局从初始栈上取出后传入。
 * 脚本模式要求内核能把 argv 传过来 (`sh /bin/p6-smoke.sh`); 拿不到 argv 时退化为
 * 交互模式 —— 那是唯一安全的解释。
 */
int main(int argc, char **argv, char **envp)
{
    (void)envp;

    shell_init();

    int rc;

    if (argc > 1 && argv != NULL && argv[1] != NULL)
        rc = run_script(argv[1]);                   /* 脚本模式: 不读键盘 */
    else
        rc = run_interactive();

    if (g_should_exit)
        rc = g_exit_code;                           /* 脚本里 `exit N` 立即生效 */

    sh_exit(rc & 0xff);
}