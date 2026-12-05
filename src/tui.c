#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE 1
#include "flywheel.h"
#include "image.h"
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <limits.h>
#include <signal.h>
#include <wchar.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#ifdef __APPLE__
#include <libproc.h>
#endif

/* claude-code-style TUI v4 (Mica / libvterm & xterm compatible):
   - structured transcript buffer with atomic full-viewport rendering
     inside Mica synchronized output frames (CSI ?2026h / ?2026l)
   - collapsed Bash(...) command blocks by default; click (SGR mouse ?1000h/?1006h)
     or press ^O to expand/collapse in place
   - mouse wheel + PageUp/PageDown smooth transcript scrolling
   - /mouse turns mouse reporting off so the terminal can select text again;
     /copy puts the last reply on the clipboard (pbcopy, or OSC 52 over SSH)
   - ^V, or a paste that brings no text, attaches the clipboard picture; a click
     on an image (or /preview) shows it with Quick Look or xdg-open
   - interactive Claude-Code-style modal menu for bash approvals & multi-choice
     prompts (↑↓ + Enter, 1-9, y/a/n shortcuts, or mouse click)
   - rounded input box + slash menu below it + status bar pinned at bottom
   - UTF-8 / emoji width via wcwidth(), soft-wrapped input (up to 4 visible rows)
   - Alt+Enter (and Shift+Enter where the terminal sends it) multiline
   - bracketed paste (?2004h) taken literally, with [paste#N] collapse
   - SIGWINCH live resize with full transcript re-wrap; Esc aborts streams
   - the terminal is restored when a signal or a crash ends the process */

static struct termios saved_t;
static int rows = 24, cols = 80;
static char status[256] = "ready";
static volatile sig_atomic_t raw_on;   /* saved_t holds the mode to restore */
static volatile sig_atomic_t tui_up;   /* escape modes may be on */
static pid_t tui_pid;
static bool working;
static bool mouse_on = true;      /* mouse reporting wanted; toggled by /mouse */
/* one message (collapsed pastes expanded) may hold this much; anything larger
   is refused whole, with a notice in the status bar */
#define INPUT_MAX (1u << 20)
static char *inbuf;               /* grows on demand, NUL-terminated */
static size_t incap;
static int ilen, icur;
static char notice[96];           /* replaces the status bar until the next key */
static volatile sig_atomic_t g_resized = 0;

#define MAXHIST 128

static void handle_key(unsigned char ch, bool busy);
static void drain_queue(void);
static void tui_pump(void);
static void preview_image(const ImagePart *p);
static void chat_request(bool begin, void *ud);
static void chat_first(void *ud);
static bool plan_key_wanted(int key);
static void plan_key(int key);
static bool card_keys_on(void);
static bool resume_offer(void);
static void done_card(void);
static int stuck_waiting(void);
static void stuck_open(int i);
static void orch_resume(void);
static void orch_stop(void);
static char *HIST[MAXHIST];
static int hist_n, hpos = -1;

typedef struct {
    char *text;
    size_t len;
    char tok[48];                 /* what stands for text in the input box */
} Paste;
static Paste *pastes;
static int npastes, cap_pastes;

/* bracketed paste being received */
#define PASTE_END "\033[201~"
#define PASTE_IDLE_S 3.0          /* silence after which a lost end marker is assumed */
static bool pasting, paste_discard, paste_over;
/* a text dialog takes a paste as text: where it goes, and that one has landed */
static struct { char *buf; size_t *n, cap; } paste_sink;
static bool paste_landed;
/* a paste stopped without its end marker: later bytes may still be pasted ones,
   so approvals are locked until the marker, Esc or ^C arrives */
static bool paste_suspect;
static bool paste_empty;          /* the one just ended brought no byte at all */
static char *pbuf;
static size_t plen, pcap;
static char ptail[6];             /* last bytes seen, to find the end marker */
static double plast;

/* message queue for input typed while the agent is busy */
#define QMAX 8
static char *qmsg[QMAX];
static char *qscan[QMAX];         /* the same, as typed: pastes still collapsed */
static int qn;
static bool qheld;                /* one was not sent: the rest wait for the user */
static Images pending;            /* attached, waiting for the next message */
static bool want_exit;

/* what the chat's viewport shows instead of the transcript */
enum { VIEW_NONE, VIEW_BOARD, VIEW_TASK };

/* /plan and the plan being run (design/orchestration.md 3, 4, 7) */
static struct {
    Run *draft_run; Plan *draft;       /* a plan that waits for the owner's start */
    bool viewing;                      /* its view is open */
    Run *run; Sched *sched;            /* the one being run */
    Run *planning;                     /* planner_run is on it */
    int drafts;                        /* goal drafts shown so far */
    SchedStatus st;
    SchedEngine engine; bool has_engine;
    char ids[PLAN_MAX_TASKS][8]; int n;
    int seen[PLAN_MAX_TASKS];          /* the state last reported, plus 1 */
    double tps[PLAN_MAX_TASKS];        /* of each task's last turn */
    unsigned long long asked, belled;  /* questions shown, needs rung for */
    bool belled_paused, told_paused, told_done;
    bool light;                        /* the light list is open */
    bool stepping, dirty;
    int key_next;                      /* pressed while a step ran */
    bool card;                         /* the done plan's keys are on */
    bool final_tried;                  /* it did not run: not again by itself */
    unsigned long long told_stuck;
    char doing[80];                    /* the scheduler's step now running */
    char note[200];                    /* a warning that stays: the preflight */
    double next;
    int view, sel, vscroll;            /* ctrl-b board, a task's detail; its task */
    bool from_board;                   /* the detail came from the board */
    bool has_pick; int pick;           /* a dot of the strip, picked with ←→ */
    double started[PLAN_MAX_TASKS];    /* when each running task began */
    long ptok[PLAN_MAX_TASKS];         /* the prompt of its last turn */
    long ctx_limit;                    /* the worker model's window, 0 unknown */
} orch;

static const struct { const char *cmd, *desc; } SLASH[] = {
    {"/init",   "write .flywheel.md project notes + check engine"},
    {"/clear",  "clear conversation and screen"},
    {"/model",  "switch model (/model NAME) · /models: roles, engines"},
    {"/allow",  "list this project's permission rules"},
    {"/status", "engine, model, profile, conversation size"},
    {"/paste",  "attach the clipboard image (also ^V)"},
    {"/preview", "show an attached image (/preview N)"},
    {"/copy",   "copy the last reply to the clipboard"},
    {"/mouse",  "mouse on/off (off: select text natively)"},
    {"/help",   "keys, mouse, and commands"},
    {"/plan",   "plan a task and run it (/plan GOAL)"},
    {"/lanes",  "tasks run at once, 1-4 (/lanes N)"},
    {"/exit",   "quit flywheel"},
    {"/quit",   "quit flywheel"},
    {NULL, NULL}
};

#define MENU_MAX 16               /* room for every slash command */

/* ---------- structured transcript ---------- */

typedef enum {
    T_RAW,     /* banner, events, slash output (may contain ANSI SGR) */
    T_USER,    /* user prompt */
    T_THINK,   /* dimmed model reasoning */
    T_TEXT,    /* assistant answer text */
    T_TOOL,    /* collapsible Bash(cmd) + output */
    T_IMAGE    /* an image of a sent message; a click previews it */
} ItemKind;

typedef struct {
    ItemKind kind;
    char *text;         /* T_RAW / T_USER / T_THINK / T_TEXT, or detail for T_TOOL */
    size_t len, cap;
    char *out;          /* T_TOOL output (NULL while running) */
    char tname[16];     /* T_TOOL: "Bash" | "Write" | "Edit" */
    bool expanded;      /* T_TOOL collapse state (default false) */
    bool done;          /* T_TOOL finished / T_THINK closed */
    double t0, t1;      /* T_THINK timing */
    ImagePart img;      /* T_IMAGE: our copy, the message may be cut or dropped */
} TItem;

static TItem *items = NULL;
static int nitems = 0, cap_items = 0;
static int scroll_off = 0;       /* 0 = pinned at bottom; >0 = scrolled up N rows */
static int max_scroll = 0;
static int row_tool_idx[512];    /* screen row (0-based) -> tool item index, or -1 */
static int slash_menu_top = -1;  /* screen row (0-based) where slash menu starts */
#define CHIP_ROWS 4               /* more pending images than this are counted */
static int chip_top = -1, chip_cnt;   /* screen rows of the pending-image chips */
static int slash_menu_cnt = 0;
static int slash_menu_off = 0;   /* first command shown when not all fit */

/* active modal menu (approval / multi-choice), NULL when normal input box is shown */
typedef struct {
    const char *title;
    const char *body;         /* e.g. command text, optional */
    const char *prompt;       /* e.g. "Do you want to proceed?" */
    const char **opts;
    int nopts;
    int sel;
    int opt_row_start;        /* 0-based screen row of option 0 (for mouse click) */
    bool approval;            /* every option but the last one grants something */
    int body_scroll, body_vis, body_total, body_w;
    int body_seen;            /* body lines 0..body_seen-1 have been on screen */
    const char *footer;       /* the bottom line, in place of the menu's own */
} Modal;

static Modal *active_modal = NULL;
/* a choice of keys is awaited: this stands in the input box, whose text stays */
static const char *key_hint = NULL;

static int menu_sel = 0;
static bool menu_dismissed = false;
static int sync_depth = 0;

/* Live session & task telemetry */
static struct {
    int sess_turns, sess_calls, sess_toks;
    int last_ptoks;
    int ctx_limit;          /* from /models context_length, default 262144 */
    double sess_secs;
    double last_tps;
    int task_turns, task_calls, task_toks;
    int stream_chunks;      /* live token estimate while streaming current turn */
    struct timespec task_t0;
    const char *phase;      /* "thinking" | "writing" | "bash" */
    int spin;
    AgentStats last_final;
    bool has_final;
    char proj_name[128];
    char git_branch[128];
} g_stat = { .ctx_limit = 262144, .phase = "working" };

static const char *SPIN_FRAMES[] = {
    "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"
};

static double mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void fmt_toks(int n, char *out, size_t cap) {
    if (n >= 1000000) snprintf(out, cap, "%.1fM", n / 1e6);
    else if (n >= 1000) snprintf(out, cap, "%.1fk", n / 1e3);
    else snprintf(out, cap, "%d", n);
}

/* ---------- untrusted text ---------- */

static int utf8_cell_width(const char *s, int max, int *blen);

/* single-line variant into a fixed buffer */
static const char *clean_line_x(char *dst, size_t cap, const char *s, bool strict) {
    char *c = clean_text(s, false, strict);
    for (char *p = c; *p; p++) if (*p == '\n' || *p == '\t') *p = ' ';
    snprintf(dst, cap, "%s", c);
    free(c);
    return dst;
}

static const char *clean_line(char *dst, size_t cap, const char *s) {
    return clean_line_x(dst, cap, s, false);
}

/* bytes of s that fit in width terminal cells */
static int fit_bytes(const char *s, int width) {
    int len = (int)strlen(s), i = 0, w = 0;
    while (i < len) {
        int bl = 0;
        w += utf8_cell_width(s + i, len - i, &bl);
        if (w > width) break;
        i += bl > 0 ? bl : 1;
    }
    return i;
}

static void detect_project_meta(void) {
    const char *base = strrchr(g_cfg.cwd, '/');
    clean_line(g_stat.proj_name, sizeof g_stat.proj_name,
               (base && base[1]) ? base + 1 : g_cfg.cwd);
    g_stat.git_branch[0] = 0;
    int code;
    char *br = run_bash_status("git rev-parse --abbrev-ref HEAD 2>/dev/null", g_cfg.cwd, 2, &code);
    if (br) {
        char *nl = strchr(br, '\n');
        if (nl) *nl = 0;
        /* anything but exit 0 leaves an error or timeout text, not a name */
        if (!code && *br && strcmp(br, "HEAD") && strcmp(br, "(no output)")) {
            clean_line(g_stat.git_branch, 61, br);
        }
        free(br);
    }
}

static void on_winch(int sig) { (void)sig; g_resized = 1; }

static void begin_sync(void) {
    if (sync_depth++ == 0) fputs("\033[?2026h", stdout);
}
static void end_sync(void) {
    if (sync_depth > 0 && --sync_depth == 0) {
        fputs("\033[?2026l", stdout);
        fflush(stdout);
    }
}

static TItem *item_new(ItemKind kind) {
    if (nitems == cap_items) {
        cap_items = cap_items ? cap_items * 2 : 32;
        items = realloc(items, (size_t)cap_items * sizeof(TItem));
    }
    TItem *it = &items[nitems++];
    memset(it, 0, sizeof *it);
    it->kind = kind;
    return it;
}

static void item_append(TItem *it, const char *s) {
    if (!s || !*s) return;
    size_t sl = strlen(s);
    if (it->len + sl + 1 > it->cap) {
        size_t nc = it->cap ? it->cap * 2 : 256;
        while (nc < it->len + sl + 1) nc *= 2;
        it->text = realloc(it->text, nc);
        it->cap = nc;
    }
    memcpy(it->text + it->len, s, sl);
    it->len += sl;
    it->text[it->len] = 0;
}

static void transcript_clear(void) {
    for (int i = 0; i < nitems; i++) {
        free(items[i].text);
        free(items[i].out);
        image_part_free(&items[i].img);
    }
    nitems = 0;
    scroll_off = 0;
}

/* ---------- UTF-8 helpers ---------- */

static int utf8_cell_width(const char *s, int max, int *blen) {
    if (max <= 0 || !*s) { *blen = 0; return 0; }
    unsigned char c = (unsigned char)s[0];
    if (c < 0x80) { *blen = 1; return c < 0x20 ? 0 : 1; }
    mbstate_t st;
    memset(&st, 0, sizeof st);
    wchar_t wc = 0;
    size_t r = mbrtowc(&wc, s, (size_t)max, &st);
    if (r == (size_t)-1 || r == (size_t)-2 || r == 0) { *blen = 1; return 1; }
    *blen = (int)r;
    if (wc == 0xFE0F || wc == 0xFE0E || wc == 0x200D) return 0;
    int w = wcwidth(wc);
    if (w < 0) w = 1;
    return w;
}

static int utf8_prev(const char *s, int pos) {
    if (pos <= 0) return 0;
    pos--;
    while (pos > 0 && (((unsigned char)s[pos]) & 0xC0) == 0x80) pos--;
    return pos;
}

static int utf8_next(const char *s, int len, int pos) {
    if (pos >= len) return len;
    pos++;
    while (pos < len && (((unsigned char)s[pos]) & 0xC0) == 0x80) pos++;
    return pos;
}

/* ---------- terminal mode ---------- */

#define MOUSE_ON_SEQ  "\033[?1000h\033[?1006h"
#define MOUSE_OFF_SEQ "\033[?1006l\033[?1000l"

/* the modifier that makes the terminal select text while it reports the mouse */
static const char *select_key(void) {
    const char *t = getenv("TERM_PROGRAM");
    if (t && !strcmp(t, "Apple_Terminal")) return "Fn";
    if (t && !strcmp(t, "iTerm.app")) return "Option";
    return "Shift (iTerm2: Option, Terminal: Fn)";
}

static void term_raw(bool on) {
    if (on && !raw_on) {
        tcgetattr(0, &saved_t);
        struct termios t = saved_t;
        t.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
        t.c_iflag &= ~(IXON | ICRNL);
        t.c_cc[VMIN] = 0; t.c_cc[VTIME] = 1;
        raw_on = true;   /* before the change: a signal from here on must undo it */
        tcsetattr(0, TCSANOW, &t);
        /* bracketed paste + SGR click/wheel mouse reporting */
        fputs("\033[?2004h", stdout);
        if (mouse_on) fputs(MOUSE_ON_SEQ, stdout);
        fflush(stdout);
    } else if (!on && raw_on) {
        fputs(MOUSE_OFF_SEQ "\033[?2004l", stdout);
        fflush(stdout);
        tcsetattr(0, TCSANOW, &saved_t);
        raw_on = false;
    }
}

/* CAN drops a half-written sequence; then sync, link, colors, mouse, paste,
   alternate screen and hidden cursor (a command writing to /dev/tty can leave
   those), scroll region, and the cursor to the last row. A pty nobody reads
   must not keep us alive: never block, and give up after half a second. */
static void modes_off(void) {
    static const char off[] = "\030\033[?2026l\033]8;;\033\\\033[0m" MOUSE_OFF_SEQ
                              "\033[?2004l\033[?1047l\033[?7h\033[?25h\033[r\033[999;1H\n";
    int fl = fcntl(1, F_GETFL);
    if (fl < 0) return;
    fcntl(1, F_SETFL, fl | O_NONBLOCK);
    size_t at = 0;
    for (int stalls = 0; at < sizeof off - 1 && stalls < 10;) {
        ssize_t w = write(1, off + at, sizeof off - 1 - at);
        if (w > 0) { at += (size_t)w; continue; }
        stalls++;
        struct pollfd p = {.fd = 1, .events = POLLOUT};
        poll(&p, 1, 50);
    }
    fcntl(1, F_SETFL, fl);   /* the shell shares this open file */
}

/* A fatal signal: turn every mode off, then die of the same signal. Only
   async-signal-safe calls (proc_listchildpids is a bare system call). */
static void on_fatal(int sig) {
    if (getpid() == tui_pid) {   /* not a forked child that has not exec'd yet */
        /* workers sweep their own commands on SIGINT: not to be killed outright */
        pid_t worker[LANES_MAX];
        int workers = orch.sched ? sched_worker_pids(orch.sched, worker, LANES_MAX) : 0;
        for (int i = 0; i < workers; i++) kill(worker[i], SIGINT);
#ifdef __APPLE__
        if (sig == SIGTERM || sig == SIGHUP) {
            /* each tool command leads its own group, so it would outlive us */
            pid_t kid[64] = {0};
            proc_listchildpids(tui_pid, kid, sizeof kid);
            for (size_t i = 0; i < sizeof kid / sizeof *kid; i++) {
                bool is_worker = false;
                for (int w = 0; w < workers; w++) is_worker = is_worker || kid[i] == worker[w];
                if (!is_worker && kid[i] > 1 && getpgid(kid[i]) == kid[i]) killpg(kid[i], SIGKILL);
            }
        }
#endif
        /* In the background the terminal is someone else's by now. An error
           (a dead or foreign tty) restores anyway. */
        pid_t fg = tcgetpgrp(0);
        if (fg < 0 || fg == getpgrp()) {
            if (raw_on) tcsetattr(0, TCSANOW, &saved_t);
            if (tui_up) modes_off();
        }
        image_preview_cleanup();
    }
    signal(sig, SIG_DFL);   /* macOS ignores SA_RESETHAND for SIGILL */
    raise(sig);             /* SA_NODEFER: the default action, now */
    _exit(128 + sig);
}

static void catch_fatal(void) {
    static const int sigs[] = {SIGTERM, SIGHUP, SIGQUIT, SIGSEGV, SIGBUS, SIGABRT, SIGFPE, SIGILL};
    static char stack[1 << 16];   /* a stack overflow leaves no room on the normal one */
    stack_t ss = {.ss_sp = stack, .ss_size = sizeof stack};
    sigaltstack(&ss, NULL);
    struct sigaction sa = {0};
    sa.sa_handler = on_fatal;
    sa.sa_flags = SA_RESETHAND | SA_NODEFER | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGTTOU);   /* tcsetattr from the background must not stop us */
    tui_pid = getpid();
    tui_up = 1;
    for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++) {
        struct sigaction old;
        if (sigaction(sigs[i], NULL, &old) == 0 && old.sa_handler != SIG_IGN)   /* keep nohup */
            sigaction(sigs[i], &sa, NULL);
    }
}

static void get_size(void) {
    struct winsize ws;
    if (ioctl(1, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_row >= 8) rows = ws.ws_row;
        if (ws.ws_col >= 24) cols = ws.ws_col;
    }
}

/* ---------- input wrapping & slash menu ---------- */

typedef struct { int start, len; } VLine;
#define MAX_VLINES 64

static int layout_input(VLine *vlines, int maxv, int inner_w, int *cur_vl, int *cur_col) {
    if (inner_w < 8) inner_w = 8;
    int nv = 0, ls = 0, w = 0;
    *cur_vl = 0; *cur_col = 0;
    bool cur_set = false;

    for (int i = 0; i < ilen;) {
        if (i == icur) { *cur_vl = nv; *cur_col = w; cur_set = true; }
        if (inbuf[i] == '\n') {
            if (nv < maxv) { vlines[nv].start = ls; vlines[nv].len = i - ls; nv++; }
            i++; ls = i; w = 0;
            continue;
        }
        int bl = 0;
        int cw = utf8_cell_width(inbuf + i, ilen - i, &bl);
        if (inbuf[i] == '\t') cw = 1;   /* drawn as one space */
        if (bl <= 0) bl = 1;
        if (w + cw > inner_w && i > ls) {
            if (nv < maxv) { vlines[nv].start = ls; vlines[nv].len = i - ls; nv++; }
            ls = i; w = 0;
            if (i == icur) { *cur_vl = nv; *cur_col = 0; cur_set = true; }
        }
        w += cw;
        i += bl;
    }
    if (!cur_set) { *cur_vl = nv; *cur_col = w; }
    if (nv < maxv) { vlines[nv].start = ls; vlines[nv].len = ilen - ls; nv++; }
    if (nv == 0) { vlines[0].start = 0; vlines[0].len = 0; nv = 1; }
    if (*cur_vl >= nv) { *cur_vl = nv - 1; *cur_col = 0; }
    return nv;
}

static int menu_matches(const char **out, int max) {
    if (active_modal || key_hint || menu_dismissed || ilen <= 0 || inbuf[0] != '/') return 0;
    if (strchr(inbuf, ' ') || strchr(inbuf, '\n')) return 0;
    char prefix[64] = {0};
    for (int i = 0; i < ilen && i < 60; i++) { prefix[i] = inbuf[i]; prefix[i + 1] = 0; }
    int n = 0;
    for (int i = 0; SLASH[i].cmd && n < max; i++)
        if (!strncmp(SLASH[i].cmd, prefix, strlen(prefix))) out[n++] = SLASH[i].cmd;
    return n;
}

static int menu_count(void) {
    const char *m[MENU_MAX];
    return menu_matches(m, MENU_MAX);
}

/* ---------- transcript visual line builder ---------- */

typedef struct {
    char *s;          /* rendered row with ANSI SGR, fits within cols */
    int tool_idx;     /* >=0 if clicking this row toggles items[tool_idx] */
} VRow;

typedef struct {
    VRow *v;
    int n, cap;
} VBuf;

static void vb_push(VBuf *vb, const char *s, int tool_idx) {
    if (vb->n == vb->cap) {
        vb->cap = vb->cap ? vb->cap * 2 : 128;
        vb->v = realloc(vb->v, (size_t)vb->cap * sizeof(VRow));
    }
    vb->v[vb->n].s = str_dup(s);
    vb->v[vb->n].tool_idx = tool_idx;
    vb->n++;
}

static void vb_free(VBuf *vb) {
    for (int i = 0; i < vb->n; i++) free(vb->v[i].s);
    free(vb->v);
    vb->v = NULL; vb->n = vb->cap = 0;
}

/* Wrap a string (which may contain ANSI CSI/OSC escapes and \n) into visual rows of width <= cols.
   prefix0 is prepended on the first line, prefix_cont on continuation/wrapped lines.
   style_open / style_close wrap each emitted visual row so colors survive line wraps. */
static void vb_wrap(VBuf *vb, const char *text, const char *prefix0, int p0_w,
                    const char *prefix_cont, int pc_w,
                    const char *style_open, const char *style_close, int tool_idx) {
    if (!text) return;
    int maxw = cols > 10 ? cols : 80;
    size_t lcap = (size_t)maxw * 16 + 1024;
    char *line = malloc(lcap);
    if (!line) return;

    const char *p = text;
    bool first = true;
    const char *link = NULL;   /* OSC 8 opener still open at the end of a row */
    size_t link_len = 0;
    for (;;) {
        size_t lw = 0;
        const char *pfx = first ? prefix0 : prefix_cont;
        int col = first ? p0_w : pc_w;
        first = false;
        bool had_esc = false;

        if (pfx && *pfx) {
            size_t pl = strlen(pfx);
            if (lw + pl < lcap - 64) { memcpy(line + lw, pfx, pl); lw += pl; }
        }
        if (style_open && *style_open) {
            size_t sl = strlen(style_open);
            if (lw + sl < lcap - 64) { memcpy(line + lw, style_open, sl); lw += sl; }
        }
        if (link && lw + link_len + 16 < lcap - 64) {
            memcpy(line + lw, link, link_len); lw += link_len;
            lw += (size_t)snprintf(line + lw, lcap - lw, "\033[4m" CYAN);
            had_esc = true;
        }

        while (*p) {
            if (*p == '\r') { p++; continue; }
            if (*p == '\n') { p++; break; }
            if (*p == '\033') {
                had_esc = true;
                const char *s0 = p++;
                if (*p == '[') {
                    p++;
                    while (*p && !((unsigned char)*p >= 0x40 && (unsigned char)*p <= 0x7E)) p++;
                    if (*p) p++;
                } else if (*p == ']') {
                    p++;
                    while (*p && *p != '\007') {
                        if (*p == '\033' && p[1] == '\\') { p += 2; break; }
                        p++;
                    }
                    if (*p == '\007') p++;
                } else if (*p) p++;
                size_t el = (size_t)(p - s0);
                if (lw + el < lcap - 64) {
                    memcpy(line + lw, s0, el); lw += el;
                    if (el > 5 && !memcmp(s0, "\033]8;", 4)) {
                        const char *u = memchr(s0 + 4, ';', el - 4);
                        bool opens = u && u[1] != '\033' && u[1] != '\007';
                        link = opens ? s0 : NULL;
                        link_len = opens ? el : 0;
                    }
                }
                continue;
            }
            if (*p == '\t') {
                int sp = 4 - (col % 4);
                if (col + sp > maxw) break;
                for (int k = 0; k < sp && lw < lcap - 64; k++) { line[lw++] = ' '; col++; }
                p++;
                continue;
            }
            if ((unsigned char)*p < 0x20) { p++; continue; }
            int bl = 0;
            int cw = utf8_cell_width(p, (int)strnlen(p, 8), &bl);   /* strlen here is quadratic */
            if (bl <= 0) { p++; continue; }
            if (col + cw > maxw && col > (pfx ? pc_w : 0)) break;
            if (lw + (size_t)bl < lcap - 64) { memcpy(line + lw, p, (size_t)bl); lw += (size_t)bl; }
            col += cw;
            p += bl;
        }
        if (link)   /* close now, reopen on the continuation row */
            lw += (size_t)snprintf(line + lw, lcap - lw, "\033]8;;\033\\\033[24m\033[39m");
        if (style_close && *style_close) {
            size_t sl = strlen(style_close);
            if (lw + sl < lcap - 16) { memcpy(line + lw, style_close, sl); lw += sl; }
        } else if (had_esc && lw + 8 < lcap) {
            memcpy(line + lw, RESET, strlen(RESET));
            lw += strlen(RESET);
        }
        line[lw] = 0;
        vb_push(vb, line, tool_idx);
        if (!*p) break;
    }
    free(line);
}

/* ---------- terminal Markdown renderer (streaming-safe) ---------- */

typedef struct { char *b; size_t n, cap; } MdBuf;

static void md_catn(MdBuf *m, const char *s, size_t n) {
    if (m->n + n + 1 > m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 128;
        while (nc < m->n + n + 1) nc *= 2;
        m->b = realloc(m->b, nc);
        m->cap = nc;
    }
    memcpy(m->b + m->n, s, n);
    m->n += n;
    m->b[m->n] = 0;
}
static void md_cat(MdBuf *m, const char *s) { md_catn(m, s, strlen(s)); }

static bool md_word_ch(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

/* Measure display width of a string, skipping ANSI CSI/OSC sequences. */
static int ansi_display_width(const char *s) {
    int w = 0;
    const char *p = s;
    while (*p) {
        if (*p == '\033') {
            p++;
            if (*p == '[') {
                p++;
                while (*p && !((unsigned char)*p >= 0x40 && (unsigned char)*p <= 0x7E)) p++;
                if (*p) p++;
            } else if (*p == ']') {
                p++;
                while (*p && *p != '\007') {
                    if (*p == '\033' && p[1] == '\\') { p += 2; break; }
                    p++;
                }
                if (*p == '\007') p++;
            } else if (*p) p++;
            continue;
        }
        int bl = 0;
        w += utf8_cell_width(p, (int)strlen(p), &bl);
        p += bl > 0 ? bl : 1;
    }
    return w;
}

/* Render inline markdown (`code`, **bold**, *italic*, ~~strike~~, [label](url)) into ANSI. */
static char *md_inline(const char *s, size_t len) {
    MdBuf out = {0};
    md_catn(&out, "", 0);
    size_t i = 0;
    while (i < len) {
        /* Escaped markdown punctuation */
        if (s[i] == '\\' && i + 1 < len && strchr("\\`*_{}[]()#+-.!~|", s[i + 1])) {
            md_catn(&out, s + i + 1, 1);
            i += 2;
            continue;
        }
        /* Inline code `...` */
        if (s[i] == '`') {
            const char *end = memchr(s + i + 1, '`', len - i - 1);
            if (end && end > s + i + 1) {
                md_cat(&out, CYAN);
                md_catn(&out, s + i + 1, (size_t)(end - (s + i + 1)));
                md_cat(&out, "\033[39m");
                i = (size_t)(end - s) + 1;
                continue;
            }
        }
        /* Bold **...** or __...__ */
        if (i + 3 < len && ((s[i] == '*' && s[i + 1] == '*') || (s[i] == '_' && s[i + 1] == '_'))) {
            char mark = s[i];
            if (mark == '_' && i > 0 && md_word_ch((unsigned char)s[i - 1])) goto plain;
            const char *close = NULL;
            for (size_t j = i + 2; j + 1 < len; j++) {
                if (s[j] == mark && s[j + 1] == mark) {
                    if (mark == '_' && j + 2 < len && md_word_ch((unsigned char)s[j + 2])) continue;
                    close = s + j;
                    break;
                }
            }
            if (close && close > s + i + 2) {
                char *inner = md_inline(s + i + 2, (size_t)(close - (s + i + 2)));
                md_cat(&out, "\033[1m");
                if (inner) { md_cat(&out, inner); free(inner); }
                md_cat(&out, "\033[22m");
                i = (size_t)(close - s) + 2;
                continue;
            }
        }
        /* Strikethrough ~~...~~ */
        if (i + 3 < len && s[i] == '~' && s[i + 1] == '~') {
            const char *close = NULL;
            for (size_t j = i + 2; j + 1 < len; j++) {
                if (s[j] == '~' && s[j + 1] == '~') { close = s + j; break; }
            }
            if (close && close > s + i + 2) {
                md_cat(&out, "\033[9m");
                md_catn(&out, s + i + 2, (size_t)(close - (s + i + 2)));
                md_cat(&out, "\033[29m");
                i = (size_t)(close - s) + 2;
                continue;
            }
        }
        /* Italic *...* or _..._ (word-bounded so snake_case stays literal) */
        if (i + 2 < len && (s[i] == '*' || s[i] == '_') && s[i + 1] != s[i] && s[i + 1] != ' ') {
            char mark = s[i];
            if (mark == '_' && i > 0 && md_word_ch((unsigned char)s[i - 1])) goto plain;
            const char *close = NULL;
            for (size_t j = i + 1; j < len; j++) {
                if (s[j] == mark && s[j - 1] != ' ') {
                    if (mark == '_' && j + 1 < len && md_word_ch((unsigned char)s[j + 1])) continue;
                    close = s + j;
                    break;
                }
            }
            if (close && close > s + i + 1) {
                md_cat(&out, "\033[3m");
                md_catn(&out, s + i + 1, (size_t)(close - (s + i + 1)));
                md_cat(&out, "\033[23m");
                i = (size_t)(close - s) + 1;
                continue;
            }
        }
        /* Link [label](url) -> OSC 8 clickable hyperlink in Mica for safe schemes */
        if (s[i] == '[') {
            const char *rb = memchr(s + i + 1, ']', len - i - 1);
            if (rb && (size_t)(rb - s) + 2 < len && rb[1] == '(') {
                const char *rp = memchr(rb + 2, ')', len - (size_t)(rb + 2 - s));
                if (rp && rp > rb + 2) {
                    size_t l_len = (size_t)(rb - (s + i + 1));
                    const char *u = rb + 2;
                    size_t u_len = (size_t)(rp - u);
                    bool safe_osc8 = (u_len >= 7 && (!strncmp(u, "http://", 7) || !strncmp(u, "https://", 8)));
                    for (size_t k = 0; k < u_len && safe_osc8; k++)
                        if ((unsigned char)u[k] < 0x20 || u[k] == 0x7f) safe_osc8 = false;
                    if (safe_osc8) {
                        md_cat(&out, "\033]8;;");
                        md_catn(&out, u, u_len);
                        md_cat(&out, "\033\\\033[4m" CYAN);
                        md_catn(&out, s + i + 1, l_len);
                        md_cat(&out, "\033[24m\033[39m\033]8;;\033\\");
                    } else {
                        md_cat(&out, "\033[4m" CYAN);
                        md_catn(&out, s + i + 1, l_len);
                        md_cat(&out, "\033[24m\033[39m" DIM " (");
                        md_catn(&out, u, u_len);
                        md_cat(&out, ")" RESET);
                    }
                    i = (size_t)(rp - s) + 1;
                    continue;
                }
            }
        }
plain:
        md_catn(&out, s + i, 1);
        i++;
    }
    return out.b;
}

static bool md_is_hr(const char *s, size_t len) {
    char ch = 0;
    int cnt = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == ' ' || s[i] == '\t') continue;
        if (s[i] != '-' && s[i] != '*' && s[i] != '_') return false;
        if (!ch) ch = s[i];
        if (s[i] != ch) return false;
        cnt++;
    }
    return cnt >= 3;
}

static bool md_is_table_line(const char *s, size_t len) {
    while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }
    return len >= 2 && s[0] == '|' && memchr(s + 1, '|', len - 1) != NULL;
}

static bool md_is_table_sep(const char *s, size_t len) {
    if (!md_is_table_line(s, len)) return false;
    int dashes = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '-') dashes++;
        else if (c != '|' && c != ':' && c != ' ' && c != '\t') return false;
    }
    return dashes >= 2;
}

static int md_split_cells(const char *s, size_t len, char *cells[], int maxc) {
    while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }
    if (len > 0 && s[0] == '|') { s++; len--; }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) len--;
    if (len > 0 && s[len - 1] == '|') len--;
    int nc = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len && nc < maxc; i++) {
        if (i == len || s[i] == '|') {
            size_t a = start, b = i;
            while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
            while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
            cells[nc++] = md_inline(s + a, b - a);
            start = i + 1;
        }
    }
    return nc;
}

static void md_render_table(VBuf *vb, const char **lines, const size_t *lens, int nlines) {
    #define MAX_TCOLS 12
    #define MAX_TROWS 64
    if (nlines > MAX_TROWS) nlines = MAX_TROWS;
    char *grid[MAX_TROWS][MAX_TCOLS];
    int ncols_row[MAX_TROWS];
    int max_cols = 0;
    int colw[MAX_TCOLS] = {0};
    memset(grid, 0, sizeof grid);

    for (int r = 0; r < nlines; r++) {
        if (r == 1) { ncols_row[r] = 0; continue; } /* separator row */
        ncols_row[r] = md_split_cells(lines[r], lens[r], grid[r], MAX_TCOLS);
        if (ncols_row[r] > max_cols) max_cols = ncols_row[r];
        for (int c = 0; c < ncols_row[r]; c++) {
            int w = ansi_display_width(grid[r][c]);
            if (w > colw[c]) colw[c] = w;
        }
    }
    if (max_cols <= 0) return;

    /* Shrink widest columns if table exceeds terminal width */
    int avail = (cols > 20 ? cols : 80) - 2 - (max_cols * 3 + 1);
    if (avail < max_cols * 3) avail = max_cols * 3;
    for (;;) {
        int tot = 0, widest = 0;
        for (int c = 0; c < max_cols; c++) {
            tot += colw[c];
            if (colw[c] > colw[widest]) widest = c;
        }
        if (tot <= avail || colw[widest] <= 4) break;
        colw[widest]--;
    }

    /* Emit border helper */
    MdBuf row = {0};
    const char *borders[3][4] = {
        {"╭", "─", "┬", "╮"},
        {"├", "─", "┼", "┤"},
        {"╰", "─", "┴", "╯"}
    };
    #define EMIT_TBORDER(idx) do { \
        row.n = 0; md_cat(&row, " " DIM); md_cat(&row, borders[idx][0]); \
        for (int c = 0; c < max_cols; c++) { \
            for (int k = 0; k < colw[c] + 2; k++) md_cat(&row, borders[idx][1]); \
            md_cat(&row, c + 1 < max_cols ? borders[idx][2] : borders[idx][3]); \
        } \
        md_cat(&row, RESET); vb_push(vb, row.b, -1); \
    } while (0)

    EMIT_TBORDER(0);
    for (int r = 0; r < nlines; r++) {
        if (r == 1) { EMIT_TBORDER(1); continue; }
        row.n = 0;
        md_cat(&row, " " DIM "│" RESET);
        for (int c = 0; c < max_cols; c++) {
            const char *cell = (c < ncols_row[r] && grid[r][c]) ? grid[r][c] : "";
            md_cat(&row, " ");
            if (r == 0) md_cat(&row, BOLD);
            /* Truncate cell if wider than colw[c] */
            int w = 0;
            const char *p = cell;
            while (*p) {
                if (*p == '\033') {
                    const char *s0 = p++;
                    if (*p == '[') { p++; while (*p && !((unsigned char)*p >= 0x40 && (unsigned char)*p <= 0x7E)) p++; if (*p) p++; }
                    else if (*p == ']') { p++; while (*p && *p != '\007') { if (*p == '\033' && p[1] == '\\') { p += 2; break; } p++; } if (*p == '\007') p++; }
                    else if (*p) p++;
                    md_catn(&row, s0, (size_t)(p - s0));
                    continue;
                }
                int bl = 0;
                int cw = utf8_cell_width(p, (int)strlen(p), &bl);
                if (bl <= 0) { p++; continue; }
                if (w + cw > colw[c]) break;
                md_catn(&row, p, (size_t)bl);
                w += cw;
                p += bl;
            }
            if (*p) md_cat(&row, "\033]8;;\033\\" RESET);   /* cut inside a link */
            if (r == 0) md_cat(&row, RESET);
            while (w < colw[c]) { md_cat(&row, " "); w++; }
            md_cat(&row, " " DIM "│" RESET);
        }
        vb_push(vb, row.b, -1);
    }
    EMIT_TBORDER(2);
    #undef EMIT_TBORDER

    free(row.b);
    for (int r = 0; r < nlines; r++)
        for (int c = 0; c < ncols_row[r]; c++)
            free(grid[r][c]);
    #undef MAX_TCOLS
    #undef MAX_TROWS
}

static void vb_markdown(VBuf *vb, const char *text) {
    if (!text) return;
    /* Split into line pointers */
    int nlines = 0, cap = 64;
    const char **ls = malloc((size_t)cap * sizeof(char *));
    size_t *ll = malloc((size_t)cap * sizeof(size_t));
    if (!ls || !ll) { free(ls); free(ll); return; }

    const char *p = text;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r') len--;
        if (nlines == cap) {
            cap *= 2;
            ls = realloc(ls, (size_t)cap * sizeof(char *));
            ll = realloc(ll, (size_t)cap * sizeof(size_t));
        }
        ls[nlines] = p;
        ll[nlines] = len;
        nlines++;
        if (!nl) break;
        p = nl + 1;
    }

    bool in_code = false;
    int rule_w = (cols > 12 ? cols - 4 : 40);

    for (int i = 0; i < nlines; i++) {
        const char *s = ls[i];
        size_t len = ll[i];

        /* Fenced code block ```[lang] */
        size_t lead = 0;
        while (lead < len && s[lead] == ' ') lead++;
        if (len - lead >= 3 && s[lead] == '`' && s[lead + 1] == '`' && s[lead + 2] == '`') {
            if (!in_code) {
                in_code = true;
                const char *lang = s + lead + 3;
                size_t llen = len - lead - 3;
                while (llen > 0 && (*lang == ' ' || *lang == '\t')) { lang++; llen--; }
                while (llen > 0 && (lang[llen - 1] == ' ' || lang[llen - 1] == '\t')) llen--;
                MdBuf h = {0};
                md_cat(&h, "  " DIM "╭");
                int used = 3;
                if (llen > 0) {
                    if ((int)llen > rule_w - 8) llen = (size_t)(rule_w > 8 ? rule_w - 8 : 0);
                    while (llen > 0 && ((unsigned char)lang[llen] & 0xC0) == 0x80) llen--;
                    md_cat(&h, "─ ");
                    md_catn(&h, lang, llen);
                    md_cat(&h, " ");
                    used += (int)llen + 3;
                }
                for (int k = used; k < rule_w; k++) md_cat(&h, "─");
                md_cat(&h, RESET);
                vb_push(vb, h.b, -1);
                free(h.b);
            } else {
                in_code = false;
                MdBuf h = {0};
                md_cat(&h, "  " DIM "╰");
                for (int k = 3; k < rule_w; k++) md_cat(&h, "─");
                md_cat(&h, RESET);
                vb_push(vb, h.b, -1);
                free(h.b);
            }
            continue;
        }

        if (in_code) {
            char *raw = str_ndup(s, len);
            vb_wrap(vb, raw, "  " DIM "│ " RESET, 4, "  " DIM "│ " RESET, 4, CYAN, RESET, -1);
            free(raw);
            continue;
        }

        /* Empty line */
        if (lead == len) {
            vb_push(vb, "", -1);
            continue;
        }

        /* Markdown table */
        if (i + 1 < nlines && md_is_table_line(s, len) && md_is_table_sep(ls[i + 1], ll[i + 1])) {
            int j = i + 2;
            while (j < nlines && md_is_table_line(ls[j], ll[j])) j++;
            md_render_table(vb, ls + i, ll + i, j - i);
            i = j - 1;
            continue;
        }

        /* Horizontal rule */
        if (md_is_hr(s, len)) {
            MdBuf h = {0};
            md_cat(&h, DIM);
            for (int k = 0; k < rule_w; k++) md_cat(&h, "─");
            md_cat(&h, RESET);
            vb_push(vb, h.b, -1);
            free(h.b);
            continue;
        }

        /* Headings (# .. ####) */
        if (s[lead] == '#') {
            size_t h = lead;
            while (h < len && s[h] == '#' && h - lead < 4) h++;
            if (h < len && s[h] == ' ') {
                size_t lvl = h - lead;
                char *inl = md_inline(s + h + 1, len - h - 1);
                const char *st = (lvl == 1) ? (CYAN BOLD) : (lvl == 2 ? (BLUE BOLD) : BOLD);
                vb_wrap(vb, inl ? inl : "", "", 0, "", 0, st, RESET, -1);
                free(inl);
                continue;
            }
        }

        /* Blockquote (> ...) */
        if (s[lead] == '>' && (lead + 1 == len || s[lead + 1] == ' ')) {
            size_t off = lead + 1 + (lead + 1 < len && s[lead + 1] == ' ' ? 1 : 0);
            char *inl = md_inline(s + off, len - off);
            vb_wrap(vb, inl ? inl : "", DIM "▎ " RESET, 2, DIM "▎ " RESET, 2, DIM, RESET, -1);
            free(inl);
            continue;
        }

        /* Unordered list (- / * / +) */
        if ((s[lead] == '-' || s[lead] == '*' || s[lead] == '+') && lead + 1 < len && s[lead + 1] == ' ') {
            int ind = (int)(lead > 8 ? 8 : lead);
            char p0[64], pc[64];
            memset(p0, ' ', (size_t)ind);
            snprintf(p0 + ind, sizeof p0 - (size_t)ind, CYAN "• " RESET);
            memset(pc, ' ', (size_t)(ind + 2));
            pc[ind + 2] = 0;
            char *inl = md_inline(s + lead + 2, len - lead - 2);
            vb_wrap(vb, inl ? inl : "", p0, ind + 2, pc, ind + 2, "", "", -1);
            free(inl);
            continue;
        }

        /* Ordered list (1. ...) */
        if (s[lead] >= '0' && s[lead] <= '9') {
            size_t d = lead;
            while (d < len && s[d] >= '0' && s[d] <= '9' && d - lead < 4) d++;
            if (d + 1 < len && (s[d] == '.' || s[d] == ')') && s[d + 1] == ' ') {
                int ind = (int)(lead > 8 ? 8 : lead);
                int numw = (int)(d - lead) + 2;
                char p0[64], pc[64];
                memset(p0, ' ', (size_t)ind);
                snprintf(p0 + ind, sizeof p0 - (size_t)ind, CYAN "%.*s " RESET, (int)(d - lead + 1), s + lead);
                memset(pc, ' ', (size_t)(ind + numw));
                pc[ind + numw] = 0;
                char *inl = md_inline(s + d + 2, len - d - 2);
                vb_wrap(vb, inl ? inl : "", p0, ind + numw, pc, ind + numw, "", "", -1);
                free(inl);
                continue;
            }
        }

        /* Normal paragraph line */
        char *inl = md_inline(s, len);
        vb_wrap(vb, inl ? inl : "", "", 0, "", 0, "", "", -1);
        free(inl);
    }

    free(ls);
    free(ll);
}

static int count_lines(const char *s) {
    if (!s || !*s) return 0;
    int n = 1;
    for (const char *p = s; *p; p++) if (*p == '\n' && p[1]) n++;
    return n;
}

/* on this machine's own terminal: over SSH its clipboard and screen are not the
   user's */
static bool local_session(void) {
    return !getenv("SSH_CONNECTION") && !getenv("SSH_TTY") && !getenv("SSH_CLIENT");
}

/* the file's base name, or the whole URL */
static const char *image_name(char *dst, size_t cap, const ImagePart *p) {
    const char *src = p->source, *base = strrchr(src, '/');
    return clean_line(dst, cap, !strstr(src, "://") && base ? base + 1 : src);
}

/* "name · size", then how to see it from here; n is its number if pending, else 0 */
static void image_label(char *dst, size_t cap, const ImagePart *p, int n) {
    char name[256], how[40] = "";
    if (local_session()) {
        if (mouse_on) snprintf(how, sizeof how, " · click to preview");
        else if (n) snprintf(how, sizeof how, " · /preview %d", n);
        else snprintf(how, sizeof how, " · /preview");
    }
    snprintf(dst, cap, "%s · %zu KB%s", image_name(name, sizeof name, p), (p->size + 1023) / 1024, how);
}

static void build_item(VBuf *vb, const TItem *it, int i) {
        if (it->kind == T_IMAGE) {
            char label[320], line[360];
            image_label(label, sizeof label, &it->img, 0);
            snprintf(line, sizeof line, DIM "  ▣ image: %s" RESET, label);
            vb_wrap(vb, line, "", 0, "    ", 4, "", "", i);
        } else if (it->kind == T_RAW) {
            vb_wrap(vb, it->text ? it->text : "", "", 0, "", 0, "", "", -1);
        } else if (it->kind == T_USER) {
            vb_push(vb, "", -1);
            vb_wrap(vb, it->text ? it->text : "", CYAN BOLD "› " RESET, 2, "  ", 2, BOLD, RESET, -1);
        } else if (it->kind == T_THINK) {
            const char *txt = it->text ? it->text : "";
            if (!it->done) {
                /* live: header + last 3 rows only */
                double dt = mono_now() - it->t0;
                char hdr[96];
                snprintf(hdr, sizeof hdr, DIM "∴ Thinking… %.0fs" RESET, dt < 1 ? 1 : dt);
                vb_push(vb, hdr, -1);
                int nl = 0;
                const char *s = txt + strlen(txt);
                while (s > txt && nl < 3) {
                    s--;
                    if (*s == '\n' && s + 1 < txt + strlen(txt)) nl++;
                }
                if (nl >= 3) s += 1;
                vb_wrap(vb, s, DIM "┆ " RESET, 2, DIM "┆ " RESET, 2, DIM, RESET, -1);
            } else if (!it->expanded) {
                double dt = it->t1 - it->t0;
                if (dt < 0) dt = 0;
                int toks = (int)(strlen(txt) / 4);
                char hdr[160];
                snprintf(hdr, sizeof hdr, DIM "∴ Thought for %.1fs · ~%d tok ▸" RESET, dt, toks);
                vb_push(vb, hdr, i);
            } else {
                double dt = it->t1 - it->t0;
                if (dt < 0) dt = 0;
                char hdr[160];
                snprintf(hdr, sizeof hdr, DIM "∴ Thought for %.1fs ▾" RESET, dt);
                vb_push(vb, hdr, i);
                vb_wrap(vb, txt, DIM "┆ " RESET, 2, DIM "┆ " RESET, 2, DIM, RESET, i);
            }
        } else if (it->kind == T_TEXT) {
            vb_markdown(vb, it->text ? it->text : "");
        } else if (it->kind == T_TOOL) {
            /* Command header line (clickable to toggle expand/collapse) */
            char one[200];
            int k = 0;
            const char *c = it->text ? it->text : "";
            for (const char *p = c; *p && *p != '\n' && k < 140; p++) one[k++] = *p;
            one[k] = 0;
            char hdr[480];
            bool iswrite = !strcmp(it->tname, "Write") || !strcmp(it->tname, "Edit");
            const char *badge = iswrite ? MAGENTA "✎" RESET : YELLOW "⚙" RESET;
            const char *tail = " " DIM "running…" RESET;
            if (it->done && it->out) {
                bool is_err = !strncmp(it->out, "error:", 6) || strstr(it->out, "\n[exit ") != NULL;
                badge = is_err ? (RED "✗" RESET) : (GREEN "✓" RESET);
                tail = it->expanded ? (" " DIM "▾" RESET) : (" " DIM "▸" RESET);
            }
            snprintf(hdr, sizeof hdr, "%s " BOLD "%s" RESET "(%s%s)%s",
                     badge, it->tname[0] ? it->tname : "Bash", one,
                     (strchr(c, '\n') || strlen(c) > 140) ? "…" : "", tail);
            vb_wrap(vb, hdr, "", 0, "  ", 2, "", "", i);

            if (!it->out) return;
            int nl = count_lines(it->out);
            if (!it->expanded) {
                /* Collapsed view (Claude Code style): up to 2 preview lines + "+N lines" hint */
                if (nl <= 2 && strlen(it->out) <= 240) {
                    vb_wrap(vb, it->out, "  " GRAY "⎿  ", 5, "     ", 5, GRAY, RESET, i);
                } else {
                    /* First 2 lines only */
                    char preview[512];
                    int pw = 0, seen = 0;
                    for (const char *p = it->out; *p && pw < 480; p++) {
                        if (*p == '\n') {
                            seen++;
                            if (seen >= 2) break;
                        }
                        preview[pw++] = *p;
                    }
                    preview[pw] = 0;
                    vb_wrap(vb, preview, "  " GRAY "⎿  ", 5, "     ", 5, GRAY, RESET, i);
                    char hint[160];
                    int hidden = nl - 2;
                    if (hidden < 1) hidden = 1;
                    snprintf(hint, sizeof hint, "     " DIM "… +%d line%s (%s^O to expand)" RESET,
                             hidden, hidden == 1 ? "" : "s", mouse_on ? "click or " : "");
                    vb_push(vb, hint, i);
                }
            } else {
                /* Expanded view: full output (capped at 200 lines so UI stays snappy) */
                const char *p = it->out;
                int shown = 0;
                char chunk[8192];
                size_t cw = 0;
                while (*p && shown < 200 && cw < sizeof chunk - 2) {
                    if (*p == '\n') shown++;
                    chunk[cw++] = *p++;
                }
                chunk[cw] = 0;
                vb_wrap(vb, chunk, "  " GRAY "⎿  ", 5, "     ", 5, GRAY, RESET, i);
                char hint[160];
                if (*p)
                    snprintf(hint, sizeof hint, "     " DIM "… truncated (%s^O to collapse)" RESET,
                             mouse_on ? "click or " : "");
                else
                    snprintf(hint, sizeof hint, "     " DIM "▴ %s^O to collapse" RESET,
                             mouse_on ? "click or " : "");
                vb_push(vb, hint, i);
            }
        }
}

static void build_transcript(VBuf *vb) {
    for (int i = 0; i < nitems; i++) {
        TItem v = items[i];
        if (v.kind == T_RAW || v.kind == T_IMAGE) { build_item(vb, &v, i); continue; }
        v.text = clean_text(items[i].text, true, false);
        v.out = items[i].out ? clean_text(items[i].out, true, false) : NULL;
        build_item(vb, &v, i);
        free(v.text);
        free(v.out);
    }
}

/* Wrap the whole (already sanitized) modal body to width cells; nothing is cut. */
static void wrap_modal_body(VBuf *vb, const char *body, int width) {
    MdBuf row = {0};
    md_catn(&row, "", 0);
    int col = 0, len = (int)strlen(body);
    for (int i = 0; i < len;) {
        if (body[i] == '\n') {
            vb_push(vb, row.b, -1);
            row.n = 0; row.b[0] = 0; col = 0; i++;
            continue;
        }
        int bl = 1, cw = 1;
        if (body[i] != '\t') cw = utf8_cell_width(body + i, len - i, &bl);
        if (bl <= 0) bl = 1;
        if (col + cw > width && col > 0) {
            vb_push(vb, row.b, -1);
            row.n = 0; row.b[0] = 0; col = 0;
        }
        md_catn(&row, body[i] == '\t' ? " " : body + i, (size_t)bl);
        col += cw; i += bl;
    }
    if (row.n) vb_push(vb, row.b, -1);
    free(row.b);
}

/* lines of an approval body that were never on screen */
static int modal_unseen(const Modal *m) { return m->body_total - m->body_seen; }

/* ---------- full-screen atomic renderer ---------- */

static void draw_hline(const char *left, const char *right, int inner) {
    fputs(DIM, stdout);
    fputs(left, stdout);
    for (int i = 0; i < inner; i++) fputs("─", stdout);
    fputs(right, stdout);
    fputs(RESET, stdout);
}

static void draw_input_top(int box_w) {
    char label[280];
    if (g_stat.git_branch[0])
        snprintf(label, sizeof label, "%s " DIM "(⎇ %s)" RESET, g_stat.proj_name, g_stat.git_branch);
    else if (g_stat.proj_name[0])
        snprintf(label, sizeof label, "%s", g_stat.proj_name);
    else
        snprintf(label, sizeof label, "flywheel");

    /* Measure the exact left segment so dashes fill correctly regardless of glyph widths.
       box_w is the INNER width (dash count between corners), same as draw_hline. */
    char seg[400];
    snprintf(seg, sizeof seg, DIM "╭─ " RESET CYAN BOLD "⚡ " RESET DIM "%s ", label);
    int sw = ansi_display_width(seg);
    int rem = box_w - sw + 1; /* total width = box_w + 2; seg already includes ╭ */
    if (rem < 2) { draw_hline("╭", "╮", box_w); return; }
    fputs(seg, stdout);
    for (int i = 0; i < rem; i++) fputs("─", stdout);
    fputs("╮" RESET, stdout);
}

/* Leads the bottom row in every state while commands run unsandboxed
   (--unsafe or no working sandbox). Returns the columns it took. */
static int draw_sandbox_badge(void) {
    if (sandbox_on()) return 0;
    static const char badge[] = " NOT SANDBOXED ";
    int n = fit_bytes(badge, cols - 1);
    printf(RED BOLD "\033[7m%.*s" RESET, n, badge);
    if (n >= cols - 1) return n;
    putchar(' ');
    return n + 1;
}

static void draw_status_bar(void) {
    char scroll_tag[64] = "";
    if (scroll_off > 0) snprintf(scroll_tag, sizeof scroll_tag, " · ↑%d lines · End to jump", scroll_off);
    char qtag[32] = "";
    if (qn > 0) snprintf(qtag, sizeof qtag, " · ⎿%d queued", qn);

    /* no autowrap: an overlong bar on the last row would scroll the screen */
    printf("\033[%d;1H" CLR_LINE "\033[?7l", rows);
    int used = draw_sandbox_badge();
    int room = cols - used;       /* columns left for the bar */
    if (notice[0]) {
        printf(YELLOW "%.*s" RESET "\033[?7h", fit_bytes(notice, room - 1), notice);
        return;
    }
    if (working) {
        const char *sp = SPIN_FRAMES[(g_stat.spin++) % 10];
        const char *ico = "⚙";
        if (!strcmp(g_stat.phase, "thinking")) ico = "💭";
        else if (!strcmp(g_stat.phase, "writing")) ico = "✍";
        double dt = mono_now() - (g_stat.task_t0.tv_sec + g_stat.task_t0.tv_nsec / 1e9);
        if (dt < 0) dt = 0;
        char tbuf[24];
        int est_tok = g_stat.task_toks + g_stat.stream_chunks;
        fmt_toks(est_tok, tbuf, sizeof tbuf);
        char tps_str[32] = "";
        double tps = g_stat.last_tps > 0.1 ? g_stat.last_tps : (dt > 0.3 && est_tok > 0 ? est_tok / dt : 0);
        if (tps >= 1.0) snprintf(tps_str, sizeof tps_str, " · " YELLOW "⚡ %.0f tok/s" RESET, tps);
        printf(CYAN BOLD "%s" RESET " %s " CYAN "%s" RESET DIM " · %.1fs · %s tok" RESET "%s" DIM "%s%s · esc interrupts" RESET,
               sp, ico, g_stat.phase, dt, tbuf, tps_str, scroll_tag, qtag);
        fputs("\033[?7h", stdout);
        return;
    }

    /* Idle status bar: ready dot + context gauge bar + session stats */
    int pct = (g_stat.ctx_limit > 0 && g_stat.last_ptoks > 0)
              ? (int)((long long)g_stat.last_ptoks * 100 / g_stat.ctx_limit) : 0;
    if (pct > 100) pct = 100;
    int filled = (pct + 5) / 10;
    if (g_stat.last_ptoks > 0 && filled == 0) filled = 1;
    const char *bar_col = pct >= 85 ? RED : (pct >= 60 ? YELLOW : GREEN);

    char bar[128] = "";
    if (room >= 64 && g_stat.last_ptoks > 0) {
        char pb[10];
        if (pct == 0) snprintf(pb, sizeof pb, "<1%%");
        else snprintf(pb, sizeof pb, "%d%%", pct);
        size_t bw = 0;
        bw += (size_t)snprintf(bar + bw, sizeof bar - bw, DIM " · ctx " RESET "%s", bar_col);
        for (int i = 0; i < 8; i++)
            bw += (size_t)snprintf(bar + bw, sizeof bar - bw, "%s", i < (filled * 8 + 5) / 10 ? "▓" : "░");
        snprintf(bar + bw, sizeof bar - bw, RESET DIM " %s" RESET, pb);
    }

    char stats[160] = "";
    if (g_stat.sess_turns > 0 && room >= 72) {
        char tb[24];
        fmt_toks(g_stat.sess_toks, tb, sizeof tb);
        if (g_stat.last_tps >= 1.0)
            snprintf(stats, sizeof stats, DIM " · %dt · %s tok · " RESET YELLOW "⚡ %.0f tok/s" RESET,
                     g_stat.sess_turns, tb, g_stat.last_tps);
        else
            snprintf(stats, sizeof stats, DIM " · %dt · %s tok" RESET, g_stat.sess_turns, tb);
    }

    const char *hint = (room >= 92 && !scroll_tag[0]) ? (DIM " · ^O cmds · /help" RESET) : "";
    printf(GREEN "●" RESET " " DIM "%s" RESET "%s%s" DIM "%s%s" RESET "%s\033[?7h",
           status, bar, stats, scroll_tag, qtag, hint);
}
static void draw_titled_top(const char *title, int box_w) {
    fputs(YELLOW "╭─ " BOLD, stdout);
    fputs(title, stdout);
    fputs(RESET YELLOW " ", stdout);
    int tw = 0;
    for (const char *p = title; *p;) {
        int bl = 0;
        tw += utf8_cell_width(p, (int)strlen(p), &bl);
        p += bl > 0 ? bl : 1;
    }
    int rem = box_w - tw - 3;
    if (rem < 0) rem = 0;
    for (int i = 0; i < rem; i++) fputs("─", stdout);
    fputs("╮" RESET, stdout);
}

/* ---------- the plan's lines around the input box ---------- */

/* the plan the strip is about, NULL: none on screen */
static const Plan *shown_plan(void) {
    if (orch.viewing) return orch.draft;
    return orch.sched ? sched_plan(orch.sched) : NULL;
}

static char *plan_strip(const Plan *p, int *pick_col) {
    double tps = 0;
    for (int i = 0; i < p->n; i++)
        if (p->t[i].state == TS_RUNNING) tps += orch.tps[i];
    bool run = !orch.viewing;
    const char *word = !run ? "ready"
                     : orch.st == SCHED_PAUSED ? "paused"
                     : orch.st == SCHED_DONE ? "done" : NULL;
    const char *lead = run && !word && ((orch.has_engine && orch.engine.busy) || orch.stepping)
                     ? SPIN_FRAMES[(int)(mono_now() * 10) % 10] : "●";
    const SchedEngine *e = run && orch.has_engine ? &orch.engine : NULL;
    if (pick_col) *pick_col = -1;
    if (run && orch.has_pick && pick_col)
        return board_strip_at(p, e, tps, lead, word, cols - 1, orch.pick, pick_col);
    return board_strip(p, e, tps, lead, word, cols - 1);
}

/* the second line: what needs the owner, else what the parent is doing */
static char *plan_second(const Plan *p, bool *needs) {
    *needs = false;
    if (orch.viewing || !orch.sched) return str_dup("");
    char *s = board_needs(p, sched_why(orch.sched), cols - 1);
    if (*s) { *needs = true; return s; }
    free(s);
    if (orch.stepping && *orch.doing) return board_clip(orch.doing, cols - 1);
    if (*orch.note) { *needs = true; return board_clip(orch.note, cols - 1); }
    if (orch.card)
        return board_clip("m merge · p open PR · d full diff · u undo all · esc close", cols - 1);
    return board_idle(orch.has_engine && orch.st != SCHED_DONE ? &orch.engine : NULL, cols - 1);
}

/* ---------- the board and a task's detail, in the chat's viewport ---------- */

static int ctx_pct(int i, long fallback) {
    long lim = orch.ctx_limit > 0 ? orch.ctx_limit : g_stat.ctx_limit;
    long pt = orch.ptok[i] > 0 ? orch.ptok[i] : fallback;
    return pt > 0 && lim > 0 ? (int)(pt * 100 / lim) : -1;
}

/* lines [from, from + n) of s, each ending in \n; *total: how many s has */
static char *lines_of(const char *s, int from, int n, int *total) {
    size_t cap = strlen(s) + 1, len = 0;
    char *out = malloc(cap);
    int at = 0;
    if (!out) return NULL;
    for (const char *e; *s; s = e + 1, at++) {
        e = strchr(s, '\n');
        if (!e) e = s + strlen(s) - 1;
        if (at >= from && at < from + n) {
            memcpy(out + len, s, (size_t)(e - s) + 1);
            len += (size_t)(e - s) + 1;
        }
    }
    out[len] = 0;
    if (total) *total = at;
    return out;
}

/* what the viewport shows: avail lines at most; the keys in *footer */
static char *view_build(const Plan *p, int avail, char **footer) {
    int w = cols - 1;
    bool done = orch.st == SCHED_DONE;
    if (orch.sel >= p->n) orch.sel = p->n - 1;
    if (orch.sel < 0) orch.sel = 0;
    if (orch.view == VIEW_BOARD) {
        BoardCell cell[PLAN_MAX_TASKS];
        for (int i = 0; i < p->n; i++) {
            cell[i].why = sched_task_why(orch.sched, p->t[i].id);
            cell[i].ctx = ctx_pct(i, 0);
        }
        int sel_line = 0;
        char *full = board_full(p, orch.has_engine ? &orch.engine : NULL, g_stat.proj_name, w,
                                orch.sel, cell, &sel_line);
        int total;
        char *all = lines_of(full, 0, 1 << 20, &total);
        free(all);
        if (sel_line < orch.vscroll) orch.vscroll = sel_line;
        if (sel_line >= orch.vscroll + avail) orch.vscroll = sel_line - avail + 1;
        if (orch.vscroll < 0 || total <= avail) orch.vscroll = 0;
        char *out = lines_of(full, orch.vscroll, avail, NULL);
        free(full);
        *footer = str_dup(w < 60 ? (done ? "←→↑↓ · enter · a r · m p d u · esc"
                                         : "←→↑↓ move · enter detail · a r · esc")
                          : done ? "←→↑↓ move · enter worker detail · a answer · r review · m merge · p PR · d diff · u undo · esc back"
                                 : sched_can_undo(orch.sched)
                                     ? "←→↑↓ move · enter worker detail · a answer · r review · u undo · esc back"
                                     : "←→↑↓ move · enter worker detail · a answer · r review · ctrl-b or esc back to chat");
        return out;
    }
    const PlanTask *t = &p->t[orch.sel];
    char wt[PATH_MAX], rel[64], branch[80], path[PATH_MAX + 32], dir[PATH_MAX];
    struct stat st;
    snprintf(rel, sizeof rel, ".fw/wt/%s", t->id);
    snprintf(wt, sizeof wt, "%s/%s", run_root(orch.run), rel);
    bool has_wt = !lstat(wt, &st);
    snprintf(branch, sizeof branch, "fw/%s", t->id);
    long ptok = -1;
    char *tail = NULL;
    if (run_task_dir(orch.run, t->id, dir, sizeof dir)) {
        snprintf(path, sizeof path, "%s/transcript.jsonl", dir);
        tail = board_tail(path, 200, w, &ptok);
    } else tail = board_tail(NULL, 200, w, &ptok);
    BoardTaskInfo in = {.why = sched_task_why(orch.sched, t->id), .wt = has_wt ? rel : "",
                        .branch = has_wt ? branch : "", .slot = t->state == TS_RUNNING ? t->slot : 0,
                        .secs = t->state == TS_RUNNING && orch.started[orch.sel] > 0
                                ? (int)(mono_now() - orch.started[orch.sel]) : -1,
                        .tps = t->state == TS_RUNNING ? orch.tps[orch.sel] : 0,
                        .ctx_pct = ctx_pct(orch.sel, ptok),
                        .ctx_limit = orch.ctx_limit > 0 ? orch.ctx_limit : g_stat.ctx_limit};
    char *head = board_task(p, orch.sel, &in, w);
    int hn = 0;
    for (const char *l = head; *l; l++) hn += *l == '\n';
    char *out;
    if (hn + 1 >= avail) out = lines_of(head, 0, avail, NULL);
    else {
        int total, room = avail - hn - 1;   /* the tail's own title takes one */
        char *body = lines_of(tail, 1, 1 << 20, &total);
        int content = total - 1;
        int max_back = content > room ? content - room : 0;
        if (orch.vscroll > max_back) orch.vscroll = max_back;
        if (orch.vscroll < 0) orch.vscroll = 0;
        int from = content - room - orch.vscroll;
        char *shown = lines_of(body, from < 0 ? 0 : from, room, NULL);
        char *title = lines_of(tail, 0, 1, NULL);
        size_t n = strlen(head) + strlen(title) + strlen(shown) + 1;
        out = malloc(n);
        if (out) snprintf(out, n, "%s%s%s", head, title, shown);
        free(body);
        free(shown);
        free(title);
    }
    free(head);
    free(tail);
    char f[300];
    for (int compact = w < 60; ; compact = 1) {
        snprintf(f, sizeof f, compact ? "esc ←→↑↓ d diff%s"
                                      : "esc back · ←→ previous / next · ↑↓ scroll · d diff so far%s",
                 t->state == TS_RUNNING ? (compact ? " x stop" : " · x stop task")
                 : t->state == TS_PAUSED ? (compact ? " c resume" : " · c resume task") : "");
        size_t n = strlen(f);
        snprintf(f + n, sizeof f - n, compact ? " @%s" : " · send a hint with @%s text", t->id);
        if (compact || board_width(f) <= w) break;   /* a wide one that does not fit: the short one */
    }
    *footer = board_clip(f, w);
    return out;
}

/* lines of s (each ending in \n) from row r down; returns the row after */
static int draw_lines(int r, const char *s, const char *color) {
    for (const char *e; *s; s = *e ? e + 1 : e, r++) {
        e = strchr(s, '\n');
        if (!e) e = s + strlen(s);
        printf("\033[%d;1H" CLR_LINE "\033[?7l%s%.*s" RESET "\033[?7h", r, color, (int)(e - s), s);
    }
    return r;
}

static void render_screen(void) {
    get_size();
    int box_w = cols - 2;
    if (box_w < 10) box_w = 10;
    int inner_w = cols - 4;
    if (inner_w < 8) inner_w = 8;

    /* Determine chrome height */
    VLine vl[MAX_VLINES];
    int cur_vl = 0, cur_col = 0, nv = 1, vis = 1, vstart = 0;
    int mc = 0, ch = 0, chips = 0;
    VBuf mb = {0};
    int modal_blank = 0;
    VBuf hb = {0};                 /* the key hint, wrapped */
    char *strip = NULL, *second = NULL, *light = NULL;
    int light_n = 0;
    bool needs = false, bar = true;

    if (active_modal) {
        Modal *m = active_modal;
        if (m->body && *m->body) {
            char *body = clean_text(m->body, false, true);
            wrap_modal_body(&mb, body, inner_w);
            free(body);
        }
        if (m->body_w != inner_w) { m->body_w = inner_w; m->body_scroll = m->body_seen = 0; }
        int fixed = 2 /*borders*/ + 1 /*prompt*/ + m->nopts + 1 /*status*/;
        int vis_b = rows - fixed;
        if (vis_b > mb.n) vis_b = mb.n;
        if (vis_b < 0) vis_b = 0;
        m->body_vis = vis_b;
        m->body_total = mb.n;
        if (m->body_scroll > mb.n - vis_b) m->body_scroll = mb.n - vis_b;
        if (m->body_scroll < 0) m->body_scroll = 0;
        modal_blank = mb.n > 0 && rows - fixed > vis_b;
        ch = fixed + vis_b + modal_blank;
        /* count lines as seen only if the real terminal can hold the modal */
        struct winsize ws;
        bool fits = ioctl(1, TIOCGWINSZ, &ws) != 0 || (ws.ws_row >= fixed + vis_b && ws.ws_col >= cols);
        if (fits && m->body_scroll <= m->body_seen && m->body_scroll + vis_b > m->body_seen)
            m->body_seen = m->body_scroll + vis_b;
    } else {
        if (key_hint) {
            wrap_modal_body(&hb, key_hint, inner_w - 2);
            vis = hb.n > 4 ? 4 : hb.n;
        } else {
            nv = layout_input(vl, MAX_VLINES, inner_w, &cur_vl, &cur_col);
            vis = nv > 4 ? 4 : nv;
            if (cur_vl >= vis) vstart = cur_vl - vis + 1;
            if (vstart + vis > nv) vstart = nv - vis;
            if (vstart < 0) vstart = 0;
        }
        mc = menu_count();
        chips = pending.n > CHIP_ROWS ? CHIP_ROWS : pending.n;
        const Plan *plan = shown_plan();
        if (plan) {   /* the strip stands for the idle status bar */
            int pick_col = -1;
            strip = plan_strip(plan, &pick_col);
            second = plan_second(plan, &needs);
            if (orch.has_pick && orch.sched && !orch.viewing && !orch.view) {
                if (orch.pick >= plan->n) orch.pick = plan->n - 1;
                free(second);
                second = board_pick(plan, orch.pick, pick_col, cols - 1);
                needs = false;
            }
            bar = working || notice[0] || !sandbox_on();
        }
        int below = bar + (strip != NULL) + (second && *second);
        if (plan && orch.light && !key_hint) {
            int room = rows - (vis + 2 + below + chips) - 3;
            if (room > 12) room = 12;
            if (room >= 2) light = board_light(plan, g_stat.proj_name, cols - 1, room);
            for (const char *s = light; s && *s; s++) light_n += *s == '\n';
            below += light_n;
        }
        ch = vis + 2 + mc + below + chips;
        if (ch > rows - 2) {      /* short window: show what fits */
            mc -= ch - (rows - 2);
            if (mc < 0) mc = 0;
            int room = rows - 2 - (vis + 2 + below + mc);
            if (chips > room) chips = room > 0 ? room : 0;
            ch = vis + 2 + below + mc + chips;
        }
        /* the selection runs over every match; the visible rows follow it */
        int total = menu_count();
        if (menu_sel >= total) menu_sel = total > 0 ? total - 1 : 0;
        if (mc == 0) menu_sel = 0;
        if (menu_sel < slash_menu_off) slash_menu_off = menu_sel;
        if (menu_sel >= slash_menu_off + mc) slash_menu_off = menu_sel - mc + 1;
        if (slash_menu_off > total - mc) slash_menu_off = total - mc;
        if (slash_menu_off < 0 || mc == 0) slash_menu_off = 0;
    }

    int view_h = rows - ch;
    if (view_h < 1) view_h = active_modal ? 0 : 1;

    /* Build transcript visual rows & clamp scroll_off */
    VBuf vb = {0};
    build_transcript(&vb);
    /* scroll anchoring: when scrolled up, new lines push the bottom down,
       so compensate scroll_off to keep the same content in view */
    {
        static int last_vb_n;
        if (scroll_off > 0 && last_vb_n > 0 && vb.n > last_vb_n)
            scroll_off += vb.n - last_vb_n;
        last_vb_n = vb.n;
    }
    max_scroll = vb.n > view_h ? vb.n - view_h : 0;
    if (scroll_off > max_scroll) scroll_off = max_scroll;
    if (scroll_off < 0) scroll_off = 0;

    int start_idx = vb.n - view_h - scroll_off;
    if (start_idx < 0) start_idx = 0;

    for (int r = 0; r < 512; r++) row_tool_idx[r] = -1;
    slash_menu_top = -1;
    slash_menu_cnt = 0;
    chip_top = -1;
    chip_cnt = 0;

    begin_sync();
    printf("\033[1;%dr", rows);   /* full screen region (no DECSTBM drift) */

    /* 1. Transcript viewport rows [0 .. view_h - 1], or the board / a task */
    char *vtext = NULL, *vfoot = NULL;
    if (!active_modal && orch.view && orch.sched && view_h >= 2 && sched_plan(orch.sched)->n)
        vtext = view_build(sched_plan(orch.sched), view_h - 1, &vfoot);
    if (vtext) {
        const char *at = vtext;
        for (int r = 0; r < view_h; r++) {
            printf("\033[%d;1H" CLR_LINE, r + 1);
            if (r == view_h - 1) {
                printf("\033[?7l" DIM "%s" RESET "\033[?7h", vfoot ? vfoot : "");
            } else if (*at) {
                const char *e = strchr(at, '\n');
                if (!e) e = at + strlen(at);
                printf("\033[?7l%.*s\033[?7h", (int)(e - at), at);
                at = *e ? e + 1 : e;
            }
        }
    } else
    for (int r = 0; r < view_h; r++) {
        printf("\033[%d;1H" CLR_LINE, r + 1);
        int idx = start_idx + r;
        if (idx >= 0 && idx < vb.n) {
            fputs(vb.v[idx].s, stdout);
            if (r < 512) row_tool_idx[r] = vb.v[idx].tool_idx;
        }
    }
    free(vtext);
    free(vfoot);

    /* 2. Chrome at rows [view_h + 1 .. rows] (1-based) */
    int r = view_h + 1;
    if (active_modal) {
        Modal *m = active_modal;
        printf("\033[%d;1H" CLR_LINE, r++);
        draw_titled_top(m->title, box_w);

        for (int bi = 0; bi < m->body_vis; bi++, r++)
            printf("\033[%d;1H" CLR_LINE YELLOW "│" RESET " " BOLD "%s" RESET "\033[%d;%dH" YELLOW "│" RESET,
                   r, mb.v[m->body_scroll + bi].s, r, cols);
        if (modal_blank) {
            printf("\033[%d;1H" CLR_LINE YELLOW "│" RESET "\033[%d;%dH" YELLOW "│" RESET, r, r, cols);
            r++;
        }

        char line[4096];
        clean_line_x(line, sizeof line, m->prompt, true);
        printf("\033[%d;1H" CLR_LINE YELLOW "│" RESET " %.*s\033[%d;%dH" YELLOW "│" RESET,
               r, fit_bytes(line, inner_w), line, r, cols);
        r++;

        m->opt_row_start = r - 1;   /* 0-based screen row of option 0 */
        for (int i = 0; i < m->nopts; i++, r++) {
            int omax = inner_w - 6;
            if (omax < 10) omax = 10;
            clean_line_x(line, sizeof line, m->opts[i], true);
            if (i == m->sel)
                printf("\033[%d;1H" CLR_LINE YELLOW "│" RESET " " CYAN BOLD "▸ %d. %.*s" RESET "\033[%d;%dH" YELLOW "│" RESET,
                       r, i + 1, fit_bytes(line, omax), line, r, cols);
            else
                printf("\033[%d;1H" CLR_LINE YELLOW "│" RESET "   " DIM "%d. " RESET "%.*s\033[%d;%dH" YELLOW "│" RESET,
                       r, i + 1, fit_bytes(line, omax), line, r, cols);
        }

        printf("\033[%d;1H" CLR_LINE YELLOW "╰", r++);
        for (int i = 0; i < box_w; i++) fputs("─", stdout);
        fputs("╯" RESET, stdout);

        int below = m->body_total - m->body_scroll - m->body_vis;
        if (m->body_total > m->body_vis) {
            if (m->approval && modal_unseen(m) > 0)
                snprintf(line, sizeof line, " ▲%d ▼%d lines hidden · PgDn/Space%s · view all to allow",
                         m->body_scroll, below, mouse_on ? "/wheel" : "");
            else
                snprintf(line, sizeof line, " ▲%d ▼%d lines hidden · PgUp/PgDn · Enter · Esc cancel",
                         m->body_scroll, below);
        } else {
            snprintf(line, sizeof line, " ↑↓ choose · Enter/1-%d%s · Esc cancel", m->nopts,
                     mouse_on ? " or click" : "");
        }
        if (m->approval && paste_suspect)
            snprintf(line, sizeof line, " paste interrupted: Esc to deny");
        if (m->footer)
            snprintf(line, sizeof line, " %s%s", m->footer,
                     m->body_total > m->body_vis ? " · PgUp/PgDn" : "");
        printf("\033[%d;1H" CLR_LINE, rows);
        int used = draw_sandbox_badge();
        printf(DIM "%.*s" RESET, fit_bytes(line, cols - 1 - used), line);
        /* Hide cursor on modal menu (or park at selected row) */
        printf("\033[%d;3H", m->opt_row_start + m->sel + 1);
    } else {
        if (light) r = draw_lines(r, light, "");
        /* Pending images above the input box; the last row counts what is left */
        if (chips) {
            chip_top = r - 1;
            chip_cnt = chips == pending.n ? chips : chips - 1;   /* else the last counts */
        }
        for (int i = 0; i < chips; i++, r++) {
            char line[360], label[320];
            if (i < chip_cnt) {
                image_label(label, sizeof label, &pending.v[i], i + 1);
                snprintf(line, sizeof line, "▣ pending %d: %s", i + 1, label);
            } else
                snprintf(line, sizeof line, "▣ +%d more pending (/preview N)", pending.n - i);
            printf("\033[%d;1H" CLR_LINE "  " CYAN "%.*s" RESET, r, fit_bytes(line, cols - 3), line);
        }

        /* Input box top border with project/branch badge */
        printf("\033[%d;1H" CLR_LINE, r++);
        draw_input_top(box_w);

        /* Input text lines */
        int input_top_row = r;
        for (int li = 0; li < vis; li++, r++) {
            if (key_hint) {
                printf("\033[%d;1H" CLR_LINE DIM "│" RESET " " CYAN "%s" RESET "\033[%d;%dH" DIM "│" RESET,
                       r, hb.v[li].s, r, cols);
                continue;
            }
            VLine *l = &vl[vstart + li];
            printf("\033[%d;1H" CLR_LINE DIM "│" RESET, r);
            if (vstart + li == 0) {
                fputs(CYAN BOLD "›" RESET " ", stdout);
                if (ilen == 0) fputs(DIM "Type a message, / for commands" RESET, stdout);
            } else fputs("  ", stdout);
            for (int k = 0; k < l->len; k++)
                putchar(inbuf[l->start + k] == '\t' ? ' ' : inbuf[l->start + k]);
            printf("\033[%d;%dH" DIM "│" RESET, r, cols);
        }

        /* Input box bottom border */
        printf("\033[%d;1H" CLR_LINE, r++);
        draw_hline("╰", "╯", box_w);

        /* Slash menu below input box */
        if (mc > 0) {
            const char *m[MENU_MAX];
            int nm = menu_matches(m, MENU_MAX);
            slash_menu_top = r - 1;   /* 0-based */
            slash_menu_cnt = mc < nm ? mc : nm;
            for (int i = slash_menu_off; i < slash_menu_off + slash_menu_cnt; i++, r++) {
                const char *desc = "";
                for (int j = 0; SLASH[j].cmd; j++)
                    if (!strcmp(SLASH[j].cmd, m[i])) { desc = SLASH[j].desc; break; }
                int max_desc = cols - 16;
                if (max_desc < 10) max_desc = 10;
                if (i == menu_sel)
                    printf("\033[%d;1H" CLR_LINE CYAN BOLD " ▸ %-8s" RESET " %.*s",
                           r, m[i], max_desc, desc);
                else
                    printf("\033[%d;1H" CLR_LINE DIM "   %-8s %.*s" RESET,
                           r, m[i], max_desc, desc);
            }
        }

        /* the plan's strip, then the status line at the bottom row */
        if (strip) {
            printf("\033[%d;1H" CLR_LINE "\033[?7l%s\033[?7h", r++, strip);
            if (second && *second)
                printf("\033[%d;1H" CLR_LINE "\033[?7l%s%s" RESET "\033[?7h", r++,
                       needs ? YELLOW : DIM, second);
        }
        if (bar) draw_status_bar();

        /* Cursor at exact cell inside input box: │(1) ›(2) ' '(3) text(4..) */
        int crow = input_top_row + (cur_vl - vstart);
        int ccol = key_hint ? 3 : cur_col + 4;
        if (ccol > cols - 1) ccol = cols - 1;
        printf("\033[%d;%dH", crow, ccol);
    }

    end_sync();
    vb_free(&vb);
    vb_free(&mb);
    vb_free(&hb);
    free(strip);
    free(second);
    free(light);
}

static void set_status(const char *s) { clean_line(status, sizeof status, s); }

/* ---------- input buffer & paste ---------- */

static void set_notice(const char *s) { snprintf(notice, sizeof notice, "%s", s); }

/* make room for n bytes plus the NUL */
static bool in_reserve(size_t n) {
    if (n < incap) return true;
    size_t nc = incap ? incap : 1024;
    while (nc <= n) nc *= 2;
    char *p = realloc(inbuf, nc);
    if (!p) return false;
    if (!incap) p[0] = 0;
    inbuf = p;
    incap = nc;
    return true;
}

static bool ins(const char *s, int n) {
    if ((size_t)ilen + (size_t)n > INPUT_MAX || !in_reserve((size_t)ilen + (size_t)n)) {
        set_notice("input over 1 MB refused");
        return false;
    }
    memmove(inbuf + icur + n, inbuf + icur, (size_t)(ilen - icur));
    memcpy(inbuf + icur, s, (size_t)n);
    icur += n; ilen += n;
    inbuf[ilen] = 0;
    menu_dismissed = false;
    return true;
}

static void in_set(const char *s) {
    ilen = icur = 0;
    inbuf[0] = 0;
    ins(s, (int)strlen(s));
}

static void in_delete(int from, int to) {
    memmove(inbuf + from, inbuf + to, (size_t)(ilen - to));
    ilen -= to - from;
    icur = from;
    inbuf[ilen] = 0;
}

/* collapsed paste whose token starts at s (len bytes available), or -1 */
static int paste_at(const char *s, size_t len) {
    if (len == 0 || *s != '[') return -1;
    for (int i = 0; i < npastes; i++) {
        size_t tl = strlen(pastes[i].tok);
        if (tl <= len && !memcmp(s, pastes[i].tok, tl)) return i;
    }
    return -1;
}

/* start of the token that pos is strictly inside of, else pos */
static int token_start(int pos) {
    for (int i = pos - 1; i >= 0 && i > pos - (int)sizeof pastes->tok; i--) {
        int k = paste_at(inbuf + i, (size_t)(ilen - i));
        if (k >= 0 && i + (int)strlen(pastes[k].tok) > pos) return i;
    }
    return pos;
}

/* cursor steps: a token counts as one character */
static int in_prev(int pos) { return token_start(utf8_prev(inbuf, pos)); }
static int in_next(int pos) {
    int k = paste_at(inbuf + pos, (size_t)(ilen - pos));
    return k >= 0 ? pos + (int)strlen(pastes[k].tok) : utf8_next(inbuf, ilen, pos);
}

/* length of s with every token replaced by its text; writes it to out if given */
static size_t expand_into(char *out, const char *s) {
    size_t w = 0, len = strlen(s);
    for (size_t r = 0; r < len;) {
        int k = paste_at(s + r, len - r);
        if (k >= 0) {
            if (out) memcpy(out + w, pastes[k].text, pastes[k].len);
            w += pastes[k].len;
            r += strlen(pastes[k].tok);
        } else {
            if (out) out[w] = s[r];
            w++; r++;
        }
    }
    if (out) out[w] = 0;
    return w;
}

/* the message as the model gets it; NULL if it does not fit */
static char *expand_pastes(const char *s) {
    size_t n = expand_into(NULL, s);
    char *out = n <= INPUT_MAX ? malloc(n + 1) : NULL;
    if (out) expand_into(out, s);
    return out;
}

/* keep text, newlines and tabs; CR/CRLF become newlines; other control bytes
   and escape sequences are removed without touching what follows them */
static size_t paste_sanitize(char *b, size_t n) {
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)b[i];
        unsigned char d = i + 1 < n ? (unsigned char)b[i + 1] : 0;
        if (c == '\r') {
            b[w++] = '\n';
            if (d == '\n') i++;
        } else if (c == 27) {
            if (d != '[') continue;
            size_t j = i + 2;
            while (j < n && b[j] >= 0x20 && b[j] <= 0x3F) j++;
            if (j < n && b[j] >= 0x40 && b[j] <= 0x7E) i = j;   /* complete CSI */
        } else if (c == 0xC2 && d >= 0x80 && d <= 0x9F) {
            i++;                                                /* C1 control */
        } else if ((c >= 32 && c != 127) || c == '\n' || c == '\t') {
            b[w++] = (char)c;
        }
    }
    return w;
}

/* a paste into a text dialog: one line, as much as fits, whole characters */
static void paste_sink_take(const char *s, size_t n) {
    char *out = paste_sink.buf;
    size_t at = *paste_sink.n;
    for (size_t i = 0; i < n;) {
        size_t len = (size_t)utf8_next(s, (int)n, (int)i) - i;
        if (at + len + 1 > paste_sink.cap) break;
        if (len == 1 && (s[i] == '\n' || s[i] == '\t')) out[at++] = ' ';
        else {
            memcpy(out + at, s + i, len);
            at += len;
        }
        i += len;
    }
    out[at] = 0;
    *paste_sink.n = at;
}

/* put a finished paste into the input box, collapsed when it is big */
static void paste_insert(const char *text, size_t n) {
    if (expand_into(NULL, inbuf) + n > INPUT_MAX) {
        set_notice("paste refused: message would be over 1 MB");
        return;
    }
    size_t lines = 1;
    for (size_t i = 0; i < n; i++) if (text[i] == '\n') lines++;
    if (lines == 1 && n < 200) { ins(text, (int)n); return; }
    if (npastes == cap_pastes) {
        int nc = cap_pastes ? cap_pastes * 2 : 8;
        Paste *np = realloc(pastes, (size_t)nc * sizeof *np);
        if (!np) { set_notice("paste refused: out of memory"); return; }
        pastes = np;
        cap_pastes = nc;
    }
    Paste *e = &pastes[npastes];
    e->text = str_ndup(text, n);
    if (!e->text) { set_notice("paste refused: out of memory"); return; }
    e->len = n;
    snprintf(e->tok, sizeof e->tok, "[paste#%d +%zu lines]", npastes + 1, lines);
    if (ins(e->tok, (int)strlen(e->tok))) npastes++;
    else free(e->text);
}

/* discard: swallow the paste (a menu is open) */
static void paste_begin(bool discard) {
    pasting = true;
    paste_discard = discard;
    paste_over = false;
    plen = 0;
    memset(ptail, 0, sizeof ptail);
    plast = mono_now();
}

static void paste_finish(bool lost_end) {
    pasting = false;
    if (lost_end) paste_suspect = true;
    paste_empty = !paste_discard && !paste_over && !lost_end && !plen;
    if (!paste_discard) {
        if (paste_over) set_notice("paste over 1 MB refused");
        else {
            size_t n = paste_sanitize(pbuf, plen);
            if (paste_sink.buf) {
                paste_sink_take(pbuf, n);
                paste_landed = true;
            } else if (n) paste_insert(pbuf, n);
            if (lost_end && !notice[0]) set_notice("paste end marker missing: kept what arrived");
        }
        menu_sel = 0;
    }
    free(pbuf);
    pbuf = NULL;
    plen = pcap = 0;
    render_screen();
}

static void paste_feed(unsigned char ch) {
    plast = mono_now();
    memmove(ptail, ptail + 1, sizeof ptail - 1);
    ptail[sizeof ptail - 1] = (char)ch;
    if (!paste_discard && !paste_over) {
        if (plen == pcap) {
            size_t nc = pcap ? pcap * 2 : 4096;
            char *nb = plen < INPUT_MAX + sizeof ptail ? realloc(pbuf, nc) : NULL;
            if (nb) { pbuf = nb; pcap = nc; }
            else paste_over = true;
        }
        if (plen >= INPUT_MAX + sizeof ptail) paste_over = true;
        if (!paste_over) pbuf[plen++] = (char)ch;
    }
    if (!memcmp(ptail, PASTE_END, sizeof ptail)) {
        if (!paste_over && !paste_discard) plen -= sizeof ptail;
        paste_finish(false);
    }
}

/* call when no input is pending: an unterminated paste must not wedge the UI */
static void paste_tick(void) {
    if (pasting && mono_now() - plast > PASTE_IDLE_S) paste_finish(true);
}

static void queue_clear(void) {
    for (int i = 0; i < qn; i++) { free(qmsg[i]); free(qscan[i]); }
    qn = 0;
    qheld = false;
}

/* a pasted block that starts with '/' is a message, not a command */
static bool is_slash(const char *s) { return s[0] == '/' && !strchr(s, '\n'); }

/* Toggle latest tool output (Ctrl+O) or specific tool index (mouse click). */
static bool item_toggleable(const TItem *it) {
    if (it->kind == T_TOOL && it->out) return true;
    if (it->kind == T_THINK && it->done) return true;
    return false;
}

static void toggle_tool(int idx) {
    if (idx < 0) {
        for (int i = nitems - 1; i >= 0; i--) {
            if (item_toggleable(&items[i])) { idx = i; break; }
        }
    }
    if (idx >= 0 && idx < nitems && item_toggleable(&items[idx])) {
        items[idx].expanded = !items[idx].expanded;
        render_screen();
    }
}

/* the image drawn on screen row r0: *chip or *item gets its index, else -1 */
static const ImagePart *image_at(int r0, int *chip, int *item) {
    *chip = *item = -1;
    if (active_modal || r0 < 0) return NULL;
    if (chip_top >= 0 && r0 >= chip_top && r0 < chip_top + chip_cnt && r0 - chip_top < pending.n) {
        *chip = r0 - chip_top;
        return &pending.v[*chip];
    }
    if (r0 < 512 && row_tool_idx[r0] >= 0 && row_tool_idx[r0] < nitems &&
        items[row_tool_idx[r0]].kind == T_IMAGE) {
        *item = row_tool_idx[r0];
        return &items[*item].img;
    }
    return NULL;
}

/* Parse an SGR mouse sequence "\033[<btn;col;rowM" (press) or "...m" (release).
   Returns true if it was a mouse sequence (consumed). Sets *clicked_row (0-based) on left press. */
static bool handle_mouse_seq(const unsigned char *buf, int len, int *clicked_row) {
    *clicked_row = -1;
    if (len < 6 || buf[0] != 27 || buf[1] != '[' || buf[2] != '<') return false;
    char term = (char)buf[len - 1];
    if (term != 'M' && term != 'm') return false;
    int btn = 0, mx = 0, my = 0;
    if (sscanf((const char *)buf + 3, "%d;%d;%d", &btn, &mx, &my) != 3) return true;
    static int press_x, press_y, press_chip = -1, press_item = -1;
    int chip, item;
    if (term != 'M') {
        /* a left drag is an attempt to select text, which reporting swallows */
        if (btn == 0 && (mx != press_x || my != press_y)) {
            char b[sizeof notice];
            snprintf(b, sizeof b, "to select: hold %s and drag, or /mouse", select_key());
            set_notice(b);
            render_screen();
        } else if (btn == 0) {
            /* a click on an image: acted on at release, so that a drag does not
               open it and the release does not clear what it reports */
            const ImagePart *p = image_at(my - 1, &chip, &item);
            if (p && chip == press_chip && item == press_item) preview_image(p);
        }
        press_chip = press_item = -1;
        return true;
    }
    if (btn == 0) {
        press_x = mx; press_y = my;
        image_at(my - 1, &press_chip, &press_item);
    }
    if (btn == 64) { /* wheel up */
        scroll_off += 3;
        if (scroll_off > max_scroll) scroll_off = max_scroll;
        render_screen();
        return true;
    }
    if (btn == 65) { /* wheel down */
        scroll_off -= 3;
        if (scroll_off < 0) scroll_off = 0;
        render_screen();
        return true;
    }
    if ((btn & 3) == 0 && !(btn & 32)) { /* left click press */
        int r0 = my - 1;
        *clicked_row = r0;
        if (r0 >= 0 && r0 < 512 && row_tool_idx[r0] >= 0) {
            toggle_tool(row_tool_idx[r0]);
            *clicked_row = -1; /* already handled */
        }
    }
    return true;
}

/* a key that followed a lone Esc too late to be part of it */
static int esc_late = -1;

/* Collect one escape sequence after reading initial ESC (27). */
static int read_esc_seq(unsigned char *buf, int cap) {
    int n = 0;
    buf[n++] = 27;
    unsigned char c2;
    bool slow = false;
    esc_late = -1;
    while (n < cap - 1) {
        fd_set ef;
        FD_ZERO(&ef);
        FD_SET(0, &ef);
        /* a paste marker may arrive in pieces; do not give up on it early */
        bool marker = n >= 2 && n < 6 && !memcmp(buf, "\033[200~", (size_t)n);
        struct timeval etv = {.tv_sec = 0, .tv_usec = marker ? 500000 : 25000};
        int ready = select(1, &ef, NULL, NULL, &etv);
        if (ready == 0 && n == 1) {
            /* the '[' of a split marker may still be on its way */
            slow = true;
            FD_SET(0, &ef);
            etv = (struct timeval){.tv_sec = 0, .tv_usec = 75000};
            ready = select(1, &ef, NULL, NULL, &etv);
        }
        if (ready <= 0) break;
        if (read(0, &c2, 1) != 1) break;
        if (slow && n == 1 && c2 != '[') { esc_late = c2; break; }
        buf[n++] = c2;
        if (n == 2 && c2 != '[' && c2 != 'O') break; /* e.g. Alt+Enter (\033\r) */
        if (n >= 3 && buf[1] == '[' && buf[2] == '<') {
            if (c2 == 'M' || c2 == 'm') break;       /* SGR mouse */
            continue;
        }
        if ((c2 >= 'A' && c2 <= 'Z') || (c2 >= 'a' && c2 <= 'z') || c2 == '~') break;
    }
    buf[n] = 0;
    return n;
}

/* drop what was typed ahead of an approval; a paste in it is tracked to its end
   so the rest of it cannot answer */
static void drain_typeahead(void) {
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(0, &rf);
        struct timeval tv = {0, 0};
        unsigned char ch, eb[32];
        if (select(1, &rf, NULL, NULL, &tv) <= 0 || read(0, &ch, 1) != 1) return;
        if (pasting) paste_feed(ch);
        else if (ch == 27 && read_esc_seq(eb, sizeof eb) == 6) {
            if (!memcmp(eb, "\033[200~", 6)) paste_begin(true);
            else if (!memcmp(eb, PASTE_END, 6)) paste_suspect = false;
        }
    }
}

static void modal_scroll(Modal *m, int delta) {
    m->body_scroll += delta;   /* render_screen clamps */
    render_screen();
}

#define MODAL_GUARD_S 0.5

/* Reusable Claude-Code-style modal menu: returns chosen index 0..nopts-1, or -1 on Esc/cancel.
   approval=true: the last option (No) is preselected, input typed ahead or arriving
   just after opening is dropped, and the other options stay locked until the
   whole body has been on screen. */
static int tui_choose_menu(const char *title, const char *body, const char *prompt,
                           const char **opts, int nopts, const char *shortcuts, bool approval) {
    Modal m = {
        .title = title, .body = body, .prompt = prompt,
        .opts = opts, .nopts = nopts, .sel = approval ? nopts - 1 : 0, .opt_row_start = -1,
        .approval = approval
    };
    active_modal = &m;
    render_screen();
    if (approval) drain_typeahead();
    double opened = mono_now();

    int result = -1;
    for (;;) {
        if (g_resized) { g_resized = 0; render_screen(); }
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(0, &rf);
        struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
        bool was_pasting = pasting;
        if (select(1, &rf, NULL, NULL, &tv) <= 0) {
            paste_tick();
            if (was_pasting && !pasting) opened = mono_now();
            continue;
        }

        unsigned char ch = 0;
        if (read(0, &ch, 1) != 1) continue;
        if (pasting) {   /* pasted text never answers a menu */
            paste_feed(ch);
            /* the marker may be part of the text: guard what follows it */
            if (!pasting) opened = mono_now();
            continue;
        }
        bool guard = approval && mono_now() - opened < MODAL_GUARD_S;
        if (guard) opened = mono_now();   /* approving takes this long without input */
        bool overflow = m.body_total > m.body_vis;
        int page = m.body_vis > 0 ? m.body_vis : 1;   /* never skips a line */
        int pick = -1;

        if (ch == 27) {
            unsigned char eb[32];
            int en = read_esc_seq(eb, sizeof eb);
            if (en == 1) { paste_suspect = false; result = -1; break; }
            if (en >= 6 && !memcmp(eb, PASTE_END, 6)) {
                paste_suspect = false;
                opened = mono_now();
                render_screen();
                continue;
            }
            if (en >= 6 && !memcmp(eb, "\033[200~", 6)) { paste_begin(true); continue; }
            if (overflow && en >= 6 && eb[1] == '[' && eb[2] == '<') {
                int btn = atoi((const char *)eb + 3);
                if (btn == 64 || btn == 65) {
                    int step = page < 3 ? page : 3;
                    modal_scroll(&m, btn == 64 ? -step : step);
                    continue;
                }
            }
            int clicked = -1;
            if (handle_mouse_seq(eb, en, &clicked)) {
                if (!guard && clicked >= m.opt_row_start && clicked < m.opt_row_start + m.nopts)
                    pick = clicked - m.opt_row_start;
            } else if (eb[1] == '[' || eb[1] == 'O') {
                char k = (char)eb[en - 1];
                bool pgup = k == '~' && en >= 3 && eb[2] == '5';
                bool pgdn = k == '~' && en >= 3 && eb[2] == '6';
                if (pgup || pgdn) {
                    if (overflow) modal_scroll(&m, pgup ? -page : page);
                    else { scroll_off += pgup ? 8 : -8; render_screen(); }
                }
                else if (guard) continue;
                else if (k == 'A') { m.sel = (m.sel > 0) ? m.sel - 1 : m.nopts - 1; render_screen(); }
                else if (k == 'B') { m.sel = (m.sel + 1) % m.nopts; render_screen(); }
            }
            if (pick < 0) continue;
        } else {
            if (ch == 3) { paste_suspect = false; result = -1; break; }   /* ^C cancels */
            if (ch == 15) { toggle_tool(-1); continue; }       /* ^O toggles last command */
            if (ch == ' ' && overflow) { modal_scroll(&m, page); continue; }
            if (guard) continue;
            if (ch == '\r' || ch == '\n') pick = m.sel;
            else if (ch >= '1' && ch < '1' + nopts) pick = ch - '1';
            else if (shortcuts) {
                for (int i = 0; i < nopts && shortcuts[i]; i++) {
                    if (ch == (unsigned char)shortcuts[i] ||
                        (shortcuts[i] >= 'a' && shortcuts[i] <= 'z' && ch == (unsigned char)(shortcuts[i] - 32))) {
                        pick = i;
                        break;
                    }
                }
            }
            if (pick < 0) continue;
        }
        if (approval && pick < nopts - 1 && (paste_suspect || modal_unseen(&m) > 0)) continue;
        result = pick;
        break;
    }
    active_modal = NULL;
    render_screen();
    return result;
}

/* ---------- Ui callbacks ---------- */

/* Close a trailing open think item (reasoning finished). */
static void think_close(void) {
    if (nitems > 0 && items[nitems - 1].kind == T_THINK && !items[nitems - 1].done) {
        items[nitems - 1].done = true;
        items[nitems - 1].t1 = mono_now();
    }
}

static void ui_text(const char *p, void *ud) {
    (void)ud;
    if (!p || !*p) return;
    think_close();
    g_stat.phase = "writing";
    g_stat.stream_chunks++;
    TItem *it = (nitems > 0 && items[nitems - 1].kind == T_TEXT) ? &items[nitems - 1] : item_new(T_TEXT);
    item_append(it, p);
    render_screen();
}

static void ui_think(const char *p, void *ud) {
    (void)ud;
    if (!p || !*p) return;
    g_stat.phase = "thinking";
    g_stat.stream_chunks++;
    TItem *it;
    if (nitems > 0 && items[nitems - 1].kind == T_THINK && !items[nitems - 1].done) {
        it = &items[nitems - 1];
    } else {
        it = item_new(T_THINK);
        it->t0 = mono_now();
    }
    item_append(it, p);
    render_screen();
}

static void ui_tool(const char *name, const char *detail, void *ud) {
    (void)ud;
    think_close();
    g_stat.phase = "bash";
    TItem *it = item_new(T_TOOL);
    snprintf(it->tname, sizeof it->tname, "%s", name ? name : "Bash");
    item_append(it, detail ? detail : "");
    it->expanded = false;
    it->done = false;
    render_screen();
}

static void ui_stats(const AgentStats *st, void *ud) {
    (void)ud;
    if (!st) return;
    if (st->prompt_tokens > 0) g_stat.last_ptoks = st->prompt_tokens;
    g_stat.task_turns = st->turns;
    g_stat.task_calls = st->calls;
    g_stat.task_toks = st->completion_tokens;
    g_stat.stream_chunks = 0;
    if (st->tok_per_sec > 0.1) g_stat.last_tps = st->tok_per_sec;
    if (st->finish) {
        g_stat.last_final = *st;
        g_stat.has_final = true;
        g_stat.sess_turns += st->turns;
        g_stat.sess_calls += st->calls;
        g_stat.sess_toks += st->completion_tokens;
        g_stat.sess_secs += st->secs;
    }
}

static void ui_out(const char *out, void *ud) {
    (void)ud;
    TItem *it = NULL;
    for (int i = nitems - 1; i >= 0; i--) {
        if (items[i].kind == T_TOOL && !items[i].done) { it = &items[i]; break; }
    }
    if (it) {
        free(it->out);
        it->out = str_dup(out ? out : "(no output)");
        it->done = true;
    } else {
        TItem *r = item_new(T_RAW);
        char *c = clean_text(out, true, false);
        item_append(r, c);
        free(c);
    }
    render_screen();
}

static void ui_status(const char *s, void *ud) { (void)ud; set_status(s); render_screen(); }

static void ui_event(const char *kind, const char *detail, void *ud) {
    (void)ud;
    char b[512], safe_kind[64], safe_detail[480];
    kind = clean_line(safe_kind, sizeof safe_kind, kind);
    detail = clean_line(safe_detail, sizeof safe_detail, detail);
    if (!strcmp(kind, "prune")) snprintf(b, sizeof b, YELLOW "  ✂ loop pruned (%s)" RESET, detail);
    else if (!strcmp(kind, "reset")) snprintf(b, sizeof b, YELLOW "  ↺ context reset (%s)" RESET, detail);
    else if (!strcmp(kind, "gate")) snprintf(b, sizeof b, BLUE "  ○ %s" RESET, detail);
    else if (!strcmp(kind, "image")) snprintf(b, sizeof b, YELLOW "  ⚠ %s" RESET, detail);
    else snprintf(b, sizeof b, "  %s %s", kind, detail);
    TItem *r = item_new(T_RAW);
    item_append(r, b);
    render_screen();
}

/* Would an "always" rule silence this prompt next time? Ask perm_allowed itself
   (it always prompts for shell metacharacters and mutating flags) with the rule
   added in memory only: without a cwd nothing is persisted. */
static bool can_remember(const char *cmd, const char *rule, bool gate) {
    if (!rule || !*rule) return false;
    perm_load();
    char *cwd = g_cfg.cwd;
    g_cfg.cwd = NULL;
    perm_add_rule(rule);
    g_cfg.cwd = cwd;
    bool ok = gate ? perm_gate_allowed(cmd) : perm_allowed(cmd);
    perm_free();              /* drop the probe; the next check reloads from disk */
    return ok;
}

/* agent.c puts this line ahead of a command that asks for the network. A
   command that merely starts with it gets the same, more cautious, prompt. */
#define NET_ASK_HEAD "# allow NETWORK access for this one command\n"

/* Claude-Code-style approval modal menu. */
static bool ui_approve(const char *cmd, bool gate, void *ud) {
    (void)ud;
    bool net = !gate && !strncmp(cmd, NET_ASK_HEAD, sizeof NET_ASK_HEAD - 1);
    /* OSC 9 notification for Mica attention indicator */
    printf("\033]9;flywheel: %s approval needed\007", net ? "network access" : "command");
    fflush(stdout);

    char *rule;
    if (gate) {   /* the whole command: nothing broader than what is shown */
        size_t len = strlen(GATE_PERM) + strlen(cmd) + 1;
        rule = malloc(len);
        snprintf(rule, len, "%s%s", GATE_PERM, cmd);
    } else rule = perm_prefix(cmd);
    bool remember = can_remember(cmd, rule, gate);
    char opt2[256];
    if (gate) snprintf(opt2, sizeof opt2, "Yes, and don't ask again for exactly this check");
    else snprintf(opt2, sizeof opt2, "Yes, and don't ask again for `%s` commands", rule ? rule : cmd);
    const char *opts[3];
    int n = 0;
    opts[n++] = "Yes";
    if (remember) opts[n++] = opt2;
    opts[n++] = "No";
    const char *title = gate ? "⚠ Project check (runs project code)"
                      : net ? "⚠ Network access request" : "⚠ Bash command";
    int pick = tui_choose_menu(title, net ? cmd + sizeof NET_ASK_HEAD - 1 : cmd,
                               net ? "Allow external network access for this command?"
                                   : "Do you want to proceed?", opts, n,
                               remember ? "yan" : "yn", true);
    if (pick == 0) {
        set_status("approved once");
        free(rule);
        return true;
    }
    if (remember && pick == 1) {
        perm_add_rule(rule);
        char b[300];
        snprintf(b, sizeof b, "always allowed: %s", rule);
        set_status(b);
        free(rule);
        return true;
    }
    set_status("denied");
    free(rule);
    return false;
}

static Msgs *g_msgs;
void g_msgs_link(Msgs *m) { g_msgs = m; }

static bool project_init_done(void) {
    const char *files[] = {".flywheel.md", "AGENTS.md", "CLAUDE.md", NULL};
    for (int i = 0; files[i]; i++) {
        char p[1024];
        snprintf(p, sizeof p, "%s/%s", g_cfg.cwd, files[i]);
        if (access(p, F_OK) == 0) return true;
    }
    return false;
}

static void refresh_system(void) {
    char *ns = fw_build_system(true);
    free(g_msgs->v[0].content);
    g_msgs->v[0].content = ns;
}

static void push_no_server(void) {
    char note[512], b[560];
    fw_no_server(note, sizeof note);
    snprintf(b, sizeof b, YELLOW "  %s" RESET, note);
    TItem *r = item_new(T_RAW);
    item_append(r, b);
    render_screen();
}

static void effort_note(void);

void tui_run_task(const char *prompt) {
    if (g_cfg.pick_model) {             /* the server did not answer at startup */
        char *models = http_get("/models");
        fw_pick_model(models);
        free(models);
        effort_note();
    }
    scroll_off = 0;
    msgs_push(g_msgs, "user", prompt);
    TItem *u = item_new(T_USER);
    item_append(u, prompt);
    Images *att = &g_msgs->v[g_msgs->n - 1].images;
    *att = pending;
    pending = (Images){0};
    for (int i = 0; i < att->n; i++) {
        Images one = {&att->v[i], 1}, copy = images_copy(&one);
        item_new(T_IMAGE)->img = copy.v[0];
        free(copy.v);
    }
    render_screen();

    Ui ui = {.emit_text = ui_text, .emit_think = ui_think, .emit_tool = ui_tool,
             .emit_out = ui_out, .emit_status = ui_status, .emit_event = ui_event,
             .emit_stats = ui_stats, .approve_cmd = ui_approve, .interactive = true,
             .emit_request = chat_request, .emit_first = chat_first};
    char sum[256];
    g_abort = 0;
    working = true;
    g_stat.phase = "thinking";
    g_stat.task_turns = g_stat.task_calls = g_stat.task_toks = g_stat.stream_chunks = 0;
    g_stat.has_final = false;
    clock_gettime(CLOCK_MONOTONIC, &g_stat.task_t0);
    set_status("working…");
    render_screen();
    fw_tick_hook = tui_pump;
    const char *fin = agent_run(g_msgs, &ui, sum, sizeof sum);
    fw_tick_hook = NULL;
    working = false;
    think_close();

    double wall_dt = mono_now() - (g_stat.task_t0.tv_sec + g_stat.task_t0.tv_nsec / 1e9);
    if (wall_dt < 0) wall_dt = 0;

    char done[640];
    if (g_stat.has_final && !strcmp(fin, "done")) {
        char tb[24], extras[160] = "", tps_s[48] = "";
        fmt_toks(g_stat.last_final.completion_tokens, tb, sizeof tb);
        if (g_stat.last_final.tok_per_sec >= 1.0)
            snprintf(tps_s, sizeof tps_s, " · " YELLOW "⚡ %.0f tok/s" RESET, g_stat.last_final.tok_per_sec);
        if (g_stat.last_final.prunes)
            snprintf(extras + strlen(extras), sizeof extras - strlen(extras),
                     " · " YELLOW "⚡ %d prune%s" RESET, g_stat.last_final.prunes, g_stat.last_final.prunes == 1 ? "" : "s");
        if (g_stat.last_final.gates)
            snprintf(extras + strlen(extras), sizeof extras - strlen(extras),
                     " · " BLUE "○ %d gate%s" RESET, g_stat.last_final.gates, g_stat.last_final.gates == 1 ? "" : "s");
        if (g_stat.last_final.check_skipped)
            snprintf(extras + strlen(extras), sizeof extras - strlen(extras),
                     " · " YELLOW "check not run" RESET);
        snprintf(done, sizeof done,
                 GREEN "✓ done" RESET DIM " · %d turn%s · %d bash · %s tok" RESET "%s%s" DIM " · %.1fs" RESET,
                 g_stat.last_final.turns, g_stat.last_final.turns == 1 ? "" : "s",
                 g_stat.last_final.calls, tb, tps_s, extras, wall_dt);
    } else {
        char why[200];
        snprintf(done, sizeof done, YELLOW "✗ %s" RESET DIM " · %.1fs" RESET,
                 clean_line(why, sizeof why, fin), wall_dt);
    }
    TItem *d = item_new(T_RAW);
    item_append(d, done);
    if (strcmp(fin, "done") && http_unreachable) push_no_server();
    set_status("ready");
    render_screen();
    if (wall_dt > 15.0) {
        fputs("\033]9;flywheel: task finished\007", stdout);
        fflush(stdout);
    }
    drain_queue();
}

static void push_raw(const char *s) {
    TItem *r = item_new(T_RAW);
    item_append(r, s);
    render_screen();
}

/* the effort in use is one its model profile lists, else the profile's default is used */
static void effort_note(void) {
    if (!g_cfg.effort) return;
    const ModelProfile *p = model_profile(g_cfg.model);
    if (!p || profile_effort_ok(p, g_cfg.effort)) return;
    char b[300];
    snprintf(b, sizeof b, "  effort %s is not allowed by %s: using %s", g_cfg.effort, p->name, p->def_effort);
    push_raw(b);
}

/* ---------- /plan: dialogs (design/orchestration.md 3 and 7) ---------- */

enum { K_ESC = 27, K_UP = 256, K_DOWN, K_PGUP, K_PGDN, K_LEFT, K_RIGHT, K_PASTED };

/* K_PASTED once when a paste has gone into a text dialog, else 0 */
static int paste_key(void) {
    if (!paste_landed) return 0;
    paste_landed = false;
    return K_PASTED;
}

/* one key for a plan dialog, 0 if none yet. Pasted bytes are never keys: a
   text dialog takes them as text (K_PASTED), any other drops them */
static int dialog_key(void) {
    if (g_resized) { g_resized = 0; render_screen(); }
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(0, &rf);
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
    unsigned char ch, eb[32];
    if (select(1, &rf, NULL, NULL, &tv) <= 0) { paste_tick(); return paste_key(); }
    if (read(0, &ch, 1) != 1) return 0;
    if (pasting) { paste_feed(ch); return paste_key(); }
    notice[0] = 0;
    if (ch == 3) { paste_suspect = false; return K_ESC; }
    if (ch == '\n') return '\r';
    if (ch != 27) return ch;
    int en = read_esc_seq(eb, sizeof eb);
    if (en == 1) { paste_suspect = false; return K_ESC; }
    if (en >= 6 && !memcmp(eb, "\033[200~", 6)) {
        paste_begin(!paste_sink.buf);
        if (!paste_sink.buf) {
            set_notice("pastes are not taken here");
            render_screen();
        }
    } else if (en >= 6 && !memcmp(eb, PASTE_END, 6)) paste_suspect = false;
    else if (en >= 4 && eb[1] == '[' && eb[2] == '<') {
        int btn = atoi((const char *)eb + 3);
        if (btn == 64 || btn == 65) return btn == 64 ? K_PGUP : K_PGDN;
    } else if (eb[1] == '[' || eb[1] == 'O') {
        char k = (char)eb[en - 1];
        if (k == 'A') return K_UP;
        if (k == 'B') return K_DOWN;
        if (k == 'D') return K_LEFT;
        if (k == 'C') return K_RIGHT;
        if (k == '~' && en >= 3 && eb[2] == '5') return K_PGUP;
        if (k == '~' && en >= 3 && eb[2] == '6') return K_PGDN;
    }
    return 0;
}

/* waits under the transcript for one of keys ('\r' is Enter); K_ESC on Esc */
static int key_prompt(const char *hint, const char *keys) {
    tui_pump();      /* what was typed before the question is not its answer */
    key_hint = hint;
    scroll_off = 0;
    render_screen();
    int k;
    for (;;) {
        k = dialog_key();
        if (k == K_ESC || (k > 0 && k < 128 && strchr(keys, k))) break;
        if (k == K_PGUP || k == K_PGDN) {
            scroll_off += k == K_PGUP ? 8 : -8;
            render_screen();
        } else if (k == 15) toggle_tool(-1);
    }
    key_hint = NULL;
    render_screen();
    return k;
}

/* model text on one line: it cannot pose as another option */
static void cat_line(MdBuf *m, const char *s) {
    char *c = clean_text(s ? s : "", false, true);
    for (char *p = c; p && *p; p++)
        if (*p == '\n' || *p == '\t') *p = ' ';
    md_cat(m, c ? c : "");
    free(c);
}

/* the owner's own words under question; false on Esc. Enter wants some text */
static bool text_dialog(const char *title, const char *question, char *out, size_t cap) {
    size_t n = 0;
    out[0] = 0;
    Modal m = {.title = title, .prompt = "", .opt_row_start = -1,
               .footer = "type or paste · Enter send · Esc back"};
    bool ok = false;
    paste_sink.buf = out;
    paste_sink.n = &n;
    paste_sink.cap = cap;
    for (;;) {
        MdBuf body = {0};
        cat_line(&body, question);
        md_cat(&body, "\n\n› ");
        cat_line(&body, out);
        md_cat(&body, "▏");
        m.body = body.b;
        active_modal = &m;
        render_screen();             /* the first one sets the width, and the top */
        m.body_scroll = 1 << 20;     /* the end, where the typing is */
        render_screen();
        int k;
        while (!(k = dialog_key())) { }
        free(body.b);
        if (k == K_ESC) break;
        if (k == '\r' && n && !paste_suspect) { ok = true; break; }
        if (k == '\r' && n) set_notice("paste end marker missing: Esc to clear");
        if ((k == 127 || k == 8) && n) {
            n = (size_t)utf8_prev(out, (int)n);
            out[n] = 0;
        } else if (k >= 32 && k < 256 && k != 127 && n + 1 < cap) {
            out[n++] = (char)k;
            out[n] = 0;
        }
    }
    paste_sink.buf = NULL;
    active_modal = NULL;
    render_screen();
    return ok;
}

#define ASK_CANCEL (-1)
#define ASK_SKIP   (-2)

/* dialog_key for a question that typing must not answer: Enter, a digit and s
   count only after MODAL_GUARD_S without input, and not after an interrupted
   paste */
static int question_key(double *since) {
    bool was_pasting = pasting;
    int k = dialog_key();
    if (was_pasting || pasting) { *since = mono_now(); return 0; }
    if (!k) return 0;
    bool guard = mono_now() - *since < MODAL_GUARD_S;
    if (guard) *since = mono_now();
    bool answers = k == '\r' || k == 's' || (k >= '0' && k <= '9');
    return answers && (guard || paste_suspect) ? 0 : k;
}

/* n options (at most 4; detail may be NULL) and the owner's own words as one
   more. Returns the option, n for those words (then in text), or ASK_* */
static int question_dialog(const char *title, const char *question, const char *const *label,
                           const char *const *detail, int n, int rec, bool skip,
                           char *text, size_t cap) {
    int sel = rec >= 0 && rec < n ? rec : 0, result = ASK_CANCEL;
    Modal m = {.title = title, .prompt = "", .opt_row_start = -1,
               .footer = skip ? "↑↓ · Enter · s let the planner decide · Esc cancel"
                              : "↑↓ · Enter · Esc later"};
    double since = 0;
    bool opened = false;
    for (;;) {
        MdBuf body = {0};
        cat_line(&body, question);
        md_cat(&body, "\n\n");
        size_t at = 0;
        for (int i = 0; i <= n; i++) {
            if (i == sel) at = body.n;
            char head[24];
            snprintf(head, sizeof head, "%s %d. ", i == sel ? "›" : " ", i + 1);
            md_cat(&body, head);
            if (i == n) md_cat(&body, "Other… type your answer");
            else {
                cat_line(&body, label[i]);
                if (i == rec) md_cat(&body, "  (Recommended)");
                if (detail && detail[i] && *detail[i]) {
                    md_cat(&body, "\n     ");
                    cat_line(&body, detail[i]);
                }
            }
            if (i < n) md_cat(&body, "\n");
        }
        m.body = body.b;
        active_modal = &m;
        render_screen();
        /* keep the selected option on screen */
        char *upto = str_ndup(body.b, at);
        VBuf before = {0};
        wrap_modal_body(&before, upto, m.body_w);
        int line = before.n, was = m.body_scroll;
        vb_free(&before);
        free(upto);
        if (line < m.body_scroll) m.body_scroll = line;
        if (line + 2 > m.body_scroll + m.body_vis) m.body_scroll = line + 2 - m.body_vis;
        if (m.body_scroll != was) render_screen();
        if (!opened) {          /* what was typed before it is not its answer */
            drain_typeahead();
            since = mono_now();
            opened = true;
        }
        int k;
        while (!(k = question_key(&since))) { }
        if (k == K_PGUP || k == K_PGDN) {   /* read on without moving the choice */
            int page = m.body_vis > 0 ? m.body_vis : 1;
            m.body_scroll += k == K_PGUP ? -page : page;
            render_screen();
            while ((k = question_key(&since)) == 0 || k == K_PGUP || k == K_PGDN) {
                if (!k) continue;
                m.body_scroll += k == K_PGUP ? -page : page;
                render_screen();
            }
        }
        free(body.b);
        m.body = NULL;
        int pick = -1;
        if (k == K_ESC) break;
        if (k == 's' && skip) { result = ASK_SKIP; break; }
        if (k == K_UP) sel = sel > 0 ? sel - 1 : n;
        else if (k == K_DOWN) sel = sel < n ? sel + 1 : 0;
        else if (k == '\r') pick = sel;
        else if (k >= '1' && k <= '1' + n) pick = sel = k - '1';
        if (pick < 0) continue;
        if (pick < n) { result = pick; break; }
        if (text_dialog(title, question, text, cap)) { result = n; break; }
        since = mono_now();
    }
    active_modal = NULL;
    render_screen();
    return result;
}

/* a block of the transcript; item >= 0 replaces that one. Returns its index */
static int show_block(int item, char *text) {
    size_t n = text ? strlen(text) : 0;
    while (n && text[n - 1] == '\n') text[--n] = 0;
    TItem *it;
    if (item >= 0 && item < nitems && items[item].kind == T_RAW) {
        it = &items[item];
        it->len = 0;
        if (it->text) it->text[0] = 0;
    } else it = item_new(T_RAW);
    item_append(it, text ? text : "");
    free(text);
    scroll_off = 0;
    render_screen();
    return (int)(it - items);
}

/* a line of ours with a foreign part: fmt has one %s for it */
static void push_with(const char *fmt, const char *foreign) {
    char safe[600], b[900];
    clean_line(safe, sizeof safe, foreign ? foreign : "");
    snprintf(b, sizeof b, fmt, safe);
    push_raw(b);
}

/* the owner edits text in a file of the run's directory; NULL: not edited */
static char *edit_text(const char *dir, const char *name, const char *text) {
    char path[PATH_MAX];
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path) return NULL;
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return NULL;
    size_t len = strlen(text);
    bool wrote = write(fd, text, len) == (ssize_t)len;
    if (close(fd) || !wrote) { unlink(path); return NULL; }

    const char *ed = getenv("VISUAL");
    if (!ed || !*ed) ed = getenv("EDITOR");
    if (!ed || !*ed) ed = "vi";
    char script[1100];
    snprintf(script, sizeof script, "%.1000s \"$1\"", ed);
    term_raw(false);
    printf("\033[r\033[%d;1H\n", rows);
    fflush(stdout);
    struct sigaction ign = {0}, was_int, was_quit;
    ign.sa_handler = SIG_IGN;   /* ^C belongs to the editor */
    sigaction(SIGINT, &ign, &was_int);
    sigaction(SIGQUIT, &ign, &was_quit);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        execl("/bin/sh", "sh", "-c", script, "sh", path, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    pid_t got = -1;
    if (pid > 0)
        while ((got = waitpid(pid, &st, 0)) < 0 && errno == EINTR) { }
    sigaction(SIGINT, &was_int, NULL);
    sigaction(SIGQUIT, &was_quit, NULL);
    term_raw(true);
    g_abort = 0;
    char *out = got == pid && pid > 0 && WIFEXITED(st) && !WEXITSTATUS(st) ? read_file(path) : NULL;
    unlink(path);
    if (!out) push_raw(YELLOW "  the editor failed: nothing changed" RESET);
    render_screen();
    return out;
}

/* json in the owner's editor, indented */
static char *edit_json(const char *dir, const char *name, const char *json) {
    cJSON *doc = json ? cJSON_Parse(json) : NULL;
    char *nice = doc ? cJSON_Print(doc) : NULL;
    cJSON_Delete(doc);
    char *out = nice ? edit_text(dir, name, nice) : NULL;
    free(nice);
    return out;
}

/* ---------- /plan: the planner ---------- */

static char plan_phase[48];

static void plan_status(const char *what, void *ud) {
    (void)ud;
    clean_line(plan_phase, sizeof plan_phase, what);
    g_stat.phase = plan_phase;
    render_screen();
}

static void plan_tool(const char *name, const char *detail, void *ud) {
    (void)ud;
    think_close();
    char n[40], d[400], b[500];
    snprintf(b, sizeof b, DIM "  %s %s" RESET, clean_line(n, sizeof n, name),
             clean_line(d, sizeof d, detail));
    push_raw(b);
}

/* the replies are JSON: counted, not shown */
static void plan_text(const char *piece, void *ud) {
    (void)ud;
    if (piece && *piece) g_stat.stream_chunks++;
}

static GoalChoice plan_confirm_goal(PlanGoal *g, void *ud) {
    (void)ud;
    think_close();
    working = false;
    set_status("planner waits for you");
    orch.drafts++;
    char head[48];
    snprintf(head, sizeof head, DIM "  goal draft %d" RESET, orch.drafts);
    push_raw(head);
    int item = show_block(-1, board_goal(g));
    GoalChoice choice;
    for (;;) {
        int k = key_prompt("enter accept · e edit · r redraft · esc cancel", "\rer");
        if (k == '\r') {
            push_raw(GREEN "  ✓ Goal accepted" RESET);
            choice = GOAL_ACCEPT;
            break;
        }
        if (k == 'r') { choice = GOAL_REDRAFT; break; }
        if (k == K_ESC) { choice = GOAL_CANCEL; break; }
        cJSON *doc = plan_goal_json(g);
        char *json = cJSON_PrintUnformatted(doc);
        cJSON_Delete(doc);
        char *edited = edit_json(run_dir(orch.planning), "goal-edit.json", json);
        free(json);
        char why[300];
        if (!edited) continue;
        if (plan_goal_parse(edited, g, why, sizeof why)) item = show_block(item, board_goal(g));
        else push_with(YELLOW "  edit not taken: %s" RESET, why);
        free(edited);
    }
    working = true;
    set_status("working…");
    render_screen();
    return choice;
}

static bool plan_ask(const PlanQuestion *q, int i, int n, PlanAnswer *a, void *ud) {
    (void)ud;
    think_close();
    working = false;
    set_status("planner waits for you");
    char title[48];
    snprintf(title, sizeof title, "❓ %d of %d", i + 1, n);
    int r = question_dialog(title, q->question, (const char *const *)q->label,
                            (const char *const *)q->detail, q->n, q->recommended, true,
                            a->text, sizeof a->text);
    working = true;
    set_status("working…");
    if (r == ASK_CANCEL) return false;
    if (r == ASK_SKIP) a->kind = ANSWER_PLANNER;
    else if (r < q->n) { a->kind = ANSWER_OPTION; a->option = r; }
    else a->kind = ANSWER_TEXT;
    char qs[400], as[300], b[800];
    snprintf(b, sizeof b, "  ❓ %s " DIM "→" RESET " %s", clean_line(qs, sizeof qs, q->question),
             clean_line(as, sizeof as, a->kind == ANSWER_OPTION ? q->label[a->option]
                        : a->kind == ANSWER_TEXT ? a->text : "the planner decides"));
    push_raw(b);
    return true;
}

static bool plan_bad_reply(const char *what, const char *error, void *ud) {
    (void)ud;
    const char *opts[] = {"Ask again", "Give up"};
    char title[64];
    snprintf(title, sizeof title, "The planner's %s was not usable", what);
    working = false;
    int pick = tui_choose_menu(title, error, "Ask once more?", opts, 2, NULL, true);
    working = true;
    return pick == 0;
}

/* ---------- /plan: view, edit, approve ---------- */

static int plan_lanes(void) {
    RoleTable t;
    char err[300];
    int lanes = 1;
    if (roles_load(&t, g_cfg.cwd, err, sizeof err)) {
        lanes = t.lanes;
        roles_free(&t);
    }
    return lanes;
}

/* the worker model's window, from its profile (the role table's model, else the chat's) */
static void ctx_limit_refresh(void) {
    RoleTable t;
    char err[300];
    const char *model = g_cfg.model;
    bool loaded = roles_load(&t, g_cfg.cwd, err, sizeof err);
    if (loaded && t.r[ROLE_WORKER].model) model = t.r[ROLE_WORKER].model;
    const ModelProfile *prof = model ? model_profile(model) : NULL;
    orch.ctx_limit = prof ? prof->context : 0;
    if (loaded) roles_free(&t);
}

static void draft_drop(void) {
    plan_free(orch.draft);
    run_close(orch.draft_run);
    orch.draft = NULL;
    orch.draft_run = NULL;
}

static void run_forget(void) {
    sched_close(orch.sched);
    orch.sched = NULL;
    run_close(orch.run);
    orch.run = NULL;
    orch.has_engine = orch.light = orch.card = orch.final_tried = false;
    orch.key_next = 0;
    orch.asked = orch.belled = orch.told_stuck = 0;
    orch.belled_paused = orch.told_paused = orch.told_done = false;
    orch.doing[0] = orch.note[0] = 0;
    orch.view = orch.vscroll = 0;
    orch.has_pick = false;
    memset(orch.seen, 0, sizeof orch.seen);
    memset(orch.tps, 0, sizeof orch.tps);
    memset(orch.started, 0, sizeof orch.started);
    memset(orch.ptok, 0, sizeof orch.ptok);
}

/* takes next if it can be saved */
static bool draft_replace(Plan *next) {
    if (!run_save_plan(orch.draft_run, next)) {
        plan_free(next);
        push_raw(YELLOW "  the plan could not be saved: nothing changed" RESET);
        return false;
    }
    plan_free(orch.draft);
    orch.draft = next;
    return true;
}

static void draft_edit(void) {
    char *json = plan_json(orch.draft);
    char *edited = edit_json(run_dir(orch.draft_run), "plan-edit.json", json);
    free(json);
    if (!edited) return;
    char why[300];
    Plan *next = plan_parse(edited, run_root(orch.draft_run), why, sizeof why);
    free(edited);
    if (next) draft_replace(next);
    else push_with(YELLOW "  edit not taken: %s" RESET, why);
}

static void draft_drop_task(void) {
    char typed[16], id[32], why[300];
    if (!text_dialog("Drop a task", "Which task? Type its id, for example T3.",
                     typed, sizeof typed)) return;
    const char *num = typed[0] == 'T' || typed[0] == 't' ? typed + 1 : typed;
    snprintf(id, sizeof id, "T%s", num);
    Plan *next = board_drop(orch.draft, id, run_root(orch.draft_run), why, sizeof why);
    if (!next) push_with(YELLOW "  not dropped: %s" RESET, why);
    else if (draft_replace(next)) push_with("  dropped %s", id);
}

static void on_sched_task(const PlanTask *t, const char *why, void *ud);
static void on_sched_worker(const char *task, const cJSON *ev, void *ud);
static void on_sched_status(const char *what, void *ud);
static void on_sched_engine(const SchedEngine *e, void *ud);

/* the setup command may get the network, only if the owner says so */
static void ask_setup_network(void) {
    const Plan *p = sched_plan(orch.sched);
    if (!p->setup) return;
    char *cmd = board_command(p->setup);
    MdBuf body = {0};
    md_cat(&body, "setup: ");
    md_cat(&body, cmd);
    md_cat(&body, "\n\nWithout the network it cannot download anything. A grant is for this "
                  "command line only. It does not vouch for the scripts, config or packages the "
                  "command reads or runs: they get the network too. It then runs only on the "
                  "commit the plan starts from.");
    const char *opts[] = {"Allow network for this setup command", "No network"};
    int pick = tui_choose_menu("⚠ Network for setup", body.b, "Allow it?", opts, 2, "yn", true);
    if (pick == 0 && !sched_setup_network(orch.sched, p->setup))
        push_raw(YELLOW "  the grant could not be saved: setup has no network" RESET);
    free(body.b);
    free(cmd);
}

static void on_sched_task(const PlanTask *t, const char *why, void *ud);
static void on_sched_worker(const char *task, const cJSON *ev, void *ud);
static void on_sched_status(const char *what, void *ud);
static void on_sched_engine(const SchedEngine *e, void *ud);

/* the scheduler of an approved run; the callbacks know its tasks by these ids */
static Sched *plan_open(Run *run, const Plan *p, char *err, size_t cap) {
    orch.n = p->n;
    for (int i = 0; i < orch.n; i++) memcpy(orch.ids[i], p->t[i].id, sizeof orch.ids[i]);
    memset(orch.seen, 0, sizeof orch.seen);
    memset(orch.tps, 0, sizeof orch.tps);
    orch.asked = orch.belled = orch.told_stuck = 0;
    orch.card = orch.final_tried = orch.told_done = false;
    orch.view = orch.vscroll = 0;
    orch.has_pick = false;
    memset(orch.started, 0, sizeof orch.started);
    memset(orch.ptok, 0, sizeof orch.ptok);
    ctx_limit_refresh();
    SchedOpts opt = {.reviewer = true};
    SchedUi ui = {.on_task = on_sched_task, .on_worker = on_sched_worker,
                  .on_status = on_sched_status, .on_engine = on_sched_engine};
    return sched_open(run, &opt, &ui, err, cap);
}

/* true: the run has started. false: still a draft */
static bool draft_start(void) {
    /* approving would close the running one */
    if (orch.sched && orch.st == SCHED_BUSY) {
        push_raw(YELLOW "  a plan is running: Esc stops it first" RESET);
        return false;
    }
    if (g_cfg.unsafe || g_cfg.outside_writes || !sandbox_available()) {
        push_with(YELLOW "  ✗ not started: %s. The draft is kept." RESET,
                  g_cfg.unsafe ? "a plan never runs under --unsafe"
                  : g_cfg.outside_writes ? "a plan never runs with outside writes allowed"
                  : "a plan needs the sandbox and there is none here");
        return false;
    }
    char *body = board_approval(orch.draft);
    const char *opts[] = {"Approve and start", "No, back to the plan"};
    int pick = tui_choose_menu("⚠ Approve the plan's commands", body, "Start with these commands?",
                               opts, 2, "yn", true);
    free(body);
    if (pick != 0) return false;
    if (!run_approve(orch.draft_run, orch.draft)) {
        push_raw(YELLOW "  ✗ not started: the approval could not be saved" RESET);
        return false;
    }
    run_forget();
    char err[400];
    Sched *s = plan_open(orch.draft_run, orch.draft, err, sizeof err);
    if (!s) {
        push_with(YELLOW "  ✗ not started: %s. The draft is kept." RESET, err);
        return false;
    }
    orch.viewing = false;
    orch.sched = s;
    orch.run = orch.draft_run;
    orch.draft_run = NULL;
    plan_free(orch.draft);
    orch.draft = NULL;
    orch.st = SCHED_BUSY;
    orch.next = 0;
    push_with("  ▶ plan started on branch %s", sched_branch(s));
    ask_setup_network();
    return true;
}

/* the kept draft: graph or list until it starts or the owner leaves */
static void plan_view(void) {
    bool graph = true;
    int item = -1;
    orch.viewing = true;
    for (;;) {
        int lanes = plan_lanes();
        item = show_block(item, graph ? board_graph(orch.draft, lanes, cols - 1)
                                      : board_list(orch.draft, lanes, cols - 1));
        int k = key_prompt(graph ? "enter start · g list · e edit · x drop task · esc keep draft"
                                 : "enter start · g graph · e edit · x drop task · esc keep draft",
                           "\rgex");
        if (k == K_ESC) {
            push_raw(DIM "  draft kept: /plan opens it again" RESET);
            break;
        }
        if (k == 'g') { graph = !graph; continue; }
        int said = nitems;
        if (k == '\r') {
            if (draft_start()) break;
        } else if (k == 'e') draft_edit();
        else draft_drop_task();
        if (nitems != said) item = -1;   /* shown again below what was said */
    }
    orch.viewing = false;
    render_screen();
}

static void plan_command(const char *goal) {
    while (*goal == ' ' || *goal == '\n') goal++;
    if (!orch.draft && !orch.sched && resume_offer()) return;
    if (!*goal) {
        if (orch.draft) plan_view();
        else if (orch.sched && orch.st == SCHED_DONE) done_card();
        else if (orch.sched) show_block(-1, board_list(sched_plan(orch.sched), plan_lanes(), cols - 1));
        else push_raw("  usage: /plan <what you want done>");
        return;
    }
    if (orch.sched && orch.st == SCHED_BUSY) {
        push_raw(YELLOW "  a plan is running: Esc stops it first" RESET);
        return;
    }
    if (g_cfg.pick_model) {
        char *models = http_get("/models");
        fw_pick_model(models);
        free(models);
        effort_note();
    }
    char err[400] = "";
    Run *run = run_create(g_cfg.cwd, err, sizeof err);
    if (!run) {
        push_with(YELLOW "  ✗ no plan: %s" RESET, err);
        return;
    }
    scroll_off = 0;
    TItem *u = item_new(T_USER);
    item_append(u, "/plan ");
    char *shown = clean_text(goal, true, false);
    item_append(u, shown ? shown : "");
    free(shown);
    PlannerUi ui = {.on_status = plan_status, .on_tool = plan_tool, .on_text = plan_text,
                    .on_think = ui_think, .confirm_goal = plan_confirm_goal, .ask = plan_ask,
                    .bad_reply = plan_bad_reply};
    orch.planning = run;
    orch.drafts = 0;
    g_abort = 0;
    working = true;
    g_stat.phase = "planning";
    g_stat.task_toks = g_stat.stream_chunks = 0;
    g_stat.last_tps = 0;
    clock_gettime(CLOCK_MONOTONIC, &g_stat.task_t0);
    set_status("working…");
    render_screen();
    fw_tick_hook = tui_pump;
    Plan *plan = NULL;
    PlannerResult res = planner_run(run, goal, &ui, &plan, err, sizeof err);
    fw_tick_hook = NULL;
    working = false;
    orch.planning = NULL;
    think_close();
    set_status("ready");
    g_abort = 0;
    if (res != PLANNER_OK) {
        run_close(run);
        if (res == PLANNER_CANCELLED) push_raw(YELLOW "  ✗ planning cancelled" RESET);
        else {
            push_with(YELLOW "  ✗ planning failed: %s" RESET, err);
            if (http_unreachable) push_no_server();
        }
        return;
    }
    draft_drop();
    orch.draft_run = run;
    orch.draft = plan;
    plan_view();
}

static void lanes_command(const char *arg) {
    while (*arg == ' ') arg++;
    RoleTable t;
    char err[300];
    if (!roles_load(&t, g_cfg.cwd, err, sizeof err)) {
        push_with(YELLOW "  %s" RESET, err);
        return;
    }
    if (!*arg) {
        char b[120];
        snprintf(b, sizeof b, "  lanes: %d (tasks run at once; /lanes 1-%d sets it)", t.lanes, LANES_MAX);
        push_raw(b);
    } else if (arg[0] < '1' || arg[0] > '0' + LANES_MAX || arg[1]) {
        push_raw(YELLOW "  lanes must be 1 to 4" RESET);
    } else {
        t.lanes = arg[0] - '0';
        if (!roles_save(&t, g_cfg.cwd, err, sizeof err)) push_with(YELLOW "  %s" RESET, err);
        else {
            if (orch.sched) sched_set_lanes(orch.sched, t.lanes);
            char b[80];
            snprintf(b, sizeof b, "  lanes: %d", t.lanes);
            push_raw(b);
        }
    }
    roles_free(&t);
}

/* ---------- the running plan ---------- */

static int orch_index(const char *id) {
    for (int i = 0; i < orch.n; i++)
        if (!strcmp(orch.ids[i], id)) return i;
    return -1;
}

/* the scheduler's callbacks: they do not call back into it */
static void on_sched_task(const PlanTask *t, const char *why, void *ud) {
    (void)ud;
    int i = orch_index(t->id);
    orch.dirty = true;
    if (i >= 0) {
        if (t->state != TS_RUNNING) orch.started[i] = 0;
        else if (!orch.started[i]) orch.started[i] = mono_now();
    }
    if (i < 0 || orch.seen[i] == (int)t->state + 1) return;
    orch.seen[i] = (int)t->state + 1;
    if (t->state != TS_QUESTION) orch.asked &= ~(1ULL << i);
    if (t->state != TS_FAILED && t->state != TS_BLOCKED) orch.told_stuck &= ~(1ULL << i);
    if (t->state != TS_RUNNING) orch.tps[i] = 0;
    char title[200], reason[300], b[700];
    clean_line(title, sizeof title, t->title);
    clean_line(reason, sizeof reason, why);
    const char *icon, *said;
    switch (t->state) {
    case TS_RUNNING: icon = "🔨"; said = ""; reason[0] = 0; break;
    case TS_DONE:    icon = "✅"; said = " · merged"; reason[0] = 0; orch.note[0] = 0; break;
    case TS_FAILED:  icon = "❌"; said = " · failed"; break;
    case TS_BLOCKED: icon = "🔒"; said = " · blocked"; break;
    case TS_REVIEW:  icon = "👀"; said = " · waits for review"; break;
    case TS_PAUSED:  icon = "⏸"; said = " · paused"; break;
    case TS_QUEUED:
        if (!*reason || !strcmp(reason, "stopped")) return;
        icon = "⏳"; said = " · queued again"; break;
    default: return;     /* a question is shown with its text, after the step */
    }
    snprintf(b, sizeof b, "  %s %s %s%s%s%s", icon, t->id, title, said,
             *reason ? ": " : "", reason);
    push_raw(b);
}

static void on_sched_worker(const char *task, const cJSON *ev, void *ud) {
    (void)ud;
    int i = orch_index(task);
    const char *e = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "e"));
    if (i < 0 || !e || strcmp(e, "turn_end")) return;
    const cJSON *pt = cJSON_GetObjectItemCaseSensitive(ev, "prompt_tokens");
    if (cJSON_IsNumber(pt) && pt->valuedouble > 0) {
        orch.ptok[i] = (long)pt->valuedouble;
        orch.dirty = true;
    }
    const cJSON *toks = cJSON_GetObjectItemCaseSensitive(ev, "completion_tokens");
    const cJSON *secs = cJSON_GetObjectItemCaseSensitive(ev, "gen_secs");
    if (cJSON_IsNumber(toks) && cJSON_IsNumber(secs) && secs->valuedouble > 0) {
        orch.tps[i] = toks->valuedouble / secs->valuedouble;
        orch.dirty = true;
    }
}

static void on_sched_status(const char *what, void *ud) {
    (void)ud;
    clean_line(orch.doing, sizeof orch.doing, what);
    if (!strncmp(what, "preflight: ", 11)) {   /* the base already fails its gate */
        clean_line(orch.note, sizeof orch.note, what);
        push_with(YELLOW "  ⚠ %s" RESET, what);
    }
    render_screen();
}

static void on_sched_engine(const SchedEngine *e, void *ud) {
    (void)ud;
    orch.engine = *e;
    orch.has_engine = true;
    orch.dirty = true;
}

/* keys while a step runs (gates and git can take long) */
static void orch_pump(void) {
    tui_pump();
    if (working) return;   /* the chat's pump draws */
    static double last;
    double now = mono_now();
    if (now - last >= 0.1) { last = now; render_screen(); }
}

static bool orch_needs_answer(void) {
    if (!orch.sched) return false;
    if (*sched_why(orch.sched)) return true;
    const Plan *p = sched_plan(orch.sched);
    for (int i = 0; i < p->n; i++)
        if (p->t[i].state == TS_QUESTION) return true;
    return stuck_waiting() >= 0;
}

/* what a step left to say: questions, the pause, the end; one bell for each */
static void orch_report(void) {
    const Plan *p = sched_plan(orch.sched);
    const char *why = sched_why(orch.sched);
    unsigned long long needs = 0;
    for (int i = 0; i < p->n; i++) {
        TaskState st = p->t[i].state;
        if (st == TS_QUESTION || (st == TS_REVIEW && sched_review_ready(orch.sched, p->t[i].id))
            || ((st == TS_FAILED || st == TS_BLOCKED) && !p->t[i].skipped))
            needs |= 1ULL << i;
        if ((st == TS_FAILED || st == TS_BLOCKED) && !p->t[i].skipped
            && !(orch.told_stuck & (1ULL << i))) {
            orch.told_stuck |= 1ULL << i;
            cJSON *failures = sched_failures(orch.sched, p->t[i].id);
            show_block(-1, board_stuck(p, i, sched_task_why(orch.sched, p->t[i].id), failures));
            cJSON_Delete(failures);
            push_with("  ↑ %s needs you · a on an empty line decides", p->t[i].id);
        }
        const cJSON *q = st == TS_QUESTION ? sched_question(orch.sched, p->t[i].id) : NULL;
        if (!q || (orch.asked & (1ULL << i))) continue;
        orch.asked |= 1ULL << i;
        const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "text"));
        if (!text) text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "command"));
        if (!text) text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "path"));
        char title[160], said[400], b[700];
        snprintf(b, sizeof b, YELLOW "  ❓ %s %s asks:" RESET " %s", p->t[i].id,
                 clean_line(title, sizeof title, p->t[i].title),
                 clean_line(said, sizeof said, text ? text : ""));
        push_raw(b);
    }
    bool paused = *why && strcmp(why, "stopped");
    if ((needs & ~orch.belled) || (paused && !orch.belled_paused)) {
        fputs("\a", stdout);
        fflush(stdout);
    }
    orch.belled = needs;
    orch.belled_paused = paused;
    if (*why && !orch.told_paused) push_with(YELLOW "  ⏸ plan paused: %s (a continues)" RESET, why);
    orch.told_paused = *why != 0;
    if (orch.st == SCHED_DONE && !orch.told_done) {
        orch.told_done = true;
        char branch[300], b[500];
        snprintf(b, sizeof b, GREEN "  ✅ plan done:" RESET " %d task%s on branch %s (final check next)",
                 p->n, p->n == 1 ? "" : "s",
                 clean_line(branch, sizeof branch, sched_branch(orch.sched)));
        push_raw(b);
    }
}

/* one scheduler step, from the idle loop */
static void orch_step(void) {
    if (!orch.sched || orch.stepping || orch.st == SCHED_DONE) return;
    void (*hook)(void) = fw_tick_hook;
    if (!working) g_abort = 0;   /* left over from an aborted task */
    orch.stepping = true;
    fw_tick_hook = orch_pump;
    SchedStatus st = sched_step(orch.sched);
    fw_tick_hook = hook;
    orch.stepping = false;
    if (st != orch.st) orch.dirty = true;
    orch.st = st;
    orch.doing[0] = 0;
    if (!working) g_abort = 0;   /* an Esc has stopped the plan by now */
    orch_report();
}

static void chat_request(bool begin, void *ud) {
    (void)ud;
    if (!orch.sched) return;
    sched_role(orch.sched, ROLE_PLANNER, begin ? SCHED_ROLE_BEGIN : SCHED_ROLE_END);
    /* No scheduler step here: it can start a gate or a merge, and an Esc meant
       for this turn would stop that and pause the plan. The idle loop steps
       when the turn is over. A poll only collects and starts workers, so a long
       turn does not stall the plan. */
    if (!begin || g_abort || orch.stepping || orch.st == SCHED_DONE) return;
    void (*hook)(void) = fw_tick_hook;
    orch.stepping = true;
    fw_tick_hook = orch_pump;
    sched_poll(orch.sched);
    fw_tick_hook = hook;
    orch.stepping = false;
    orch.doing[0] = 0;
    orch.dirty = true;
    orch_report();
}

static void chat_first(void *ud) {
    (void)ud;
    if (orch.sched) sched_role(orch.sched, ROLE_PLANNER, SCHED_ROLE_TOKEN);
}

/* a: the paused plan's reason, else the first open question */
static void plan_answer(void) {
    if (!orch.sched) return;
    char err[400] = "";
    if (*sched_why(orch.sched)) {
        const char *opts[] = {"Continue", "Not now"};
        char *why = str_dup(sched_why(orch.sched));
        int pick = tui_choose_menu("⏸ Plan paused", why, "Go on?", opts, 2, "yn", true);
        free(why);
        if (pick != 0) return;
        if (!sched_continue(orch.sched)) push_with(YELLOW "  cannot continue: %s" RESET,
                                                   sched_why(orch.sched));
        orch.st = SCHED_BUSY;
        orch.told_paused = false;
        orch.next = 0;
        render_screen();
        return;
    }
    const Plan *p = sched_plan(orch.sched);
    int i = 0;
    while (i < p->n && p->t[i].state != TS_QUESTION) i++;
    if (i == p->n) {
        if ((i = stuck_waiting()) >= 0) stuck_open(i);
        return;
    }
    char id[8], title[200], safe[160];
    snprintf(id, sizeof id, "%s", p->t[i].id);
    snprintf(title, sizeof title, "❓ %s %s", id, clean_line(safe, sizeof safe, p->t[i].title));
    cJSON *q = cJSON_Duplicate(sched_question(orch.sched, id), 1);
    if (!q) return;
    const char *kind = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "kind"));
    const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "text"));
    char typed[PLANNER_ANSWER_MAX];
    const char *answer = NULL;
    bool grant = false, send = false;
    if (kind && !strcmp(kind, "network")) {
        const char *cmd = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "command"));
        char *shown = board_command(cmd ? cmd : "");
        MdBuf body = {0};
        md_cat(&body, id);
        md_cat(&body, " asks for the network for exactly this command:\n\n");
        md_cat(&body, shown);
        md_cat(&body, "\n\nOne grant, one run of this command line. It does not vouch for the "
                      "scripts, config or tests the command reads or runs, which workers may have "
                      "changed: they get the network too.");
        const char *opts[] = {"Allow once", "Refuse"};
        int pick = tui_choose_menu("⚠ Network access request", body.b,
                                   "Allow it? (Esc: decide later)", opts, 2, "yn", true);
        grant = pick == 0;
        send = pick >= 0;
        free(body.b);
        free(shown);
    } else if (kind && !strcmp(kind, "outside_write")) {
        const char *path = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "path"));
        const char *reason = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q, "reason"));
        MdBuf body = {0};
        md_cat(&body, "It wants to write outside the project:\n");
        cat_line(&body, path);
        md_cat(&body, "\n");
        cat_line(&body, reason);
        md_cat(&body, "\n\nThis cannot be granted: do it by hand, or refuse.");
        const char *opts[] = {"I did it by hand", "Refuse"};
        int pick = tui_choose_menu(title, body.b, "Your answer:", opts, 2, NULL, true);
        answer = pick == 0 ? "The owner did it by hand." : "Refused: do without it.";
        send = pick >= 0;
        free(body.b);
    } else {
        cJSON *list = cJSON_GetObjectItemCaseSensitive(q, "options"), *o;
        const char *label[4];
        int n = 0;
        cJSON_ArrayForEach(o, list)
            if (n < 4 && cJSON_IsString(o)) label[n++] = o->valuestring;
        const cJSON *rec = cJSON_GetObjectItemCaseSensitive(q, "recommended");
        int r = question_dialog(title, text ? text : "", label, NULL, n,
                                cJSON_IsNumber(rec) ? rec->valueint : -1, false,
                                typed, sizeof typed);
        if (r >= 0) {
            answer = r < n ? label[r] : typed;
            send = true;
        }
    }
    if (send) {
        if (!sched_answer(orch.sched, id, answer, grant, err, sizeof err))
            push_with(YELLOW "  not answered: %s" RESET, err);
        else {
            char b[500], a[300];
            snprintf(b, sizeof b, "  %s " DIM "←" RESET " %s", id,
                     clean_line(a, sizeof a, answer ? answer : grant ? "network, once" : "refused"));
            push_raw(b);
            orch.st = SCHED_BUSY;
            orch.next = 0;
        }
    }
    cJSON_Delete(q);
    render_screen();
}

/* "@T2 text" for a task of the plan */
static bool is_steer(const char *s) {
    if (!orch.sched || s[0] != '@' || s[1] != 'T' || s[2] < '0' || s[2] > '9') return false;
    size_t n = 2;
    while (s[n] >= '0' && s[n] <= '9') n++;
    return n < 8 && s[n] == ' ';
}

static void steer(const char *s) {
    char id[8];
    size_t n = strcspn(s, " ");
    snprintf(id, sizeof id, "%.*s", (int)(n - 1), s + 1);
    const char *text = s + n;
    while (*text == ' ') text++;
    char err[400];
    if (*sched_commit(orch.sched, id)) {   /* in review: a comment sends it back */
        if (!sched_comment(orch.sched, id, text, err, sizeof err)) {
            push_with(YELLOW "  not sent: %s" RESET, err);
            return;
        }
        orch_resume();
    } else if (!sched_steer(orch.sched, id, text)) {
        push_with(YELLOW "  not sent: %s is unknown or done, or the text is empty or too long" RESET, id);
        return;
    }
    char safe[400], b[500];
    snprintf(b, sizeof b, "  " CYAN "→ %s" RESET " %s", id, clean_line(safe, sizeof safe, text));
    push_raw(b);
}

/* ---------- review, stuck, finish (design/orchestration.md 6.7-6.10, 7) ---------- */

/* long model or project text, to read and scroll */
static void view_text(const char *title, const char *text) {
    const char *opts[] = {"Back"};
    char *safe = clean_text(text, true, true);
    tui_choose_menu(title, safe ? safe : "", "", opts, 1, NULL, false);
    free(safe);
}

static int plan_index(const Plan *p, const char *id) {
    for (int i = 0; i < p->n; i++)
        if (!strcmp(p->t[i].id, id)) return i;
    return -1;
}

static int review_waiting(void) {
    if (!orch.sched) return -1;
    const Plan *p = sched_plan(orch.sched);
    for (int i = 0; i < p->n; i++)
        if (p->t[i].state == TS_REVIEW) return i;
    return -1;
}

/* a stuck task for the owner; a skipped one only once nothing else runs */
static int stuck_waiting(void) {
    if (!orch.sched) return -1;
    const Plan *p = sched_plan(orch.sched);
    for (int skipped = 0; skipped <= (orch.st != SCHED_BUSY); skipped++)
        for (int i = 0; i < p->n; i++)
            if ((p->t[i].state == TS_FAILED || p->t[i].state == TS_BLOCKED)
                && p->t[i].skipped == (skipped != 0)) return i;
    return -1;
}

/* something changed for the scheduler: step it again */
static void orch_resume(void) {
    orch.st = SCHED_BUSY;
    orch.next = 0;
    orch.dirty = true;
}

/* a long call of the scheduler outside its step: the keys stay alive and Esc
   stops it */
typedef struct {
    void (*hook)(void);
} Aside;

static Aside aside_begin(void) {
    Aside a = {fw_tick_hook};
    if (!working) g_abort = 0;
    orch.stepping = true;
    fw_tick_hook = orch_pump;
    render_screen();
    return a;
}

static bool aside_end(Aside a) {   /* true: the owner stopped it */
    bool stopped = g_abort != 0;
    fw_tick_hook = a.hook;
    orch.stepping = false;
    orch.doing[0] = 0;
    if (!working) g_abort = 0;
    return stopped;
}

static void review_open(void) {
    int i = review_waiting();
    if (i < 0) return;
    char id[8], err[400] = "";
    snprintf(id, sizeof id, "%s", sched_plan(orch.sched)->t[i].id);
    if (!sched_review_ready(orch.sched, id)) {
        set_notice("the second review has not finished yet");
        render_screen();
        return;
    }
    for (;;) {
        char commit[96], title[64];
        snprintf(commit, sizeof commit, "%s", sched_commit(orch.sched, id));
        char *diff = *commit ? sched_diff(orch.sched, id) : NULL;
        if (!diff) {
            push_with(YELLOW "  %s: its diff cannot be read" RESET, id);
            return;
        }
        char *body = board_review(sched_plan(orch.sched), i, sched_task_why(orch.sched, id),
                                  sched_verdict(orch.sched, id), diff);
        const char *opts[] = {"Approve and merge", "Comment a line", "Reject with a note",
                              "Full diff", "Later"};
        snprintf(title, sizeof title, "👀 %s ready for you", id);
        int pick = tui_choose_menu(title, body, "Your call:", opts, 5, "ycnd", true);
        free(body);
        if (pick == 3) {
            view_text(title, diff);
            free(diff);
            continue;
        }
        free(diff);
        char typed[1000];
        if (pick == 0) {
            const cJSON *vd = sched_verdict(orch.sched, id);
            const char *word = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(vd, "verdict"));
            if (!word || (strcmp(word, "pass") && strcmp(word, "changes"))) {
                const char *no2[] = {"Approve anyway", "No"};
                int sure = tui_choose_menu(title, "No second review ran.", "Approve anyway?", no2, 2,
                                           "yn", true);
                if (sure != 0) continue;
            }
            if (!sched_approve(orch.sched, id, commit, err, sizeof err))
                push_with(YELLOW "  not approved: %s" RESET, err);
            else push_with("  👀 %s approved", id);
        } else if (pick == 1) {
            if (!text_dialog(title, "file:line and what to change", typed, sizeof typed)) continue;
            if (!sched_comment(orch.sched, id, typed, err, sizeof err))
                push_with(YELLOW "  not sent: %s" RESET, err);
        } else if (pick == 2) {
            if (!text_dialog(title, "Why is it rejected?", typed, sizeof typed)) continue;
            if (!sched_reject(orch.sched, id, typed, err, sizeof err))
                push_with(YELLOW "  not rejected: %s" RESET, err);
        } else return;
        orch_resume();
        render_screen();
        return;
    }
}

/* the second review of one task, from the idle loop */
static void review_run(void) {
    char id[8];
    snprintf(id, sizeof id, "%s", sched_review_next(orch.sched));
    char *diff = sched_diff(orch.sched, id), doing[40];
    PlannerUi ui = {.on_status = on_sched_status};
    snprintf(doing, sizeof doing, "second review of %s", id);
    clean_line(orch.doing, sizeof orch.doing, doing);
    Aside a = aside_begin();
    sched_review(orch.sched, &ui);
    bool stopped = aside_end(a);
    int i = plan_index(sched_plan(orch.sched), id);
    const cJSON *v = sched_last_verdict(orch.sched, id);
    if (v && i >= 0)
        show_block(-1, board_review(sched_plan(orch.sched), i, sched_task_why(orch.sched, id), v,
                                    diff ? diff : ""));
    free(diff);
    if (stopped) orch_stop();
    else orch_resume();
    if (i >= 0 && sched_plan(orch.sched)->t[i].state == TS_REVIEW)
        push_with("  ↑ %s ready for review · r on an empty line", id);
    else if (v) push_with("  → sent to %s's worker as steering", id);
    orch_report();
    render_screen();
}

/* the plan is done: the check's result and what the owner can do now */
static void done_card(void) {
    const Plan *p = sched_plan(orch.sched);
    const cJSON *final = sched_final_result(orch.sched);
    cJSON *goal = run_read_json(orch.run, "goal.json"), *sum = sched_summary(orch.sched);
    const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(goal, "text"));
    if (final) show_block(-1, board_final(p, final));
    show_block(-1, board_done(p, text ? text : "", sched_branch(orch.sched), final, sum));
    cJSON_Delete(goal);
    cJSON_Delete(sum);
    orch.card = true;
    render_screen();
}

static void final_run(void) {
    PlannerUi ui = {.on_status = on_sched_status};
    Aside a = aside_begin();
    bool ok = sched_final(orch.sched, &ui);
    aside_end(a);
    if (!ok) {
        orch.final_tried = true;
        push_raw(YELLOW "  ⚠ the final check did not run" RESET);
    }
    done_card();
    fputs("\a", stdout);
    fflush(stdout);
}

/* what waits for no key: the second review, then the final check */
static void orch_background(void) {
    if (!orch.sched || orch.stepping || working || want_exit) return;
    if (sched_review_next(orch.sched)) review_run();
    else if (orch.st == SCHED_DONE && !orch.final_tried && sched_final_due(orch.sched))
        final_run();
}

static void card_merge(const char *from) {
    const cJSON *final = sched_final_result(orch.sched);
    MdBuf body = {0};
    md_cat(&body, "Merge branch ");
    cat_line(&body, sched_branch(orch.sched));
    md_cat(&body, " into ");
    cat_line(&body, *from ? from : "(no branch: detached HEAD)");
    md_cat(&body, " with a merge commit. Refused on a tree that is not clean.\n");
    if (!final) md_cat(&body, "\n⚠ The final check has NOT run.");
    else {
        if (!board_suite_ok(final)) md_cat(&body, "\n⚠ The final check FAILED.");
        const cJSON *c;
        cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(final, "criteria"))
            if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "met"))) {
                md_cat(&body, "\n⚠ Not every Done criterion has evidence.");
                break;
            }
    }
    const char *opts[] = {"Merge", "No"};
    int pick = tui_choose_menu("⚠ Merge into your branch", body.b, "Merge?", opts, 2, "yn", true);
    free(body.b);
    if (pick != 0) return;
    char err[600] = "";
    if (!sched_merge(orch.sched, err, sizeof err)) push_with(YELLOW "  ✗ not merged: %s" RESET, err);
    else push_with(GREEN "  ✓ merged into %s" RESET, from);
}

static void card_pr(void) {
    char remote[200], url[PATH_MAX], err[900] = "";
    if (!sched_pr_target(orch.sched, remote, sizeof remote, url, sizeof url, err, sizeof err)) {
        push_with(YELLOW "  ✗ no pull request: %s" RESET, err);
        return;
    }
    MdBuf body = {0};
    md_cat(&body, "Push branch ");
    cat_line(&body, sched_branch(orch.sched));
    md_cat(&body, " to remote ");
    cat_line(&body, remote);
    md_cat(&body, " (");
    cat_line(&body, url);
    md_cat(&body, ") and open a pull request with gh. Nothing is forced.");
    const char *opts[] = {"Push and open it", "No"};
    int pick = tui_choose_menu("⚠ Push and open a pull request", body.b, "Push?", opts, 2, "yn",
                               true);
    free(body.b);
    if (pick != 0) return;
    clean_line(orch.doing, sizeof orch.doing, "pushing");
    Aside a = aside_begin();
    bool ok = sched_pr(orch.sched, remote, err, sizeof err);
    aside_end(a);
    push_with(ok ? "  %s" : YELLOW "  ✗ %s" RESET, err);
}

/* undo; a worktree with the owner's own changes is only removed when they say so */
static bool undo_asking(Sched *sc, char *err, size_t cap) {
    if (sched_undo(sc, err, cap)) return true;
    if (!strstr(err, "has changes of yours")) return false;
    MdBuf body = {0};
    cat_line(&body, err);
    md_cat(&body, "\n\nUndoing now removes that worktree and those changes for good.");
    const char *opts[] = {"Undo and discard them", "No"};
    int pick = tui_choose_menu("⚠ Changes in a worktree", body.b, "Discard them too?", opts, 2, "yn", true);
    free(body.b);
    if (pick != 0) return false;
    return sched_undo_force(sc, err, cap);
}

static void card_undo(const char *from, bool merged) {
    MdBuf body = {0};
    if (merged) {
        md_cat(&body, "A revert commit goes on ");
        cat_line(&body, from);
        md_cat(&body, ". No reset, no force push. A pull request you opened stays: close it "
                      "yourself.");
    } else {
        md_cat(&body, "The run branch ");
        cat_line(&body, sched_branch(orch.sched));
        md_cat(&body, " and the task worktrees are removed: the plan's work is lost.");
    }
    const char *opts[] = {"Undo", "No"};
    int pick = tui_choose_menu("⚠ Undo the plan", body.b, "Undo it all?", opts, 2, "yn", true);
    free(body.b);
    if (pick != 0) return;
    char err[600] = "";
    if (!undo_asking(orch.sched, err, sizeof err)) push_with(YELLOW "  ✗ not undone: %s" RESET, err);
    else if (merged) {
        orch.card = false;
        push_with(GREEN "  ✓ undone: a revert commit is on %s" RESET, from);
    } else {
        draft_drop();
        push_raw(GREEN "  ✓ undone: the run branch and worktrees are gone" RESET);
    }
}

/* the done plan's keys: its card is open, or the board of a done plan */
static bool card_keys_on(void) {
    return orch.card || (orch.view == VIEW_BOARD && orch.st == SCHED_DONE);
}

/* m, p, d, u on the done plan's card */
static void card_key(int key) {
    if (!orch.sched || !card_keys_on()) return;
    cJSON *sum = sched_summary(orch.sched);
    const char *f = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(sum, "from"));
    char from[300];
    snprintf(from, sizeof from, "%s", f ? f : "");
    bool merged = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(sum, "merged"));
    cJSON_Delete(sum);
    if (key == 'm') card_merge(from);
    else if (key == 'p') card_pr();
    else if (key == 'u') card_undo(from, merged);
    else if (key == 'd') {
        char *diff = sched_full_diff(orch.sched);
        if (diff && *diff) view_text("Diff of the whole plan", diff);
        else push_raw("  no diff to show");
        free(diff);
    }
    render_screen();
}

/* the task's worktree and branch go; changes the parent has not seen are only
   thrown away when the owner says so */
static bool split_discard(const char *id, char *err, size_t cap) {
    if (sched_discard(orch.sched, id, err, cap)) return true;
    if (strncmp(err, SCHED_DIRTY, strlen(SCHED_DIRTY))) return false;
    char wt[PATH_MAX + 64];
    snprintf(wt, sizeof wt, "%s/.fw/wt/%s", run_root(orch.run), id);
    MdBuf body = {0};
    cat_line(&body, id);
    md_cat(&body, ": its worktree has changes: discard them too?\n");
    cat_line(&body, wt);
    md_cat(&body, "\n\nThey are not in any commit. Splitting deletes them.");
    const char *opts[] = {"Discard them", "No"};
    int pick = tui_choose_menu("⚠ Changes in a worktree", body.b, "Discard them too?", opts, 2, "yn", true);
    free(body.b);
    if (pick != 0) return false;
    return sched_discard_force(orch.sched, id, err, cap);
}

/* the task is replaced by the planner's smaller ones; they start only after the
   owner has approved their commands */
static void split_task(const char *id) {
    const Plan *p = sched_plan(orch.sched);
    int i = plan_index(p, id);
    if (i < 0) return;
    cJSON *failures = sched_failures(orch.sched, id);
    char *failure = board_logs(failures, sched_task_why(orch.sched, id));
    cJSON_Delete(failures);
    char root[PATH_MAX], err[400] = "";
    snprintf(root, sizeof root, "%s", run_root(orch.run));
    PlannerUi ui = {.on_status = plan_status, .on_text = plan_text, .on_think = ui_think,
                    .bad_reply = plan_bad_reply};
    void (*hook)(void) = fw_tick_hook;
    g_abort = 0;
    working = true;
    g_stat.phase = "splitting";
    set_status("working…");
    render_screen();
    fw_tick_hook = tui_pump;
    sched_role(orch.sched, ROLE_PLANNER, SCHED_ROLE_BEGIN);
    Plan *parts = planner_split(root, &p->t[i], failure ? failure : "", &ui, err, sizeof err);
    sched_role(orch.sched, ROLE_PLANNER, SCHED_ROLE_END);
    fw_tick_hook = hook;
    working = false;
    think_close();
    set_status("ready");
    g_abort = 0;
    free(failure);
    Plan *next = parts ? board_split(sched_plan(orch.sched), id, parts, sched_next_id(orch.sched),
                                     root, err, sizeof err) : NULL;
    plan_free(parts);
    if (!next) {
        push_with(YELLOW "  ✗ not split: %s" RESET, err);
        return;
    }
    show_block(-1, board_list(next, plan_lanes(), cols - 1));
    char *plain = board_approval(next), wt[PATH_MAX + 8];
    snprintf(wt, sizeof wt, "%s/.fw/wt/%s", root, id);
    struct stat wst;
    MdBuf wbody = {0};
    if (!lstat(wt, &wst)) {
        md_cat(&wbody, "The worktree of ");
        cat_line(&wbody, id);
        md_cat(&wbody, " is deleted: ");
        cat_line(&wbody, wt);
        md_cat(&wbody, "\n\n");
    }
    md_cat(&wbody, plain ? plain : "");
    free(plain);
    char *body = wbody.b;
    const char *opts[] = {"Approve the new plan", "No, keep the old one"};
    int pick = tui_choose_menu("⚠ Approve the plan's commands", body,
                               "Replace the task? Running workers restart.", opts, 2, "yn", true);
    free(body);
    if (pick != 0) {
        push_raw("  the plan is unchanged");
    } else if (!split_discard(id, err, sizeof err)) {
        push_with(YELLOW "  ✗ not split: %s" RESET, err);
    } else {
        sched_close(orch.sched);
        orch.sched = NULL;
        if (!run_save_plan(orch.run, next) || !run_approve(orch.run, next))
            snprintf(err, sizeof err, "the new plan could not be saved");
        else orch.sched = plan_open(orch.run, next, err, sizeof err);
        if (!orch.sched) {
            push_with(YELLOW "  ✗ the run could not be reopened: %s" RESET, err);
            draft_drop();
        } else {
            orch_resume();
            push_with("  ▶ %s split: the new tasks are queued", id);
        }
    }
    plan_free(next);
    render_screen();
}

static void stuck_open(int i) {
    char id[8], title[64], err[400] = "";
    snprintf(id, sizeof id, "%s", sched_plan(orch.sched)->t[i].id);
    for (;;) {
        const Plan *p = sched_plan(orch.sched);
        bool blocked = p->t[i].state == TS_BLOCKED;
        cJSON *failures = sched_failures(orch.sched, id);
        char *body = board_stuck(p, i, sched_task_why(orch.sched, id), failures);
        char split[64], skip[64], prompt[64];
        snprintf(split, sizeof split, "Planner splits %s into smaller steps", id);
        snprintf(skip, sizeof skip, "Skip %s", id);
        snprintf(prompt, sizeof prompt, "How should %s continue?", id);
        snprintf(title, sizeof title, "%s %s", blocked ? "🔒" : "❌", id);
        const char *opts[] = {blocked ? "Try again" : "Retry with my hint  (type it next)", split,
                              "I fix it myself  (opens its worktree)", skip, "Show the logs  (l)",
                              "Later"};
        int pick = tui_choose_menu(title, body, prompt, opts, 6, "1234l", true);
        free(body);
        char *logs = pick == 4 ? board_logs(failures, sched_task_why(orch.sched, id)) : NULL;
        cJSON_Delete(failures);
        if (pick == 4) {
            view_text(title, logs ? logs : "");
            free(logs);
            continue;
        }
        if (pick == 0) {
            char hint[1000] = "";
            if (!blocked && !text_dialog(title, "Your hint for the next try", hint, sizeof hint))
                continue;
            if (!sched_retry(orch.sched, id, hint, err, sizeof err))
                push_with(YELLOW "  not retried: %s" RESET, err);
            else orch_resume();
        } else if (pick == 1) split_task(id);
        else if (pick == 2) {
            const char *wt = sched_hand_over(orch.sched, id, err, sizeof err);
            if (!wt) {
                push_with(YELLOW "  %s" RESET, err);
                break;
            }
            push_with("  fix it in %s", wt);
            MdBuf m = {0};
            md_cat(&m, "Fix it in this worktree, with your own tools:\n\n");
            cat_line(&m, wt);
            md_cat(&m, "\n\nDo not commit. Then it is snapshotted and checked like a worker's "
                       "change.");
            const char *go[] = {"Fixed: check it now", "Later"};
            int check = tui_choose_menu(title, m.b, "Check it?", go, 2, NULL, true);
            free(m.b);
            if (check != 0) break;
            clean_line(orch.doing, sizeof orch.doing, "checking your fix");
            Aside a = aside_begin();
            bool ok = sched_own_fix(orch.sched, id, err, sizeof err);
            bool stopped = aside_end(a);
            if (!ok) push_with(YELLOW "  %s" RESET, err);
            orch_resume();
            if (stopped) orch_stop();
            else orch_report();
        } else if (pick == 3) {
            if (!sched_skip(orch.sched, id, err, sizeof err))
                push_with(YELLOW "  not skipped: %s" RESET, err);
            else {
                push_with("  ⏭ %s skipped: what depends on it stays on hold", id);
                orch_resume();
            }
        }
        break;
    }
    render_screen();
}

/* Esc with nothing else to close: stop the workers; the run can go on later */
static void orch_stop(void) {
    if (!orch.sched || orch.st != SCHED_BUSY) return;
    sched_stop(orch.sched);
    orch.st = SCHED_PAUSED;
    orch_report();
    render_screen();
}

/* a key of the plan on an empty line: is there something it opens? */
static bool plan_key_wanted(int key) {
    if (!orch.sched) return false;
    if (orch.view == VIEW_TASK && orch.sel < sched_plan(orch.sched)->n) {
        TaskState st = sched_plan(orch.sched)->t[orch.sel].state;
        if (key == 'd') return true;
        if (key == 'x') return st == TS_RUNNING;
        if (key == 'c') return st == TS_PAUSED;
    }
    if (key == 'a') return orch_needs_answer();
    if (key == 'r') return review_waiting() >= 0;
    if (key == 'u' && orch.view == VIEW_BOARD && sched_can_undo(orch.sched)) return true;
    return card_keys_on() && (key == 'm' || key == 'p' || key == 'd' || key == 'u');
}

/* d, x, c in a task's detail */
static void task_key(int key) {
    const Plan *p = sched_plan(orch.sched);
    if (orch.sel >= p->n) return;
    char id[8], title[96], err[400] = "";
    snprintf(id, sizeof id, "%s", p->t[orch.sel].id);
    snprintf(title, sizeof title, "%s", id);
    if (key == 'd') {
        char *diff = sched_task_diff(orch.sched, id);
        snprintf(title, sizeof title, "Diff so far · %s", id);
        if (diff && *diff) view_text(title, diff);
        else push_with("  %s: no changes yet", id);
        free(diff);
    } else if (key == 'x') {
        MdBuf body = {0};
        cat_line(&body, id);
        md_cat(&body, " ");
        cat_line(&body, p->t[orch.sel].title);
        md_cat(&body, "\n\nIts worker stops now. Its edits stay in its worktree and no retry is "
                      "used. It waits, paused, until you resume it here with c.");
        char stop[24];
        snprintf(stop, sizeof stop, "Stop %s", id);
        const char *opts[] = {stop, "No"};
        int pick = tui_choose_menu("⚠ Stop a task", body.b, "Stop it?", opts, 2, "yn", true);
        free(body.b);
        if (pick != 0) return;
        if (!sched_stop_task(orch.sched, id, err, sizeof err)) push_with(YELLOW "  not stopped: %s" RESET, err);
        else push_with("  ⏸ %s stopped by you: c in its detail resumes it", id);
        orch.dirty = true;
    } else if (key == 'c') {
        if (!sched_resume_task(orch.sched, id, err, sizeof err)) push_with(YELLOW "  not resumed: %s" RESET, err);
        else {
            push_with("  ▶ %s queued again", id);
            orch_resume();
        }
    }
    render_screen();
}

/* u on the board of a plan that is settled but not done (a task was skipped) */
static void undo_key(void) {
    cJSON *sum = sched_summary(orch.sched);
    const char *f = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(sum, "from"));
    char from[300];
    snprintf(from, sizeof from, "%s", f ? f : "");
    bool merged = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(sum, "merged"));
    cJSON_Delete(sum);
    card_undo(from, merged);
    render_screen();
}

static void plan_key(int key) {
    if (!plan_key_wanted(key)) return;
    if (orch.view == VIEW_TASK && (key == 'd' || key == 'x' || key == 'c')) task_key(key);
    else if (key == 'a') plan_answer();
    else if (key == 'r') review_open();
    else if (key == 'u' && !card_keys_on()) undo_key();
    else card_key(key);
}

/* the task the board starts on: one that wants the owner, else a running one */
static int view_first(const Plan *p) {
    static const TaskState order[] = {TS_QUESTION, TS_FAILED, TS_BLOCKED, TS_REVIEW, TS_RUNNING};
    for (size_t k = 0; k < sizeof order / sizeof *order; k++)
        for (int i = 0; i < p->n; i++)
            if (p->t[i].state == order[k]) return i;
    for (int i = 0; i < p->n; i++)
        if (p->t[i].state != TS_DONE) return i;
    return 0;
}

/* ctrl-b */
static void view_toggle(void) {
    const Plan *p = orch.sched ? sched_plan(orch.sched) : NULL;
    if (!p || !p->n) return;
    if (orch.view) orch.view = VIEW_NONE;
    else {
        orch.view = VIEW_BOARD;
        orch.sel = orch.has_pick ? orch.pick : view_first(p);
        orch.vscroll = 0;
        orch.has_pick = false;
        orch.light = false;
    }
    render_screen();
}

/* Enter on an empty line: open the picked dot, or the board's task */
static bool view_enter(void) {
    const Plan *p = orch.sched ? sched_plan(orch.sched) : NULL;
    if (!p || !p->n) return false;
    if (orch.view == VIEW_BOARD) {
        orch.view = VIEW_TASK;
        orch.from_board = true;
    } else if (orch.view == VIEW_NONE && orch.has_pick) {
        orch.view = VIEW_TASK;
        orch.from_board = false;
        orch.sel = orch.pick < p->n ? orch.pick : p->n - 1;
        orch.has_pick = false;
    } else if (orch.view != VIEW_TASK) return false;
    orch.vscroll = 0;
    render_screen();
    return true;
}

static void view_back(void) {
    orch.vscroll = 0;
    orch.view = orch.view == VIEW_TASK && orch.from_board ? VIEW_BOARD : VIEW_NONE;
}

/* an arrow (the letter of its escape sequence) on an empty line; true: used */
static bool view_arrow(char k) {
    const Plan *p = orch.sched ? sched_plan(orch.sched) : NULL;
    if (!p || !p->n || orch.viewing) return false;
    if (orch.view == VIEW_BOARD) {
        orch.sel = board_move(p, orch.sel, k == 'A' ? 'U' : k == 'B' ? 'D' : k == 'D' ? 'L' : 'R',
                              cols - 1);
    } else if (orch.view == VIEW_TASK) {
        if (k == 'A') orch.vscroll++;          /* back through the transcript */
        else if (k == 'B') orch.vscroll--;
        else {
            orch.sel += k == 'D' ? -1 : 1;
            if (orch.sel < 0) orch.sel = 0;
            if (orch.sel >= p->n) orch.sel = p->n - 1;
            orch.vscroll = 0;
        }
    } else if (k == 'D' || k == 'C') {
        if (!orch.has_pick) {
            orch.has_pick = true;
            orch.pick = view_first(p);
        } else {
            orch.pick += k == 'D' ? -1 : 1;
            if (orch.pick < 0) orch.pick = 0;
            if (orch.pick >= p->n) orch.pick = p->n - 1;
        }
    } else return false;
    render_screen();
    return true;
}

/* ---------- resume (design/orchestration.md 1, mockup H) ---------- */

/* the unfinished run is dropped: its branch and worktrees go if the run can be
   opened to do it, else it is only marked, so that it is not offered again */
static void resume_drop(Run *run, Plan *p) {
    char err[500] = "";
    bool gone = false;
    if (!g_cfg.unsafe && !g_cfg.outside_writes && sandbox_available()) {
        Sched *s = plan_open(run, p, err, sizeof err);
        if (s) {
            gone = sched_drop(s, err, sizeof err);
            sched_close(s);
        }
    }
    if (gone) {
        push_raw(GREEN "  ✓ plan dropped: the run branch and worktrees are gone" RESET);
        return;
    }
    cJSON *ev = cJSON_CreateObject();
    cJSON_AddStringToObject(ev, "e", "run_dropped");
    bool marked = run_event(run, ev);
    cJSON_Delete(ev);
    if (marked) push_with(YELLOW "  plan dropped. Its branch and worktrees stay (%s)" RESET,
                          *err ? err : "they could not be removed now");
    else push_raw(YELLOW "  ✗ the plan could not be dropped" RESET);
}

/* the unfinished plan of this project, if there is one: resume, look, later or
   drop. true: it was resumed */
static bool resume_offer(void) {
    if (orch.sched || orch.draft || orch.planning) return false;
    if (g_cfg.unsafe || g_cfg.outside_writes || !sandbox_available()) return false;
    char err[400] = "";
    Run *run = sched_find_run(g_cfg.cwd, err, sizeof err);
    if (!run) return false;
    Plan *p = run_load_plan(run, err, sizeof err);
    if (!p || !run_replay(run, p, err, sizeof err)) {
        plan_free(p);
        run_close(run);
        return false;
    }
    cJSON *goal = run_read_json(run, "goal.json");
    char text[400];
    clean_line(text, sizeof text, cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(goal, "text")));
    cJSON_Delete(goal);
    char file[PATH_MAX + 16];
    struct stat st;
    snprintf(file, sizeof file, "%s/events.jsonl", run_dir(run));
    long age = !stat(file, &st) ? (long)(time(NULL) - st.st_mtime) : 0;
    char title[200];
    snprintf(title, sizeof title, "⚡ %s · resume", g_stat.proj_name);
    bool resumed = false;
    for (;;) {
        char *body = board_resume(p, text, age < 0 ? 0 : age);
        const char *opts[] = {"Resume (Recommended)", "Look at the board first",
                              "Not now (keep for later)", "Drop the plan (asks again)"};
        int pick = tui_choose_menu(title, body, "What now?", opts, 4, NULL, false);
        free(body);
        if (pick == 1) {
            char *board = board_full(p, NULL, g_stat.proj_name, cols - 5, -1, NULL, NULL);
            view_text("Board of the unfinished plan", board);
            free(board);
            continue;
        }
        if (pick == 0) {
            run_forget();
            Sched *s = plan_open(run, p, err, sizeof err);
            if (!s) {
                push_with(YELLOW "  ✗ not resumed: %s" RESET, err);
                break;
            }
            orch.viewing = false;
            orch.sched = s;
            orch.run = run;
            run = NULL;
            orch.st = SCHED_BUSY;
            orch.next = 0;
            push_with("  ▶ plan resumed on branch %s", sched_branch(s));
            resumed = true;
        } else if (pick == 3) {
            const char *no[] = {"Drop the plan", "No"};
            int sure = tui_choose_menu("⚠ Drop the plan",
                                       "The plan's run branch and task worktrees, with any changes in them, are removed. "
                                       "What was merged into your branch stays. This cannot be "
                                       "undone.",
                                       "Drop it?", no, 2, "yn", true);
            if (sure != 0) continue;
            resume_drop(run, p);
        } else push_raw(DIM "  plan kept: /plan offers it again" RESET);
        break;
    }
    plan_free(p);
    run_close(run);
    render_screen();
    return resumed;
}

/* ---------- /models (design/orchestration.md 8, mockup I) ---------- */

static void models_screen(void) {
    RoleTable t;
    char err[400];
    if (!roles_load(&t, g_cfg.cwd, err, sizeof err)) {
        push_with(YELLOW "  %s" RESET, err);
        return;
    }
    static const Role roles[] = {ROLE_PLANNER, ROLE_WORKER, ROLE_REVIEWER};
    int sel = 0;
    bool changed = false;
    char note[300] = "";
    Modal m = {.title = "models", .prompt = "", .opt_row_start = -1,
               .footer = "↑↓ pick · enter change · t test the engine · esc save and close"};
    for (;;) {
        char *body = board_models(&t, sel, cols - 4, note);
        m.body = body;
        active_modal = &m;
        render_screen();
        int k;
        while (!(k = dialog_key())) { }
        free(body);
        m.body = NULL;
        note[0] = 0;
        if (k == K_ESC) break;
        if (k == K_UP) sel = (sel + 3) % 4;
        else if (k == K_DOWN) sel = (sel + 1) % 4;
        else if (k == 't' || k == 'T') {
            const RoleCfg *c = &t.r[roles[sel < 3 ? sel : 1]];
            char got[200];
            snprintf(note, sizeof note, "testing…");
            body = board_models(&t, sel, cols - 4, note);
            m.body = body;
            render_screen();
            free(body);
            m.body = NULL;
            models_test(c->endpoint, NULL, got, sizeof got);
            snprintf(note, sizeof note, "test %s: %s", sel < 3 ? role_name(roles[sel]) : "worker", got);
        } else if (k == '\r' && sel == 3) {
            t.lanes = t.lanes % LANES_MAX + 1;
            changed = true;
        } else if (k == '\r') {
            RoleCfg *c = &t.r[roles[sel]];
            const char *opts[] = {"Change the model", "Change the engine (URL)",
                                  "Change the reasoning effort", "Use the chat's own", "Back"};
            active_modal = NULL;
            int what = tui_choose_menu(role_name(roles[sel]), NULL, "What to change?", opts, 5,
                                       NULL, false);
            char typed[420];
            char **slot = what == 0 ? &c->model : what == 1 ? &c->endpoint : what == 2 ? &c->effort : NULL;
            if (what == 3) {
                free(c->model); free(c->endpoint); free(c->effort);
                c->model = c->endpoint = c->effort = NULL;
                changed = true;
            } else if (slot && text_dialog(role_name(roles[sel]),
                                           what == 0 ? "Model name, as the server lists it"
                                           : what == 1 ? "Engine URL, for example http://127.0.0.1:8313/v1"
                                                       : "Effort: off, low, medium, high or xhigh",
                                           typed, sizeof typed)) {
                char *old = *slot;
                *slot = str_dup(typed);
                if (!*slot || !roles_valid(&t, err, sizeof err)) {
                    snprintf(note, sizeof note, "not taken: %s", *slot ? err : "out of memory");
                    free(*slot);
                    *slot = old;
                } else {
                    free(old);
                    changed = true;
                }
            }
        }
    }
    active_modal = NULL;
    if (changed) {
        if (!roles_save(&t, g_cfg.cwd, err, sizeof err))
            push_with(YELLOW "  ✗ models not saved: %s" RESET, err);
        else {
            push_raw("  models saved");
            if (orch.sched) sched_set_lanes(orch.sched, t.lanes);
            ctx_limit_refresh();
        }
    }
    roles_free(&t);
    render_screen();
}

/* from the idle loop, about every 100 ms */
static void orch_tick(void) {
    if (!orch.sched || mono_now() < orch.next) return;
    orch_step();
    orch.next = mono_now() + 0.1;
    if (orch.dirty || (orch.has_engine && orch.engine.busy)) {
        orch.dirty = false;
        render_screen();
    }
    if (want_exit) return;
    if (qn) drain_queue();            /* typed while the step ran */
    int key = orch.key_next;
    orch.key_next = 0;
    if (key) plan_key(key);
    orch_background();
}

static void orch_shutdown(void) {
    run_forget();
    draft_drop();
}

/* ---------- /copy ---------- */

/* longest text sent by OSC 52: about 100,000 base64 bytes, a common terminal limit */
#define OSC52_MAX 74994
#define PBCOPY_TIMEOUT_S 5.0

/* bytes of the England, Scotland or Wales flag at p (U+1F3F4, tag letters,
   U+E007F), else 0: the only tag characters that are not hidden text */
static int flag_len(const unsigned char *p) {
    static const char *const FLAGS[] = {"gbeng", "gbsct", "gbwls"};
    for (size_t f = 0; f < sizeof FLAGS / sizeof *FLAGS; f++) {
        unsigned char seq[32] = {0xF0, 0x9F, 0x8F, 0xB4};
        int n = 4;
        for (const char *t = FLAGS[f]; *t; t++) {
            seq[n++] = 0xF3; seq[n++] = 0xA0; seq[n++] = 0x81; seq[n++] = (unsigned char)(0x80 + (*t - 0x40));
        }
        seq[n++] = 0xF3; seq[n++] = 0xA0; seq[n++] = 0x81; seq[n++] = 0xBF;
        if (!strncmp((const char *)p, (const char *)seq, (size_t)n)) return n;
    }
    return 0;
}

/* Malloc'd copy of s safe to paste anywhere: escape sequences, control
   characters (all but newline and tab), invalid UTF-8, bidi/zero-width and tag
   characters are removed, as are surrounding blank lines. */
static char *plain_text(const char *s) {
    size_t o = 0;
    char *d = malloc(strlen(s) + 1);
    if (!d) return NULL;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        if (c == 27) {
            const unsigned char *q = p + 1;
            if (*q == '[') {                              /* CSI */
                q++;
                while (*q >= 0x20 && *q <= 0x3F) q++;
                if (*q >= 0x40 && *q <= 0x7E) q++;
            } else if (*q && strchr("]P_^X", *q)) {       /* string up to BEL or ST */
                const unsigned char *e = q + 1;
                while (*e && *e != 7 && *e != 27 && *e != '\n') e++;
                if (*e == 7) q = e + 1;
                else if (*e == 27 && e[1] == '\\') q = e + 2;
                else q++;                                 /* unterminated: keep the text */
            }   /* anything else: drop only ESC, as what follows may matter */
            p = q;
            continue;
        }
        if (c < 0x80) {
            if (c == '\n' || c == '\t' || (c >= 0x20 && c != 0x7F)) d[o++] = (char)c;
            p++;
            continue;
        }
        int len = c >= 0xC2 && c <= 0xDF ? 2 : (c & 0xF0) == 0xE0 ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        int k = 1;
        while (k < len && (p[k] & 0xC0) == 0x80) k++;
        if (!len || k < len || (c == 0xE0 && p[1] < 0xA0) || (c == 0xED && p[1] > 0x9F) ||
            (c == 0xF0 && p[1] < 0x90) || (c == 0xF4 && p[1] > 0x8F)) { p++; continue; }
        unsigned cp = c & (0x7Fu >> len);
        for (int i = 1; i < len; i++) cp = (cp << 6) | (p[i] & 0x3F);
        int take = flag_len(p);
        /* ZWNJ joins Persian and Indic words: it is kept although is_hidden_cp flags it */
        if (!take && cp >= 0xA0 && !(cp >= 0xE0000 && cp <= 0xE007F) &&
            (cp == 0x200C || !is_hidden_cp(cp, false)))
            take = len;                                   /* below A0: C1 controls */
        memcpy(d + o, p, (size_t)take);
        o += (size_t)take;
        p += take ? take : len;
    }
    while (o && (d[o - 1] == '\n' || d[o - 1] == ' ' || d[o - 1] == '\t')) o--;
    d[o] = 0;
    size_t lead = strspn(d, "\n");
    memmove(d, d + lead, o - lead + 1);
    return d;
}

/* Project root for PATH checks: the nearest ancestor of cwd with a .git entry,
   else cwd. HOME or / as that ancestor means no repo, so cwd is used. */
static bool project_root(char root[PATH_MAX], struct stat *rst) {
    char dir[PATH_MAX], found[PATH_MAX] = "", home[PATH_MAX] = "";
    if (!realpath(g_cfg.cwd, dir)) return false;
    char cwd[PATH_MAX];
    snprintf(cwd, sizeof cwd, "%s", dir);
    const char *h = getenv("HOME");
    if (!h || !realpath(h, home)) home[0] = 0;
    for (;;) {
        char g[PATH_MAX + 8];
        struct stat st;
        snprintf(g, sizeof g, "%s/.git", dir);
        if (!stat(g, &st)) { snprintf(found, sizeof found, "%s", dir); break; }
        if (!strcmp(dir, "/")) break;
        char *slash = strrchr(dir, '/');
        if (slash == dir) strcpy(dir, "/");
        else *slash = 0;
    }
    bool use_repo = found[0] && strcmp(found, "/") && !(home[0] && !strcmp(found, home));
    snprintf(root, PATH_MAX, "%s", use_repo ? found : cwd);
    return !stat(root, rst);
}

/* First program of that name on PATH that the project cannot have supplied
   (see fw_find_program). */
static bool find_in_project_path(const char *name, bool entry, char *out) {
    char root[PATH_MAX];
    struct stat rst;
    return project_root(root, &rst) && fw_find_program(name, &rst, entry, out);
}

bool find_tool(const char *name, char *out) {
    return find_in_project_path(name, false, out);
}

bool find_tool_entry(const char *name, char *out) {
    return find_in_project_path(name, true, out);
}

/* Feed s to pbcopy (see find_tool, no shell). True only if it took everything
   and exited successfully. */
static bool run_pbcopy(const char *s, size_t n) {
    int fd[2];
    char prog[PATH_MAX];
    if (!find_tool("pbcopy", prog) || pipe(fd)) return false;
    pid_t pid = fork();
    if (pid < 0) { close(fd[0]); close(fd[1]); return false; }
    if (pid == 0) {
        dup2(fd[0], 0);
        close(fd[0]);
        close(fd[1]);
        int nul = open("/dev/null", O_WRONLY);
        if (nul >= 0) { dup2(nul, 1); dup2(nul, 2); }
        /* pbcopy decodes its input by locale; without this non-ASCII is mangled */
        unsetenv("LC_ALL");
        setenv("LC_CTYPE", "UTF-8", 1);
        execv(prog, (char *const[]){"pbcopy", NULL});
        _exit(127);
    }
    close(fd[0]);
    fcntl(fd[1], F_SETFL, O_NONBLOCK);
    double end = mono_now() + PBCOPY_TIMEOUT_S;
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 5000000};
    size_t off = 0;
    while (off < n && mono_now() < end) {
        ssize_t w = write(fd[1], s + off, n - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno != EAGAIN && errno != EINTR) break;
        else nanosleep(&nap, NULL);
    }
    close(fd[1]);
    int st = 0;
    pid_t r;
    while ((r = waitpid(pid, &st, WNOHANG)) == 0 && mono_now() < end) nanosleep(&nap, NULL);
    if (r == 0) { kill(pid, SIGKILL); waitpid(pid, &st, 0); return false; }
    return r == pid && off == n && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* on this Mac's own terminal: over SSH its clipboard is not the user's */
static bool local_mac(void) {
#ifdef __APPLE__
    return local_session();
#else
    return false;
#endif
}

#ifndef __APPLE__
/* PATH without the entries find_tool would skip, for xdg-open: it is a script
   and looks its helpers up there */
static void trusted_path(char *out, size_t cap) {
    char root[PATH_MAX];
    struct stat rst;
    const char *p = getenv("PATH");
    size_t o = 0;
    out[0] = 0;
    if (!p || !project_root(root, &rst)) return;
    while (*p) {
        size_t n = strcspn(p, ":");
        char dir[PATH_MAX], real_dir[PATH_MAX];
        if (n && n < sizeof dir && *p == '/') {
            memcpy(dir, p, n);
            dir[n] = 0;
            if (realpath(dir, real_dir) && !fw_path_within(real_dir, &rst) && o + n + 2 <= cap)
                o += (size_t)snprintf(out + o, cap - o, "%s%s", o ? ":" : "", dir);
        }
        p += n;
        if (*p == ':') p++;
    }
}
#endif

/* Quick Look on a Mac, else xdg-open, on a private copy of the bytes we hold;
   the outcome goes to the status bar */
static void preview_image(const ImagePart *p) {
    char name[256], err[160] = "", b[sizeof notice];
    image_name(name, sizeof name, p);
    bool ok = false;
    if (!local_session()) {
        set_notice("preview needs a local session, not SSH");
        render_screen();
        return;
    }
#ifdef __APPLE__
    ok = image_preview(p, "/usr/bin/qlmanage", "-p", NULL, err, sizeof err);
#else
    char prog[PATH_MAX], path[8192];
    if (!getenv("DISPLAY") && !getenv("WAYLAND_DISPLAY"))
        snprintf(err, sizeof err, "no graphical display");
    else if (!find_tool("xdg-open", prog))
        snprintf(err, sizeof err, "xdg-open was not found");
    else {
        trusted_path(path, sizeof path);
        ok = image_preview(p, prog, NULL, path, err, sizeof err);
    }
#endif
    int n = fit_bytes(name, 32);
    if (ok) snprintf(b, sizeof b, "preview opened: %.*s", n, name);
    else snprintf(b, sizeof b, "no preview of %.*s: %s", n, name, err);
    set_notice(b);
    render_screen();
}

static void send_osc52(const char *s, size_t n) {
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    fputs("\033]52;c;", stdout);
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)(unsigned char)s[i] << 16;
        if (i + 1 < n) v |= (unsigned)(unsigned char)s[i + 1] << 8;
        if (i + 2 < n) v |= (unsigned char)s[i + 2];
        putchar(b64[v >> 18]);
        putchar(b64[(v >> 12) & 63]);
        putchar(i + 1 < n ? b64[(v >> 6) & 63] : '=');
        putchar(i + 2 < n ? b64[v & 63] : '=');
    }
    putchar('\a');
    fflush(stdout);
}

/* plain_text of items [from, to): the T_TEXT ones, joined as they streamed */
static char *reply_text(int from, int to) {
    size_t n = 0, o = 0;
    for (int i = from; i < to; i++)
        if (items[i].kind == T_TEXT) n += items[i].len;
    char *all = malloc(n + 1);
    if (!all) return NULL;
    for (int i = from; i < to; i++)
        if (items[i].kind == T_TEXT && items[i].len) {
            memcpy(all + o, items[i].text, items[i].len);
            o += items[i].len;
        }
    all[o] = 0;
    char *d = plain_text(all);
    free(all);
    return d;
}

static void copy_last_reply(void) {
    char *text = NULL;
    /* a reply is a run of text and reasoning items; anything else ends it */
    for (int end = nitems; end > 0 && !text; ) {
        int from = end;
        while (from > 0 && (items[from - 1].kind == T_TEXT || items[from - 1].kind == T_THINK)) from--;
        if (from == end) { end--; continue; }
        text = reply_text(from, end);
        if (text && !text[0]) { free(text); text = NULL; }
        end = from;
    }
    if (!text) { push_raw("  nothing to copy: no assistant reply yet"); return; }
    size_t n = strlen(text);
    bool local = local_mac();
    char b[320];
    bool sent = true;
    if (local && run_pbcopy(text, n)) {
        snprintf(b, sizeof b, GREEN "  ✓ copied the last reply" RESET " (%zu bytes, pbcopy)", n);
    } else {
        const char *failed = local ? "pbcopy failed. " : "";
        if (n > OSC52_MAX) {
            sent = false;
            snprintf(b, sizeof b, YELLOW "  not copied:" RESET
                     " %sThe reply is %zu bytes,\n  over the %d-byte OSC 52 limit.", failed, n, OSC52_MAX);
        } else {
            send_osc52(text, n);
            snprintf(b, sizeof b, YELLOW "  %sSent the last reply (%zu bytes) with OSC 52." RESET
                     "\n  Not confirmed: the terminal may ignore it, so paste to check.%s",
                     failed, n, getenv("TMUX") ? "\n  tmux needs set-clipboard on." : "");
        }
    }
    size_t lines = 1;
    for (const char *p = text; *p; p++) lines += *p == '\n';
    if (sent && lines > 1)
        snprintf(b + strlen(b), sizeof b - strlen(b),
                 "\n  It has several lines (%zu): check before pasting into a shell.", lines);
    free(text);
    push_raw(b);
}

static void toggle_mouse(void) {
    mouse_on = !mouse_on;
    fputs(mouse_on ? MOUSE_ON_SEQ : MOUSE_OFF_SEQ, stdout);
    fflush(stdout);
    char b[320];
    if (mouse_on)
        snprintf(b, sizeof b, "  mouse on: wheel scrolls, click expands.\n  To select text hold %s and drag.",
                 select_key());
    else
        snprintf(b, sizeof b, "  mouse off: drag to select text. The wheel no longer scrolls this view:\n"
                 "  use PgUp/PgDn. ^O expands the latest block. /mouse turns it back on.");
    push_raw(b);
}

/* ---------- images ----------
   Only the input box and the clipboard feed this: never model output, tool
   output or project files. */

/* shows as busy while an image loads: typed messages queue (nothing here can be
   entered again) and Esc cancels */
static void load_begin(void) {
    g_abort = 0;
    working = true;
    g_stat.phase = "loading image";
    g_stat.task_toks = g_stat.stream_chunks = 0;
    clock_gettime(CLOCK_MONOTONIC, &g_stat.task_t0);
    set_status("loading image…");
    fw_tick_hook = tui_pump;
    render_screen();
}

static void load_end(void) {
    fw_tick_hook = NULL;
    working = false;
    set_status("ready");
    render_screen();
}

/* true only when /models says the current model cannot take images */
bool vision_off(void) {
    char *mj = http_get("/models");
    bool off = fw_models_blind(mj, g_cfg.model, false);
    free(mj);
    return off;
}

void no_vision(char *why, size_t cap) {
    char m[200];
    snprintf(why, cap, "model %s is serving without vision.\n  %s",
             clean_line(m, sizeof m, g_cfg.model),
             !strcmp(g_cfg.endpoint, FW_DEFAULT_ENDPOINT)
                 ? "Run flywheel setup to restart it with vision, or pick another with /model."
                 : "Images are unavailable here: pick another model with /model.");
}

/* Load every reference into pending, all or none; false with the reason. */
static bool attach_refs(char **refs, int n, char *why, size_t cap) {
    return image_attach_refs(g_cfg.cwd, refs, n, &pending, g_msgs, why, cap);
}

static void say_attached(void) {
    char b[160];
    snprintf(b, sizeof b, GREEN "  ✓ %d image%s attached" RESET ": type your message (^C drops %s)",
             pending.n, pending.n == 1 ? "" : "s", pending.n == 1 ? "it" : "them");
    push_raw(b);
}

/* The clipboard picture into pending. quiet (a paste that brought no text):
   say nothing when there is no picture to attach. */
static void paste_clipboard(bool quiet) {
    if (!local_session()) {
        if (!quiet)
            push_raw("  The clipboard is read in a local session only, not over SSH.\n"
                     "  Drag the file in or give an image URL instead.");
        return;
    }
#ifdef __APPLE__
    const bool mac = true;
#else
    const bool mac = false;
#endif
    char why[600];
    ImagePart p = {0};
    load_begin();
    ClipResult got = image_from_clipboard(mac, find_tool, &p, why, sizeof why);
    bool ok = got == CLIP_OK;
    if (ok && vision_off()) { no_vision(why, sizeof why); ok = false; }
    tui_pump();                         /* /models does not tick: read an Esc */
    bool cancelled = g_abort;
    if (ok && cancelled) { snprintf(why, sizeof why, "cancelled"); ok = false; }
    if (ok) {
        const char *no = images_add(&pending, &p, g_msgs);
        if (no) { snprintf(why, sizeof why, "%s", no); ok = false; }
    }
    image_part_free(&p);                /* empty once added */
    load_end();
    if (ok) { say_attached(); return; }
    if (quiet && (cancelled || got == CLIP_NONE || got == CLIP_NO_TOOL)) return;
    char b[700];
    snprintf(b, sizeof b, YELLOW "  not attached:" RESET " %s", why);
    push_raw(b);
}

/* /preview [N]: pending image N, else image N of the last sent message that had
   any; without N, the newest */
static void preview_command(const char *arg) {
    char *end = NULL;
    long n = *arg ? strtol(arg, &end, 10) : 0;
    const ImagePart *p = NULL;
    int count = pending.n, from = 0;
    if (!count) {
        int last = nitems - 1;
        while (last >= 0 && items[last].kind != T_IMAGE) last--;
        for (from = last; from > 0 && items[from - 1].kind == T_IMAGE; from--) {}
        count = last >= 0 ? last - from + 1 : 0;
    }
    if (!count) { set_notice("nothing to preview: no image attached yet"); render_screen(); return; }
    if (!*arg) n = count;
    if ((end && *end) || n < 1 || n > count) {
        char c[24], b[sizeof notice];
        snprintf(b, sizeof b, "no image %s (1 to %d)", clean_line(c, sizeof c, arg), count);
        set_notice(b);
        render_screen();
        return;
    }
    p = pending.n ? &pending.v[n - 1] : &items[from + n - 1].img;
    preview_image(p);
}

static void run_slash(const char *cmd) {
    if (!strcmp(cmd, "/init")) {
        term_raw(false);
        printf("\033[r\033[%d;1H\n", rows);
        fflush(stdout);
        fw_do_init();
        refresh_system();
        term_raw(true);
        push_raw(GREEN "  ✓ init done" RESET);
    } else if (!strcmp(cmd, "/clear")) {
        while (g_msgs->n > 1) msgs_trunc(g_msgs, 1);
        images_free(&pending);
        transcript_clear();
        if (qheld) {                /* not into the new conversation */
            queue_clear();
            set_notice("queued messages dropped");
        }
        render_screen();
    } else if (!strcmp(cmd, "/paste")) {
        paste_clipboard(false);
    } else if (!strncmp(cmd, "/preview", 8) && (!cmd[8] || cmd[8] == ' ')) {
        preview_command(cmd[8] ? cmd + 9 : "");
    } else if (!strcmp(cmd, "/copy")) {
        copy_last_reply();
    } else if (!strcmp(cmd, "/mouse")) {
        toggle_mouse();
    } else if (!strcmp(cmd, "/help")) {
        char b[2400];
        snprintf(b, sizeof b,
                 "commands: /init /clear /model /allow /status /paste /copy /mouse /help /preview /models /plan /lanes /exit\n"
                 "plan: /plan GOAL · space (empty input) tasks · ^B board · ←→ pick a task, Enter opens it · a answer or decide · r review · @T2 text steers · Esc stops\n"
                 "task detail: d diff so far · x stop task · c resume task · ←→ other task · Esc back\n"
                 "plan done (or its board): m merge · p open PR · d full diff · u undo\n"
                 "/models: roles, models, engines, lanes\n"
                 "keys: ↑↓ history · Alt+Enter newline (Shift+Enter if the terminal sends it) · ^O expand/collapse cmd · PgUp/PgDn%s scroll · Esc aborts · ^C clear · ^D quit\n"
                 "copy: /copy takes the last reply · /mouse lets the terminal select text\n"
                 "images: drag a file in, give an image URL, or ^V / /paste for the clipboard's\n"
                 "        click one, or /preview [N], to see it\n"
                 "mouse on: hold %s and drag to select",
                 mouse_on ? " or wheel" : "", select_key());
        push_raw(b);
    } else if (!strncmp(cmd, "/plan", 5) && (!cmd[5] || cmd[5] == ' ' || cmd[5] == '\n')) {
        plan_command(cmd + 5);
    } else if (!strcmp(cmd, "/models")) {
        models_screen();
    } else if (!strncmp(cmd, "/lanes", 6) && (!cmd[6] || cmd[6] == ' ')) {
        lanes_command(cmd + 6);
    } else if (!strncmp(cmd, "/model", 6)) {
        if (cmd[6] == ' ' && cmd[7]) {
            g_cfg.pick_model = false;
            g_cfg.model_flag = true;    /* outranks the role table, as -m does */
            free(g_cfg.model);
            g_cfg.model = str_dup(cmd + 7);
            char b[300], m[256];
            snprintf(b, sizeof b, "  model: " CYAN "%s" RESET, clean_line(m, sizeof m, g_cfg.model));
            push_raw(b);
            effort_note();
        } else {
            /* Fetch served models and show interactive picker if >1, else show current */
            g_cfg.pick_model = false;
            char *mj = http_get("/models");
            const char *mnames[16];
            int nm = 0;
            cJSON *root = mj ? cJSON_Parse(mj) : NULL;
            free(mj);
            cJSON *data = root ? cJSON_GetObjectItemCaseSensitive(root, "data") : NULL;
            cJSON *el;
            if (data && cJSON_IsArray(data)) {
                cJSON_ArrayForEach(el, data) {
                    cJSON *id = cJSON_GetObjectItemCaseSensitive(el, "id");
                    if (cJSON_IsString(id) && nm < 16) mnames[nm++] = id->valuestring;
                }
            }
            if (nm > 1) {
                int pick = tui_choose_menu("Model", NULL, "Choose a model:", mnames, nm, NULL, false);
                if (pick >= 0 && pick < nm) {
                    g_cfg.model_flag = true;
                    free(g_cfg.model);
                    g_cfg.model = str_dup(mnames[pick]);
                }
            }
            char b[300], m[256];
            snprintf(b, sizeof b, "  model: " CYAN "%s" RESET, clean_line(m, sizeof m, g_cfg.model));
            push_raw(b);
            effort_note();
            if (root) cJSON_Delete(root);
        }
    } else if (!strcmp(cmd, "/allow")) {
        char p[4096];
        char *c = perm_project_file(p, sizeof p) ? read_file(p) : NULL;
        if (c) {
            char *safe = clean_text(c, true, false);
            char b[8600], sp[4096];
            snprintf(b, sizeof b, "  permission rules (builtin read-only +) %s:\n%.3900s",
                     clean_line(sp, sizeof sp, p), safe);
            push_raw(b);
            free(safe);
            free(c);
        } else {
            push_raw("  permission rules for this project: (none yet — \"don't ask again\" adds one)");
        }
    } else if (!strcmp(cmd, "/status")) {
        char b[600];
        const Profile *prof = profile_detect(g_cfg.cwd);
        char *models = http_get("/models");
        char e[200], m[200];
        snprintf(b, sizeof b, "  engine: %s %s · model: " CYAN "%s" RESET " · profile: %s · msgs: %d",
                 clean_line(e, sizeof e, g_cfg.endpoint), models ? GREEN "up" RESET : RED "down" RESET,
                 clean_line(m, sizeof m, g_cfg.model), prof->name, g_msgs->n);
        free(models);
        push_raw(b);
    } else {
        char b[300], c[201];
        snprintf(b, sizeof b, "  unknown command: %s (try /help)", clean_line(c, sizeof c, cmd));
        push_raw(b);
    }
}

void tui_cleanup(void) {
    transcript_clear();
    free(items); items = NULL; cap_items = 0;
    for (int i = 0; i < hist_n; i++) { free(HIST[i]); HIST[i] = NULL; }
    hist_n = 0;
    for (int i = 0; i < npastes; i++) free(pastes[i].text);
    free(pastes); pastes = NULL; npastes = cap_pastes = 0;
    queue_clear();
    images_free(&pending);
    free(pbuf); pbuf = NULL; plen = pcap = 0; pasting = false;
    free(inbuf); inbuf = NULL; incap = 0; ilen = icur = 0;
}

static void card_line(MdBuf *m, int inner_w, const char *body) {
    md_cat(m, DIM "│" RESET);
    int w = 0;
    const char *p = body;
    while (*p) {
        if (*p == '\033') {
            const char *s0 = p++;
            if (*p == '[') { p++; while (*p && !((unsigned char)*p >= 0x40 && (unsigned char)*p <= 0x7E)) p++; if (*p) p++; }
            else if (*p) p++;
            md_catn(m, s0, (size_t)(p - s0));
            continue;
        }
        int bl = 0;
        int cw = utf8_cell_width(p, (int)strlen(p), &bl);
        if (bl <= 0) { p++; continue; }
        if (w + cw > inner_w) break;
        md_catn(m, p, (size_t)bl);
        w += cw;
        p += bl;
    }
    while (w < inner_w) { md_cat(m, " "); w++; }
    md_cat(m, DIM "│" RESET "\n");
}

static void push_welcome_card(const Profile *prof) {
    /* Ping engine once for online badge, model pick + context_length */
    bool online = false;
    char *mj = http_get("/models");
    bool gone = !mj && http_unreachable;
    fw_pick_model(mj);
    const char *blind = g_cfg.quiet ? NULL : fw_vision_warning(mj, g_cfg.model, g_cfg.endpoint);
    if (mj) {
        online = true;
        cJSON *root = cJSON_Parse(mj);
        cJSON *data = root ? cJSON_GetObjectItemCaseSensitive(root, "data") : NULL;
        cJSON *m0 = (data && cJSON_IsArray(data)) ? cJSON_GetArrayItem(data, 0) : NULL;
        cJSON *cl = m0 ? cJSON_GetObjectItemCaseSensitive(m0, "context_length") : NULL;
        if (!cl && m0) cl = cJSON_GetObjectItemCaseSensitive(m0, "max_model_len");
        if (cJSON_IsNumber(cl) && cl->valueint > 1024) g_stat.ctx_limit = cl->valueint;
        if (root) cJSON_Delete(root);
        free(mj);
    }

    char ctxs[32];
    fmt_toks(g_stat.ctx_limit, ctxs, sizeof ctxs);
    char proj_s[260];
    if (g_stat.git_branch[0])
        snprintf(proj_s, sizeof proj_s, "%s " CYAN "(⎇ %s)" RESET DIM " · %s" RESET,
                 g_stat.proj_name, g_stat.git_branch, prof->name);
    else
        snprintf(proj_s, sizeof proj_s, "%s " DIM "· %s" RESET, g_stat.proj_name, prof->name);

    int cw = (cols >= 72) ? 68 : (cols - 4);
    if (cw < 40) cw = 40;
    MdBuf card = {0};
    md_cat(&card, DIM "╭");
    for (int i = 0; i < cw; i++) md_cat(&card, "─");
    md_cat(&card, "╮" RESET "\n");

    char r1[256], r2[512], r3[512], r4[512], r5[256];
    char model_s[200], endp_s[200];
    clean_line(model_s, sizeof model_s, g_cfg.model);
    clean_line(endp_s, sizeof endp_s, g_cfg.endpoint);
    snprintf(r1, sizeof r1, "    " CYAN "╭─┴─╮" RESET "     " CYAN BOLD "F L Y W H E E L" RESET "  " DIM "v" FW_VERSION RESET);
    snprintf(r2, sizeof r2, "  " CYAN "╭─┤ " YELLOW "◎" CYAN " ├─╮" RESET "   " DIM "model  " RESET " " BOLD "%s" RESET DIM " · %s ctx" RESET,
             model_s, ctxs);
    snprintf(r3, sizeof r3, "    " CYAN "╰─┬─╯" RESET "     " DIM "engine " RESET " %s" DIM " · %s" RESET,
             online ? (GREEN "● online" RESET) : (RED "○ offline" RESET), endp_s);
    snprintf(r4, sizeof r4, "   " YELLOW "⚡" RESET DIM " ───" RESET "     " DIM "project" RESET " %s", proj_s);
    snprintf(r5, sizeof r5, "              " DIM "tips    /help · click or ^O cmds · ↑↓ history" RESET);

    card_line(&card, cw, r1);
    card_line(&card, cw, r2);
    card_line(&card, cw, r3);
    card_line(&card, cw, r4);
    card_line(&card, cw, r5);

    md_cat(&card, DIM "╰");
    for (int i = 0; i < cw; i++) md_cat(&card, "─");
    md_cat(&card, "╯" RESET);

    push_raw(card.b);
    free(card.b);
    if (blind) {
        char b[200];
        snprintf(b, sizeof b, YELLOW "  \xe2\x9a\xa0 %s" RESET, blind);
        push_raw(b);
    }
    effort_note();
    if (gone) push_no_server();
}

/* what is searched for images: the input as typed, with one-line pastes (a long
   drag) filled in. A pasted block of several lines is quoted material. */
static char *scan_text(const char *s) {
    size_t len = strlen(s), w = 0;
    char *out = malloc(expand_into(NULL, s) + len + 1);
    if (!out) return NULL;
    for (size_t r = 0; r < len;) {
        int k = paste_at(s + r, len - r);
        if (k < 0) { out[w++] = s[r++]; continue; }
        size_t n = pastes[k].len, tl = strlen(pastes[k].tok);
        while (n && pastes[k].text[n - 1] == '\n') n--;
        bool block = memchr(pastes[k].text, '\n', n) != NULL;
        memcpy(out + w, block ? pastes[k].tok : pastes[k].text, block ? tl : n);
        w += block ? tl : n;
        r += tl;
    }
    out[w] = 0;
    return out;
}

static bool known_command(const char *s) {
    size_t n = strcspn(s, " ");
    for (int i = 0; SLASH[i].cmd; i++)
        if (strlen(SLASH[i].cmd) == n && !memcmp(SLASH[i].cmd, s, n)) return true;
    return false;
}

static bool history_has_images(void) {
    for (int i = 0; i < g_msgs->n; i++)
        if (g_msgs->v[i].images.n) return true;
    return false;
}

/* a message that was not sent goes back to the input box, above anything typed
   since */
static void keep_unsent(const char *raw) {
    if (!ilen) in_set(raw);
    else {
        icur = 0;
        if (ins("\n", 1)) { icur = 0; ins(raw, (int)strlen(raw)); }
        icur = ilen;
    }
}

/* Send one message the user entered: cmd as the model gets it, raw as typed.
   A path starts with '/' too, so known commands are told apart first. */
static void submit(const char *cmd, const char *raw) {
    if (cmd[0] == 22) { paste_clipboard(cmd[1] == 'q'); return; }   /* see clipboard_key */
    if (is_steer(cmd)) { steer(cmd); return; }
    /* a typed "/plan " is the command however many lines follow; a pasted block
       is a token in raw, so it stays a message */
    if (!strncmp(raw, "/plan", 5) && (raw[5] == ' ' || raw[5] == '\n')) { run_slash(cmd); return; }
    if (is_slash(cmd) && known_command(cmd)) { run_slash(cmd); return; }
    char *refs[IMG_MAX_COUNT + 1], *scan = scan_text(raw);
    bool only = false;
    int n = scan ? image_find_refs(g_cfg.cwd, scan, refs, IMG_MAX_COUNT + 1, &only) : 0;
    free(scan);
    if (!n && is_slash(cmd)) { run_slash(cmd); return; }
    bool old = history_has_images();    /* they are sent again every turn */
    if (n || pending.n || old) {
        char why[600];
        load_begin();
        bool ok = !vision_off();
        tui_pump();                     /* /models does not tick: read an Esc */
        if (g_abort) {
            ok = false;
            snprintf(why, sizeof why, "cancelled");
        } else if (!ok) {
            no_vision(why, sizeof why);
            images_free(&pending);      /* the model changed under them */
        } else ok = attach_refs(refs, n, why, sizeof why);
        load_end();
        for (int i = 0; i < n; i++) free(refs[i]);
        if (!ok) {
            char b[800];
            snprintf(b, sizeof b, YELLOW "  not sent:" RESET " %s%s%s", why,
                     n ? "\n  To mention an image without attaching it, put it in `backticks`." : "",
                     old ? "\n  This conversation holds images: /clear drops them." : "");
            push_raw(b);
            keep_unsent(raw);
            qheld = !g_abort && qn;     /* a cancel drops the queue instead */
            if (qheld) {
                snprintf(b, sizeof b, YELLOW "  %d queued message%s held:" RESET
                         " sent after your next one (^C or /clear drops %s)",
                         qn, qn == 1 ? "" : "s", qn == 1 ? "it" : "them");
                push_raw(b);
            }
            render_screen();
            return;
        }
        if (only) { say_attached(); return; }
    }
    qheld = false;      /* held messages follow this one */
    tui_run_task(cmd);
}

/* ^V, or a paste that brought no text (what Cmd+V sends in some terminals when
   the clipboard holds only a picture). While work is in hand it queues like a
   typed message, as ^V (22) followed by q if quiet: ^V cannot be typed or
   pasted into the input box, so no message can pose as one. */
static void clipboard_key(bool busy, bool quiet) {
    if (paste_suspect) {                /* may be a byte of the interrupted paste */
        if (!quiet) set_notice("paste interrupted: press Esc first");
    } else if (busy) {
        if (qn >= QMAX) {
            if (!quiet) set_notice("queue full (8): image not attached");
        } else {
            qscan[qn] = str_dup("");
            qmsg[qn++] = str_dup(quiet ? "\026q" : "\026");
            if (!quiet) set_notice("image attaches after the current work");
        }
    } else {
        paste_clipboard(quiet);
        drain_queue();                  /* typed while it was loading */
    }
    render_screen();
}

/* Central key handler shared by the idle REPL loop and the busy pump.
   busy=true while the agent is working: typing edits the input box normally,
   Enter queues the message, Esc/^C abort the task, scrolling/expand all work. */
static void handle_key(unsigned char ch, bool busy) {
    unsigned char escbuf[32];
    if (pasting) {                             /* nothing pasted acts as a key */
        paste_feed(ch);
        if (!pasting && paste_empty) clipboard_key(busy, true);
        return;
    }
    notice[0] = 0;
    bool step = orch.stepping && !working;   /* busy with the plan, not the chat */
    if (ch == 2 && orch.sched && (!busy || step)) { view_toggle(); return; }   /* ^B */
    if ((ch == '\r' || ch == '\n') && !ilen && orch.sched && (!busy || step) && view_enter())
        return;
    if (ch == ' ' && !ilen && orch.sched) {
        orch.light = !orch.light;
        render_screen();
        return;
    }
    if (!ilen && (!busy || step) && plan_key_wanted(ch)) {
        if (step) {
            orch.key_next = ch;
            set_notice("it opens when this step ends");
            render_screen();
        } else plan_key(ch);
        return;
    }
    if (ch == 22) { clipboard_key(busy, false); return; }   /* ^V */
    if (ch == 27) {
        int escn = read_esc_seq(escbuf, sizeof escbuf);
        if (escn == 1) {
            int late = esc_late;
            paste_suspect = false;
            if (busy && !step) { g_abort = 1; queue_clear(); set_status("aborting…"); render_screen(); }
            else if (menu_count()) { menu_dismissed = true; render_screen(); }
            else if (orch.view) { view_back(); render_screen(); }
            else if (orch.has_pick) { orch.has_pick = false; render_screen(); }
            else if (orch.light) { orch.light = false; render_screen(); }
            else if (orch.card && !step) { orch.card = false; render_screen(); }
            else if (step) {
                g_abort = 1;
                queue_clear();
                set_notice("stopping the plan…");
                render_screen();
            } else orch_stop();
            if (late >= 0) handle_key((unsigned char)late, busy);
            return;
        }
        int clicked = -1;
        if (handle_mouse_seq(escbuf, escn, &clicked)) {
            /* Click on an item in the open slash menu? */
            if (clicked >= 0 && slash_menu_top >= 0 &&
                clicked >= slash_menu_top && clicked < slash_menu_top + slash_menu_cnt) {
                const char *m[MENU_MAX];
                int nm = menu_matches(m, MENU_MAX);
                int idx = slash_menu_off + clicked - slash_menu_top;
                if (idx < nm) {
                    const char *pick = m[idx];
                    ilen = icur = 0; inbuf[0] = 0; hpos = -1; menu_sel = 0; menu_dismissed = false;
if (busy) {
                        in_set(pick);
                        ins(" ", 1);
                        render_screen();
                        return;
                    }
                                        if (!strcmp(pick, "/exit") || !strcmp(pick, "/quit")) { want_exit = true; return; }
                    render_screen();
                    run_slash(pick);
                    drain_queue();
                    render_screen();
                }
            }
            return;
        }
        if (escn >= 6 && !memcmp(escbuf, "\033[200~", 6)) { paste_begin(false); return; }
        if (escn >= 6 && !memcmp(escbuf, PASTE_END, 6)) { paste_suspect = false; return; }
        /* Alt+Enter, or Shift+Enter as CSI-u / modifyOtherKeys send it. Neither
           protocol is switched on: it would change how Ctrl and Esc arrive. */
        if ((escn == 2 && (escbuf[1] == '\r' || escbuf[1] == '\n')) ||
            !strcmp((char *)escbuf, "\033[13;2u") || !strcmp((char *)escbuf, "\033[27;2;13~")) {
            ins("\n", 1); menu_sel = 0; render_screen(); return;
        }
        if (escbuf[1] == '[' || escbuf[1] == 'O') {
            char k = (char)escbuf[escn - 1];
            int mc = menu_count();
            if (!ilen && !mc && (!busy || step) && (k == 'A' || k == 'B' || k == 'C' || k == 'D')
                && view_arrow(k))
                return;
            if (k == 'A') {   /* up */
                if (mc) { menu_sel = (menu_sel > 0) ? menu_sel - 1 : mc - 1; }
                else if (hpos < hist_n - 1) {
                    hpos++;
                    in_set(HIST[hist_n - 1 - hpos]);
                }
            } else if (k == 'B') {   /* down */
                if (mc) { menu_sel = (menu_sel + 1) % mc; }
                else if (hpos >= 0) {
                    hpos--;
                    in_set(hpos < 0 ? "" : HIST[hist_n - 1 - hpos]);
                }
            } else if (k == 'D') { icur = in_prev(icur); }
            else if (k == 'C') { icur = in_next(icur); }
            else if (k == 'H') icur = 0;
            else if (k == 'F') { icur = ilen; if (busy) scroll_off = 0; }
            else if (k == '~' && escn >= 3 && escbuf[2] == '3') {   /* delete */
                if (icur < ilen) in_delete(icur, in_next(icur));
            } else if (k == '~' && escn >= 3 && escbuf[2] == '5') { /* PageUp */
                scroll_off += 8;
            } else if (k == '~' && escn >= 3 && escbuf[2] == '6') { /* PageDown */
                scroll_off -= 8;
            }
            render_screen();
            return;
        }
        return;
    }

    if (ch == 4 && ilen == 0 && (!busy || step)) {                      /* ^D quit */
        want_exit = true;
        if (step) g_abort = 1;
        return;
    }
    if (ch == 3) {
        paste_suspect = false;
        if (busy && !step) { g_abort = 1; queue_clear(); set_status("aborting…"); render_screen(); return; }
        ilen = icur = 0; inbuf[0] = 0; hpos = -1; menu_sel = 0; menu_dismissed = false;
        if (pending.n) {
            images_free(&pending);
            set_notice("attached images dropped");
        }
        if (qn) {                       /* held behind a message that failed */
            queue_clear();
            set_notice("queued messages dropped");
        }
        render_screen(); return;
    }
    if (ch == 15) { toggle_tool(-1); return; }      /* ^O expand/collapse last command */
    if (ch == 1) { icur = 0; render_screen(); return; }          /* ^A */
    if (ch == 5) { icur = ilen; render_screen(); return; }       /* ^E */
    if (ch == 11) { ilen = icur; inbuf[ilen] = 0; render_screen(); return; }  /* ^K */
    if (ch == 21) {   /* ^U */
        memmove(inbuf, inbuf + icur, (size_t)(ilen - icur));
        ilen -= icur; icur = 0; inbuf[ilen] = 0;
        render_screen(); return;
    }
    if (ch == 23) {   /* ^W */
        int s = icur;
        while (s > 0 && inbuf[s - 1] == ' ') s--;
        while (s > 0 && inbuf[s - 1] != ' ') s--;
        in_delete(token_start(s), icur);   /* a token has spaces in it */
        render_screen(); return;
    }
    if (ch == '\t') {   /* tab completes slash */
        const char *m[MENU_MAX];
        int nm = menu_matches(m, MENU_MAX);
        if (nm) {
            const char *pick = m[menu_sel < nm ? menu_sel : 0];
            int plen = 0;
            while (plen < ilen && inbuf[plen] != ' ') plen++;
            int newlen = (int)strlen(pick);
            if (in_reserve((size_t)(ilen - plen + newlen) + 1)) {
                memmove(inbuf + newlen, inbuf + plen, (size_t)(ilen - plen));
                ilen += newlen - plen;
                memcpy(inbuf, pick, (size_t)newlen);
                icur = newlen;
                inbuf[ilen] = 0;
                if (!strcmp(pick, "/model") || !strcmp(pick, "/plan")) ins(" ", 1);
            }
            menu_sel = 0;
            render_screen();
        }
        return;
    }
    if (ch == '\r' || ch == '\n') {
        inbuf[ilen] = 0;
        if (!ilen) { render_screen(); return; }
        if (menu_count() && !strchr(inbuf, ' ')) {
            const char *m[MENU_MAX];
            int nm = menu_matches(m, MENU_MAX);
            if (nm) {
                const char *pick = m[menu_sel < nm ? menu_sel : 0];
                int plen = 0;
                while (plen < ilen && inbuf[plen] != ' ') plen++;
                int newlen = (int)strlen(pick);
                if (in_reserve((size_t)(ilen - plen + newlen))) {
                    memmove(inbuf + newlen, inbuf + plen, (size_t)(ilen - plen));
                    ilen += newlen - plen;
                    memcpy(inbuf, pick, (size_t)newlen);
                    inbuf[ilen] = 0;
                    icur = ilen;
                }
            }
        }
        bool isexit = !strcmp(inbuf, "/exit") || !strcmp(inbuf, "/quit");
        /* refuse before anything is cleared, so the text stays in the box */
        char *cmd = NULL;
        if (busy && qn >= QMAX) set_notice("queue full (8): message kept in the input box");
        else if (!(cmd = expand_pastes(inbuf))) set_notice("message over 1 MB refused");
        if (!cmd) { render_screen(); return; }
        if (hist_n == 0 || strcmp(HIST[hist_n - 1], inbuf)) {
            if (hist_n < MAXHIST) HIST[hist_n++] = str_dup(inbuf);
            else {
                free(HIST[0]);
                memmove(HIST, HIST + 1, sizeof(char *) * (MAXHIST - 1));
                HIST[MAXHIST - 1] = str_dup(inbuf);
            }
        }
        char *raw = str_dup(inbuf);
        ilen = icur = 0; inbuf[0] = 0; hpos = -1; menu_sel = 0; menu_dismissed = false;
        if (step && isexit) {            /* stop the step and leave */
            want_exit = true;
            g_abort = 1;
            free(cmd); free(raw);
            return;
        }
        if (busy) {
            /* a running chat does not hold up steering; a running step does */
            if (!orch.stepping && is_steer(cmd)) {
                steer(cmd);
                free(cmd); free(raw);
                return;
            }
            qscan[qn] = raw;
            qmsg[qn++] = cmd;
            render_screen();
            return;
        }
        if (isexit) { want_exit = true; free(cmd); free(raw); return; }
        render_screen();
        submit(cmd, raw);
        free(cmd);
        free(raw);
        drain_queue();      /* typed while an image was loading */
        render_screen();
        return;
    }
    if (ch == 127 || ch == 8) {
        if (icur > 0) {
            in_delete(in_prev(icur), icur);
            menu_dismissed = false;
        }
        render_screen(); return;
    }
    if (ch >= 32) {
        char c1 = (char)ch;
        ins(&c1, 1);
        render_screen(); return;
    }
}

/* Drain queued messages after a task completes, up to one that is not sent. */
static void drain_queue(void) {
    while (qn > 0 && !g_abort && !qheld) {
        char *next = qmsg[0], *raw = qscan[0];
        qn--;
        memmove(qmsg, qmsg + 1, (size_t)qn * sizeof *qmsg);
        memmove(qscan, qscan + 1, (size_t)qn * sizeof *qscan);
        submit(next, raw);
        free(next);
        free(raw);
    }
    if (g_abort) queue_clear();
}

/* Input pump: process pending keystrokes while the agent is busy, throttle renders. */
static void tui_pump(void) {
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(0, &rf);
        struct timeval tv = {0, 0};
        if (select(1, &rf, NULL, NULL, &tv) <= 0) break;
        unsigned char ch;
        if (read(0, &ch, 1) != 1) break;
        handle_key(ch, true);
    }
    paste_tick();
    static double lastr;
    double now = mono_now();
    if (now - lastr >= 0.08) { lastr = now; if (working) render_screen(); }
}

extern bool http_offer_network;   /* http.c */

void tui_repl(void) {
    if (!in_reserve(0)) return;
    http_offer_network = true;
    signal(SIGWINCH, on_winch);
    catch_fatal();
    detect_project_meta();
    term_raw(true);
    get_size();

    const Profile *prof = profile_detect(g_cfg.cwd);
    push_welcome_card(prof);

    if (!project_init_done()) {
        const char *opts[2] = {
            "Yes, initialize .flywheel.md and check engine",
            "No, skip for now"
        };
        char prompt[1200];
        snprintf(prompt, sizeof prompt, "No .flywheel.md or AGENTS.md in %s:", g_cfg.cwd);
        int pick = tui_choose_menu("Project setup", NULL, prompt, opts, 2, "yn", false);
        if (pick == 0) run_slash("/init");
    }

    render_screen();
    resume_offer();

    want_exit = false;
    for (;;) {
        if (g_resized) { g_resized = 0; render_screen(); }

        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(0, &rf);
        struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
        if (select(1, &rf, NULL, NULL, &tv) <= 0) paste_tick();
        else {
            unsigned char ch;
            ssize_t n = read(0, &ch, 1);
            if (n <= 0) { if (n == 0) break; continue; }
            handle_key(ch, false);
        }
        if (!want_exit) orch_tick();
        if (want_exit) break;
    }
    orch_shutdown();           /* stops the workers; the run stays on disk */
    term_raw(false);
    printf("\033[r\033[%d;1H\n", rows);
    fflush(stdout);
    tui_up = 0;
}
