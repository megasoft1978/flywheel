/* The text of the TUI's plan views: strip, graph, list, approval, needs-you
   (design/orchestration.md 3 and 7). No terminal I/O and no state. */
#include "flywheel.h"
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>

#define ELLIPSIS "…"
#define STRIP_NARROW 60   /* below this many columns the meter is short */

typedef struct { char *s; size_t n, cap; } Out;

static void out_add(Out *o, const char *s, size_t n) {
    if (o->n + n + 1 > o->cap) {
        size_t cap = (o->n + n + 1) * 2;
        char *ns = realloc(o->s, cap);
        if (!ns) return;
        o->s = ns;
        o->cap = cap;
    }
    memcpy(o->s + o->n, s, n);
    o->n += n;
    o->s[o->n] = 0;
}
static void out_str(Out *o, const char *s) { out_add(o, s, strlen(s)); }

static void out_fmt(Out *o, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void out_fmt(Out *o, const char *fmt, ...) {
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    out_str(o, b);
}

static char *out_done(Out *o) { return o->s ? o->s : str_dup(""); }

/* ---------- widths ---------- */

/* bytes of the character at s, and its cells: our own table, so the answer does
   not depend on the locale */
static int cell(const char *s, int *bytes) {
    unsigned char c = (unsigned char)*s;
    int len = c < 0x80 ? 1 : c < 0xC0 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
    unsigned cp = len == 1 ? c : c & (0x7Fu >> len);
    for (int i = 1; i < len; i++) {
        if (((unsigned char)s[i] & 0xC0) != 0x80) { len = i; break; }
        cp = (cp << 6) | ((unsigned char)s[i] & 0x3F);
    }
    *bytes = len;
    if ((cp >= 0x300 && cp <= 0x36F) || (cp >= 0x200B && cp <= 0x200F) ||
        (cp >= 0xFE00 && cp <= 0xFE0F)) return 0;
    if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0xA4CF) ||
        (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF) ||
        (cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60) ||
        (cp >= 0x1F300 && cp <= 0x1FAFF) || cp >= 0x20000 || cp == 0x23F3 || cp == 0x23F8 ||
        cp == 0x2705 || cp == 0x274C || cp == 0x2753 || cp == 0x26A1) return 2;
    return 1;
}

int board_width(const char *s) {
    int w = 0;
    for (int n = 0; *s; s += n) w += cell(s, &n);
    return w;
}

char *board_clip(const char *s, int width) {
    if (width < 1) return str_dup("");
    if (board_width(s) <= width) return str_dup(s);
    const char *p = s;
    for (int w = 0, n = 0; *p; p += n) {
        int c = cell(p, &n);
        if (w + c > width - 1) break;
        w += c;
    }
    Out o = {0};
    out_add(&o, s, (size_t)(p - s));
    out_str(&o, ELLIPSIS);
    return out_done(&o);
}

/* s then spaces up to width cells */
static void pad(Out *o, const char *s, int width) {
    out_str(o, s);
    for (int w = board_width(s); w < width; w++) out_str(o, " ");
}

/* model or project text as one safe line */
static char *line_of(const char *s) {
    char *c = clean_text(s, false, true);
    for (char *p = c; p && *p; p++)
        if (*p == '\n' || *p == '\t') *p = ' ';
    return c ? c : str_dup("");
}

/* ---------- tasks ---------- */

#define BIT(i) (UINT64_C(1) << (i))

static uint64_t unmet(const Plan *p, int i) {
    uint64_t m = 0;
    for (int d = 0; d < p->n; d++)
        if ((p->t[i].deps & BIT(d)) && p->t[d].state != TS_DONE) m |= BIT(d);
    return m;
}

static bool waiting(const Plan *p, int i) {
    return p->t[i].state == TS_QUEUED && unmet(p, i);
}

const char *board_icon(const Plan *p, int i) {
    static const char *const icons[] = {"⏳", "🔒", "🔨", "❓", "❌", "👀", "✅", "⏸"};
    return icons[waiting(p, i) ? TS_BLOCKED : p->t[i].state];
}

static int done_count(const Plan *p) {
    int n = 0;
    for (int i = 0; i < p->n; i++) n += p->t[i].state == TS_DONE;
    return n;
}

static bool risky(const PlanTask *t) { return t->risk_high || plan_owns_config(t); }

/* the ids of a set of tasks, each after sep but the first */
static void ids(Out *o, const Plan *p, uint64_t set, const char *sep) {
    const char *s = "";
    for (int i = 0; i < p->n; i++)
        if (set & BIT(i)) {
            out_str(o, s);
            out_str(o, p->t[i].id);
            s = sep;
        }
}

/* ---------- strip ---------- */

/* a dot per task; with fold, the finished ones as ✅×N in front. At most limit
   dots, the rest counted. *at: the cell where task sel's dot starts (the ✅×N or
   the +N that stands for it if it is not shown), else -1 */
static char *dots(const Plan *p, bool fold, int limit, int sel, int *at) {
    Out o = {0};
    int done = fold ? done_count(p) : 0, shown = 0, rest = 0;
    bool hidden = false;
    if (at) *at = -1;
    if (done) out_fmt(&o, "✅×%d", done);
    for (int i = 0; i < p->n; i++) {
        if (fold && p->t[i].state == TS_DONE) {
            if (i == sel && at) *at = 0;
            continue;
        }
        if (shown == limit) {
            rest++;
            hidden |= i == sel;
        } else {
            if (i == sel && at) *at = o.s ? board_width(o.s) : 0;
            out_str(&o, board_icon(p, i));
            shown++;
        }
    }
    if (hidden && at) *at = o.s ? board_width(o.s) : 0;
    if (rest) out_fmt(&o, "+%d", rest);
    return out_done(&o);
}

static void meter(const SchedEngine *e, double tps, bool narrow, char *out, size_t cap) {
    out[0] = 0;
    if (!e) return;
    if (e->state == ENGINE_DOWN) snprintf(out, cap, "engine down · retry %ds", e->secs);
    else if (e->state == ENGINE_SWAPPING)
        snprintf(out, cap, "swap → %s %ds", role_name(e->role) ? role_name(e->role) : "model",
                 e->secs);
    else {
        size_t n = (size_t)snprintf(out, cap, narrow ? "%d/%d" : "%d/%d slots", e->busy, e->lanes);
        if (tps >= 1 && n < cap)
            snprintf(out + n, cap - n, narrow ? "·%.0ft/s" : " · %.0f tok/s", tps);
    }
}

/* sel >= 0: *col gets the cell its dot is at, else -1 */
static char *strip_make(const Plan *p, const SchedEngine *e, double tps, const char *lead,
                        const char *word, int cols, int sel, int *col) {
    bool narrow = cols < STRIP_NARROW;
    char m[96];
    if (word) snprintf(m, sizeof m, "%s", word);
    else meter(e, tps, narrow, m, sizeof m);
    /* whole, then folded, then folded with fewer dots */
    int done = done_count(p);
    for (int limit = p->n, fold = 0;;) {
        int at;
        char *d = dots(p, fold, limit, sel, &at);
        Out o = {0};
        out_fmt(&o, "%s ", lead);
        if (col) *col = at < 0 ? -1 : board_width(o.s) + at;
        out_str(&o, d);
        free(d);
        out_fmt(&o, narrow ? " %d/%d" : "  %d/%d", done, p->n);
        if (*m) {
            out_str(&o, narrow ? " " : "   ");
            out_str(&o, m);
        }
        char *s = out_done(&o);
        if (board_width(s) <= cols) return s;
        if (!fold && done) fold = 1;
        else if (limit > 1) limit--;
        else {
            char *cut = board_clip(s, cols);
            free(s);
            return cut;
        }
        free(s);
    }
}

char *board_strip(const Plan *p, const SchedEngine *e, double tps, const char *lead,
                  const char *word, int cols) {
    return strip_make(p, e, tps, lead, word, cols, -1, NULL);
}

char *board_strip_at(const Plan *p, const SchedEngine *e, double tps, const char *lead,
                     const char *word, int cols, int sel, int *col) {
    return strip_make(p, e, tps, lead, word, cols, sel, col);
}

/* under the strip: ▲ at task sel's dot, its name, and what enter does */
char *board_pick(const Plan *p, int sel, int col, int cols) {
    if (sel < 0 || sel >= p->n) return str_dup("");
    Out o = {0};
    int lead = col < 0 ? 0 : col;
    if (lead > cols - 16) lead = cols > 16 ? cols - 16 : 0;
    for (int i = 0; i < lead; i++) out_str(&o, " ");
    char *title = line_of(p->t[sel].title);
    out_fmt(&o, "▲ %s %s · enter opens", p->t[sel].id, title);
    free(title);
    char *s = out_done(&o), *cut = board_clip(s, cols);
    free(s);
    return cut;
}

char *board_idle(const SchedEngine *e, int cols) {
    if (!e || e->state != ENGINE_LANE_IDLE || !*e->why || e->busy >= e->lanes) return str_dup("");
    char *why = line_of(e->why);
    Out o = {0};
    out_fmt(&o, "slot %d idle: ", e->busy + 1);
    out_str(&o, why);
    free(why);
    char *s = out_done(&o), *cut = board_clip(s, cols);
    free(s);
    return cut;
}

/* ---------- needs you ---------- */

char *board_needs(const Plan *p, const char *paused, int cols) {
    bool narrow = cols < STRIP_NARROW;
    static const TaskState order[] = {TS_QUESTION, TS_REVIEW, TS_FAILED, TS_BLOCKED, TS_PAUSED};
    int first = -1, count = paused && *paused ? 1 : 0;
    for (size_t k = 0; k < sizeof order / sizeof *order; k++)
        for (int i = 0; i < p->n; i++)
            if (p->t[i].state == order[k] && !p->t[i].skipped) {
                if (first < 0) first = i;
                count++;
            }
    if (!count) return str_dup("");
    char more[24] = "";
    if (count > 1) snprintf(more, sizeof more, " +%d", count - 1);
    const char *act = "";
    Out what = {0};
    if (paused && *paused) {
        char *why = line_of(paused);
        out_str(&what, "↑ paused: ");
        out_str(&what, why);
        free(why);
        act = narrow ? "  a go on" : "  a continue";
    } else {
        const PlanTask *t = &p->t[first];
        out_fmt(&what, "↑ %s ", t->id);
        if (t->state == TS_QUESTION) {
            out_str(&what, narrow ? "asks" : "asks a question");
            act = "  a answer";
        } else if (t->state == TS_REVIEW) {
            out_str(&what, narrow ? "ready" : "ready for review");
            act = "  r review";
        } else if (t->state == TS_FAILED || t->state == TS_BLOCKED) {
            out_str(&what, t->state == TS_FAILED ? "stuck" : "is blocked");
            act = "  a decide";
        } else out_str(&what, "is paused");
    }
    /* what to press is never cut off: the reason is */
    char *head = board_clip(what.s ? what.s : "", cols - board_width(act) - board_width(more));
    free(what.s);
    Out o = {0};
    out_str(&o, head);
    out_str(&o, act);
    out_str(&o, more);
    free(head);
    return out_done(&o);
}

/* ---------- goal ---------- */

static void goal_part(Out *o, const char *head, char *const *v, int n, bool numbered) {
    if (!n) return;
    out_str(o, head);
    for (int i = 0; i < n; i++) {
        char *s = line_of(v[i]);
        if (numbered) out_fmt(o, "%s%d ", i ? "\n        " : "", i + 1);
        else if (i) out_str(o, " · ");
        out_str(o, s);
        free(s);
    }
    out_str(o, "\n");
}

char *board_goal(const PlanGoal *g) {
    Out o = {0};
    char *text = line_of(g->text ? g->text : "");
    out_str(&o, "◆ Goal  ");
    out_str(&o, text);
    out_str(&o, "\n");
    free(text);
    goal_part(&o, "◆ In    ", g->in, g->nin, false);
    goal_part(&o, "◆ Out   ", g->out, g->nout, false);
    goal_part(&o, "◆ Done  ", g->done, g->ndone, true);
    return out_done(&o);
}

/* ---------- plan ---------- */

static void plan_head(Out *o, const Plan *p, int lanes) {
    out_fmt(o, "◆ Plan  %d task%s · %d slot%s\n", p->n, p->n == 1 ? "" : "s", lanes,
            lanes == 1 ? "" : "s");
}

/* what the graph and the list both say below the tasks */
static void plan_notes(Out *o, const Plan *p, int cols) {
    int shown = 0;
    for (int i = 0; i < p->n && shown < 4; i++)
        for (int j = i + 1; j < p->n && shown < 4; j++) {
            const char *same = NULL;
            for (int a = 0; a < p->t[i].nfiles && !same; a++)
                for (int b = 0; b < p->t[j].nfiles && !same; b++)
                    if (!strcmp(p->t[i].files[a], p->t[j].files[b])) same = p->t[i].files[a];
            if (!same) continue;
            const char *base = strrchr(same, '/');
            Out l = {0};
            out_fmt(&l, "%s and %s both edit ", p->t[i].id, p->t[j].id);
            out_str(&l, base ? base + 1 : same);
            char *cut = board_clip(l.s ? l.s : "", cols);
            out_str(o, cut);
            out_str(o, "\n");
            free(cut);
            free(l.s);
            shown++;
        }
    uint64_t r = 0;
    for (int i = 0; i < p->n; i++)
        if (risky(&p->t[i])) r |= BIT(i);
    if (r) {
        out_str(o, "risky: ");
        ids(o, p, r, " ");
        out_str(o, "\n");
    }
}

/* the longest path of dependencies that ends at each task, in tasks */
static void levels(const Plan *p, int *level) {
    for (int i = 0; i < p->n; i++) level[i] = 0;
    for (bool more = true; more;) {
        more = false;
        for (int i = 0; i < p->n; i++)
            for (int d = 0; d < p->n; d++)
                if ((p->t[i].deps & BIT(d)) && level[i] <= level[d] && level[d] < p->n) {
                    level[i] = level[d] + 1;
                    more = true;
                }
    }
}

#define COL_MIN 8

/* lines from the stems of one row to those of the next: used only when every
   task below waits for exactly the tasks in up, so no line can mislead */
static void bus(Out *o, int nup, int upw, int ndown, int downw) {
    int last_up = (nup - 1) * upw + 1, last_down = (ndown - 1) * downw + 1;
    int end = last_up > last_down ? last_up : last_down;
    for (int x = 0; x <= end; x++) {
        bool u = x % upw == 1 && x <= last_up, d = x % downw == 1 && x <= last_down;
        bool l = x > 1, r = x < end;
        if (x < 1) { out_str(o, " "); continue; }
        out_str(o, u && d ? (l && r ? "┼" : l ? "┤" : r ? "├" : "│")
                   : u ? (l && r ? "┴" : l ? "┘" : r ? "└" : "╵")
                   : d ? (l && r ? "┬" : l ? "┐" : r ? "┌" : "╷")
                   : "─");
    }
    out_str(o, "\n");
}

char *board_graph(const Plan *p, int lanes, int cols) {
    Out o = {0};
    plan_head(&o, p, lanes);
    out_str(&o, "\n");
    int level[PLAN_MAX_TASKS], top = 0;
    levels(p, level);
    for (int i = 0; i < p->n; i++)
        if (level[i] > top) top = level[i];
    int per = cols / COL_MIN;
    if (per < 1) per = 1;
    int nprev = 0, prevw = COL_MIN;
    uint64_t prevset = 0;
    for (int l = 0; l <= top; l++) {
        int row[PLAN_MAX_TASKS], n = 0;
        uint64_t set = 0, deps = 0;
        bool alike = true;
        for (int i = 0; i < p->n; i++) {
            if (level[i] != l) continue;
            if (n && p->t[i].deps != deps) alike = false;
            deps = p->t[i].deps;
            set |= BIT(i);
            row[n++] = i;
        }
        int width = n > per ? cols / per : cols / (n ? n : 1);
        if (width > 16) width = 16;
        if (width < COL_MIN) width = COL_MIN;
        bool lines = l && alike && deps == prevset && nprev <= per && n <= per;
        if (lines) bus(&o, nprev, prevw, n, width);
        else if (l) out_str(&o, "\n");
        for (int from = 0; from < n; from += per) {
            int to = from + per < n ? from + per : n;
            if (n == 1) {   /* alone: the title beside the id */
                char *title = line_of(p->t[row[0]].title), *both = NULL;
                Out b = {0};
                out_fmt(&b, "%s ", p->t[row[0]].id);
                out_str(&b, title);
                both = board_clip(b.s ? b.s : "", cols);
                out_str(&o, both);
                out_str(&o, "\n");
                free(both);
                free(b.s);
                free(title);
            } else {
                for (int k = from; k < to; k++)
                    pad(&o, p->t[row[k]].id, k + 1 < to ? width : 0);
                out_str(&o, "\n");
                for (int k = from; k < to; k++) {
                    char *title = line_of(p->t[row[k]].title);
                    char *cut = board_clip(title, width - 1);
                    pad(&o, cut, k + 1 < to ? width : 0);
                    free(cut);
                    free(title);
                }
                out_str(&o, "\n");
            }
            if (l && !lines) {   /* no lines: each says what it waits for */
                for (int k = from; k < to; k++) {
                    Out d = {0};
                    out_str(&d, "←");
                    ids(&d, p, p->t[row[k]].deps, ",");
                    if (n == 1) {
                        pad(&o, d.s ? d.s : "", 0);
                    } else {
                        char *cut = board_clip(d.s ? d.s : "", width - 1);
                        pad(&o, cut, k + 1 < to ? width : 0);
                        free(cut);
                    }
                    free(d.s);
                }
                out_str(&o, "\n");
            }
        }
        nprev = n;
        prevw = width;
        prevset = set;
    }
    /* a dependency cut off in its column is whole in the list view */
    out_fmt(&o, "\nsame row = can run in parallel (max %d)\n", lanes);
    int end = 0;
    for (int i = 0; i < p->n; i++)
        if (level[i] > level[end]) end = i;
    if (level[end]) {
        uint64_t chain = BIT(end);
        for (int at = end; level[at];)
            for (int d = 0; d < p->n; d++)
                if ((p->t[at].deps & BIT(d)) && level[d] == level[at] - 1) {
                    chain |= BIT(d);
                    at = d;
                    break;
                }
        out_str(&o, "longest chain:");
        for (int l = 0; l <= top; l++)
            for (int i = 0; i < p->n; i++)
                if ((chain & BIT(i)) && level[i] == l) out_fmt(&o, " %s", p->t[i].id);
        out_str(&o, "\n");
    }
    plan_notes(&o, p, cols);
    return out_done(&o);
}

char *board_list(const Plan *p, int lanes, int cols) {
    Out o = {0};
    plan_head(&o, p, lanes);
    for (int i = 0; i < p->n; i++) {
        const PlanTask *t = &p->t[i];
        Out after = {0};
        if (t->deps) {
            out_str(&after, "  after ");
            ids(&after, p, t->deps, " ");
        }
        char *title = line_of(t->title);
        int room = cols - 8 - (after.s ? board_width(after.s) : 0);
        if (room < 8) room = 8;   /* the line wraps rather than lose a dependency */
        char *cut = board_clip(title, room);
        out_fmt(&o, "  %s %-3s ", board_icon(p, i), t->id);
        pad(&o, cut, after.s ? (room < 30 ? room : 30) : 0);
        if (after.s) out_str(&o, after.s);
        out_str(&o, "\n");
        free(cut);
        free(title);
        free(after.s);
    }
    plan_notes(&o, p, cols);
    return out_done(&o);
}

/* ---------- light list ---------- */

static void light_line(Out *o, const char *s, int cols) {
    char *cut = board_clip(s, cols);
    out_str(o, cut);
    out_str(o, "\n");
    free(cut);
}

char *board_light(const Plan *p, const char *name, int cols, int max_rows) {
    Out o = {0}, head = {0};
    int done = done_count(p), bar = p->n ? done * 9 / p->n : 0;
    char *n = line_of(name);
    out_str(&head, "◆ ");
    out_str(&head, n);
    free(n);
    out_str(&head, "  ");
    for (int i = 0; i < 9; i++) out_str(&head, i < bar ? "▰" : "▱");
    out_fmt(&head, " %d/%d", done, p->n);
    light_line(&o, head.s ? head.s : "", cols);
    free(head.s);

    uint64_t held = 0, on = 0;
    for (int i = 0; i < p->n; i++)
        if (waiting(p, i)) held |= BIT(i);
    for (int i = 0; i < p->n; i++)
        if (held & BIT(i)) on |= unmet(p, i) & ~held;

    int tail = held ? 1 : 0;
    int room = max_rows - 1 - tail;            /* rows for the tasks below */
    int rest = 0;
    for (int i = 0; i < p->n; i++) rest += !(held & BIT(i));
    bool fold = rest > room && done > 0 && room > 1;   /* finished ones go first */
    if (fold) rest -= done;
    int fit = rest + fold > room ? room - 1 - fold : rest, shown = 0;
    if (fold && room > 0) {
        char b[48];
        snprintf(b, sizeof b, "✅×%d done", done);
        light_line(&o, b, cols);
    }
    for (int i = 0; i < p->n; i++) {
        const PlanTask *t = &p->t[i];
        if ((held & BIT(i)) || (fold && t->state == TS_DONE)) continue;
        if (shown >= fit) break;
        shown++;
        char *title = line_of(t->title), *cut = board_clip(title, 24);
        Out l = {0};
        out_fmt(&l, "%s %-3s ", board_icon(p, i), t->id);
        pad(&l, cut, cols >= 40 ? 24 : 0);
        free(cut);
        free(title);
        if (t->state == TS_RUNNING) {
            if (t->tries) out_fmt(&l, " try %d ·", t->tries + 1);
            out_fmt(&l, " slot %d", t->slot);
        } else if (t->state == TS_QUESTION) out_str(&l, " asks · a answer");
        else if (t->state == TS_REVIEW) out_str(&l, " review");
        else if (t->state == TS_FAILED) out_str(&l, " failed");
        else if (t->state == TS_BLOCKED) out_str(&l, " blocked");
        else if (t->state == TS_PAUSED) out_str(&l, " paused");
        else if (t->state == TS_QUEUED) out_str(&l, " next free slot");
        light_line(&o, l.s ? l.s : "", cols);
        free(l.s);
    }
    if (shown < rest && room > 0) {
        char b[48];
        snprintf(b, sizeof b, "+%d more", rest - shown);
        light_line(&o, b, cols);
    }
    if (held && max_rows > 1) {
        Out l = {0};
        out_str(&l, "🔒 ");
        ids(&l, p, held, " ");
        if (on) {
            out_str(&l, "  wait on ");
            ids(&l, p, on, " ");
        }
        light_line(&o, l.s ? l.s : "", cols);
        free(l.s);
    }
    return out_done(&o);
}

/* ---------- approval ---------- */

char *board_approval(const Plan *p) {
    Out o = {0};
    out_str(&o, "Every command below runs as shown, in a sandbox.\n"
                "Approval covers this command text only, not the scripts, config or tests it "
                "invokes, which workers may change. The sandbox is what contains those.\n"
                "No network comes with this approval. A network grant is asked for separately, "
                "names one command line, and does not vouch for what that command reads or "
                "runs.\n\n");
    char *c = plan_commands_text(p);
    if (c) out_str(&o, c);
    else out_str(&o, "(the commands cannot be shown: do not approve)\n");
    free(c);
    uint64_t own = 0, high = 0;
    for (int i = 0; i < p->n; i++) {
        if (plan_owns_config(&p->t[i])) own |= BIT(i);
        else if (p->t[i].risk_high) high |= BIT(i);
    }
    if (own) {
        out_str(&o, "\nrisky, owns a script, config or test file: ");
        ids(&o, p, own, " ");
        out_str(&o, "\n");
    }
    if (high) {
        out_str(&o, "\nrisky, says the planner: ");
        ids(&o, p, high, " ");
        out_str(&o, "\n");
    }
    return out_done(&o);
}

char *board_command(const char *cmd) {
    char *c = clean_text(cmd, false, true);
    Out o = {0};
    for (const char *s = c; s && *s; s++)
        if (*s == '\n') out_str(&o, "^J");
        else if (*s == '\t') out_str(&o, "^I");
        else out_add(&o, s, 1);
    free(c);
    return out_done(&o);
}

/* ---------- editing ---------- */

Plan *board_drop(const Plan *p, const char *id, const char *root, char *err, size_t cap) {
    if (cap) err[0] = 0;
    int at = -1;
    for (int i = 0; i < p->n; i++)
        if (!strcmp(p->t[i].id, id)) at = i;
    if (at < 0 || p->n < 2) {
        snprintf(err, cap, at < 0 ? "there is no such task" : "a plan keeps at least one task");
        return NULL;
    }
    char *json = plan_json(p);
    cJSON *doc = json ? cJSON_Parse(json) : NULL;
    free(json);
    cJSON *tasks = cJSON_GetObjectItemCaseSensitive(doc, "tasks"), *t;
    cJSON_ArrayForEach(t, tasks) {
        cJSON *deps = cJSON_GetObjectItemCaseSensitive(t, "deps"), *d;
        uint64_t had = 0;
        bool waited = false;
        cJSON_ArrayForEach(d, deps)
            for (int i = 0; i < p->n; i++)
                if (cJSON_IsString(d) && !strcmp(d->valuestring, p->t[i].id)) {
                    had |= BIT(i);
                    waited = waited || i == at;
                }
        if (!waited) continue;
        had = (had | p->t[at].deps) & ~BIT(at);
        cJSON *now = cJSON_CreateArray();
        for (int i = 0; i < p->n; i++)
            if (had & BIT(i)) cJSON_AddItemToArray(now, cJSON_CreateString(p->t[i].id));
        cJSON_ReplaceItemInObjectCaseSensitive(t, "deps", now);
    }
    cJSON_DeleteItemFromArray(tasks, at);
    char *cut = doc ? cJSON_PrintUnformatted(doc) : NULL;
    cJSON_Delete(doc);
    Plan *out = cut ? plan_parse(cut, root, err, cap) : NULL;
    free(cut);
    return out;
}

/* ---------- review, stuck, finish ---------- */

static const char *json_str(const cJSON *o, const char *key) {
    const char *v = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o, key));
    return v ? v : "";
}

/* model or project text as one safe line, after head */
static void out_line(Out *o, const char *head, const char *text) {
    char *l = line_of(text);
    out_str(o, head);
    out_str(o, l);
    out_str(o, "\n");
    free(l);
}

void board_diffstat(const char *diff, long *added, long *removed) {
    *added = *removed = 0;
    bool hunk = false;
    for (const char *l = diff; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        if (!strncmp(l, "@@", 2)) hunk = true;
        else if (!strncmp(l, "diff --git ", 11)) hunk = false;
        else if (hunk && *l == '+') (*added)++;
        else if (hunk && *l == '-') (*removed)++;
    }
}

char *board_review(const Plan *p, int i, const char *why, const cJSON *verdict, const char *diff) {
    const PlanTask *t = &p->t[i];
    Out o = {0};
    out_fmt(&o, "👀 %s ", t->id);
    out_line(&o, "", t->title);
    out_line(&o, "risky: ", why && *why ? why : "yes");
    long added, removed;
    board_diffstat(diff, &added, &removed);
    out_fmt(&o, "gate ✓ · +%ld -%ld\n", added, removed);
    const char *v = json_str(verdict, "verdict"), *model = json_str(verdict, "model");
    out_str(&o, "second review");
    if (*model) {
        char *m = line_of(model);
        out_str(&o, " (");
        out_str(&o, m);
        out_str(&o, ")");
        free(m);
    }
    if (!strcmp(v, "pass")) out_str(&o, ": passed ✓");
    else if (!strcmp(v, "changes")) out_str(&o, ": still asks for changes");
    else if (*v) out_line(&o, ": NOT DONE, ", json_str(verdict, "error"));
    else out_str(&o, ": NOT DONE, it was stopped");
    if (o.s && o.s[o.n - 1] != '\n') out_str(&o, "\n");
    if (t->review_fixes) out_fmt(&o, "review fixes: %d\n", t->review_fixes);
    const cJSON *c;
    cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(verdict, "comments")) {
        const cJSON *line = cJSON_GetObjectItemCaseSensitive(c, "line");
        char *file = line_of(json_str(c, "file"));
        out_str(&o, "● ");
        out_str(&o, file);
        free(file);
        if (cJSON_IsNumber(line) && line->valueint > 0) out_fmt(&o, ":%d", line->valueint);
        out_line(&o, " ", json_str(c, "text"));
    }
    return out_done(&o);
}

/* the tasks that wait for i, directly or through others */
static uint64_t held_by(const Plan *p, int i) {
    uint64_t held = 0;
    for (bool more = true; more;) {
        more = false;
        for (int j = 0; j < p->n; j++)
            if (!(held & BIT(j)) && p->t[j].state != TS_DONE && (p->t[j].deps & (held | BIT(i)))) {
                held |= BIT(j);
                more = true;
            }
    }
    return held;
}

/* the last line that says something */
static char *last_line(const char *text) {
    const char *end = text + strlen(text);
    while (end > text && strchr(" \t\r\n", end[-1])) end--;
    const char *at = end;
    while (at > text && at[-1] != '\n') at--;
    char *one = str_ndup(at, (size_t)(end - at)), *safe = line_of(one ? one : "");
    free(one);
    return safe;
}

char *board_stuck(const Plan *p, int i, const char *why, const cJSON *failures) {
    const PlanTask *t = &p->t[i];
    Out o = {0};
    out_fmt(&o, "%s %s ", t->state == TS_BLOCKED ? "🔒" : "❌", t->id);
    char *title = line_of(t->title);
    out_str(&o, title);
    free(title);
    if (t->state == TS_BLOCKED) out_str(&o, " is blocked, no retry used\n");
    else out_fmt(&o, " stuck: %d %s used\n", t->tries + 1, t->tries ? "tries" : "try");
    int n = cJSON_GetArraySize(failures), from = n > 3 ? n - 3 : 0;
    for (int f = from; f < n; f++) {
        const cJSON *one = cJSON_GetArrayItem(failures, f);
        char *said = last_line(json_str(one, "output"));
        out_fmt(&o, "check %d: ", f + 1);
        out_str(&o, said);
        out_str(&o, "\n");
        free(said);
    }
    if (why && *why) {
        char *head = str_ndup(why, strcspn(why, "\n"));
        out_line(&o, "last: ", head ? head : "");
        free(head);
    }
    uint64_t held = held_by(p, i);
    if (held) {
        ids(&o, p, held, " ");
        out_str(&o, held & (held - 1) ? " are on hold\n" : " is on hold\n");
    }
    return out_done(&o);
}

char *board_logs(const cJSON *failures, const char *why) {
    Out o = {0};
    const cJSON *f;
    int n = 0;
    cJSON_ArrayForEach(f, failures) {
        out_fmt(&o, "-- check %d, %s: ", ++n, json_str(f, "result"));
        out_line(&o, "", json_str(f, "gate"));
        char *text = clean_text(json_str(f, "output"), true, true);
        if (text) out_str(&o, text);
        free(text);
        out_str(&o, "\n");
    }
    if (why && *why) {
        char *text = clean_text(why, true, true);
        out_str(&o, "-- now\n");
        if (text) out_str(&o, text);
        free(text);
        out_str(&o, "\n");
    }
    return out_done(&o);
}

static int met_count(const cJSON *final, int *of) {
    const cJSON *c, *list = cJSON_GetObjectItemCaseSensitive(final, "criteria");
    int met = 0;
    cJSON_ArrayForEach(c, list) met += cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "met"));
    *of = cJSON_GetArraySize(list);
    return met;
}

/* every check of the final run passed, and there was one */
bool board_suite_ok(const cJSON *final) {
    const cJSON *c, *list = cJSON_GetObjectItemCaseSensitive(final, "checks");
    bool ok = cJSON_GetArraySize(list) > 0;
    cJSON_ArrayForEach(c, list) ok = ok && !strcmp(json_str(c, "result"), "pass");
    return ok;
}

char *board_final(const Plan *p, const cJSON *final) {
    Out o = {0};
    out_str(&o, "◆ Final check on the merged branch\nFull suite\n");
    const cJSON *c;
    cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(final, "checks")) {
        bool pass = !strcmp(json_str(c, "result"), "pass");
        out_str(&o, pass ? "  ✓ " : "  ✗ ");
        char *cmd = board_command(json_str(c, "cmd"));
        out_str(&o, cmd);
        free(cmd);
        if (!pass) {
            char *said = last_line(json_str(c, "output"));
            out_fmt(&o, "  (%s)\n      ", json_str(c, "result"));
            out_str(&o, said);
            free(said);
        }
        out_str(&o, "\n");
    }
    out_str(&o, "Acceptance\n");
    int n = 0;
    cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(final, "criteria")) {
        bool met = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "met"))
                   && *json_str(c, "evidence");
        out_fmt(&o, "  %s %d ", met ? "✓" : "·", ++n);
        out_line(&o, "", json_str(c, "text"));
        out_line(&o, "      ", met ? json_str(c, "evidence") : "no evidence: not ticked");
    }
    if (!n) out_str(&o, "  (the goal lists no criterion)\n");
    if (*json_str(final, "error")) out_line(&o, "not judged: ", json_str(final, "error"));
    int of, met = met_count(final, &of);
    out_fmt(&o, "%d/%d met · %d/%d tasks merged\n", met, of, done_count(p), p->n);
    return out_done(&o);
}

static double json_num(const cJSON *o, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNumber(v) ? v->valuedouble : 0;
}

char *board_done(const Plan *p, const char *goal, const char *branch, const cJSON *final,
                 const cJSON *summary) {
    Out o = {0};
    out_line(&o, "✅ Plan done · ", goal);
    out_fmt(&o, "%d/%d tasks\n", done_count(p), p->n);
    int of, met = met_count(final, &of);
    if (!final) out_str(&o, "final check NOT run\n");
    else out_fmt(&o, "full suite %s · acceptance %d/%d\n", board_suite_ok(final) ? "✓" : "✗ FAILED",
                 met, of);
    int retries = 0, fixes = 0;
    uint64_t retried = 0;
    for (int i = 0; i < p->n; i++) {
        retries += p->t[i].tries;
        fixes += p->t[i].review_fixes;
        if (p->t[i].tries) retried |= BIT(i);
    }
    out_fmt(&o, "retries %d", retries);
    if (retried) {
        out_str(&o, " (");
        ids(&o, p, retried, ", ");
        out_str(&o, ")");
    }
    out_fmt(&o, " · review fixes %d · answers %.0f\n", fixes, json_num(summary, "answers"));
    out_fmt(&o, "%.0f file%s · +%.0f -%.0f · branch ", json_num(summary, "files"),
            json_num(summary, "files") == 1 ? "" : "s", json_num(summary, "added"),
            json_num(summary, "removed"));
    out_line(&o, "", branch);
    const char *from = json_str(summary, "from");
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(summary, "undone")))
        out_str(&o, "undone: the run branch and worktrees are gone\n");
    else if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(summary, "reverted")))
        out_line(&o, "merge reverted on ", from);
    else if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(summary, "merged")))
        out_line(&o, "merged into ", from);
    else out_line(&o, "not merged: nothing touched ", *from ? from : "your checkout");
    return out_done(&o);
}

Plan *board_split(const Plan *p, const char *id, const Plan *parts, int next, const char *root,
                  char *err, size_t cap) {
    if (cap) err[0] = 0;
    int at = -1;
    for (int i = 0; i < p->n; i++)
        if (!strcmp(p->t[i].id, id)) at = i;
    if (at < 0 || parts->n < 2 || p->n - 1 + parts->n > PLAN_MAX_TASKS || next < 1
        || next + parts->n - 1 > 999) {
        snprintf(err, cap, at < 0 ? "there is no such task" : "it cannot be split into that");
        return NULL;
    }
    char *json = plan_json(p), *sub = plan_json(parts);
    cJSON *doc = json ? cJSON_Parse(json) : NULL, *add = sub ? cJSON_Parse(sub) : NULL;
    free(json);
    free(sub);
    cJSON *tasks = cJSON_GetObjectItemCaseSensitive(doc, "tasks"), *t, *d;
    cJSON *new_tasks = cJSON_GetObjectItemCaseSensitive(add, "tasks");
    /* whatever waited for the task waits for every part */
    cJSON_ArrayForEach(t, tasks) {
        cJSON *deps = cJSON_GetObjectItemCaseSensitive(t, "deps");
        int found = -1, k = 0;
        cJSON_ArrayForEach(d, deps) {
            if (cJSON_IsString(d) && !strcmp(d->valuestring, id)) found = k;
            k++;
        }
        if (found < 0) continue;
        cJSON_DeleteItemFromArray(deps, found);
        for (int n = 0; n < parts->n; n++) {
            char name[16];
            snprintf(name, sizeof name, "T%d", next + n);
            cJSON_AddItemToArray(deps, cJSON_CreateString(name));
        }
    }
    /* the parts get numbers no task has had, and what the task waited for */
    const cJSON *old = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(tasks, at), "deps");
    for (int n = 0; n < parts->n; n++) {
        t = cJSON_Duplicate(cJSON_GetArrayItem(new_tasks, n), true);
        char name[16];
        snprintf(name, sizeof name, "T%d", next + n);
        cJSON_ReplaceItemInObjectCaseSensitive(t, "id", cJSON_CreateString(name));
        cJSON *deps = cJSON_CreateArray();
        cJSON_ArrayForEach(d, old) cJSON_AddItemToArray(deps, cJSON_Duplicate(d, true));
        for (int m = 0; m < parts->n; m++)
            if (parts->t[n].deps & BIT(m)) {
                snprintf(name, sizeof name, "T%d", next + m);
                cJSON_AddItemToArray(deps, cJSON_CreateString(name));
            }
        cJSON_ReplaceItemInObjectCaseSensitive(t, "deps", deps);
        cJSON_InsertItemInArray(tasks, at + 1 + n, t);
    }
    cJSON_DeleteItemFromArray(tasks, at);
    char *made = doc ? cJSON_PrintUnformatted(doc) : NULL;
    cJSON_Delete(doc);
    cJSON_Delete(add);
    Plan *out = made ? plan_parse(made, root, err, cap) : NULL;
    free(made);
    return out;
}

/* ---------- full board, task detail, resume, models ---------- */

enum { G_QUEUED, G_RUNNING, G_NEEDS, G_REVIEW, G_DONE, G_COUNT };
static const char *const GROUP[G_COUNT] = {"QUEUED / BLOCKED", "RUNNING", "NEEDS YOU", "REVIEW",
                                           "DONE"};
static const int STACKED[G_COUNT] = {G_NEEDS, G_REVIEW, G_RUNNING, G_QUEUED, G_DONE};
#define BOARD_COLUMNS 60    /* below this many columns the groups stack */

static int group_of(const Plan *p, int i) {
    const PlanTask *t = &p->t[i];
    switch (t->state) {
    case TS_RUNNING: return G_RUNNING;
    case TS_QUESTION: return G_NEEDS;
    case TS_FAILED:
    case TS_BLOCKED: return t->skipped ? G_QUEUED : G_NEEDS;
    case TS_REVIEW: return G_REVIEW;
    case TS_DONE: return G_DONE;
    default: return G_QUEUED;
    }
}

/* the tasks of a group, in plan order; returns how many */
static int members(const Plan *p, int g, int *out) {
    int n = 0;
    for (int i = 0; i < p->n; i++)
        if (group_of(p, i) == g) out[n++] = i;
    return n;
}

int board_move(const Plan *p, int sel, char dir, int cols) {
    int all[PLAN_MAX_TASKS], n = 0, at = -1;
    bool stacked = cols < BOARD_COLUMNS;
    if (stacked) {
        for (int g = 0; g < G_COUNT; g++) n += members(p, STACKED[g], all + n);
    } else {
        for (int g = 0; g < G_COUNT; g++) n += members(p, g, all + n);
    }
    for (int k = 0; k < n; k++)
        if (all[k] == sel) at = k;
    if (!n) return -1;
    if (at < 0) return all[0];
    if (stacked || dir == 'U' || dir == 'D') {
        /* a column holds one group: up and down stay in it; stacked, one list */
        int k = at + (dir == 'U' || dir == 'L' ? -1 : 1);
        if (k < 0 || k >= n) return sel;
        if (!stacked && group_of(p, all[k]) != group_of(p, sel)) return sel;
        return all[k];
    }
    int g = group_of(p, sel), col[PLAN_MAX_TASKS], row = 0, m = members(p, g, col);
    for (int k = 0; k < m; k++)
        if (col[k] == sel) row = k;
    for (int h = g + (dir == 'L' ? -1 : 1); h >= 0 && h < G_COUNT; h += dir == 'L' ? -1 : 1) {
        m = members(p, h, col);
        if (m) return col[row < m ? row : m - 1];
    }
    return sel;
}

/* what a task's card says besides its id and title */
static char *card_detail(const Plan *p, int i, const BoardCell *c, int which) {
    const PlanTask *t = &p->t[i];
    Out o = {0};
    if (which == 0) {
        switch (t->state) {
        case TS_RUNNING: out_fmt(&o, "try %d/%d", t->tries + 1, SCHED_RETRIES + 1); break;
        case TS_QUESTION:
        case TS_FAILED:
        case TS_BLOCKED: {
            char *w = line_of(c && c->why ? c->why : task_state_name(t->state));
            out_str(&o, *w ? w : task_state_name(t->state));
            free(w);
            break;
        }
        case TS_REVIEW: out_str(&o, risky(t) ? "risky" : "review"); break;
        case TS_DONE: break;
        default:
            if (waiting(p, i)) ids(&o, p, unmet(p, i), " ");
            else out_str(&o, t->state == TS_PAUSED ? "paused" : "next slot");
        }
    } else if (t->state == TS_RUNNING && c && c->ctx >= 0) out_fmt(&o, "ctx %d%%", c->ctx);
    return out_done(&o);
}

static void put_cell(Out *o, const char *s, int w) {
    char *c = board_clip(s, w);
    pad(o, c, w);
    free(c);
}

static int out_lines(const Out *o) {
    int n = 0;
    for (size_t k = 0; o->s && k < o->n; k++) n += o->s[k] == '\n';
    return n;
}

char *board_full(const Plan *p, const SchedEngine *e, const char *name, int cols,
                 int sel, const BoardCell *cells, int *sel_row) {
    Out o = {0};
    if (sel_row) *sel_row = 0;
    char *proj = line_of(name ? name : "");
    char head[400];
    snprintf(head, sizeof head, "◆ %s · board  %d/%d", proj, done_count(p), p->n);
    free(proj);
    if (e && e->lanes) {
        size_t n = strlen(head);
        snprintf(head + n, sizeof head - n, " · %d/%d slots", e->busy, e->lanes);
    }
    char *h = board_clip(head, cols);
    out_line(&o, "", h);
    free(h);
    int idx[PLAN_MAX_TASKS];
    if (cols < BOARD_COLUMNS) {
        for (int g = 0; g < G_COUNT; g++) {
            int m = members(p, STACKED[g], idx);
            if (!m) continue;
            char t[80];
            snprintf(t, sizeof t, "%s (%d)", GROUP[STACKED[g]], m);
            out_line(&o, "", t);
            for (int k = 0; k < m; k++) {
                int i = idx[k];
                char *title = line_of(p->t[i].title), *d0 = card_detail(p, i, cells ? &cells[i] : NULL, 0),
                     *d1 = card_detail(p, i, cells ? &cells[i] : NULL, 1);
                char line[600];
                if (i == sel && sel_row) *sel_row = out_lines(&o);
                snprintf(line, sizeof line, "%s%s %s %s%s%s%s%s", i == sel ? "› " : "  ",
                         board_icon(p, i), p->t[i].id, title, *d0 ? " · " : "", d0,
                         *d1 ? " · " : "", d1);
                char *c = board_clip(line, cols);
                out_line(&o, "", c);
                free(c);
                free(title);
                free(d0);
                free(d1);
            }
        }
        return out_done(&o);
    }
    int w = (cols - 1 - 4 * 3) / 5;
    if (w < 6) w = 6;
    out_str(&o, " ");
    for (int g = 0; g < G_COUNT; g++) {
        char t[40];
        snprintf(t, sizeof t, "%s", g == G_QUEUED ? "QUEUED" : GROUP[g]);
        put_cell(&o, t, w);
        out_str(&o, g + 1 < G_COUNT ? " │ " : "");
    }
    out_str(&o, "\n");
    for (int g = 0; g < G_COUNT; g++) {
        for (int k = 0; k < w + 1; k++) out_str(&o, "─");
        out_str(&o, g + 1 < G_COUNT ? "┼" : "");
    }
    out_str(&o, "\n");
    int rows = 0;
    int lists[G_COUNT][PLAN_MAX_TASKS], counts[G_COUNT];
    for (int g = 0; g < G_COUNT; g++) {
        counts[g] = members(p, g, lists[g]);
        if (counts[g] * 5 > rows) rows = counts[g] * 5;
    }
    for (int r = 0; r < rows; r++) {
        out_str(&o, " ");
        for (int g = 0; g < G_COUNT; g++) {
            int k = r / 5, line = r % 5;
            char buf[400] = "";
            if (k < counts[g] && line < 4) {
                int i = lists[g][k];
                if (i == sel && line == 0 && sel_row) *sel_row = out_lines(&o);
                const BoardCell *c = cells ? &cells[i] : NULL;
                if (line == 0)
                    snprintf(buf, sizeof buf, "%s%s %s", i == sel ? "›" : " ", board_icon(p, i),
                             p->t[i].id);
                else if (line == 1) {
                    char *title = line_of(p->t[i].title);
                    snprintf(buf, sizeof buf, "%s", title);
                    free(title);
                } else {
                    char *d = card_detail(p, i, c, line - 2);
                    snprintf(buf, sizeof buf, "%s", d);
                    free(d);
                }
            }
            put_cell(&o, buf, w);
            out_str(&o, g + 1 < G_COUNT ? " │ " : "");
        }
        out_str(&o, "\n");
    }
    if (sel >= 0 && sel < p->n) {
        char *title = line_of(p->t[sel].title);
        char line[600];
        snprintf(line, sizeof line, "› %s %s", p->t[sel].id, title);
        free(title);
        char *c = board_clip(line, cols);
        out_line(&o, "", c);
        free(c);
    }
    return out_done(&o);
}

static void tokens_text(long n, char *out, size_t cap) {
    if (n >= 1000000 && n % 1000000 == 0) snprintf(out, cap, "%ldM", n / 1000000);
    else if (n >= 1000) snprintf(out, cap, "%ldk", n / 1024 ? (n + 512) / 1024 : n / 1000);
    else snprintf(out, cap, "%ld", n);
}

char *board_task(const Plan *p, int i, const BoardTaskInfo *in, int cols) {
    Out o = {0};
    const PlanTask *t = &p->t[i];
    char *title = line_of(t->title);
    char line[700];
    snprintf(line, sizeof line, "◆ %s %s  %s %s", t->id, title, board_icon(p, i),
             waiting(p, i) ? "waiting" : task_state_name(t->state));
    free(title);
    char *c = board_clip(line, cols);
    out_line(&o, "", c);
    free(c);
    /* try, slot, time, speed */
    Out l = {0};
    out_fmt(&l, "try %d of %d", t->tries + 1, SCHED_RETRIES + 1);
    if (in->slot > 0) out_fmt(&l, " · slot %d", in->slot);
    if (in->secs >= 0) {
        if (in->secs < 60) out_fmt(&l, " · %ds", in->secs);
        else out_fmt(&l, " · %dm", in->secs / 60);
    }
    if (in->tps > 0) out_fmt(&l, " · %.0f tok/s", in->tps);
    c = board_clip(out_done(&l), cols);
    free(l.s);
    out_line(&o, "", c);
    free(c);
    if (in->ctx_pct >= 0) {
        int full = (in->ctx_pct * 10 + 50) / 100;
        if (full > 10) full = 10;
        Out b = {0};
        out_str(&b, "context ");
        for (int k = 0; k < 10; k++) out_str(&b, k < full ? "▰" : "▱");
        char lim[24] = "";
        if (in->ctx_limit > 0) {
            char t2[16];
            tokens_text(in->ctx_limit, t2, sizeof t2);
            snprintf(lim, sizeof lim, " of %s", t2);
        }
        out_fmt(&b, " %d%%%s", in->ctx_pct > 999 ? 999 : in->ctx_pct, lim);
        c = board_clip(out_done(&b), cols);
        free(b.s);
        out_line(&o, "", c);
        free(c);
    } else out_str(&o, "context not known yet\n");
    char *wt = line_of(in->wt ? in->wt : ""), *br = line_of(in->branch ? in->branch : "");
    snprintf(line, sizeof line, "worktree %s · branch %s", *wt ? wt : "none yet", *br ? br : "none");
    free(wt);
    free(br);
    c = board_clip(line, cols);
    out_line(&o, "", c);
    free(c);
    for (int f = 0; f < t->nfiles; f++) {
        char *file = line_of(t->files[f]);
        snprintf(line, sizeof line, "%s%s", f ? "      " : "owns  ", file);
        free(file);
        c = board_clip(line, cols);
        out_line(&o, "", c);
        free(c);
    }
    if (in->why && *in->why) {
        char *why = line_of(in->why);
        snprintf(line, sizeof line, "why: %s", why);
        free(why);
        c = board_clip(line, cols);
        out_line(&o, "", c);
        free(c);
    }
    return out_done(&o);
}

/* the last bytes of a file, from the start of a line; malloc'd, NUL-ended */
static char *file_tail(const char *path, size_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    long from = size > (long)max ? size - (long)max : 0;
    fseek(f, from, SEEK_SET);
    char *buf = malloc(max + 2);
    size_t got = buf ? fread(buf, 1, max + 1, f) : 0;
    fclose(f);
    if (!buf) return NULL;
    buf[got] = 0;
    if (from > 0) {   /* the first line may be cut */
        char *nl = strchr(buf, '\n');
        memmove(buf, nl ? nl + 1 : buf + got, strlen(nl ? nl + 1 : buf + got) + 1);
    }
    return buf;
}

/* a tool call's first argument that says what it works on */
static char *tool_arg(const char *arguments) {
    cJSON *a = arguments ? cJSON_Parse(arguments) : NULL;
    static const char *const keys[] = {"cmd", "command", "path", "file_path", "file", "pattern",
                                       "query", NULL};
    const char *v = NULL;
    for (int k = 0; keys[k] && !v; k++)
        v = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(a, keys[k]));
    char *r = line_of(v ? v : "");
    cJSON_Delete(a);
    return r;
}

char *board_tail(const char *transcript, int max_lines, int cols, long *prompt_tokens) {
    if (prompt_tokens) *prompt_tokens = -1;
    Out o = {0};
    out_str(&o, "── transcript tail ──\n");
    char *raw = transcript ? file_tail(transcript, 96 * 1024) : NULL;
    if (!raw) {
        out_str(&o, "(no transcript yet)\n");
        return out_done(&o);
    }
    typedef struct { char *text; char id[64]; int mark; } Row;   /* mark: 0 text, 1 running, 2 ok, 3 failed */
    Row *rows = NULL;
    int n = 0, cap = 0;
    for (char *at = raw, *end; *at; at = end ? end + 1 : at + strlen(at)) {
        end = strchr(at, '\n');
        if (end) *end = 0;
        cJSON *ev = cJSON_Parse(at);
        const char *e = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "e"));
        if (e) {
            const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "id"));
            char *text = NULL;
            int mark = 0;
            if (!strcmp(e, "tool_start")) {
                const char *name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "name"));
                char *nm = line_of(name ? name : "tool"),
                     *arg = tool_arg(cJSON_GetStringValue(
                         cJSON_GetObjectItemCaseSensitive(ev, "arguments")));
                Out t = {0};
                out_fmt(&t, "%s(%s)", nm, arg);
                text = out_done(&t);
                free(nm);
                free(arg);
                mark = 1;
            } else if (!strcmp(e, "tool_end")) {
                for (int k = n - 1; k >= 0 && id; k--)
                    if (rows[k].mark == 1 && !strcmp(rows[k].id, id)) {
                        const cJSON *st = cJSON_GetObjectItemCaseSensitive(ev, "status");
                        rows[k].mark = cJSON_IsNumber(st) && st->valueint != 0 ? 3 : 2;
                        break;
                    }
            } else if (!strcmp(e, "turn_end")) {
                const cJSON *pt = cJSON_GetObjectItemCaseSensitive(ev, "prompt_tokens");
                if (cJSON_IsNumber(pt) && prompt_tokens) *prompt_tokens = (long)pt->valuedouble;
                const char *content = cJSON_GetStringValue(
                    cJSON_GetObjectItemCaseSensitive(ev, "content"));
                if (content && *content) {
                    char *clean = clean_text(content, false, true);
                    char *last = clean ? clean : NULL;
                    /* its last non-empty line: what the model said it did */
                    for (char *q = last; q && *q;) {
                        char *nl = strchr(q, '\n');
                        size_t len = nl ? (size_t)(nl - q) : strlen(q);
                        bool blank = true;
                        for (size_t k = 0; k < len; k++) blank &= q[k] == ' ' || q[k] == '\t';
                        if (!blank) {
                            free(text);
                            text = strndup(q, len);
                            for (char *t = text; t && *t; t++) if (*t == '\t') *t = ' ';
                        }
                        q = nl ? nl + 1 : q + len;
                    }
                    free(clean);
                }
            } else if (!strcmp(e, "question")) {
                char *q = line_of(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "text"))
                                  ? cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "text"))
                                  : "a question");
                Out t = {0};
                out_fmt(&t, "❓ %s", q);
                text = out_done(&t);
                free(q);
            } else if (!strcmp(e, "run_end")) {
                const char *fin = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(ev, "finish"));
                char *f = line_of(fin ? fin : "");
                Out t = {0};
                out_fmt(&t, "■ finished: %s", f);
                text = out_done(&t);
                free(f);
            }
            if (text) {
                if (n == cap) {
                    cap = cap ? cap * 2 : 64;
                    Row *v = realloc(rows, (size_t)cap * sizeof *v);
                    if (!v) { free(text); text = NULL; }
                    else rows = v;
                }
                if (text) {
                    rows[n].text = text;
                    rows[n].mark = mark;
                    snprintf(rows[n].id, sizeof rows[n].id, "%s", mark && id ? id : "");
                    n++;
                }
            }
        }
        cJSON_Delete(ev);
        if (!end) break;
    }
    free(raw);
    int first = n > max_lines ? n - max_lines : 0;
    if (n == 0) out_str(&o, "(nothing yet)\n");
    for (int k = 0; k < n; k++) {
        if (k >= first) {
            const char *mark = rows[k].mark == 1 ? "⠹ " : rows[k].mark == 2 ? "✓ "
                             : rows[k].mark == 3 ? "✗ " : "";
            Out l = {0};
            out_fmt(&l, "%s%s", mark, rows[k].text);
            char *c = board_clip(out_done(&l), cols);
            free(l.s);
            out_line(&o, "", c);
            free(c);
        }
        free(rows[k].text);
    }
    free(rows);
    return out_done(&o);
}

char *board_resume(const Plan *p, const char *goal, long age_s) {
    Out o = {0};
    char age[40];
    if (age_s < 60) snprintf(age, sizeof age, "just now");
    else if (age_s < 3600) snprintf(age, sizeof age, "%ld min ago", age_s / 60);
    else if (age_s < 86400) snprintf(age, sizeof age, "%ld h ago", age_s / 3600);
    else snprintf(age, sizeof age, "%ld d ago", age_s / 86400);
    out_fmt(&o, "Unfinished plan found · %s\n", age);
    char *g = line_of(goal ? goal : "");
    out_fmt(&o, "%s · %d/%d done\n\n", *g ? g : "(no goal)", done_count(p), p->n);
    free(g);
    out_str(&o, done_count(p) ? "✅ merged work is kept\n" : "nothing is merged yet\n");
    uint64_t trees = 0, asks = 0;
    for (int i = 0; i < p->n; i++) {
        TaskState st = p->t[i].state;
        if (st == TS_RUNNING || st == TS_PAUSED || st == TS_QUESTION) trees |= BIT(i);
        if (st == TS_QUESTION) asks |= BIT(i);
    }
    if (trees) {
        out_str(&o, "🔨 ");
        ids(&o, p, trees, " ");
        out_str(&o, ": edits still in worktrees\n");
    }
    if (asks) {
        out_str(&o, "❓ ");
        ids(&o, p, asks, " ");
        out_str(&o, asks & (asks - 1) ? " have open questions\n" : " has an open question\n");
    } else out_str(&o, "   no open questions\n");
    if (trees) {
        out_str(&o, "\n");
        ids(&o, p, trees, " ");
        out_str(&o, " rerun the gate, continue; an interrupted turn uses no retry\n");
    }
    return out_done(&o);
}

char *board_models(const RoleTable *t, int sel, int cols, const char *note) {
    Out o = {0};
    bool narrow = cols < BOARD_COLUMNS;
    static const char *const names[] = {"planner", "worker", "reviewer"};
    static const Role roles[] = {ROLE_PLANNER, ROLE_WORKER, ROLE_REVIEWER};
    if (!narrow) out_str(&o, "  role       model                      engine\n");
    for (int k = 0; k < 3; k++) {
        const RoleCfg *c = &t->r[roles[k]];
        char *model = line_of(c->model ? c->model : "chat model");
        char engine[420];
        models_engine_label(c->endpoint, engine, sizeof engine);
        char *eng = line_of(engine);
        char effort[40] = "";
        if (c->effort) snprintf(effort, sizeof effort, " · effort %s", c->effort);
        char line[900];
        if (narrow) {
            Out l = {0};
            out_fmt(&l, "%s %-9s %s", k == sel ? "›" : " ", names[k], model);
            char *c1 = board_clip(out_done(&l), cols);
            free(l.s);
            out_line(&o, "", c1);
            free(c1);
            snprintf(line, sizeof line, "    %s%s", eng, effort);
            c1 = board_clip(line, cols);
            out_line(&o, "", c1);
            free(c1);
        } else {
            char *m = board_clip(model, 26);
            Out l = {0};
            out_fmt(&l, "%s %-9s  ", k == sel ? "›" : " ", names[k]);
            pad(&l, m, 26);
            out_fmt(&l, " %s%s", eng, effort);
            free(m);
            char *c1 = board_clip(out_done(&l), cols);
            free(l.s);
            out_line(&o, "", c1);
            free(c1);
        }
        free(model);
        free(eng);
    }
    out_fmt(&o, "\n%s worker lanes  %d\n", sel == 3 ? "›" : " ", t->lanes);
    out_fmt(&o, "  retries        %d per task (fixed)\n", SCHED_RETRIES);
    out_str(&o, "  paid API provider: later\n");
    const RoleCfg *w = &t->r[ROLE_WORKER], *r = &t->r[ROLE_REVIEWER];
    bool differs = (r->model || r->endpoint) &&
                   (!w->model != !r->model || (w->model && r->model && strcmp(w->model, r->model)) ||
                    !w->endpoint != !r->endpoint ||
                    (w->endpoint && r->endpoint && strcmp(w->endpoint, r->endpoint)));
    if (differs) {
        char *d = board_clip(narrow ? "reviewer differs: engine swaps" :
                             "reviewer differs from worker: the engine swaps for each review", cols);
        out_line(&o, "", d);
        free(d);
    }
    if (note && *note) {
        char *n = line_of(note), *c = board_clip(n, cols);
        out_line(&o, "", c);
        free(c);
        free(n);
    }
    return out_done(&o);
}
