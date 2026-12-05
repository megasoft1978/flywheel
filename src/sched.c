#define _DARWIN_C_SOURCE 1   /* O_NOFOLLOW, clonefileat, usleep */
#define _DEFAULT_SOURCE 1    /* the same on glibc */
/* sched.c — runs an approved plan (design/orchestration.md 4 and 6). A task
   gets a worktree .fw/wt/T<n> on branch fw/T<n>, a worker, then: sweep, ref
   check, snapshot of the worktree, owned files, gates in a clean checkout of
   the snapshot, commit of exactly that tree, merge into the run branch. Only
   this process moves refs. What it needs to go on after a crash is in the run's
   events.jsonl and refs.json; nothing inside the project is trusted. */
#include "flywheel.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <sys/clonefile.h>
#endif

#define OID_MAX     65
#define GIT_OUT_MAX (64u << 20)
#define FAILURE_MAX 3000        /* of a gate's output, into the next brief */
#define MAP_BUDGET  1000        /* tokens of repo map in a brief */

/* what is known of a task besides the plan's runtime fields */
typedef struct {
    bool tree;                          /* its branch and worktree are ours */
    char base[OID_MAX], ptree[OID_MAX]; /* base commit; the worktree once provisioned */
    char admin[PATH_MAX];               /* its git directory as made, before anything ran in it */
    char snap_base[OID_MAX], snap_tree[OID_MAX];   /* what the parent last saw in the worktree */
    char commit[OID_MAX], tip[OID_MAX]; /* its branch if committed; tip: merge fix against */
    bool stale;                         /* committed under another plan */
    bool held;                          /* the owner stopped it: only they start it again */
    char onto[OID_MAX];                 /* sent back: the files are changes to this */
    cJSON *verdict;                     /* the last second review, or NULL */
    char unreviewed[OID_MAX];           /* its review was stopped, in this life */
    char was_commit[OID_MAX], was_tip[OID_MAX];   /* before the last commit */
    char *why, *failure, *review;       /* review: why the commit waits for one */
    cJSON *question;                    /* open, or NULL */
    cJSON *answers;                     /* [{"question","answer"}] */
    cJSON *pign;                        /* ignored entries there when provisioned, or NULL */
    bool kept, let_go;                  /* merged, worktree in .fw/kept; fw/T<n> not ours now */
    bool gone;                          /* merged, worktree removed: its path may be a later run's */
} Task;

typedef struct { int id; char task[8]; char *text; bool done, review; } Steer;
typedef struct { char task[8]; pid_t pid; unsigned long long start; } Worker;
typedef struct { int *v; int n; } Ids;

typedef struct {
    int task;                   /* -1: free */
    pid_t pid;
    unsigned long long start;
    long long at;               /* read of the transcript so far */
    char transcript[PATH_MAX], steer[PATH_MAX];
    Ids carried, live;          /* steering in the brief; by line of the steer file */
    char finish[256];
    cJSON *question;
    double started;             /* of this worker, monotonic */
    bool finished;              /* done and unreaped, its gate waiting: uses no engine */
} Lane;

struct Sched {
    Run *run;
    Plan *plan;
    SchedOpts opt;
    SchedUi ui;
    char root[PATH_MAX], common[PATH_MAX], git[PATH_MAX], bin[PATH_MAX];
    char hash[65];              /* of the plan as loaded */
    char branch[80], from[256]; /* the run branch; where the plan started */
    char start_at[OID_MAX];
    Task t[PLAN_MAX_TASKS];
    Lane lane[LANES_MAX];
    int lanes;                  /* in use: the role table's, at most cap */
    int setting, cap;           /* cap: the engine's, 0: none known */
    bool cap_asked, cap_again;  /* again: asked once more since it generated */
    char *endpoint[ROLE_COUNT], *model[ROLE_COUNT];   /* as used; NULL: unknown */
    bool held[ROLE_COUNT];      /* a planner or reviewer request has a lane */
    /* the workers' engine, as they saw it. Times are monotonic seconds */
    double busy_until, down_until, failed_at, swap_since;
    bool down, unreachable;
    int fails;                  /* outages with no finished worker run between */
    Role swap_role;
    char served[256];           /* the model it last generated with */
    SchedEngine engine;         /* as last told */
    bool told;
    cJSON *refs;                /* name -> "oid symref", as they should be */
    Worker *workers;
    int nworkers;
    Steer *steers;
    int nsteers;
    char paused[600];           /* "" while running */
    bool refs_moved;            /* paused on them: continue accepts them */
    char ref_pause[600];        /* replayed: such a pause not yet continued */
    bool branch_made;
    char **over;                /* key=value for git -c: no program of the owner's runs */
    int nover;
    char **filters, **drivers;  /* configured names */
    int nfilters, ndrivers;
    bool preflighted, setup_net;
    bool pre_failed;            /* the base failed its gate: the owner has not said go on */
    bool own_fix;               /* verifying the owner's fix: no retry follows */
    cJSON *final;               /* the last final check, or NULL */
    char final_skipped[OID_MAX];   /* it was stopped at this tip, in this life */
    char merged[OID_MAX];       /* the merge into the starting branch */
    bool reverted, undone;
    char handed[PATH_MAX];      /* sched_hand_over's answer */
    char giterr[400];
    char foreign[300];          /* wt_foreign: the first ignored file nobody provisioned */
};

static void pause_run(Sched *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void stop_lanes(Sched *s);
static void engine_reset(Sched *s);
static bool programs_still_off(Sched *s);
static bool task_wt(const Sched *s, int i, char *out);
static bool kept_path(const Sched *s, int i, char *out);
static bool project_runs_dir(const char *root, char *dir, size_t cap);

/* ---------- small things ---------- */

typedef struct { char *s; size_t n, cap; bool bad; } Buf;

static void buf_add(Buf *b, const char *d, size_t n) {
    if (b->bad) return;
    if (b->n + n + 1 > b->cap) {
        size_t cap = (b->n + n + 1) * 2;
        char *ns = cap <= GIT_OUT_MAX ? realloc(b->s, cap) : NULL;
        if (!ns) { b->bad = true; return; }
        b->s = ns;
        b->cap = cap;
    }
    memcpy(b->s + b->n, d, n);
    b->n += n;
    b->s[b->n] = 0;
}

static void buf_str(Buf *b, const char *s) { buf_add(b, s, strlen(s)); }

static void set_str(char **to, const char *s) {
    free(*to);
    *to = s && *s ? str_dup(s) : NULL;
}

static void set_oid(char to[OID_MAX], const char *s) { snprintf(to, OID_MAX, "%s", s ? s : ""); }

static double mono_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int secs_up(double s) { return s <= 0 ? 0 : (int)s + (s > (int)s); }

static bool join2(char *out, const char *a, const char *b) {
    return snprintf(out, PATH_MAX, "%s/%s", a, b) < PATH_MAX;
}

static void status(Sched *s, const char *what) {
    if (s->ui.on_status) s->ui.on_status(what, s->ui.ud);
}

static const char *str_of(const cJSON *o, const char *key) {
    const char *v = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o, key));
    return v ? v : "";
}

/* a file of ours in a run directory, replaced whole; never through a link */
static bool write_state_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t len = strlen(data);
    while (len) {
        ssize_t w = write(fd, data, len);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        data += w;
        len -= (size_t)w;
    }
    return !close(fd) && !len;
}

static void ids_add(Ids *a, int id) {
    int *v = realloc(a->v, (size_t)(a->n + 1) * sizeof *v);
    if (!v) return;
    a->v = v;
    a->v[a->n++] = id;
}

/* ---------- events ---------- */

static cJSON *ev_new(const char *kind, const char *task) {
    cJSON *ev = cJSON_CreateObject();
    cJSON_AddStringToObject(ev, "e", kind);
    if (task) cJSON_AddStringToObject(ev, "task", task);
    return ev;
}

/* takes ev. A run that cannot be written is not gone on with */
static bool record(Sched *s, cJSON *ev) {
    bool ok = run_event(s->run, ev);
    cJSON_Delete(ev);
    if (!ok && !*s->paused) snprintf(s->paused, sizeof s->paused, "cannot write the run's events");
    return ok;
}

static void set_state(Sched *s, int i, TaskState state, const char *why) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    t->state = state;
    set_str(&k->why, why);
    cJSON *ev = ev_new("task_why", t->id);
    cJSON_AddStringToObject(ev, "why", k->why ? k->why : "");
    cJSON_AddStringToObject(ev, "failure", k->failure ? k->failure : "");
    record(s, ev);
    if (!run_task_state(s->run, t) && !*s->paused)
        snprintf(s->paused, sizeof s->paused, "cannot write the run's events");
    if (s->ui.on_task) s->ui.on_task(t, k->why ? k->why : "", s->ui.ud);
}

/* stops every worker; the tasks that were running, or being verified, are
   queued again */
static void pause_run(Sched *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s->paused, sizeof s->paused, fmt, ap);
    va_end(ap);
    utf8_sanitize(s->paused);
    cJSON *ev = ev_new("pause", NULL);
    cJSON_AddStringToObject(ev, "reason", s->paused);
    cJSON_AddBoolToObject(ev, "refs", s->refs_moved);
    run_event(s->run, ev);
    cJSON_Delete(ev);
    stop_lanes(s);
    for (int i = 0; i < s->plan->n; i++)
        if (s->plan->t[i].state == TS_RUNNING) set_state(s, i, TS_QUEUED, "stopped");
    engine_reset(s);
}

static void steer_delivered(Sched *s, const int *ids, int n) {
    cJSON *ev = ev_new("steer_done", NULL), *list = cJSON_AddArrayToObject(ev, "ids");
    int count = 0;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < s->nsteers; k++)
            if (s->steers[k].id == ids[i] && !s->steers[k].done) {
                s->steers[k].done = true;
                cJSON_AddItemToArray(list, cJSON_CreateNumber(ids[i]));
                count++;
            }
    if (count) record(s, ev);
    else cJSON_Delete(ev);
}

static bool steer_keep(Sched *s, int id, const char *task, const char *text, bool review) {
    Steer *v = realloc(s->steers, (size_t)(s->nsteers + 1) * sizeof *v);
    if (!v) return false;
    s->steers = v;
    v += s->nsteers++;
    v->id = id;
    snprintf(v->task, sizeof v->task, "%s", task);
    v->text = str_dup(text);
    v->done = false;
    v->review = review;
    return true;
}

static bool worker_keep(Sched *s, const char *task, pid_t pid, unsigned long long start) {
    Worker *v = realloc(s->workers, (size_t)(s->nworkers + 1) * sizeof *v);
    if (!v) return false;
    s->workers = v;
    v += s->nworkers++;
    snprintf(v->task, sizeof v->task, "%s", task);
    v->pid = pid;
    v->start = start;
    return true;
}

static void answer_keep(Task *k, const char *question, const char *answer) {
    if (!k->answers) k->answers = cJSON_CreateArray();
    cJSON *a = cJSON_CreateObject();
    cJSON_AddStringToObject(a, "question", question);
    cJSON_AddStringToObject(a, "answer", answer);
    cJSON_AddItemToArray(k->answers, a);
    cJSON_Delete(k->question);
    k->question = NULL;
}

static void commit_keep(Task *k, const char *commit, const char *review) {
    set_oid(k->was_commit, k->commit);
    set_oid(k->was_tip, k->tip);
    set_oid(k->commit, commit);
    set_oid(k->tip, "");
    set_str(&k->review, review);
}

static void tree_keep(Task *k) {
    k->kept = k->let_go = k->gone = false;
    k->tree = true;
    k->admin[0] = k->snap_base[0] = k->snap_tree[0] = 0;
    k->base[0] = k->ptree[0] = k->commit[0] = k->tip[0] = k->was_commit[0] = k->was_tip[0] = 0;
    k->onto[0] = 0;
    k->stale = false;
    set_str(&k->review, NULL);
    cJSON_Delete(k->pign);
    k->pign = NULL;
}

static void commit_drop(Task *k) {
    k->commit[0] = k->tip[0] = k->was_commit[0] = k->was_tip[0] = 0;
    k->stale = false;
    set_str(&k->review, NULL);
}

/* the private state, from the events (plan.c replays the states) */
static void replay_one(Sched *s, const cJSON *ev) {
    const char *e = str_of(ev, "e"), *id = str_of(ev, "task");
    if (!strcmp(e, "run_branch")) {
        snprintf(s->branch, sizeof s->branch, "%s", str_of(ev, "branch"));
        snprintf(s->from, sizeof s->from, "%s", str_of(ev, "from"));
        set_oid(s->start_at, str_of(ev, "base"));
    } else if (!strcmp(e, "preflight")) {
        bool same = !strcmp(str_of(ev, "plan"), s->hash);
        s->pre_failed = same && !strcmp(str_of(ev, "result"), "fail");
        s->preflighted = same && strcmp(str_of(ev, "result"), "could not run") != 0
                         && !s->pre_failed;
    } else if (!strcmp(e, "branch_made")) {
        s->branch_made = true;
    } else if (!strcmp(e, "pause")) {
        if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ev, "refs")))
            snprintf(s->ref_pause, sizeof s->ref_pause, "%s", str_of(ev, "reason"));
    } else if (!strcmp(e, "continued")) {
        s->ref_pause[0] = 0;
        if (s->pre_failed) s->preflighted = true;   /* the owner chose to go on */
        s->pre_failed = false;
    } else if (!strcmp(e, "setup_net")) {
        s->setup_net = s->plan->setup && !strcmp(str_of(ev, "command"), s->plan->setup);
    } else if (!strcmp(e, "final")) {
        cJSON_Delete(s->final);
        s->final = cJSON_Duplicate(ev, true);
    } else if (!strcmp(e, "run_merged")) {
        set_oid(s->merged, str_of(ev, "commit"));
    } else if (!strcmp(e, "run_reverted")) {
        s->reverted = true;
    } else if (!strcmp(e, "run_undone") || !strcmp(e, "run_dropped")) {
        s->undone = true;
    } else if (!strcmp(e, "task_held") || !strcmp(e, "task_unheld")) {
        PlanTask *t = plan_task(s->plan, id);
        if (t) s->t[t - s->plan->t].held = !strcmp(e, "task_held");
    } else if (!strcmp(e, "worker")) {
        const cJSON *pid = cJSON_GetObjectItemCaseSensitive(ev, "pid"),
                    *start = cJSON_GetObjectItemCaseSensitive(ev, "start");
        if (cJSON_IsNumber(pid) && cJSON_IsNumber(start) && pid->valuedouble > 1
            && pid->valuedouble <= INT_MAX && start->valuedouble > 0 && start->valuedouble < 9e15)
            worker_keep(s, id, (pid_t)pid->valuedouble, (unsigned long long)start->valuedouble);
    } else if (!strcmp(e, "task_steer")) {
        const cJSON *n = cJSON_GetObjectItemCaseSensitive(ev, "id");
        if (cJSON_IsNumber(n))
            steer_keep(s, n->valueint, id, str_of(ev, "text"), !strcmp(str_of(ev, "from"), "review"));
    } else if (!strcmp(e, "steer_done")) {
        const cJSON *n;
        cJSON_ArrayForEach(n, cJSON_GetObjectItemCaseSensitive(ev, "ids"))
            for (int k = 0; k < s->nsteers; k++)
                if (s->steers[k].id == n->valueint) s->steers[k].done = true;
    }
    PlanTask *t = plan_task(s->plan, id);
    if (!t) return;
    Task *k = &s->t[t - s->plan->t];
    if (!strcmp(e, "task_tree")) {
        tree_keep(k);
        set_oid(k->base, str_of(ev, "base"));
    }
    else if (!strcmp(e, "task_kept")) k->kept = k->let_go = true;
    else if (!strcmp(e, "task_gone")) k->gone = true;
    else if (!strcmp(e, "task_admin")) snprintf(k->admin, sizeof k->admin, "%s", str_of(ev, "admin"));
    else if (!strcmp(e, "task_snap")) {
        set_oid(k->snap_base, str_of(ev, "base"));
        set_oid(k->snap_tree, str_of(ev, "tree"));
    }
    else if (!strcmp(e, "task_base")) {
        set_oid(k->base, str_of(ev, "base"));
        set_oid(k->ptree, str_of(ev, "ptree"));
        cJSON_Delete(k->pign);
        k->pign = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(ev, "ignored"), true);
    } else if (!strcmp(e, "task_commit")) {
        commit_keep(k, str_of(ev, "commit"), str_of(ev, "review"));
        k->stale = strcmp(str_of(ev, "plan"), s->hash) != 0;
    } else if (!strcmp(e, "task_reset")) {
        commit_drop(k);
        set_oid(k->onto, str_of(ev, "onto"));
    } else if (!strcmp(e, "task_approved")) {
        if (!strcmp(str_of(ev, "commit"), k->commit)) set_str(&k->review, NULL);
    } else if (!strcmp(e, "task_review")) {
        cJSON_Delete(k->verdict);
        k->verdict = cJSON_Duplicate(ev, true);
    } else if (!strcmp(e, "task_skip")) {
        t->skipped = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ev, "skipped"));
    } else if (!strcmp(e, "task_discard")) {
        tree_keep(k);
        k->tree = false;
    }
    else if (!strcmp(e, "task_merge")) set_oid(k->tip, str_of(ev, "tip"));
    else if (!strcmp(e, "task_question")) {
        cJSON_Delete(k->question);
        k->question = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(ev, "question"), true);
    } else if (!strcmp(e, "task_answer")) answer_keep(k, str_of(ev, "question"), str_of(ev, "answer"));
    else if (!strcmp(e, "task_why")) {
        set_str(&k->why, str_of(ev, "why"));
        set_str(&k->failure, str_of(ev, "failure"));
    }
}

/* ---------- git, as the parent runs it ---------- */

static const char *const GIT_FIXED[] = {
    "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "gc.auto=0",
    "-c", "maintenance.auto=false", "-c", "rerere.enabled=false",
    "-c", "core.quotePath=false", "-c", "merge.autoStash=false", NULL};

/* git in dir, without hooks, monitors or an inherited repository. index: a
   private index file or NULL; in: its stdin. Returns the exit status, -1 if it
   did not run; *out (may be NULL) gets stdout, malloc'd, *len bytes */
static int git_exec(Sched *s, const char *dir, const char *index, const Buf *in, char **out,
                    size_t *len, const char *const *args) {
    static const char *const unset[] = {
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
        "GIT_NAMESPACE", "GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS", NULL};
    if (out) *out = NULL;
    if (len) *len = 0;
    *s->giterr = 0;
    int nargs = 0;
    while (args[nargs]) nargs++;
    /* a task's worktree: its git directory is the one recorded when it was made,
       not what the .git file there says now (a worker can write that) */
    char pin_dir[PATH_MAX + 16] = "", pin_tree[PATH_MAX + 16] = "";
    for (int i = 0; s->plan && i < s->plan->n && !*pin_dir; i++) {
        char w[PATH_MAX];
        if (*s->t[i].admin && task_wt(s, i, w) && !strcmp(w, dir)) {
            snprintf(pin_dir, sizeof pin_dir, "--git-dir=%s", s->t[i].admin);
            snprintf(pin_tree, sizeof pin_tree, "--work-tree=%s", w);
        }
    }
    const char **argv = calloc((size_t)nargs + 32 + 2 * (size_t)s->nover, sizeof *argv);
    FILE *fin = tmpfile(), *ferr = tmpfile();
    int fds[2] = {-1, -1}, code = -1, failed = 0;
    pid_t pid = -1;
    if (argv && fin && ferr && (!in || !in->n || fwrite(in->s, 1, in->n, fin) == in->n)
        && !fflush(fin) && !fseek(fin, 0, SEEK_SET) && !pipe(fds)) {
        int n = 0;
        argv[n++] = s->git;
        argv[n++] = "-C";
        argv[n++] = dir;
        if (*pin_dir) {
            argv[n++] = pin_dir;
            argv[n++] = pin_tree;
        }
        for (int i = 0; GIT_FIXED[i]; i++) argv[n++] = GIT_FIXED[i];
        for (int i = 0; i < s->nover; i++) {
            argv[n++] = "-c";
            argv[n++] = s->over[i];
        }
        for (int i = 0; i < nargs; i++) argv[n++] = args[i];
        pid = fork();
    }
    if (pid < 0) failed = errno;
    if (pid == 0) {
        setpgid(0, 0);
        dup2(fileno(fin), 0);
        dup2(fds[1], 1);
        dup2(fileno(ferr), 2);
        close(fds[0]);
        close(fds[1]);
        for (int i = 0; unset[i]; i++) unsetenv(unset[i]);
        setenv("GIT_TERMINAL_PROMPT", "0", 1);
        setenv("GIT_NO_REPLACE_OBJECTS", "1", 1);
        if (index) setenv("GIT_INDEX_FILE", index, 1);
        execv(s->git, (char *const *)argv);
        _exit(127);
    }
    if (fds[1] >= 0) close(fds[1]);
    if (pid > 0) {
        Buf b = {0};
        buf_add(&b, "", 0);
        char chunk[8192];
        ssize_t got;
        while ((got = read(fds[0], chunk, sizeof chunk)) > 0 || (got < 0 && errno == EINTR))
            if (got > 0) buf_add(&b, chunk, (size_t)got);
        int st;
        pid_t w;
        do w = waitpid(pid, &st, 0); while (w < 0 && errno == EINTR);
        if (w == pid && WIFEXITED(st) && !b.bad) code = WEXITSTATUS(st);
        int ended = w == pid && WIFSIGNALED(st) ? WTERMSIG(st) : 0;
        if (w != pid) failed = errno;
        if (out && b.s) {
            *out = b.s;
            if (len) *len = b.n;
        } else free(b.s);
        if (!fseek(ferr, 0, SEEK_SET)) {
            size_t n = fread(s->giterr, 1, sizeof s->giterr - 1, ferr);
            while (n && s->giterr[n - 1] == '\n') n--;
            s->giterr[n] = 0;
        }
        if (ended) snprintf(s->giterr, sizeof s->giterr, "git was ended by signal %d", ended);
        else if (code && !*s->giterr) snprintf(s->giterr, sizeof s->giterr, "git exit %d", code);
    }
    if (failed) snprintf(s->giterr, sizeof s->giterr, "git could not be run: %s", strerror(failed));
    if (fds[0] >= 0) close(fds[0]);
    if (fin) fclose(fin);
    if (ferr) fclose(ferr);
    free(argv);
    return code;
}

#define GIT(s, dir, out, ...) \
    git_exec(s, dir, NULL, NULL, out, NULL, (const char *const[]){__VA_ARGS__, NULL})
#define GITX(s, dir, idx, in, out, len, ...) \
    git_exec(s, dir, idx, in, out, len, (const char *const[]){__VA_ARGS__, NULL})

/* one line of output: an object id or a name */
static bool git_line(Sched *s, const char *dir, char *to, size_t cap, const char *const *args) {
    char *out = NULL;
    bool ok = !git_exec(s, dir, NULL, NULL, &out, NULL, args) && out;
    if (ok) {
        out[strcspn(out, "\n")] = 0;
        ok = *out && strlen(out) < cap;
        if (ok) snprintf(to, cap, "%s", out);
    }
    free(out);
    return ok;
}

#define LINE(s, dir, to, cap, ...) git_line(s, dir, to, cap, (const char *const[]){__VA_ARGS__, NULL})

static bool is_ancestor(Sched *s, const char *a, const char *b) {
    return !GIT(s, s->root, NULL, "merge-base", "--is-ancestor", a, b);
}

/* a new commit object; nothing points at it yet */
static bool commit_tree(Sched *s, const char *tree, const char *p1, const char *p2,
                        const char *message, char out[OID_MAX]) {
    return p2 ? LINE(s, s->root, out, OID_MAX, "commit-tree", tree, "-p", p1, "-p", p2, "-m", message)
              : LINE(s, s->root, out, OID_MAX, "commit-tree", tree, "-p", p1, "-m", message);
}

/* ---------- the owner's configured programs ---------- */

static bool name_has(char *const *v, int n, const char *name) {
    for (int i = 0; i < n; i++)
        if (!strcmp(v[i], name)) return true;
    return false;
}

static bool name_add(char ***v, int *n, const char *name) {
    if (name_has(*v, *n, name)) return true;
    char **nv = realloc(*v, (size_t)(*n + 1) * sizeof **v);
    if (!nv) return false;
    *v = nv;
    nv[(*n)++] = str_dup(name);
    return true;
}

static bool over_add(Sched *s, const char *section, const char *name, const char *rest) {
    Buf b = {0};
    buf_str(&b, section);
    buf_str(&b, ".");
    buf_str(&b, name);
    buf_str(&b, rest);
    bool ok = !b.bad && name_add(&s->over, &s->nover, b.s);
    free(b.s);
    return ok;
}

#define CONFIG_UNSAFE "the git configuration cannot be read, names a filter, driver or hook " \
                      "with '=' in it, or has an includeIf section (remove it for this run)"

/* filters, merge drivers and configured hooks are programs git runs by itself,
   on input a worker chooses: every git command of the parent turns them off.
   false: that cannot be done */
static bool programs_off(Sched *s) {
    char *list = NULL;
    size_t len = 0;
    bool ok = !GITX(s, s->root, NULL, NULL, &list, &len, "config", "-z", "--list") && list;
    for (size_t at = 0, next; ok && at < len; at = next) {
        char *key = list + at;
        next = at + strlen(key) + 1;
        key[strcspn(key, "\n")] = 0;
        /* a condition on the branch or directory can turn a filter or driver on
           in a task's worktree or a gate's checkout only: not looked at here */
        if (!strncasecmp(key, "includeif.", 10)) {
            ok = false;
            break;
        }
        char *first = strchr(key, '.'), *last = strrchr(key, '.');
        if (!first || first == last) continue;
        *first = *last = 0;
        const char *name = first + 1, *var = last + 1;
        bool filter = !strcmp(key, "filter")
                      && (!strcmp(var, "clean") || !strcmp(var, "smudge") || !strcmp(var, "process")
                          || !strcmp(var, "required"));
        bool driver = !strcmp(key, "merge") && !strcmp(var, "driver");
        bool hook = !strcmp(key, "hook");
        if (!filter && !driver && !hook) continue;
        ok = !strchr(name, '=');   /* -c could not name it */
        if (ok && filter)
            ok = (!strcmp(var, "required") || name_add(&s->filters, &s->nfilters, name))
                 && over_add(s, "filter", name, ".clean=") && over_add(s, "filter", name, ".smudge=")
                 && over_add(s, "filter", name, ".process=")
                 && over_add(s, "filter", name, ".required=false");
        if (ok && driver)
            ok = name_add(&s->drivers, &s->ndrivers, name)
                 && over_add(s, "merge", name, ".driver=false");
        if (ok && hook) ok = over_add(s, "hook", name, ".enabled=false");
    }
    free(list);
    return ok;
}

/* again before git next reads or writes a file of the owner's choosing: what was
   configured since the run was opened is off too */
static bool programs_still_off(Sched *s) {
    if (programs_off(s)) return true;
    pause_run(s, CONFIG_UNSAFE);
    return false;
}

/* a project whose own files need a filter cannot be checked out without it */
static bool filters_unused(Sched *s, char *err, size_t cap) {
    if (!s->nfilters) return true;
    char *files = NULL, *out = NULL;
    size_t flen = 0, len = 0;
    bool ok = !GITX(s, s->root, NULL, NULL, &files, &flen, "ls-files", "-z") && files;
    Buf in = {files, flen, flen + 1, false};
    ok = ok && (!flen || (!GITX(s, s->root, NULL, &in, &out, &len, "check-attr", "-z", "--stdin",
                                "filter") && out));
    if (!ok) snprintf(err, cap, "the files' attributes cannot be read");
    for (size_t at = 0; ok && at < len;) {
        const char *path = out + at;
        at += strlen(out + at) + 1;                 /* path */
        if (at < len) at += strlen(out + at) + 1;   /* attribute */
        if (at >= len) break;
        const char *value = out + at;
        at += strlen(value) + 1;
        if (!name_has(s->filters, s->nfilters, value)) continue;
        snprintf(err, cap, "%.200s needs the filter %.60s: a plan does not run filters", path, value);
        ok = false;
    }
    free(files);
    free(out);
    return ok;
}

/* ---------- refs ---------- */

static cJSON *refs_now(Sched *s) {
    char *out = NULL;
    if (GIT(s, s->root, &out, "for-each-ref", "--format=%(refname) %(objectname) %(symref)")
        || !out) {
        free(out);
        return NULL;
    }
    cJSON *all = cJSON_CreateObject();
    char *save = NULL;
    for (char *l = strtok_r(out, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        char *sp = strchr(l, ' ');
        if (!sp) continue;
        *sp = 0;
        cJSON_AddStringToObject(all, l, sp + 1);
    }
    free(out);
    return all;
}

static bool refs_save(Sched *s, const char *ref, const char *oldv, const char *newv) {
    cJSON *doc = cJSON_CreateObject();
    cJSON_AddItemReferenceToObject(doc, "refs", s->refs);
    if (ref) {
        cJSON *m = cJSON_AddObjectToObject(doc, "move");
        cJSON_AddStringToObject(m, "ref", ref);
        cJSON_AddStringToObject(m, "old", oldv);
        cJSON_AddStringToObject(m, "new", newv);
    }
    bool ok = run_write_json(s->run, "refs.json", doc);
    cJSON_Delete(doc);
    return ok;
}

/* "oid symref" of name in refs, "" if there is none */
static const char *ref_val(const cJSON *refs, const char *name) { return str_of(refs, name); }

static void ref_set(cJSON *refs, const char *name, const char *val) {
    cJSON_DeleteItemFromObjectCaseSensitive(refs, name);
    if (*val) cJSON_AddStringToObject(refs, name, val);
}

/* the parent's own change of a ref: to oid, or "" to delete it. What was meant
   is written down first, so that a crash does not look like someone else */
static bool ref_move(Sched *s, const char *ref, const char *oid) {
    char was[OID_MAX] = "", newv[OID_MAX + 1] = "", zero[OID_MAX] = "";
    const char *oldv = ref_val(s->refs, ref);
    snprintf(was, sizeof was, "%.*s", (int)strcspn(oldv, " "), oldv);
    if (*oid) snprintf(newv, sizeof newv, "%s ", oid);
    /* never through a symbolic ref: it would move another branch */
    const char *symref = strchr(oldv, ' ');
    if (symref && symref[1]) {
        snprintf(s->giterr, sizeof s->giterr, "%.200s is a symbolic ref", ref);
        return false;
    }
    size_t n = strlen(s->start_at);
    memset(zero, '0', n < OID_MAX ? n : 40);
    char *oldcopy = str_dup(oldv);
    bool ok = oldcopy && refs_save(s, ref, oldcopy, newv)
              && (*oid ? !GIT(s, s->root, NULL, "update-ref", "--no-deref", "-m", "flywheel",
                              ref, oid, *was ? was : zero)
                       : !GIT(s, s->root, NULL, "update-ref", "--no-deref", "-d", ref, was));
    if (ok) {
        ref_set(s->refs, ref, newv);
        ok = refs_save(s, NULL, NULL, NULL);
    }
    free(oldcopy);
    return ok;
}

/* the branch is not there, or still where the parent made it */
static bool branch_at(Sched *s, const char *ref, const char *oid) {
    const char *val = ref_val(s->refs, ref);
    size_t n = strlen(oid);
    return !*val || (n && !strncmp(val, oid, n) && val[n] == ' ' && !val[n + 1]);
}

/* some worktree has it as HEAD: moving it would change what is checked out */
static bool checked_out(Sched *s, const char *ref) {
    char *out = NULL;
    size_t len = 0;
    bool found = GITX(s, s->root, NULL, NULL, &out, &len, "worktree", "list", "--porcelain", "-z")
                 || !out;   /* not known: do not move it */
    for (size_t at = 0; !found && at < len; at += strlen(out + at) + 1)
        found = !strncmp(out + at, "branch ", 7) && !strcasecmp(out + at + 7, ref);
    free(out);
    return found;
}

static bool refs_load(Sched *s) {
    cJSON *doc = run_read_json(s->run, "refs.json");
    cJSON *refs = cJSON_DetachItemFromObjectCaseSensitive(doc, "refs");
    const cJSON *m = cJSON_GetObjectItemCaseSensitive(doc, "move");
    if (m && cJSON_IsObject(refs)) {   /* a move a crash interrupted */
        cJSON *now = refs_now(s);
        const char *ref = str_of(m, "ref");
        if (now && !strcmp(ref_val(now, ref), str_of(m, "new"))) ref_set(refs, ref, str_of(m, "new"));
        cJSON_Delete(now);
    }
    cJSON_Delete(doc);
    if (!cJSON_IsObject(refs)) {
        cJSON_Delete(refs);
        return false;
    }
    cJSON_Delete(s->refs);
    s->refs = refs;
    return true;
}

static void diff_name(char *why, size_t cap, const char *name) {
    size_t n = strlen(why);
    if (n + 2 < cap) snprintf(why + n, cap - n, "%s%.120s", n ? ", " : "", name);
}

/* true: every ref is as expected; else why names those that are not */
static bool refs_same(Sched *s, char *why, size_t cap) {
    *why = 0;
    cJSON *now = refs_now(s);
    if (!now) {
        snprintf(why, cap, "the refs cannot be read");
        return false;
    }
    const cJSON *r;
    cJSON_ArrayForEach(r, now)
        if (strcmp(r->valuestring, ref_val(s->refs, r->string))
            || !cJSON_HasObjectItem(s->refs, r->string)) diff_name(why, cap, r->string);
    cJSON_ArrayForEach(r, s->refs)
        if (!cJSON_HasObjectItem(now, r->string)) diff_name(why, cap, r->string);
    cJSON_Delete(now);
    return !*why;
}

static void pause_refs(Sched *s, const char *what) {
    s->refs_moved = true;
    pause_run(s, "unexpected change to refs: %.400s", what);
}

static bool own_ref_same(Sched *s, const cJSON *now, const char *name, char *why, size_t cap) {
    if (!strcmp(ref_val(now, name), ref_val(s->refs, name))) return true;
    diff_name(why, cap, name);
    return false;
}

/* the run's own refs are where the parent left them */
static bool own_refs_ok(Sched *s, const cJSON *now) {
    char why[400] = "", name[96];
    snprintf(name, sizeof name, "refs/heads/%s", s->branch);
    own_ref_same(s, now, name, why, sizeof why);
    for (int i = 0; i < s->plan->n; i++) {
        if (!s->t[i].tree || s->plan->t[i].state == TS_DONE) continue;
        snprintf(name, sizeof name, "refs/heads/fw/%s", s->plan->t[i].id);
        own_ref_same(s, now, name, why, sizeof why);
    }
    if (*why) pause_refs(s, why);
    return !*why;
}

/* before a task: records all refs as they are now. With another task running
   nothing is taken on trust: every ref must be as expected */
static bool refs_record(Sched *s) {
    for (int i = 0; i < LANES_MAX; i++)
        if (s->lane[i].task >= 0) {
            char why[400];
            if (refs_same(s, why, sizeof why)) return true;
            pause_refs(s, why);
            return false;
        }
    cJSON *now = refs_now(s);
    if (!now || !own_refs_ok(s, now)) {
        if (!now) pause_run(s, "the refs cannot be read");
        cJSON_Delete(now);
        return false;
    }
    cJSON_Delete(s->refs);
    s->refs = now;
    if (refs_save(s, NULL, NULL, NULL)) return true;
    pause_run(s, "cannot write refs.json");
    return false;
}

/* ---------- paths of a task ---------- */

static bool kept_path(const Sched *s, int i, char *out) {
    return snprintf(out, PATH_MAX, "%s/.fw/kept/%s-%s", s->root, run_id(s->run),
                    s->plan->t[i].id) < PATH_MAX;
}

static bool task_wt(const Sched *s, int i, char *out) {
    if (s->t[i].kept) return kept_path(s, i, out);
    return snprintf(out, PATH_MAX, "%s/.fw/wt/%s", s->root, s->plan->t[i].id) < PATH_MAX;
}

static void task_ref(const Sched *s, int i, char out[32]) {
    snprintf(out, 32, "refs/heads/fw/%s", s->plan->t[i].id);
}

static bool task_file(Sched *s, int i, const char *name, char *out) {
    char dir[PATH_MAX];
    return run_task_dir(s->run, s->plan->t[i].id, dir, sizeof dir) && join2(out, dir, name);
}

/* after a worker or a gate: no ref moved, the task branch is where the parent
   left it and the worktree's HEAD names it. Pauses if not */
static bool task_refs_ok(Sched *s, int i) {
    char why[400], wt[PATH_MAX], ref[32], head[300], at[OID_MAX];
    if (!refs_same(s, why, sizeof why)) {
        pause_refs(s, why);
        return false;
    }
    const Task *k = &s->t[i];
    task_ref(s, i, ref);
    const char *want = *k->commit ? k->commit : k->base;
    if (!task_wt(s, i, wt) || !LINE(s, s->root, at, sizeof at, "rev-parse", "--verify", "-q", ref)
        || strcmp(at, want) || !LINE(s, wt, head, sizeof head, "symbolic-ref", "-q", "HEAD")
        || strcmp(head, ref)) {
        s->refs_moved = true;
        pause_run(s, "%s: its branch or worktree HEAD is not where the parent left it",
                  s->plan->t[i].id);
        return false;
    }
    return true;
}

/* the run branch is there and holds every merged task. Else paused */
static bool run_intact(Sched *s) {
    char ref[96], tip[OID_MAX];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    if (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", ref)) {
        s->refs_moved = true;
        pause_run(s, "the run branch %s is gone: restore it", s->branch);
        return false;
    }
    for (int i = 0; i < s->plan->n; i++) {
        if (s->plan->t[i].state != TS_DONE || !*s->t[i].commit
            || is_ancestor(s, s->t[i].commit, tip)) continue;
        s->refs_moved = true;
        pause_run(s, "the run branch %s no longer holds the work of %s (%.12s): restore it",
                  s->branch, s->plan->t[i].id, s->t[i].commit);
        return false;
    }
    return true;
}

/* every process of every worker this task ever had */
static bool task_sweep(Sched *s, int i) {
    bool ok = true;
    for (int w = 0; w < s->nworkers; w++)
        if (i < 0 || !strcmp(s->workers[w].task, s->plan->t[i].id))
            ok = worker_sweep(s->workers[w].pid, s->workers[w].start) && ok;
    return ok;
}

static bool approved(Sched *s) {
    char err[300], hash[65] = "";
    Plan *disk = run_load_plan(s->run, err, sizeof err);
    bool ok = disk && plan_hash(disk, hash) && !strcmp(hash, s->hash) && run_approved(s->run, s->plan);
    plan_free(disk);
    if (!ok) pause_run(s, "the plan changed or is not approved: approve it again and reopen the run");
    return ok;
}

/* ---------- snapshot ---------- */

/* the directory holding the last part of rel below base, no link on the way */
static int open_below(const char *base, const char *rel, bool make, const char **leaf) {
    int fd = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const char *p = rel;
    for (const char *slash; fd >= 0 && (slash = strchr(p, '/')); p = slash + 1) {
        char part[256];
        if (snprintf(part, sizeof part, "%.*s", (int)(slash - p), p) >= (int)sizeof part) {
            close(fd);
            return -1;
        }
        if (make) (void)mkdirat(fd, part, 0755);
        int next = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd);
        fd = next;
    }
    *leaf = p;
    return fd;
}

/* a private index in the run directory; a crash may have left it, or its lock */
static bool index_path(Sched *s, char *idx) {
    char lock[PATH_MAX];
    if (!join2(idx, run_dir(s->run), "index") || !join2(lock, run_dir(s->run), "index.lock"))
        return false;
    unlink(idx);
    unlink(lock);
    return true;
}

/* what a worker can leave that no snapshot takes; any other reason is git's */
static const char NESTED_REPO[] = "it holds a git repository of its own";
static const char OWNED_DIR[] = "a file the task owns is a directory";

/* the worktree's whole content as a tree: the index starts from base, then
   takes every change, every file git does not ignore, and the owned files even
   if it does. The provisioned directories' untracked files stay out. NULL, else
   why not */
static const char *snapshot(Sched *s, const char *wt, const char *base, const PlanTask *t,
                            char tree[OID_MAX]) {
    char idx[PATH_MAX];
    if (!programs_still_off(s)) return "the git configuration is not safe to run";
    if (!index_path(s, idx)) return "the run path is too long";
    if (GITX(s, wt, idx, NULL, NULL, NULL, "read-tree", base)
        || GITX(s, wt, idx, NULL, NULL, NULL, "add", "-u", "--", ".")) return s->giterr;

    const char *args[2 * PLAN_MAX_DIRS + 8] = {"ls-files", "-o", "-z", "--exclude-standard"};
    char pat[PLAN_MAX_DIRS][600];
    int n = 4;
    for (int d = 0; d < s->plan->ndirs; d++) {
        char *p = pat[d];
        *p++ = '/';
        for (const char *c = s->plan->dirs[d]; *c; c++) {
            if (strchr("*?[]\\!#", *c)) *p++ = '\\';
            *p++ = *c;
        }
        *p++ = '/';
        *p = 0;
        args[n++] = "-x";
        args[n++] = pat[d];
    }
    char *list = NULL;
    size_t len = 0;
    const char *no = NULL;
    if (git_exec(s, wt, idx, NULL, &list, &len, args)) no = s->giterr;
    for (size_t at = 0; !no && at < len; at += strlen(list + at) + 1) {
        size_t l = strlen(list + at);
        if (l && list[at + l - 1] == '/') no = NESTED_REPO;
    }
    Buf in = {list, len, len + 1, false};
    if (!no && len
        && GITX(s, wt, idx, &in, NULL, NULL, "update-index", "--add", "--replace", "-z", "--stdin"))
        no = s->giterr;
    free(list);
    Buf own = {0};
    for (int f = 0; !no && f < t->nfiles; f++) {
        const char *leaf = NULL;
        struct stat st;
        int dir = open_below(wt, t->files[f], false, &leaf);
        if (dir < 0) continue;   /* no real directory leads there: no file of its own */
        if (!fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode)) no = OWNED_DIR;
        else buf_add(&own, t->files[f], strlen(t->files[f]) + 1);
        close(dir);
    }
    if (!no && (own.bad || (own.n && GITX(s, wt, idx, &own, NULL, NULL, "update-index", "--add",
                                          "--remove", "--replace", "-z", "--stdin"))))
        no = own.bad ? "out of memory" : s->giterr;
    free(own.s);
    char *out = NULL;
    if (!no) {
        if (GITX(s, wt, idx, NULL, &out, NULL, "write-tree") || !out) no = s->giterr;
        else {
            out[strcspn(out, "\n")] = 0;
            set_oid(tree, out);
        }
    }
    free(out);
    unlink(idx);
    return no;
}

typedef struct { char *path; char mode[8]; } Change;
typedef struct { Change *v; int n; } Changes;

static void changes_free(Changes *c) {
    for (int i = 0; i < c->n; i++) free(c->v[i].path);
    free(c->v);
    memset(c, 0, sizeof *c);
}

/* what differs from a to b, a rename as both its sides; mode "" is deleted */
static bool changes(Sched *s, const char *a, const char *b, Changes *c) {
    memset(c, 0, sizeof *c);
    char *out = NULL;
    size_t len = 0;
    bool ok = !GITX(s, s->root, NULL, NULL, &out, &len, "diff-tree", "-r", "-z", "--no-renames",
                    "--no-ext-diff", "--no-textconv", a, b) && out;
    for (size_t at = 0; ok && at < len;) {
        const char *head = out + at;
        at += strlen(head) + 1;
        char newmode[8];
        Change *v = realloc(c->v, (size_t)(c->n + 1) * sizeof *v);
        if (v) c->v = v;
        ok = v && at < len && sscanf(head, ":%*7s %7s", newmode) == 1;
        if (!ok) break;
        v += c->n++;
        snprintf(v->mode, sizeof v->mode, "%s", strcmp(newmode, "000000") ? newmode : "");
        v->path = str_dup(out + at);
        at += strlen(out + at) + 1;
    }
    free(out);
    if (!ok) changes_free(c);
    return ok;
}

static bool changed_has(const Changes *c, const char *path) {
    for (int i = 0; i < c->n; i++)
        if (!strcmp(c->v[i].path, path)) return true;
    return false;
}

/* What provisioning itself left in the worktree (base..ptree) and the worker
   did not touch is not the task's: those paths go back to what `to` has */
static bool drop_provisioned(Sched *s, const char *base, const char *ptree, const char *to,
                             char tree[OID_MAX]) {
    Changes setup, since = {0};
    if (!changes(s, base, ptree, &setup)) return false;
    bool ok = !setup.n || changes(s, ptree, tree, &since);
    Buf in = {0};
    for (int i = 0; ok && i < setup.n; i++) {
        const char *path = setup.v[i].path;
        if (changed_has(&since, path)) continue;
        char *out = NULL;
        ok = !GIT(s, s->root, &out, "ls-tree", "-z", to, "--", path) && out;
        char mode[8], oid[OID_MAX];
        if (ok && sscanf(out, "%7s %*s %64s", mode, oid) == 2) {
            buf_str(&in, mode);
            buf_str(&in, " ");
            buf_str(&in, oid);
        } else if (ok) {
            char zero[OID_MAX] = "";
            memset(zero, '0', strlen(tree));
            buf_str(&in, "0 ");
            buf_str(&in, zero);
        }
        buf_str(&in, "\t");
        buf_add(&in, path, strlen(path) + 1);
        free(out);
    }
    char idx[PATH_MAX], *out = NULL;
    if (ok && in.n) {
        ok = !in.bad && index_path(s, idx);
        ok = ok && !GITX(s, s->root, idx, NULL, NULL, NULL, "read-tree", tree)
             && !GITX(s, s->root, idx, &in, NULL, NULL, "update-index", "-z", "--index-info")
             && !GITX(s, s->root, idx, NULL, &out, NULL, "write-tree") && out;
        if (ok) {
            out[strcspn(out, "\n")] = 0;
            set_oid(tree, out);
            unlink(idx);
        }
    }
    free(out);
    free(in.s);
    changes_free(&setup);
    changes_free(&since);
    return ok;
}

/* ---------- provisioning ---------- */

/* a clone of one dependency directory, never a link to the original. A fresh
   worktree has only tracked files: one that is there already has some, and a
   clone would not replace them. NULL, else why not */
static const char *clone_dir(Sched *s, const char *dest, const char *rel) {
    const char *leaf = NULL, *dleaf = NULL, *no = NULL;
    int from = open_below(s->root, rel, false, &leaf);
    struct stat st;
    if (from < 0 || fstatat(from, leaf, &st, AT_SYMLINK_NOFOLLOW) || !S_ISDIR(st.st_mode))
        no = "is not a directory of the project";
    int to = no ? -1 : open_below(dest, rel, true, &dleaf);
    if (!no && to < 0) no = "cannot be put in place";
    if (!no && !fstatat(to, dleaf, &st, AT_SYMLINK_NOFOLLOW))
        no = "cannot be cloned: the project tracks files in it";
    else if (!no) {
#ifdef __APPLE__
        if (clonefileat(from, leaf, to, dleaf, CLONE_NOFOLLOW)) no = "cannot be cloned (APFS)";
#else
        no = "cannot be cloned on this system";
#endif
    }
    if (from >= 0) close(from);
    if (to >= 0) close(to);
    return no;
}

/* the setup command may use the network: then it sees only the commit the plan
   started at. Anything later holds a worker's writing nobody has reviewed */
static bool net_setup(const Sched *s) { return s->plan->setup && s->setup_net; }

/* a fresh checkout gets the approved directories and the setup command.
   Not pass: *why malloc'd (NULL if the plan is not approved: that pauses). The
   setup command's own failure is GATE_FAIL, a timeout too */
static GateResult sched_gate(Sched *s, const char *cmd, const char *cwd, bool net, char **out);
static GateResult provision(Sched *s, const char *dest, char **why) {
    *why = NULL;
    if (!approved(s)) return GATE_COULD_NOT_RUN;
    Buf b = {0};
    for (int d = 0; d < s->plan->ndirs; d++) {
        const char *no = clone_dir(s, dest, s->plan->dirs[d]);
        if (!no) continue;
        buf_str(&b, "provision directory ");
        buf_str(&b, s->plan->dirs[d]);
        buf_str(&b, " ");
        buf_str(&b, no);
        *why = b.s;
        return GATE_COULD_NOT_RUN;
    }
    if (!s->plan->setup) return GATE_PASS;
    status(s, "setup");
    char *out = NULL;
    GateResult r = sched_gate(s, s->plan->setup, dest, s->setup_net, &out);
    if (r != GATE_PASS) {
        buf_str(&b, r == GATE_FAIL ? "the setup command failed:\n"
                                   : "the setup command could not run:\n");
        buf_str(&b, out);
        *why = b.s;
    }
    free(out);
    return r;
}

/* ---------- worktrees and gates ---------- */

/* git's own removal: it unlinks links, never follows them. It fails on what a
   command made read-only or immutable, after dropping its own entry, and the
   next checkout of that path would then never be made: what is left goes
   here, below .fw/gate, .fw/wt and .fw/kept only and with no link on the way */
static void remove_checkout(Sched *s, const char *path) {
    struct stat st;
    if (lstat(path, &st)) return;
    GIT(s, s->root, NULL, "worktree", "remove", "--force", path);
    if (lstat(path, &st)) return;
    size_t n = strlen(s->root);
    const char *rel = !strncmp(path, s->root, n) && path[n] == '/' ? path + n + 1 : NULL;
    if (!rel || (strncmp(rel, ".fw/gate/", 9) && strncmp(rel, ".fw/wt/", 7)
                 && strncmp(rel, ".fw/kept/", 9)) || strstr(rel, "..")
        || strstr(rel, "//")) return;
    const char *leaf = NULL;
    int dir = open_below(s->root, rel, false, &leaf);
    if (dir < 0) return;
    fw_remove_tree_at(dir, leaf);
    close(dir);
}

/* a command's mark is written down before it starts: a crash must not leave
   what it started unknown to the next life, which sweeps it */
/* the TMPDIR of a gate command that is over: only a directory the sandbox made
   (fwsbx- and six characters), removed through its parent, no link followed */
static void gate_tmp_remove(const char *tmp) {
    const char *leaf = tmp ? strrchr(tmp, '/') : NULL;
    char dir[PATH_MAX];
    if (!leaf || leaf == tmp || tmp[0] != '/' || (size_t)(leaf - tmp) >= sizeof dir
        || strncmp(leaf + 1, "fwsbx-", 6) || strlen(leaf + 1) != 12
        || strspn(leaf + 7, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") != 6) return;
    snprintf(dir, sizeof dir, "%.*s", (int)(leaf - tmp), tmp);
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    fw_remove_tree_at(fd, leaf + 1);
    close(fd);
}

static bool gate_mark_note(const char *mark, const char *tmp, bool done, void *ud) {
    cJSON *ev = ev_new("gate_mark", NULL);
    cJSON_AddStringToObject(ev, "mark", mark);
    if (tmp && *tmp) cJSON_AddStringToObject(ev, "tmp", tmp);
    cJSON_AddBoolToObject(ev, "done", done);
    return record(ud, ev);
}

static GateResult sched_gate(Sched *s, const char *cmd, const char *cwd, bool net, char **out) {
    sandbox_mark_watch(gate_mark_note, s);
    GateResult r = gate_check(cmd, cwd, s->opt.gate_timeout_s, net, out);
    sandbox_mark_watch(NULL, NULL);
    return r;
}

/* cmd in a clean provisioned checkout of commit, removed after. With the
   network granted to setup it is provisioned at the start commit and only then
   moved to commit: what setup left untracked stays, except where commit has a
   file. What the tasks added to its inputs is not installed */
static GateResult gate_in_checkout(Sched *s, const char *name, const char *commit,
                                   const char *cmd, char **out) {
    char path[PATH_MAX];
    *out = NULL;
    if (snprintf(path, sizeof path, "%s/.fw/gate/%s", s->root, name) >= (int)sizeof path) {
        *out = str_dup("the checkout path is too long");
        return GATE_COULD_NOT_RUN;
    }
    if (!programs_still_off(s)) {
        *out = str_dup(s->paused);
        return GATE_COULD_NOT_RUN;
    }
    remove_checkout(s, path);   /* of an interrupted gate */
    struct stat st;
    const char *first = net_setup(s) ? s->start_at : commit;
    if (!lstat(path, &st)
        || GIT(s, s->root, NULL, "worktree", "add", "-q", "-f", "--detach", path, first)) {
        *out = str_dup("a clean checkout could not be made");
        return GATE_COULD_NOT_RUN;
    }
    GateResult r = GATE_COULD_NOT_RUN;
    /* its git directory, named before the setup command can touch the checkout */
    char admin[PATH_MAX], gitdir[PATH_MAX + 16], tree[PATH_MAX + 16];
    bool named = LINE(s, path, admin, sizeof admin, "rev-parse", "--absolute-git-dir");
    snprintf(gitdir, sizeof gitdir, "--git-dir=%s", admin);
    snprintf(tree, sizeof tree, "--work-tree=%s", path);
    if (!named) *out = str_dup("a clean checkout could not be made");
    else {
        GateResult made = provision(s, path, out);
        if (made != GATE_PASS) r = made;   /* a setup that fails is the task's to mend */
        else if (approved(s)) {
            /* what is judged is the commit, not what setup wrote over its files */
            if (s->plan->setup && GIT(s, path, NULL, gitdir, tree, "reset", "-q", "--hard", commit))
                *out = str_dup("the checkout could not be restored after the setup command");
            else {
                status(s, cmd);
                r = sched_gate(s, cmd, path, false, out);
            }
        }
    }
    if (!*out) *out = str_dup(*s->paused ? s->paused : "not run");
    remove_checkout(s, path);
    return r;
}

static void record_gate(Sched *s, const char *task, const char *cmd, GateResult r,
                        const char *out) {
    static const char *const names[] = {"pass", "fail", "could not run"};
    cJSON *ev = ev_new(task ? "task_gate" : "preflight", task);
    cJSON_AddStringToObject(ev, "plan", s->hash);
    cJSON_AddStringToObject(ev, "gate", cmd);
    cJSON_AddStringToObject(ev, "result", names[r]);
    cJSON_AddStringToObject(ev, "output", out);
    record(s, ev);
}

/* the project gate once on a provisioned base, before any worker */
static void preflight(Sched *s) {
    char ref[96], tip[OID_MAX];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    if (!approved(s) || !refs_record(s)) return;
    if (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", ref)) {
        pause_run(s, "the run branch %s is gone", s->branch);
        return;
    }
    status(s, "preflight");
    char *out = NULL;
    GateResult r = gate_in_checkout(s, "base", tip, s->plan->gate, &out);
    if (!*s->paused && !g_abort) {
        record_gate(s, NULL, s->plan->gate, r, out);
        char why[400];
        if (!refs_same(s, why, sizeof why)) pause_refs(s, why);
        else if (r == GATE_COULD_NOT_RUN) pause_run(s, "preflight could not run: %.500s", out);
        else {
            s->preflighted = true;   /* continue accepts it as it is */
            if (r == GATE_FAIL) {
                s->pre_failed = true;
                pause_run(s, "preflight: the project gate fails on the base already; go on or "
                             "stop: %.400s", out);
            }
        }
    }
    free(out);
}

/* ---------- after a task ---------- */

/* a gate or a run did not pass: again with the text, at most SCHED_RETRIES
   times; a merge fix has only itself */
/* what the parent sees in the task's worktree now is written down: anything
   different later is the owner's. Where an attempt ends without verify (a
   worker that died, a setup that failed) nothing else says what the worker left */
static void note_seen(Sched *s, int i) {
    Task *k = &s->t[i];
    char wt[PATH_MAX], base[OID_MAX], tree[OID_MAX];
    struct stat st;
    if (!k->tree || !*k->base || !task_wt(s, i, wt) || lstat(wt, &st)) return;
    set_oid(base, *k->tip ? k->tip : *k->onto ? k->onto : k->base);
    if (snapshot(s, wt, base, &s->plan->t[i], tree)
        || (*k->ptree && !drop_provisioned(s, k->base, k->ptree, base, tree))) return;
    cJSON *seen = ev_new("task_snap", s->plan->t[i].id);
    cJSON_AddStringToObject(seen, "base", base);
    cJSON_AddStringToObject(seen, "tree", tree);
    set_oid(k->snap_base, base);
    set_oid(k->snap_tree, tree);
    record(s, seen);
}

static void attempt_failed(Sched *s, int i, const char *why) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    note_seen(s, i);
    /* of a long one the start says which gate, the end says what went wrong */
    size_t len = strlen(why), head = FAILURE_MAX / 5, tail = FAILURE_MAX - head;
    Buf b = {0};
    buf_add(&b, why, len > FAILURE_MAX ? head : len);
    if (len > FAILURE_MAX) {
        buf_str(&b, "\n...\n");
        buf_str(&b, why + len - tail);
    }
    char *text = b.s;
    if (text) utf8_sanitize(text);
    set_str(&k->failure, text);
    if (*k->tip || s->own_fix) set_state(s, i, TS_FAILED, text);
    else if (t->tries < SCHED_RETRIES) {
        t->tries++;
        set_state(s, i, TS_QUEUED, text);
    } else set_state(s, i, TS_FAILED, text);
    free(text);
}

/* ---- ignored files ----
   A worktree is removed with everything git ignores in it: build outputs, and
   anything the owner put there. The snapshot never sees those, so they are
   checked here. What provisioning put there (the approved directories, and what
   was ignored when it was over) is ours to delete; any other ignored file is
   not, and the worktree stays. */

#define IGNORED_MAX 200   /* entries recorded at provisioning; more are not trusted */

/* the ignored entries of wt: files, or a directory (trailing /) that holds
   nothing else. NULL: the list could not be made */
static cJSON *wt_ignored(Sched *s, const char *wt) {
    char *list = NULL;
    size_t len = 0;
    if (GITX(s, wt, NULL, NULL, &list, &len, "ls-files", "-z", "--others", "--ignored",
             "--exclude-standard", "--directory") || !list) {
        free(list);
        return NULL;
    }
    cJSON *all = cJSON_CreateArray();
    for (size_t at = 0; all && at < len; at += strlen(list + at) + 1)
        if (list[at]) cJSON_AddItemToArray(all, cJSON_CreateString(list + at));
    free(list);
    return all;
}

static bool entry_under(const char *entry, const char *dir) {
    size_t n = strlen(dir);
    while (n > 1 && dir[n - 1] == '/') n--;
    return !strncmp(entry, dir, n) && (entry[n] == '/' || !entry[n]);
}

/* how many ignored entries of the task's worktree nobody provisioned; the first
   goes to s->foreign. -1: they cannot be listed, which counts as some */
static int wt_foreign(Sched *s, int i, const char *wt) {
    const Task *k = &s->t[i];
    *s->foreign = 0;
    cJSON *all = wt_ignored(s, wt);
    if (!all) {
        snprintf(s->foreign, sizeof s->foreign, "ignored files could not be listed");
        return -1;
    }
    int n = 0;
    const cJSON *e;
    cJSON_ArrayForEach(e, all) {
        const char *entry = e->valuestring;
        bool ours = false;
        for (int d = 0; !ours && d < s->plan->ndirs; d++) ours = entry_under(entry, s->plan->dirs[d]);
        const cJSON *p;
        cJSON_ArrayForEach(p, k->pign) {
            if (ours || !cJSON_IsString(p)) continue;
            size_t pn = strlen(p->valuestring);
            ours = !strcmp(entry, p->valuestring)
                   || (pn && p->valuestring[pn - 1] == '/' && !strncmp(entry, p->valuestring, pn));
        }
        if (ours) continue;
        if (!n++) snprintf(s->foreign, sizeof s->foreign, "%.250s", entry);
    }
    cJSON_Delete(all);
    return n;
}

/* the task's worktree holds its commit and nothing else but what provisioning
   left there: removing it loses nothing */
static bool wt_clean(Sched *s, int i, const char *wt, const char *ref) {
    const Task *k = &s->t[i];
    char head[300], at[OID_MAX], now[OID_MAX], want[OID_MAX], spec[OID_MAX + 16];
    snprintf(spec, sizeof spec, "%s^{tree}", k->commit);
    *s->foreign = 0;
    /* a kept one is detached at the commit, its branch gone */
    return *k->commit
           && (k->kept
               ? !LINE(s, wt, head, sizeof head, "symbolic-ref", "-q", "HEAD")
                 && LINE(s, wt, at, sizeof at, "rev-parse", "--verify", "-q", "HEAD")
               : LINE(s, wt, head, sizeof head, "symbolic-ref", "-q", "HEAD") && !strcmp(head, ref)
                 && LINE(s, s->root, at, sizeof at, "rev-parse", "--verify", "-q", ref))
           && !strcmp(at, k->commit)
           && !snapshot(s, wt, k->commit, &s->plan->t[i], now)
           && drop_provisioned(s, k->base, k->ptree, k->commit, now)
           && LINE(s, s->root, want, sizeof want, "rev-parse", "--verify", "-q", spec)
           && !strcmp(now, want)
           && !wt_foreign(s, i, wt);
}

/* the worktree holds what the parent last saw there (a worker's work, or
   nothing but provisioning): the owner has not edited it since. Where no
   worker or owner has been in it, nothing can be lost */
static bool wt_untouched(Sched *s, int i) {
    const Task *k = &s->t[i];
    char wt[PATH_MAX], now[OID_MAX], want[OID_MAX], spec[OID_MAX + 16];
    struct stat st;
    *s->foreign = 0;
    if (!k->tree || !*k->base || !task_wt(s, i, wt) || lstat(wt, &st)) return true;
    const char *base = *k->snap_base ? k->snap_base : k->base;
    if (snapshot(s, wt, base, &s->plan->t[i], now)
        || (*k->ptree && !drop_provisioned(s, k->base, k->ptree, base, now))) return false;
    if (*k->snap_tree) return !strcmp(now, k->snap_tree) && !wt_foreign(s, i, wt);
    snprintf(spec, sizeof spec, "%s^{tree}", base);
    return LINE(s, s->root, want, sizeof want, "rev-parse", "--verify", "-q", spec)
           && !strcmp(now, want) && !wt_foreign(s, i, wt);
}

/* a merged task's worktree that stays moves to .fw/kept, detached, and its branch
   goes: the next plan's task of this name needs both. No commit is lost: one the
   run branch does not hold keeps a branch named for this run. Also finishes
   what a crash left half done */
static void set_aside(Sched *s, int i) {
    Task *k = &s->t[i];
    const char *id = s->plan->t[i].id;
    char wt[PATH_MAX], to[PATH_MAX], ref[32], run[96], head[300], tip[OID_MAX], other[160];
    char at[OID_MAX];
    task_ref(s, i, ref);
    snprintf(run, sizeof run, "refs/heads/%s", s->branch);
    snprintf(other, sizeof other, "refs/heads/fw/kept-%s-%s", run_id(s->run), id);
    if (!k->kept) {
        if (!task_wt(s, i, wt) || !kept_path(s, i, to)
            || GIT(s, s->root, NULL, "worktree", "move", wt, to)) {
            status(s, "a merged task's worktree could not be moved aside");
            return;
        }
        k->kept = true;
    }
    struct stat st;
    if (task_wt(s, i, to) && !lstat(to, &st)
        && LINE(s, to, head, sizeof head, "symbolic-ref", "-q", "HEAD") && !strcmp(head, ref)
        && (!LINE(s, to, tip, sizeof tip, "rev-parse", "--verify", "-q", "HEAD")
            || GIT(s, to, NULL, "update-ref", "--no-deref", "HEAD", tip))) {
        status(s, "a kept worktree could not be detached");
        return;
    }
    if (*ref_val(s->refs, ref)
        && (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", ref)
            || (!is_ancestor(s, tip, run)   /* the kept name must hold it */
                && (!branch_at(s, other, tip)
                    || (!*ref_val(s->refs, other) && !ref_move(s, other, tip))
                    /* as it is now, not only as recorded */
                    || !LINE(s, s->root, at, sizeof at, "rev-parse", "--verify", "-q", other)
                    || strcmp(at, tip)))
            || !ref_move(s, ref, ""))) {
        status(s, "a merged task's branch could not be removed");
        return;
    }
    cJSON *ev = ev_new("task_kept", id);
    if (record(s, ev)) k->let_go = true;
}

/* the branch of a task whose worktree is gone is still the one this run made: it
   holds the commit and no worktree has it. A later run's of this name does not */
static bool gone_branch_ours(Sched *s, int i, const char *ref) {
    return *ref_val(s->refs, ref) && branch_at(s, ref, s->t[i].commit) && !checked_out(s, ref);
}

/* a run made after this one (by its name) has had a worktree of this task id, or
   cannot be asked: what is at the path may be its */
static bool later_run_took(const Sched *s, const char *id) {
    char dir[PATH_MAX];
    DIR *d = project_runs_dir(s->root, dir, sizeof dir) ? opendir(dir) : NULL;
    if (!d) return true;
    bool took = false;
    for (const struct dirent *e; !took && (e = readdir(d)) != NULL;) {
        /* the first 15 are the date and time */
        if (e->d_name[0] < '0' || e->d_name[0] > '9'
            || strncmp(e->d_name, run_id(s->run), 15) <= 0) continue;
        char err[200];
        Run *later = run_open(s->root, e->d_name, err, sizeof err);
        cJSON *all = later ? run_events(later, err, sizeof err) : NULL;
        took = !all;
        const cJSON *ev;
        cJSON_ArrayForEach(ev, all)
            took = took || (!strcmp(str_of(ev, "e"), "task_tree") && !strcmp(str_of(ev, "task"), id));
        cJSON_Delete(all);
        run_close(later);
    }
    closedir(d);
    return took;
}

/* a run that finished a task before task_gone was written: the later runs say */
static void gone_if_taken(Sched *s, int i) {
    Task *k = &s->t[i];
    if (s->plan->t[i].state == TS_DONE && k->tree && !k->gone && !k->kept
        && later_run_took(s, s->plan->t[i].id)) k->gone = true;
}

static void task_done(Sched *s, int i) {
    char wt[PATH_MAX], ref[32];
    set_state(s, i, TS_DONE, NULL);
    task_ref(s, i, ref);
    if (!task_wt(s, i, wt)) return;
    struct stat st;
    if (s->t[i].kept) {
        set_aside(s, i);
        return;
    }
    if (!lstat(wt, &st) && !wt_clean(s, i, wt, ref)) {
        char note[400];
        if (*s->foreign)
            snprintf(note, sizeof note, "a merged task's worktree is kept in .fw/kept: it holds "
                     "ignored files nobody provisioned (%.250s)", s->foreign);
        else snprintf(note, sizeof note,
                      "a merged task's worktree has other changes: kept in .fw/kept");
        status(s, note);
        set_aside(s, i);
        return;
    }
    remove_checkout(s, wt);
    if (!lstat(wt, &st)) {
        status(s, "a merged task's worktree could not be removed");
        return;
    }
    /* written down before the branch goes: with it, the next run may have both */
    s->t[i].gone = true;
    if (!record(s, ev_new("task_gone", s->plan->t[i].id))) return;
    if (!branch_at(s, ref, s->t[i].commit)) status(s, "a merged task's branch has other commits: kept");
    else if (*ref_val(s->refs, ref) && !ref_move(s, ref, ""))
        status(s, "a merged task's branch could not be removed");
}

/* the paths the merge left unresolved in wt, comma separated */
static void unmerged_names(Sched *s, const char *wt, char *out, size_t cap) {
    char *list = NULL, last[300] = "";
    size_t len = 0;
    *out = 0;
    if (!GITX(s, wt, NULL, NULL, &list, &len, "ls-files", "-u", "-z"))
        for (size_t at = 0; at < len; at += strlen(list + at) + 1) {
            const char *tab = strchr(list + at, '\t');
            if (!tab || !strcmp(tab + 1, last)) continue;
            snprintf(last, sizeof last, "%s", tab + 1);
            diff_name(out, cap, last);
        }
    free(list);
}

/* every conflict is one a worker can settle by editing: both sides there, as
   text, merged by git itself (those leave markers). Else why names one */
static bool conflicts_editable(Sched *s, const char *wt, char *why, size_t cap) {
    char *list = NULL, path[PATH_MAX] = "", bad[PATH_MAX] = "";
    size_t len = 0;
    int stages = 6;   /* of path, as bits */
    bool ok = !GITX(s, wt, NULL, NULL, &list, &len, "ls-files", "-u", "-z") && list;
    for (size_t at = 0; ok && !*bad && at < len; at += strlen(list + at) + 1) {
        char mode[8], oid[OID_MAX];
        int stage = 0;
        const char *tab = strchr(list + at, '\t');
        ok = tab && sscanf(list + at, "%7s %64s %d", mode, oid, &stage) == 3 && stage >= 1
             && stage <= 3;
        if (!ok) break;
        if (strcmp(tab + 1, path)) {
            if ((stages & 12) != 12) snprintf(bad, sizeof bad, "%s", path);
            stages = 0;
            if (snprintf(path, sizeof path, "%s", tab + 1) >= (int)sizeof path) ok = false;
            char *attr = NULL;
            size_t alen = 0;
            ok = ok && !GITX(s, wt, NULL, NULL, &attr, &alen, "check-attr", "-z", "merge", "--", path)
                 && attr;
            if (ok) {   /* path, attribute, value */
                size_t v = strlen(attr) + 1;
                v += v < alen ? strlen(attr + v) + 1 : 0;
                const char *value = v < alen ? attr + v : "";
                if (!strcmp(value, "unset") || !strcmp(value, "binary")
                    || name_has(s->drivers, s->ndrivers, value)) snprintf(bad, sizeof bad, "%s", path);
            }
            free(attr);
        }
        stages |= 1 << stage;
        char *blob = NULL;
        size_t blen = 0;
        ok = ok && !GITX(s, s->root, NULL, NULL, &blob, &blen, "cat-file", "blob", oid) && blob;
        if (ok && (strncmp(mode, "100", 3) || memchr(blob, 0, blen < 8000 ? blen : 8000)))
            snprintf(bad, sizeof bad, "%s", path);
        free(blob);
    }
    if (ok && !*bad && (stages & 12) != 12) snprintf(bad, sizeof bad, "%s", path);
    free(list);
    if (!ok) snprintf(why, cap, "the conflicts cannot be read");
    else if (*bad)
        snprintf(why, cap, "a merge conflict a worker cannot resolve (binary, deleted on one side, "
                           "or a merge driver): %.200s", bad);
    return ok && !*bad;
}

/* leaves the task worktree in the middle of merging the run tip, for the
   worker. 1: ready; 0: git failed; -1: the owner's to merge, see why */
static int merge_start(Sched *s, int i, char *why, size_t cap) {
    char wt[PATH_MAX], head[OID_MAX];
    Task *k = &s->t[i];
    *why = 0;
    if (!programs_still_off(s) || !task_wt(s, i, wt)) return 0;
    if (!LINE(s, wt, head, sizeof head, "rev-parse", "--verify", "-q", "MERGE_HEAD")
        || strcmp(head, k->tip)) {
        /* the commit is the snapshot: nothing of the task is outside it */
        if (GIT(s, wt, NULL, "reset", "-q", "--hard", "HEAD")) return 0;
        int code = GIT(s, wt, NULL, "merge", "--no-ff", "--no-commit", "--no-verify",
                       "--no-verify-signatures", k->tip);
        if ((code != 0 && code != 1)
            || !LINE(s, wt, head, sizeof head, "rev-parse", "--verify", "-q", "MERGE_HEAD")) return 0;
    }
    int ready = conflicts_editable(s, wt, why, cap) ? 1 : -1;
    note_seen(s, i);
    return ready;
}

/* the worker merges the run tip into its commit and mends what does not fit;
   once. failure: what the checks said of the merge, NULL for a conflict */
static void merge_fix(Sched *s, int i, const char *tip, const char *failure) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    if (t->merge_fixes >= SCHED_MERGE_FIXES) {
        set_str(&k->failure, failure);
        set_state(s, i, TS_FAILED, failure ? failure : "merge conflict with the run branch again");
        return;
    }
    t->merge_fixes++;
    if (!run_task_state(s->run, t)) {
        pause_run(s, "cannot write the run's events");
        return;
    }
    set_oid(k->tip, tip);
    cJSON *ev = ev_new("task_merge", t->id);
    cJSON_AddStringToObject(ev, "tip", tip);
    if (!record(s, ev)) return;
    char unfit[400];
    int started = merge_start(s, i, unfit, sizeof unfit);
    if (!started) {
        pause_run(s, "%s: the merge could not be started: %.300s", t->id, s->giterr);
        return;
    }
    if (started < 0) {
        utf8_sanitize(unfit);
        set_state(s, i, TS_FAILED, unfit);
        return;
    }
    set_str(&k->failure, failure);
    set_state(s, i, TS_QUEUED, failure ? "it does not pass with the other tasks' work: the worker "
                                         "mends it" : "merge conflict: the worker resolves it");
}

/* tasks that passed alone can break together: the project gate on the merge
   itself, before the run branch holds it. false: not to be moved */
static bool merged_passes(Sched *s, int i, const char *tip, const char *merged) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    status(s, "gate on the merged branch");
    char *out = NULL, why[400];
    GateResult r = gate_in_checkout(s, t->id, merged, s->plan->gate, &out);
    if (*s->paused || g_abort) {
        free(out);
        return false;
    }
    record_gate(s, t->id, s->plan->gate, r, out);
    bool ok = refs_same(s, why, sizeof why);
    if (!ok) pause_refs(s, why);
    else if (r != GATE_PASS) {
        ok = false;
        Buf b = {0};
        buf_str(&b, "the project gate ");
        buf_str(&b, r == GATE_FAIL ? "failed" : "could not run");
        buf_str(&b, " on the merged branch: ");
        buf_str(&b, s->plan->gate);
        buf_str(&b, "\n");
        size_t len = strlen(out);
        buf_str(&b, len > FAILURE_MAX ? out + len - FAILURE_MAX : out);
        if (b.s) utf8_sanitize(b.s);
        if (r == GATE_FAIL) merge_fix(s, i, tip, b.s ? b.s : "the merged branch does not pass");
        else {
            set_str(&k->failure, b.s);
            set_state(s, i, TS_BLOCKED, b.s);
        }
        free(b.s);
    }
    free(out);
    return ok;
}

/* the task's commit into the run branch */
static void merge_task(Sched *s, int i) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    char ref[96], tip[OID_MAX], why[400];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    if (!refs_same(s, why, sizeof why)) {
        pause_refs(s, why);
        return;
    }
    if (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", ref)) {
        pause_run(s, "the run branch %s is gone", s->branch);
        return;
    }
    if (is_ancestor(s, k->commit, tip)) {
        task_done(s, i);
        return;
    }
    char merged[OID_MAX];
    set_oid(merged, k->commit);
    if (!is_ancestor(s, tip, k->commit)) {
        char *out = NULL, msg[200];
        int code = GIT(s, s->root, &out, "merge-tree", "--write-tree", tip, k->commit);
        if (code == 0 && out) {
            out[strcspn(out, "\n")] = 0;
            snprintf(msg, sizeof msg, "merge %s: %s", t->id, t->title);
            if (!commit_tree(s, out, tip, k->commit, msg, merged)) code = -1;
        }
        free(out);
        if (code == 1) {   /* conflict */
            merge_fix(s, i, tip, NULL);
            return;
        }
        if (code) {
            pause_run(s, "%s: the merge failed: %.300s", t->id, s->giterr);
            return;
        }
        if (!merged_passes(s, i, tip, merged)) return;
    }
    if (checked_out(s, ref)) {
        pause_run(s, "the run branch %s is checked out: switch to another branch", s->branch);
        return;
    }
    if (!ref_move(s, ref, merged)) {
        pause_run(s, "%s: the run branch could not be moved: %.300s", t->id, s->giterr);
        return;
    }
    task_done(s, i);
}

/* T<n>/diff: the snapshot's change, for the owner and the reviewer */
static void save_diff(Sched *s, int i, const char *base, const char *tree) {
    char *out = NULL, file[PATH_MAX];
    if (!GIT(s, s->root, &out, "diff-tree", "-r", "-p", "--no-renames", "--no-ext-diff",
             "--no-textconv", base, tree) && out && task_file(s, i, "diff", file))
        write_state_file(file, out);
    free(out);
}

/* added and removed lines; past the limit for a binary file */
static long diff_lines(Sched *s, const char *a, const char *b) {
    char *out = NULL;
    size_t len = 0;
    long lines = 0;
    if (GITX(s, s->root, NULL, NULL, &out, &len, "diff-tree", "-r", "-z", "--numstat",
             "--no-renames", "--no-ext-diff", "--no-textconv", a, b) || !out)
        lines = LONG_MAX;
    for (size_t at = 0; lines != LONG_MAX && at < len; at += strlen(out + at) + 1) {
        char *end;
        if (out[at] == '-') { lines = LONG_MAX; break; }
        lines += strtol(out + at, &end, 10);
        if (*end == '\t') lines += strtol(end + 1, NULL, 10);
    }
    free(out);
    return lines;
}

static const char *risk_of(Sched *s, int i, const char *base, const char *tree) {
    const PlanTask *t = &s->plan->t[i];
    if (t->risk_high) return "the planner marked it high risk";
    if (t->tries) return "it was retried";
    if (t->review_fixes) return "it was sent back by a review";
    if (plan_owns_config(t)) return "it owns a file the approved commands may rely on";
    if (diff_lines(s, base, tree) > SCHED_LARGE_DIFF) return "the change is large";
    return NULL;
}

/* a conflict marker still in a file of the snapshot */
static bool markers_left(Sched *s, const char *tree, const char *path) {
    char spec[PATH_MAX], *out = NULL;
    snprintf(spec, sizeof spec, "%s:%s", tree, path);
    bool found = false;
    if (!GIT(s, s->root, &out, "cat-file", "blob", spec) && out)
        for (const char *l = out; !found && l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
            found = !strncmp(l, "<<<<<<< ", 8) || !strncmp(l, ">>>>>>> ", 8);
    free(out);
    return found;
}

/* a worker said done: snapshot, owned files, gates, commit, merge */
static void verify(Sched *s, int i) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    char wt[PATH_MAX], tree[OID_MAX], snap[OID_MAX], msg[600];
    bool fixing = *k->tip;
    char base[OID_MAX];
    /* after a merge fix the run tip, also once that commit was sent back */
    set_oid(base, fixing ? k->tip : *k->onto ? k->onto : k->base);
    status(s, "snapshot");
    if (!task_wt(s, i, wt)) return;
    const char *no = snapshot(s, wt, base, t, tree);
    if (no && no != NESTED_REPO && no != OWNED_DIR) {
        pause_run(s, "%s: the snapshot could not be taken: %.300s", t->id, no);
        return;
    }
    if (no) {
        char why[500];
        snprintf(why, sizeof why, "the worktree could not be taken as a snapshot: %.300s", no);
        set_state(s, i, TS_FAILED, why);
        return;
    }
    Changes c;
    if (!drop_provisioned(s, k->base, k->ptree, base, tree) || !changes(s, base, tree, &c)) {
        pause_run(s, "%s: the snapshot could not be compared: %.300s", t->id, s->giterr);
        return;
    }
    save_diff(s, i, base, tree);
    cJSON *seen = ev_new("task_snap", t->id);
    cJSON_AddStringToObject(seen, "base", base);
    cJSON_AddStringToObject(seen, "tree", tree);
    set_oid(k->snap_base, base);
    set_oid(k->snap_tree, tree);
    record(s, seen);
    char outside[500] = "", odd[300] = "";
    for (int n = 0; n < c.n; n++) {
        bool own = false;
        for (int f = 0; f < t->nfiles; f++) own = own || !strcmp(t->files[f], c.v[n].path);
        if (!own) diff_name(outside, sizeof outside, c.v[n].path);
        else if (*c.v[n].mode && strcmp(c.v[n].mode, "100644") && strcmp(c.v[n].mode, "100755"))
            diff_name(odd, sizeof odd, c.v[n].path);
    }
    changes_free(&c);
    if (*outside || *odd) {
        snprintf(msg, sizeof msg, "%s: %.500s",
                 *outside ? "it changed files outside its own" : "not a plain file",
                 *outside ? outside : odd);
        utf8_sanitize(msg);
        set_state(s, i, TS_FAILED, msg);
        return;
    }
    for (int f = 0; fixing && f < t->nfiles; f++)
        if (markers_left(s, tree, t->files[f])) {
            set_state(s, i, TS_FAILED, "conflict markers are left after the merge fix");
            return;
        }

    snprintf(msg, sizeof msg, "%s: %s", t->id, t->title);
    if (!commit_tree(s, tree, base, NULL, "flywheel snapshot", snap)) {
        pause_run(s, "%s: git cannot make a commit: %.300s", t->id, s->giterr);
        return;
    }
    const char *const gates[] = {t->acceptance, s->plan->gate};
    for (int g = 0; g < 2; g++) {
        char *out = NULL;
        GateResult r = gate_in_checkout(s, t->id, snap, gates[g], &out);
        if (*s->paused || g_abort) {
            free(out);
            return;
        }
        record_gate(s, t->id, gates[g], r, out);
        if (!task_refs_ok(s, i)) {
            free(out);
            return;
        }
        if (r != GATE_PASS) {
            Buf b = {0};
            buf_str(&b, g ? "the project gate " : "the acceptance check ");
            buf_str(&b, r == GATE_FAIL ? "failed: " : "could not run: ");
            buf_str(&b, gates[g]);
            buf_str(&b, "\n");
            buf_str(&b, out);
            free(out);
            if (r == GATE_FAIL) attempt_failed(s, i, b.s);
            else {   /* the owner's to mend: no retry used */
                utf8_sanitize(b.s);
                set_state(s, i, TS_BLOCKED, b.s);
            }
            free(b.s);
            return;
        }
        free(out);
    }

    /* exactly the tree that passed */
    char commit[OID_MAX], ref[32];
    if (!commit_tree(s, tree, fixing ? k->commit : base, fixing ? base : NULL, msg, commit)) {
        pause_run(s, "%s: git cannot make a commit: %.300s", t->id, s->giterr);
        return;
    }
    const char *review = risk_of(s, i, base, tree);
    cJSON *ev = ev_new("task_commit", t->id);
    cJSON_AddStringToObject(ev, "commit", commit);
    cJSON_AddStringToObject(ev, "plan", s->hash);
    cJSON_AddStringToObject(ev, "tree", tree);
    cJSON_AddStringToObject(ev, "base", base);
    cJSON_AddStringToObject(ev, "review", review ? review : "");
    if (!record(s, ev)) return;
    task_ref(s, i, ref);
    if (!ref_move(s, ref, commit)) {
        pause_run(s, "%s: its branch could not be moved: %.300s", t->id, s->giterr);
        return;
    }
    commit_keep(k, commit, review);
    set_str(&k->failure, NULL);
    if (review) set_state(s, i, TS_REVIEW, review);
    else merge_task(s, i);
}

/* ---------- the engine ---------- */

static void engine_reset(Sched *s) {
    s->busy_until = s->down_until = s->failed_at = s->swap_since = 0;
    s->down = s->unreachable = s->cap_asked = s->cap_again = false;
    s->fails = 0;
}

static bool same_endpoint(const Sched *s, Role r) {
    const char *a = s->endpoint[r], *b = s->endpoint[ROLE_WORKER];
    return a && b && !strcmp(a, b);
}

/* a request of role r is about to go out: the engine swaps if it last
   generated with another model */
static void engine_asked(Sched *s, Role r) {
    if (!s->model[r] || !*s->served || !same_endpoint(s, r) || s->swap_since
        || !strncmp(s->model[r], s->served, sizeof s->served - 1)) return;
    s->swap_since = mono_now();
    s->swap_role = r;
}

/* tokens of role r are coming */
static void engine_generates(Sched *s, Role r) {
    if (!same_endpoint(s, r)) return;
    if (s->model[r]) snprintf(s->served, sizeof s->served, "%s", s->model[r]);
    s->swap_since = 0;
    if (r == ROLE_WORKER) s->down = s->unreachable = false;
    /* an engine still loading may have failed the question: once more */
    if (!s->cap && !s->cap_again) {
        s->cap_again = true;
        s->cap_asked = false;
    }
}

/* a worker sends its request again: why, and how long it waits */
static void engine_wait(Sched *s, const cJSON *ev) {
    const cJSON *st = cJSON_GetObjectItemCaseSensitive(ev, "status");
    const cJSON *secs = cJSON_GetObjectItemCaseSensitive(ev, "seconds");
    int status_code = cJSON_IsNumber(st) ? st->valueint : 0;
    int wait = cJSON_IsNumber(secs) && secs->valueint > 0 && secs->valueint <= 3600
               ? secs->valueint : 1;
    double until = mono_now() + wait;
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ev, "loading"))) {
        if (!s->swap_since) {
            s->swap_since = mono_now();
            s->swap_role = ROLE_WORKER;
        }
        if (until > s->busy_until) s->busy_until = until;
    } else if (status_code == 503) {
        if (until > s->busy_until) s->busy_until = until;
    } else {
        s->down = true;
        s->unreachable = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ev, "down"));
        if (until > s->down_until) s->down_until = until;
    }
}

/* the engine failed a worker, or did not answer: no task's fault. The next
   start waits, longer each time; what began before the last count belongs to
   that outage. Too many in a row pause the run */
static void engine_failed(Sched *s, double since, bool busy, const char *what) {
    s->cap_asked = false;
    if (since < s->failed_at) return;
    if (++s->fails >= SCHED_ENGINE_TRIES) {
        pause_run(s, "%.500s", what);
        return;
    }
    int wait = s->opt.engine_retry_s;
    for (int n = 1; n < s->fails && wait < SCHED_ENGINE_RETRY_MAX; n++) wait *= 2;
    if (wait > SCHED_ENGINE_RETRY_MAX) wait = SCHED_ENGINE_RETRY_MAX;
    s->failed_at = mono_now();
    double until = s->failed_at + wait;
    if (busy) {
        if (until > s->busy_until) s->busy_until = until;
    } else {
        s->down = true;
        if (until > s->down_until) s->down_until = until;
    }
}

/* GET path of the workers' server (its endpoint without /v1) */
static cJSON *engine_get(Sched *s, const char *path) {
    const char *e = s->endpoint[ROLE_WORKER];
    if (!e) return NULL;
    size_t n = strlen(e);
    while (n && e[n - 1] == '/') n--;
    if (n >= 3 && !strncmp(e + n - 3, "/v1", 3)) n -= 3;
    char url[1024];
    if (snprintf(url, sizeof url, "%.*s%s", (int)n, e, path) >= (int)sizeof url) return NULL;
    char *body = http_get_url(url);
    cJSON *j = body ? cJSON_Parse(body) : NULL;
    free(body);
    return j;
}

/* how many requests the engine serves at once: Splash says it in /status,
   llama.cpp in /props. A server that answers neither sets no cap. false: it
   did not answer at all */
static bool ask_cap(Sched *s) {
    cJSON *j = engine_get(s, "/status");
    if (!j && http_unreachable) return false;
    const cJSON *n = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(j, "memory_plan"),
                                         "budget"), "concurrent_requests");
    int cap = cJSON_IsNumber(n) && n->valueint > 0 ? n->valueint : 0;
    cJSON_Delete(j);
    if (!cap) {
        j = engine_get(s, "/props");
        if (!j && http_unreachable) return false;
        n = cJSON_GetObjectItemCaseSensitive(j, "total_slots");
        cap = cJSON_IsNumber(n) && n->valueint > 0 ? n->valueint : 0;
        cJSON_Delete(j);
    }
    s->cap = cap;
    s->lanes = cap && cap < s->setting ? cap : s->setting;
    return true;
}

/* a new worker may be sent to the engine now. Asks what has to be asked */
static bool engine_ready(Sched *s) {
    double now = mono_now();
    if (now < s->busy_until || (s->down && now < s->down_until)) return false;
    bool running = false;
    for (int n = 0; n < LANES_MAX; n++) running = running || s->lane[n].task >= 0;
    bool probe = s->down && s->unreachable && !running;
    bool cap = s->setting > 1 && !s->cap_asked;
    if (!probe && !cap) return true;
    bool answers = true;
    if (probe) {
        cJSON_Delete(engine_get(s, "/v1/models"));
        answers = !http_unreachable;
        if (answers) s->down = s->unreachable = false;
    }
    if (answers && cap) answers = s->cap_asked = ask_cap(s);
    if (answers) return true;
    char what[600];
    snprintf(what, sizeof what, "the engine does not answer: %.500s", s->endpoint[ROLE_WORKER]);
    s->unreachable = true;
    engine_failed(s, now, false, what);
    return false;
}

/* ---------- workers ---------- */

static void lane_clear(Lane *l) {
    free(l->carried.v);
    free(l->live.v);
    cJSON_Delete(l->question);
    memset(l, 0, sizeof *l);
    l->task = -1;
}

static void lane_events(Sched *s, Lane *l) {
    cJSON *all = worker_events_read(l->transcript, &l->at);
    const cJSON *ev;
    cJSON_ArrayForEach(ev, all) {
        const char *e = str_of(ev, "e");
        if (!strcmp(e, "run_start")) steer_delivered(s, l->carried.v, l->carried.n);
        else if (!strcmp(e, "steer_ack")) {
            const cJSON *line = cJSON_GetObjectItemCaseSensitive(ev, "line");
            if (cJSON_IsNumber(line) && line->valueint >= 1 && line->valueint <= l->live.n)
                steer_delivered(s, &l->live.v[line->valueint - 1], 1);
        } else if (!strcmp(e, "question") && !l->question) l->question = cJSON_Duplicate(ev, true);
        else if (!strcmp(e, "engine_wait")) engine_wait(s, ev);
        else if (!strcmp(e, "first_token") || !strcmp(e, "turn_end")) engine_generates(s, ROLE_WORKER);
        else if (!strcmp(e, "run_end")) {
            char file[PATH_MAX];
            snprintf(l->finish, sizeof l->finish, "%s", str_of(ev, "finish"));
            if (task_file(s, l->task, "summary", file)) write_state_file(file, str_of(ev, "summary"));
        }
        if (s->ui.on_worker) s->ui.on_worker(s->plan->t[l->task].id, ev, s->ui.ud);
    }
    cJSON_Delete(all);
}

static void stop_lanes(Sched *s) {
    for (int n = 0; n < LANES_MAX; n++) {
        Lane *l = &s->lane[n];
        if (l->task < 0) continue;
        int i = l->task;
        bool ok = worker_stop(l->pid, l->start, NULL);
        while (waitpid(l->pid, NULL, ok ? 0 : WNOHANG) < 0 && errno == EINTR) {}
        lane_events(s, l);
        lane_clear(l);
        if (ok) set_state(s, i, TS_QUEUED, "stopped");
        else set_state(s, i, TS_PAUSED, "its processes could not all be stopped");
    }
}

static char *brief(Sched *s, int i, const char *wt, Ids *carried) {
    const PlanTask *t = &s->plan->t[i];
    const Task *k = &s->t[i];
    Buf b = {0};
    buf_str(&b, "Task ");
    buf_str(&b, t->id);
    buf_str(&b, ": ");
    buf_str(&b, t->title);
    buf_str(&b, "\n\nObjective:\n");
    buf_str(&b, t->objective);
    buf_str(&b, "\n\nFiles you own (change, create or delete no other file):\n");
    for (int f = 0; f < t->nfiles; f++) {
        buf_str(&b, "- ");
        buf_str(&b, t->files[f]);
        buf_str(&b, "\n");
    }
    buf_str(&b, "\nChecked after you finish, in a clean checkout, both must exit 0:\n- ");
    buf_str(&b, t->acceptance);
    buf_str(&b, "\n- ");
    buf_str(&b, s->plan->gate);
    buf_str(&b, "\n");
    if (cJSON_GetArraySize(k->answers)) {
        buf_str(&b, "\nAnswers from the owner to earlier questions:\n");
        const cJSON *a;
        cJSON_ArrayForEach(a, k->answers) {
            buf_str(&b, "- ");
            buf_str(&b, str_of(a, "question"));
            buf_str(&b, "\n  Answer: ");
            buf_str(&b, str_of(a, "answer"));
            buf_str(&b, "\n");
        }
    }
    for (int from = 0; from < 2; from++) {   /* the owner's, then the reviewer's */
        bool any = false;
        for (int n = 0; n < s->nsteers; n++) {
            const Steer *m = &s->steers[n];
            if (m->done || m->review != from || strcmp(m->task, t->id)) continue;
            if (!any)
                buf_str(&b, from ? "\nA second reviewer of your change asks (your change is still in "
                                   "these files):\n" : "\nMessages from the owner:\n");
            any = true;
            buf_str(&b, "- ");
            buf_str(&b, m->text);
            buf_str(&b, "\n");
            ids_add(carried, m->id);
        }
    }
    char names[800] = "";
    if (*k->tip) unmerged_names(s, wt, names, sizeof names);
    if (*k->tip && !*names && k->failure) {
        buf_str(&b, "\nYour change passed alone. With the other tasks' work merged in (it is in "
                    "these files now) the checks do not pass. Fix it in your own files, and do not "
                    "run git add or commit:\n");
        buf_str(&b, k->failure);
        buf_str(&b, "\n");
    } else if (*k->tip) {
        buf_str(&b, "\nYour change was committed, and merging the other tasks' work into it left "
                    "conflicts in: ");
        buf_str(&b, *names ? names : "your files");
        buf_str(&b, "\nEdit those files so that both changes are kept and no conflict marker is "
                    "left. Do not run git add or commit.\n");
    } else if (k->failure) {
        buf_str(&b, "\nYour previous attempt did not pass. Fix it:\n");
        buf_str(&b, k->failure);
        buf_str(&b, "\n");
    }
    char *map = planner_repo_map(wt, MAP_BUDGET);
    buf_str(&b, "\nProject files:\n");
    buf_str(&b, map);
    free(map);
    buf_str(&b, "\nWhen done, reply DONE followed by a summary of at most 300 tokens.\n");
    if (b.bad) {
        free(b.s);
        return NULL;
    }
    utf8_sanitize(b.s);
    return b.s;
}

/* the child waits until the parent has written down who it is: no worker runs
   that a later life could not find and sweep */
static bool spawn_worker(Sched *s, Lane *l, int i, const char *const *argv, const char *log) {
    int go[2];
    if (pipe(go)) return false;
    fcntl(go[1], F_SETFD, FD_CLOEXEC);
    int fd = open(log, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    pid_t pid = fd >= 0 && devnull >= 0 ? fork() : -1;
    if (pid == 0) {
        setpgid(0, 0);   /* the terminal's ^C goes to the parent, which forwards it */
        close(go[1]);
        char c;
        ssize_t n;
        while ((n = read(go[0], &c, 1)) < 0 && errno == EINTR) {}
        if (n != 1) _exit(WORKER_EXIT_REFUSED);
        close(go[0]);
        dup2(devnull, 0);
        dup2(fd, 1);
        dup2(fd, 2);
        execv(s->bin, (char *const *)argv);
        _exit(127);
    }
    close(go[0]);
    if (fd >= 0) close(fd);
    if (devnull >= 0) close(devnull);
    unsigned long long start = pid > 0 ? fw_proc_start(pid) : 0;
    const char *id = s->plan->t[i].id;
    bool ok = start && worker_keep(s, id, pid, start) && run_worker(s->run, id, pid)
              && write(go[1], "g", 1) == 1;
    close(go[1]);
    if (!ok && pid > 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    if (ok) {
        l->pid = pid;
        l->start = start;
    }
    return ok;
}

static bool had_worker(const Sched *s, const char *id) {
    for (int w = 0; w < s->nworkers; w++)
        if (!strcmp(s->workers[w].task, id)) return true;
    return false;
}

static void start_worker(Sched *s, Lane *l, int i) {
    PlanTask *t = &s->plan->t[i];
    char wt[PATH_MAX], bf[PATH_MAX], log[PATH_MAX], grants[PATH_MAX];
    if (!task_wt(s, i, wt) || !task_file(s, i, "brief.md", bf)
        || !task_file(s, i, "output.log", log) || !task_file(s, i, "grants.json", grants)
        || !task_file(s, i, "transcript.jsonl", l->transcript)
        || !task_file(s, i, "steer.jsonl", l->steer)) {
        pause_run(s, "%s: the run directory cannot be used", t->id);
        return;
    }
    struct stat st;
    l->at = lstat(l->transcript, &st) ? 0 : st.st_size;
    /* the worker cannot write the index, and git diff-files never refreshes it in
       memory: a file that was only touched (setup, a checkout) would read as
       changed for the whole run. The parent refreshes it here. Not fatal. */
    if (!programs_still_off(s)) return;
    GIT(s, wt, NULL, "update-index", "-q", "--refresh");
    char *text = brief(s, i, wt, &l->carried);
    bool ok = text && write_state_file(bf, text) && write_state_file(l->steer, "");
    free(text);

    char turns[16], wall[16], cmd[16];
    const char *argv[40];
    int n = 0;
    argv[n++] = s->bin;
    argv[n++] = "--worker";
    /* its project instructions come from here, not from what it can edit */
    argv[n++] = "--start-at";
    argv[n++] = s->start_at;
    argv[n++] = "-C";
    argv[n++] = wt;
    argv[n++] = "-f";
    argv[n++] = bf;
    argv[n++] = "--transcript";
    argv[n++] = l->transcript;
    argv[n++] = "--steer";
    argv[n++] = l->steer;
    if (!lstat(grants, &st)) {
        argv[n++] = "--grants";
        argv[n++] = grants;
    }
    if (had_worker(s, t->id)) argv[n++] = "--resumed";
    const struct { const char *flag; int v; char *s; } nums[] = {
        {"-T", s->opt.max_turns, turns}, {"-W", s->opt.wall_s, wall},
        {"-t", s->opt.cmd_timeout_s, cmd}};
    for (int k = 0; k < 3; k++)
        if (nums[k].v > 0) {
            snprintf(nums[k].s, 16, "%d", nums[k].v);
            argv[n++] = nums[k].flag;
            argv[n++] = nums[k].s;
        }
    argv[n++] = "--role";
    argv[n++] = "worker";
    char maxtok[16];
    if (g_cfg.max_tokens > 0) {
        snprintf(maxtok, sizeof maxtok, "%d", g_cfg.max_tokens);
        argv[n++] = "--max-tokens";
        argv[n++] = maxtok;
    }
    if (g_cfg.localhost_net) argv[n++] = "--allow-localhost";
    if (g_cfg.endpoint_flag) {
        argv[n++] = "-e";
        argv[n++] = g_cfg.endpoint;
    }
    if (g_cfg.model_flag) {
        argv[n++] = "-m";
        argv[n++] = g_cfg.model;
    }
    argv[n] = NULL;

    l->task = i;
    l->started = mono_now();
    t->slot = (int)(l - s->lane) + 1;
    set_state(s, i, TS_RUNNING, NULL);
    if (!ok || *s->paused || !spawn_worker(s, l, i, argv, log)) {
        lane_clear(l);
        set_state(s, i, TS_QUEUED, NULL);
        pause_run(s, "%s: the worker could not be started", t->id);
    } else engine_asked(s, ROLE_WORKER);
}

/* makes the task's branch and worktree at the run tip, provisions it and keeps
   what that left there. With the network granted to setup the worktree is at the
   start commit until setup is over. false: the task is blocked or the run paused */
static bool make_worktree(Sched *s, int i) {
    if (!programs_still_off(s)) return false;
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    char wt[PATH_MAX], ref[32], run[96], tip[OID_MAX];
    task_ref(s, i, ref);
    snprintf(run, sizeof run, "refs/heads/%s", s->branch);
    if (!task_wt(s, i, wt)) return false;
    struct stat st;
    if (k->tree) {   /* left half made: no worker has run in it */
        if (!branch_at(s, ref, k->base)) {
            pause_run(s, "the branch %s has commits the run did not make", ref + 11);
            return false;
        }
        remove_checkout(s, wt);
        if (*ref_val(s->refs, ref) && !ref_move(s, ref, "")) {
            pause_run(s, "%s: its old branch could not be removed: %.300s", t->id, s->giterr);
            return false;
        }
    }
    const cJSON *r;
    cJSON_ArrayForEach(r, s->refs)
        if (!strcasecmp(r->string, ref)) {
            pause_run(s, "the branch %s already exists", ref + 11);
            return false;
        }
    if (!lstat(wt, &st)) {
        pause_run(s, "%.400s already exists", wt);
        return false;
    }
    if (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", run)) {
        pause_run(s, "the run branch %s is gone", s->branch);
        return false;
    }
    cJSON *made = ev_new("task_tree", t->id);
    cJSON_AddStringToObject(made, "base", tip);
    if (!record(s, made)) return false;
    tree_keep(k);
    set_oid(k->base, tip);
    bool net = net_setup(s);
    if (!ref_move(s, ref, tip)
        || (net ? GIT(s, s->root, NULL, "worktree", "add", "-q", "-f", "--detach", wt, s->start_at)
                : GIT(s, s->root, NULL, "worktree", "add", "-q", "-f", wt, ref + 11))) {
        pause_run(s, "%s: no worktree: %.300s", t->id, s->giterr);
        return false;
    }
    /* its git directory, named before the setup command can touch the checkout */
    char admin[PATH_MAX], gitdir[PATH_MAX + 16], tree[PATH_MAX + 16], under[PATH_MAX + 16];
    snprintf(under, sizeof under, "%s/worktrees/", s->common);
    if (!LINE(s, wt, admin, sizeof admin, "rev-parse", "--absolute-git-dir")
        || strncmp(admin, under, strlen(under))) {
        pause_run(s, "%s: no worktree: %.300s", t->id, *s->giterr ? s->giterr : "its git directory");
        return false;
    }
    /* every git command of the parent in this worktree names it from now on */
    cJSON *named = ev_new("task_admin", t->id);
    cJSON_AddStringToObject(named, "admin", admin);
    if (!record(s, named)) return false;
    snprintf(k->admin, sizeof k->admin, "%s", admin);
    status(s, "provisioning");
    char *why = NULL;
    GateResult made_ok = provision(s, wt, &why);
    if (made_ok != GATE_PASS) {
        if (!*s->paused && !g_abort) {
            utf8_sanitize(why);
            /* a setup that fails is an attempt, and the next brief has what it printed */
            if (made_ok == GATE_FAIL) attempt_failed(s, i, why);
            else set_state(s, i, TS_BLOCKED, why);
        }
        free(why);
        return false;
    }
    free(why);
    if (net) {
        snprintf(gitdir, sizeof gitdir, "--git-dir=%s", admin);
        snprintf(tree, sizeof tree, "--work-tree=%s", wt);
        if (GIT(s, wt, NULL, gitdir, tree, "checkout", "-q", "-f", ref + 11, "--")) {
            pause_run(s, "%s: its branch could not be checked out after setup: %.300s", t->id,
                      s->giterr);
            return false;
        }
    }
    char ptree[OID_MAX];
    const char *no = snapshot(s, wt, tip, t, ptree);
    if (no) {
        pause_run(s, "%s: the provisioned worktree cannot be read: %.300s", t->id, no);
        return false;
    }
    set_oid(k->ptree, ptree);
    cJSON *ev = ev_new("task_base", t->id);
    cJSON_AddStringToObject(ev, "base", tip);
    cJSON_AddStringToObject(ev, "ptree", ptree);
    /* what git ignores there now is ours: setup made it. Too many to list: none is */
    cJSON *ign = wt_ignored(s, wt);
    if (ign && cJSON_GetArraySize(ign) <= IGNORED_MAX) {
        cJSON_Delete(k->pign);
        k->pign = cJSON_Duplicate(ign, true);
        cJSON_AddItemToObject(ev, "ignored", ign);
    } else cJSON_Delete(ign);
    return record(s, ev) && task_refs_ok(s, i);
}

static void start_task(Sched *s, Lane *l, int i) {
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    if (!approved(s)) return;
    if (!task_sweep(s, i)) {
        set_state(s, i, TS_PAUSED, "processes of an earlier worker could not be stopped");
        pause_run(s, "%s: processes of an earlier worker could not be stopped", t->id);
        return;
    }
    if (!refs_record(s)) return;
    if (!k->tree || !*k->ptree) {
        if (!make_worktree(s, i)) return;
    } else {
        /* a crash between writing the commit down and moving the branch */
        char ref[32], at[OID_MAX];
        task_ref(s, i, ref);
        const char *was = *k->was_commit ? k->was_commit : k->base;
        if (*k->commit && LINE(s, s->root, at, sizeof at, "rev-parse", "--verify", "-q", ref)
            && strcmp(at, k->commit) && !strcmp(at, was)) {
            set_oid(k->commit, k->was_commit);
            set_oid(k->tip, k->was_tip);
            set_str(&k->review, NULL);
        }
        if (!task_refs_ok(s, i)) return;
    }
    if (*k->commit && !*k->tip) {   /* committed before: nothing for a worker */
        if (k->review) set_state(s, i, TS_REVIEW, k->review);
        else merge_task(s, i);
        return;
    }
    if (*k->tip) {
        char unfit[400];
        int started = merge_start(s, i, unfit, sizeof unfit);
        if (!started) pause_run(s, "%s: the merge could not be started: %.300s", t->id, s->giterr);
        if (started < 0) {
            utf8_sanitize(unfit);
            set_state(s, i, TS_FAILED, unfit);
        }
        if (started != 1) return;
    }
    start_worker(s, l, i);
}

/* the whole question, malloc'd */
static char *question_text(const cJSON *q) {
    const char *kind = str_of(q, "kind");
    Buf b = {0};
    if (!strcmp(kind, "network")) {
        buf_str(&b, "network for: ");
        buf_str(&b, str_of(q, "command"));
    } else if (!strcmp(kind, "outside_write")) {
        buf_str(&b, "a write outside the project: ");
        buf_str(&b, str_of(q, "path"));
        buf_str(&b, " (");
        buf_str(&b, str_of(q, "reason"));
        buf_str(&b, ")");
    } else buf_str(&b, str_of(q, "text"));
    if (b.bad) {
        free(b.s);
        return NULL;
    }
    if (b.s) utf8_sanitize(b.s);
    return b.s;
}

static void worker_gone(Sched *s, Lane *l, int status_word) {
    int i = l->task;
    PlanTask *t = &s->plan->t[i];
    int code = WIFEXITED(status_word) ? WEXITSTATUS(status_word) : -1;
    char finish[256];
    snprintf(finish, sizeof finish, "%s", l->finish);
    cJSON *q = l->question;
    l->question = NULL;
    double started = l->started;
    lane_clear(l);

    /* nothing of it may still be writing when the snapshot is taken */
    if (!task_sweep(s, i)) {
        set_state(s, i, TS_PAUSED, "its processes could not all be stopped");
        pause_run(s, "%s: processes of its worker could not be stopped", t->id);
    } else if (!task_refs_ok(s, i)) {
        set_state(s, i, TS_PAUSED, "refs changed while it ran");
    } else if (code == WORKER_EXIT_WAITING && q) {
        cJSON_Delete(s->t[i].question);
        s->t[i].question = q;
        cJSON *ev = ev_new("task_question", t->id);
        cJSON_AddItemToObject(ev, "question", cJSON_Duplicate(q, true));
        record(s, ev);
        char *text = question_text(q), line[600];
        snprintf(line, sizeof line, "%s", text ? text : "");
        utf8_sanitize(line);
        free(text);
        set_state(s, i, TS_QUESTION, line);
        q = NULL;
    } else if (code == WORKER_EXIT_REFUSED || code == 127) {
        set_state(s, i, TS_QUEUED, "the worker did not start");
        pause_run(s, "%s: the worker did not start: see %s/output.log", t->id, t->id);
    } else if (!strncmp(finish, "error:", 6)) {
        /* the engine, not the task: no retry used. What may pass is waited out,
           the rest is the owner's */
        set_state(s, i, TS_QUEUED, finish);
        char what[400];
        snprintf(what, sizeof what, "%s: %.300s", t->id, finish);
        if (chat_error_transient(finish + 6))
            engine_failed(s, started, strstr(finish, "status 503"), what);
        else pause_run(s, "%s", what);
    } else if (code != WORKER_EXIT_DONE) {
        char why[400];
        snprintf(why, sizeof why, "the previous run ended without finishing (%s)",
                 *finish ? finish : "it died");
        attempt_failed(s, i, why);
    } else {
        s->fails = 0;   /* the engine saw a whole run through */
        verify(s, i);
    }
    cJSON_Delete(q);
}

/* may_gate false: a worker that finished its task stays unreaped, in its lane,
   for a step: what follows it is gates and a merge */
static void poll_lane(Sched *s, Lane *l, bool may_gate) {
    lane_events(s, l);
    int st = 0;
    if (!may_gate) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        if (waitid(P_PID, (id_t)l->pid, &info, WEXITED | WNOHANG | WNOWAIT) || !info.si_pid) return;
        lane_events(s, l);
        if (info.si_code == CLD_EXITED && info.si_status == WORKER_EXIT_DONE
            && strncmp(l->finish, "error:", 6)) {
            l->finished = true;
            return;
        }
    }
    pid_t w = waitpid(l->pid, &st, WNOHANG);
    if (w == 0 || (w < 0 && errno == EINTR)) return;
    if (w < 0) st = 0x100;   /* reaped by someone else: not known to be done */
    lane_events(s, l);
    worker_gone(s, l, st);
}

/* ---------- the run ---------- */

/* commits made under another plan: its owned files, gates and risk may not be
   this one's. The task's branch goes back to its base and it is done again */
static void drop_stale(Sched *s) {
    for (int i = 0; i < s->plan->n && !*s->paused; i++) {
        PlanTask *t = &s->plan->t[i];
        Task *k = &s->t[i];
        if (!k->stale || !*k->commit || t->state == TS_DONE) continue;
        char ref[32], wt[PATH_MAX], head[300];
        struct stat st;
        task_ref(s, i, ref);
        bool there = task_wt(s, i, wt) && !lstat(wt, &st);
        if (there && (!LINE(s, wt, head, sizeof head, "symbolic-ref", "-q", "HEAD")
                      || strcmp(head, ref))) {
            s->refs_moved = true;
            pause_run(s, "%s: its worktree HEAD is not where the parent left it", t->id);
        } else if (!ref_move(s, ref, k->base)
                   /* the index follows; a merge fix's files hold others' work */
                   || (there && GIT(s, wt, NULL, "reset", "-q",
                                    *k->tip || *k->was_tip || *k->onto ? "--hard" : "--mixed"))) {
            pause_run(s, "%s: its old commit could not be dropped: %.300s", t->id, s->giterr);
        } else if (record(s, ev_new("task_reset", t->id))) {
            commit_drop(k);
            k->onto[0] = 0;
            set_state(s, i, TS_QUEUED, "the plan changed: done again");
        }
    }
}

static bool deps_done(const Sched *s, int i) {
    for (int j = 0; j < s->plan->n; j++)
        if ((s->plan->t[i].deps >> j & 1) && s->plan->t[j].state != TS_DONE) return false;
    return true;
}

/* the running task that has a file of it, or a directory above or below; -1 */
static int files_clash(const Sched *s, int i) {
    const PlanTask *a = &s->plan->t[i];
    for (int n = 0; n < LANES_MAX; n++) {
        if (s->lane[n].task < 0) continue;
        const PlanTask *b = &s->plan->t[s->lane[n].task];
        for (int x = 0; x < a->nfiles; x++)
            for (int y = 0; y < b->nfiles; y++) {
                size_t la = strlen(a->files[x]), lb = strlen(b->files[y]), m = la < lb ? la : lb;
                if (!strncasecmp(a->files[x], b->files[y], m)
                    && (la == lb || (la < lb ? b->files[y][m] : a->files[x][m]) == '/'))
                    return s->lane[n].task;
            }
    }
    return -1;
}

/* the first task that may start and is not in skip (a bit per task); -1 */
static int next_task(const Sched *s, unsigned long long skip) {
    for (int i = 0; i < s->plan->n; i++)
        if (!(skip >> i & 1) && s->plan->t[i].state == TS_QUEUED && deps_done(s, i)
            && files_clash(s, i) < 0) return i;
    return -1;
}

static bool lanes_busy(const Sched *s) {
    for (int n = 0; n < LANES_MAX; n++)
        if (s->lane[n].task >= 0) return true;
    return false;
}

/* lanes with a worker, planner or reviewer */
static int lanes_used(const Sched *s) {
    int used = 0;
    for (int n = 0; n < LANES_MAX; n++) used += s->lane[n].task >= 0 && !s->lane[n].finished;
    for (int r = 0; r < ROLE_COUNT; r++) used += s->held[r];
    return used;
}

/* why a lane has no request */
static void idle_why(const Sched *s, char *why, size_t cap) {
    const Plan *p = s->plan;
    if (*s->paused) {
        snprintf(why, cap, "paused: %.180s", s->paused);
        utf8_sanitize(why);
        return;
    }
    double full = s->busy_until - mono_now();
    if (full > 0) {
        snprintf(why, cap, "the engine is full: next try in %ds", secs_up(full));
        return;
    }
    int ready = next_task(s, 0);
    if (ready >= 0) {
        snprintf(why, cap, "%s starts next", p->t[ready].id);
        return;
    }
    for (int i = 0; i < p->n; i++) {
        if (p->t[i].state != TS_QUEUED || deps_done(s, i)) continue;
        int d = 0;
        while (!(p->t[i].deps >> d & 1) || p->t[d].state == TS_DONE) d++;
        size_t at = 0;
        int count = 0;
        for (int j = i; j < p->n && at + 40 < cap; j++)
            if (p->t[j].state == TS_QUEUED && (p->t[j].deps >> d & 1)) {
                at += (size_t)snprintf(why + at, cap - at, "%s ", p->t[j].id);
                count++;
            }
        snprintf(why + at, cap - at, "%s on %s", count > 1 ? "wait" : "waits", p->t[d].id);
        return;
    }
    for (int i = 0; i < p->n; i++) {
        int other = p->t[i].state == TS_QUEUED ? files_clash(s, i) : -1;
        if (other < 0) continue;
        snprintf(why, cap, "%s waits on %s (same files)", p->t[i].id, p->t[other].id);
        return;
    }
    for (int i = 0; i < p->n; i++) {
        TaskState st = p->t[i].state;
        if (st != TS_QUESTION && st != TS_FAILED && st != TS_BLOCKED && st != TS_REVIEW
            && st != TS_PAUSED) continue;
        snprintf(why, cap, "%s needs you", p->t[i].id);
        return;
    }
    snprintf(why, cap, "no task left");
}

static int task_index(const Sched *s, const char *id);

static void engine_tell(Sched *s) {
    if (!lanes_used(s)) s->swap_since = 0;   /* nothing asks for a model */
    if (!s->ui.on_engine) return;
    SchedEngine e;
    memset(&e, 0, sizeof e);
    e.lanes = s->lanes;
    e.busy = lanes_used(s);
    e.role = ROLE_NONE;
    if (!*s->paused && s->down) {
        e.state = ENGINE_DOWN;
        e.secs = secs_up(s->down_until - mono_now());
    } else if (!*s->paused && s->swap_since) {
        e.state = ENGINE_SWAPPING;
        e.secs = (int)(mono_now() - s->swap_since);
        e.role = s->swap_role;
    } else if (e.busy >= e.lanes) e.state = ENGINE_ALL_BUSY;
    else {
        e.state = ENGINE_LANE_IDLE;
        idle_why(s, e.why, sizeof e.why);
    }
    if (s->told && !memcmp(&e, &s->engine, sizeof e)) return;
    memcpy(&s->engine, &e, sizeof e);
    s->told = true;
    s->ui.on_engine(&s->engine, s->ui.ud);
}

void sched_role(Sched *s, Role role, SchedRoleStep step) {
    if (role <= ROLE_NONE || role >= ROLE_COUNT) return;
    if (step == SCHED_ROLE_BEGIN) {
        s->held[role] = true;
        engine_asked(s, role);
    } else if (step == SCHED_ROLE_TOKEN) engine_generates(s, role);
    else s->held[role] = false;
    engine_tell(s);
}

/* the first task whose commit the second review has not seen; -1 */
static int unreviewed(const Sched *s) {
    for (int i = 0; i < s->plan->n; i++) {
        const Task *k = &s->t[i];
        if (s->plan->t[i].state == TS_REVIEW && *k->commit && strcmp(k->unreviewed, k->commit)
            && strcmp(str_of(k->verdict, "commit"), k->commit)) return i;
    }
    return -1;
}

/* commits that wait for nothing but the merge: they need no lane */
static void merge_waiting(Sched *s) {
    for (int i = 0; i < s->plan->n && !*s->paused && !g_abort; i++) {
        Task *k = &s->t[i];
        char ref[32], at[OID_MAX];
        task_ref(s, i, ref);
        if (s->plan->t[i].state != TS_QUEUED || !*k->commit || *k->tip || k->review
            || !deps_done(s, i)
            || !LINE(s, s->root, at, sizeof at, "rev-parse", "--verify", "-q", ref)
            || strcmp(at, k->commit)) continue;
        if (approved(s) && task_sweep(s, i) && refs_record(s) && task_refs_ok(s, i)) merge_task(s, i);
    }
}

/* its start makes at most a worktree and a worker: no setup command, no merge */
static bool starts_bare(const Sched *s, int i) {
    const Task *k = &s->t[i];
    return !*k->commit && !*k->tip && (!s->plan->setup || (k->tree && *k->ptree));
}

/* queued tasks into free lanes; bare: only those that need no gate to start */
static void start_ready(Sched *s, bool bare) {
    unsigned long long tried = 0;   /* each task once a step */
    while (!*s->paused && !g_abort) {
        int i = next_task(s, tried);
        int kept = s->opt.reviewer && unreviewed(s) >= 0;
        if (i < 0 || !engine_ready(s) || lanes_used(s) + kept >= s->lanes) break;
        int n = 0;
        while (n < LANES_MAX && s->lane[n].task >= 0) n++;
        if (n == LANES_MAX) break;
        tried |= 1ULL << i;
        if (!bare || starts_bare(s, i)) start_task(s, &s->lane[n], i);
    }
}

static SchedStatus run_step(Sched *s) {
    if (s->undone) return SCHED_DONE;
    if (g_abort && !*s->paused) pause_run(s, "stopped");
    if (*s->paused) {
        if (lanes_busy(s)) stop_lanes(s);   /* paused by a failed write */
        return SCHED_PAUSED;
    }
    for (int n = 0; n < LANES_MAX && !*s->paused; n++)
        if (s->lane[n].task >= 0) poll_lane(s, &s->lane[n], true);
    merge_waiting(s);
    if (!*s->paused && !s->preflighted && next_task(s, 0) >= 0) preflight(s);
    start_ready(s, false);
    if (g_abort && !*s->paused) pause_run(s, "stopped");
    if (*s->paused) {
        if (lanes_busy(s)) stop_lanes(s);
        return SCHED_PAUSED;
    }
    if (lanes_busy(s) || next_task(s, 0) >= 0) return SCHED_BUSY;
    for (int i = 0; i < s->plan->n; i++)
        if (s->plan->t[i].state != TS_DONE) return SCHED_NEEDS_OWNER;
    return SCHED_DONE;
}

SchedStatus sched_step(Sched *s) {
    SchedStatus st = run_step(s);
    engine_tell(s);
    return st;
}

void sched_poll(Sched *s) {
    if (s->undone || *s->paused || g_abort) return;
    for (int n = 0; n < LANES_MAX && !*s->paused; n++)
        if (s->lane[n].task >= 0) poll_lane(s, &s->lane[n], false);
    /* before the preflight, a step's, nothing starts */
    if (s->preflighted) start_ready(s, true);
    if (*s->paused && lanes_busy(s)) stop_lanes(s);
    engine_tell(s);
}

void sched_set_lanes(Sched *s, int lanes) {
    s->setting = lanes < 1 ? 1 : lanes > LANES_MAX ? LANES_MAX : lanes;
    s->lanes = s->cap && s->cap < s->setting ? s->cap : s->setting;
    s->cap_asked = false;   /* one lane never asked the engine for its cap */
    engine_tell(s);
}

int sched_worker_pids(const Sched *s, pid_t *out, int max) {
    int n = 0;
    for (int k = 0; k < LANES_MAX && n < max; k++)
        if (s->lane[k].task >= 0 && s->lane[k].pid > 1) out[n++] = s->lane[k].pid;
    return n;
}

void sched_stop(Sched *s) {
    pause_run(s, "stopped");
    engine_tell(s);
}

/* the owner stops one running task: its worker is stopped, its worktree kept,
   and it waits as paused until sched_resume_task. No retry is used */
bool sched_stop_task(Sched *s, const char *id, char *err, size_t cap) {
    if (cap) err[0] = 0;
    int i = task_index(s, id);
    if (i < 0 || s->plan->t[i].state != TS_RUNNING) {
        snprintf(err, cap, "%.8s is not running", id ? id : "");
        return false;
    }
    for (int n = 0; n < LANES_MAX; n++) {
        Lane *l = &s->lane[n];
        if (l->task != i) continue;
        bool ok = worker_stop(l->pid, l->start, NULL);
        while (waitpid(l->pid, NULL, ok ? 0 : WNOHANG) < 0 && errno == EINTR) {}
        lane_events(s, l);
        lane_clear(l);
        s->t[i].held = true;
        record(s, ev_new("task_held", s->plan->t[i].id));
        set_state(s, i, TS_PAUSED, ok ? "stopped by you" : "its processes could not all be stopped");
        engine_tell(s);
        return true;
    }
    snprintf(err, cap, "%s has no worker now: it is being checked", s->plan->t[i].id);
    return false;
}

/* a paused task goes back in the queue */
bool sched_resume_task(Sched *s, const char *id, char *err, size_t cap) {
    if (cap) err[0] = 0;
    int i = task_index(s, id);
    if (i < 0 || s->plan->t[i].state != TS_PAUSED) {
        snprintf(err, cap, "%.8s is not paused", id ? id : "");
        return false;
    }
    if (*s->paused) {
        snprintf(err, cap, "the run is paused: continue it first");
        return false;
    }
    if (s->t[i].held) {
        s->t[i].held = false;
        record(s, ev_new("task_unheld", s->plan->t[i].id));
    }
    set_state(s, i, TS_QUEUED, NULL);
    return true;
}

bool sched_continue(Sched *s) {
    if (!*s->paused) return true;
    if (s->refs_moved) {
        cJSON *now = refs_now(s);
        if (!now) return false;
        cJSON_Delete(s->refs);
        s->refs = now;
        if (!refs_save(s, NULL, NULL, NULL)) return false;
        record(s, ev_new("refs_accepted", NULL));
        s->refs_moved = false;
    }
    *s->paused = 0;
    if (!run_intact(s) || !record(s, ev_new("continued", NULL))) return false;
    for (int i = 0; i < s->plan->n; i++)
        if (s->plan->t[i].state == TS_PAUSED && !s->t[i].held) set_state(s, i, TS_QUEUED, NULL);
    drop_stale(s);
    engine_tell(s);
    return !*s->paused;
}

const Plan *sched_plan(const Sched *s) { return s->plan; }
const char *sched_branch(const Sched *s) { return s->branch; }
const char *sched_why(const Sched *s) { return s->paused; }

static int task_index(const Sched *s, const char *id) {
    PlanTask *t = plan_task(s->plan, id);
    return t ? (int)(t - s->plan->t) : -1;
}

const char *sched_task_why(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 && s->t[i].why ? s->t[i].why : "";
}

const cJSON *sched_question(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 && s->plan->t[i].state == TS_QUESTION ? s->t[i].question : NULL;
}

bool sched_answer(Sched *s, const char *id, const char *answer, bool grant, char *err, size_t cap) {
    int i = task_index(s, id);
    if (cap) err[0] = 0;
    if (!sched_question(s, id)) {
        snprintf(err, cap, "there is no open question for that task");
        return false;
    }
    Task *k = &s->t[i];
    const char *kind = str_of(k->question, "kind");
    bool network = !strcmp(kind, "network");
    if (grant && !network) {
        snprintf(err, cap, !strcmp(kind, "outside_write")
                 ? "writes outside the project cannot be granted: do it by hand or refuse"
                 : "there is nothing to grant");
        return false;
    }
    if (!network && (!answer || !*answer)) {
        snprintf(err, cap, "an answer is needed");
        return false;
    }
    /* a grant file is never written under a worker that may be reading it */
    for (int n = 0; n < LANES_MAX; n++)
        if (s->lane[n].task == i) {
            snprintf(err, cap, "its worker is still running");
            return false;
        }
    for (int w = 0; w < s->nworkers; w++)
        if (!strcmp(s->workers[w].task, id) && fw_proc_start(s->workers[w].pid) == s->workers[w].start) {
            snprintf(err, cap, "its worker is still running");
            return false;
        }
    if (!task_sweep(s, i)) {
        snprintf(err, cap, "processes of its worker could not be stopped");
        return false;
    }
    Buf b = {0};
    if (network) {
        buf_str(&b, grant ? "Granted, once: run exactly that command with bash and \"network\": true."
                          : "Refused: there is no network for it.");
        if (answer && *answer) buf_str(&b, " ");
    }
    if (answer) buf_str(&b, answer);
    if (b.s) utf8_sanitize(b.s);
    char *question = question_text(k->question);
    bool ok = b.s && !b.bad && question;
    if (ok && grant) {
        char grants[PATH_MAX];
        const char *command = str_of(k->question, "command");
        cJSON *ev = ev_new("task_grant", id);
        cJSON_AddStringToObject(ev, "command", command);
        ok = record(s, ev) && task_file(s, i, "grants.json", grants)
             && worker_grant_add(grants, command);
    }
    if (ok) {
        cJSON *ev = ev_new("task_answer", id);
        cJSON_AddStringToObject(ev, "question", question);
        cJSON_AddStringToObject(ev, "answer", b.s);
        ok = record(s, ev);
    }
    if (ok) {
        answer_keep(k, question, b.s);
        set_state(s, i, TS_QUEUED, NULL);
    } else snprintf(err, cap, "the answer could not be saved");
    free(question);
    free(b.s);
    return ok;
}

static bool steer_from(Sched *s, const char *id, const char *text, bool review) {
    int i = task_index(s, id);
    if (i < 0 || !text || !*text || strlen(text) > 4000 || s->plan->t[i].state == TS_DONE) return false;
    char *clean = str_dup(text);
    if (!clean) return false;
    utf8_sanitize(clean);
    int n = 1;
    for (int k = 0; k < s->nsteers; k++)
        if (s->steers[k].id >= n) n = s->steers[k].id + 1;
    cJSON *ev = ev_new("task_steer", id);
    cJSON_AddNumberToObject(ev, "id", n);
    cJSON_AddStringToObject(ev, "text", clean);
    if (review) cJSON_AddStringToObject(ev, "from", "review");
    bool ok = record(s, ev) && steer_keep(s, n, id, clean, review);
    for (int l = 0; ok && l < LANES_MAX; l++) {
        Lane *lane = &s->lane[l];
        if (lane->task != i) continue;
        cJSON *line = cJSON_CreateObject();
        cJSON_AddStringToObject(line, "text", clean);
        char *json = cJSON_PrintUnformatted(line);
        cJSON_Delete(line);
        int fd = json ? open(lane->steer, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC) : -1;
        if (fd >= 0) {
            size_t len = strlen(json);
            json[len] = '\n';
            /* if it does not get there it stays pending, for the next brief */
            if (write(fd, json, len + 1) == (ssize_t)(len + 1)) ids_add(&lane->live, n);
            close(fd);
        }
        free(json);
    }
    free(clean);
    return ok;
}

bool sched_steer(Sched *s, const char *id, const char *text) {
    return steer_from(s, id, text, false);
}

bool sched_setup_network(Sched *s, const char *cmd) {
    if (!s->plan->setup || !cmd || strcmp(cmd, s->plan->setup)) return false;
    cJSON *ev = ev_new("setup_net", NULL);
    cJSON_AddStringToObject(ev, "command", cmd);
    if (!record(s, ev)) return false;
    s->setup_net = true;
    return true;
}

/* ---------- the owner's answers and the second review ---------- */

/* task id in state a or b, with no worker on it, in a run that goes on; -1
   with err */
static int owner_task(Sched *s, const char *id, TaskState a, TaskState b, char *err, size_t cap) {
    if (cap) err[0] = 0;
    int i = task_index(s, id);
    if (*s->paused) snprintf(err, cap, "the run is paused: continue it first");
    else if (i < 0 || (s->plan->t[i].state != a && s->plan->t[i].state != b))
        snprintf(err, cap, "%.8s is not waiting for that", id);
    else {
        for (int n = 0; n < LANES_MAX; n++)
            if (s->lane[n].task == i) {
                snprintf(err, cap, "its worker is still running");
                return -1;
            }
        return i;
    }
    return -1;
}

/* nothing of the task's workers is left, and the refs are as they should be */
static bool task_still(Sched *s, int i, char *err, size_t cap) {
    if (!task_sweep(s, i)) snprintf(err, cap, "processes of its worker could not be stopped");
    else if (!refs_record(s)) snprintf(err, cap, "%.200s", s->paused);
    else return true;
    return false;
}

/* the commit comes off the task branch; its files stay in the worktree, and
   what they are changes to is kept */
static bool uncommit(Sched *s, int i, char *err, size_t cap) {
    Task *k = &s->t[i];
    char wt[PATH_MAX], ref[32], onto[OID_MAX];
    if (!programs_still_off(s)) {
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    if (!task_still(s, i, err, cap)) return false;
    if (!task_refs_ok(s, i) || !task_wt(s, i, wt)) {
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    task_ref(s, i, ref);
    set_oid(onto, *k->was_tip ? k->was_tip : k->onto);
    cJSON *ev = ev_new("task_reset", s->plan->t[i].id);
    cJSON_AddStringToObject(ev, "onto", onto);
    if (!ref_move(s, ref, k->base) || GIT(s, wt, NULL, "reset", "-q", "--mixed")) {
        cJSON_Delete(ev);
        pause_run(s, "%s: its commit could not be taken back: %.300s", s->plan->t[i].id, s->giterr);
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    if (!record(s, ev)) return false;
    commit_drop(k);
    set_oid(k->onto, onto);
    return true;
}

static char *tree_diff(Sched *s, const char *a, const char *b) {
    char *out = NULL;
    if (GIT(s, s->root, &out, "diff-tree", "-r", "-p", "--no-renames", "--no-ext-diff",
            "--no-textconv", a, b)) {
        free(out);
        return NULL;
    }
    return out;
}

const char *sched_commit(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 && s->plan->t[i].state == TS_REVIEW ? s->t[i].commit : "";
}

char *sched_diff(Sched *s, const char *id) {
    int i = task_index(s, id);
    if (i < 0 || !*s->t[i].commit) return NULL;
    /* after a merge fix the second parent is the run tip it was made on */
    char spec[OID_MAX + 4], base[OID_MAX];
    snprintf(spec, sizeof spec, "%s^2", s->t[i].commit);
    if (!LINE(s, s->root, base, sizeof base, "rev-parse", "--verify", "-q", spec)) {
        snprintf(spec, sizeof spec, "%s^1", s->t[i].commit);
        if (!LINE(s, s->root, base, sizeof base, "rev-parse", "--verify", "-q", spec)) return NULL;
    }
    return tree_diff(s, base, s->t[i].commit);
}

/* what a task has changed so far: a running one's worktree against its base
   (taken as a snapshot, which touches nothing in it), else the last diff kept in
   the run's T<n>/diff */
char *sched_task_diff(Sched *s, const char *id) {
    int i = task_index(s, id);
    if (i < 0) return NULL;
    const Task *k = &s->t[i];
    TaskState st = s->plan->t[i].state;
    char wt[PATH_MAX], tree[OID_MAX], file[PATH_MAX];
    if ((st == TS_RUNNING || st == TS_QUESTION || st == TS_PAUSED) && k->tree && *k->base
        && task_wt(s, i, wt)) {
        const char *base = *k->onto ? k->onto : k->base;
        if (snapshot(s, wt, base, &s->plan->t[i], tree)) return NULL;
        return tree_diff(s, base, tree);
    }
    return task_file(s, i, "diff", file) ? read_file(file) : NULL;
}

const cJSON *sched_verdict(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 && *s->t[i].commit && !strcmp(str_of(s->t[i].verdict, "commit"), s->t[i].commit)
           ? s->t[i].verdict : NULL;
}

const cJSON *sched_last_verdict(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 ? s->t[i].verdict : NULL;
}

bool sched_review_ready(const Sched *s, const char *id) {
    int i = task_index(s, id);
    return i >= 0 && s->plan->t[i].state == TS_REVIEW
           && (!s->opt.reviewer || sched_verdict(s, id)
               || !strcmp(s->t[i].unreviewed, s->t[i].commit));
}

const char *sched_review_next(const Sched *s) {
    double now = mono_now();
    if (*s->paused || lanes_used(s) >= s->lanes || s->busy_until > now
        || (s->down && s->down_until > now)) return NULL;
    int i = unreviewed(s);
    return i < 0 ? NULL : s->plan->t[i].id;
}

/* a request of ours on a role: it holds a lane until sched_role END */
typedef struct {
    Sched *s;
    const PlannerUi *ui;
    Role role;
    bool generating;
} Asked;

static void asked_status(const char *what, void *ud) {
    Asked *a = ud;
    if (a->ui && a->ui->on_status) a->ui->on_status(what, a->ui->ud);
}

static void asked_piece(const char *piece, void *ud) {
    (void)piece;
    Asked *a = ud;
    if (!a->generating) sched_role(a->s, a->role, SCHED_ROLE_TOKEN);
    a->generating = true;
}

static PlannerUi asked_begin(Asked *a, Sched *s, Role role, const PlannerUi *ui) {
    *a = (Asked){s, ui, role, false};
    sched_role(s, role, SCHED_ROLE_BEGIN);
    return (PlannerUi){.on_status = asked_status, .on_text = asked_piece, .on_think = asked_piece,
                       .ud = a};
}

/* the task goes back to its worker with the owner's words, or the reviewer's
   comments */
static bool send_back(Sched *s, int i, const char *owner, const cJSON *comments, char *err,
                      size_t cap) {
    PlanTask *t = &s->plan->t[i];
    if (!uncommit(s, i, err, cap)) return false;
    bool ok = !owner || steer_from(s, t->id, owner, false);
    const cJSON *c;
    cJSON_ArrayForEach(c, comments) {
        char text[900];
        const cJSON *line = cJSON_GetObjectItemCaseSensitive(c, "line");
        snprintf(text, sizeof text, "%.255s:%d %.500s", str_of(c, "file"),
                 cJSON_IsNumber(line) ? line->valueint : 0, str_of(c, "text"));
        ok = steer_from(s, t->id, text, true) && ok;
    }
    t->review_fixes++;
    set_state(s, i, TS_QUEUED, owner ? "your comment: back to its worker"
                                     : "the second review asks for changes: back to its worker");
    if (!ok) snprintf(err, cap, "the comment could not be saved");
    return ok;
}

void sched_review(Sched *s, const PlannerUi *ui) {
    int i = *s->paused ? -1 : unreviewed(s);
    if (i < 0) return;
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    char commit[OID_MAX], why[300] = "";
    set_oid(commit, k->commit);
    char *diff = sched_diff(s, t->id);
    cJSON *got = NULL;
    if (!diff) snprintf(why, sizeof why, "the diff cannot be read");
    else if (strlen(diff) > SCHED_DIFF_MAX)   /* a part of it would not be a review */
        snprintf(why, sizeof why, "the diff is too large for it (%zu bytes)", strlen(diff));
    else {
        Asked a;
        PlannerUi u = asked_begin(&a, s, ROLE_REVIEWER, ui);
        got = planner_review(s->root, t, diff, &u, why, sizeof why);
        sched_role(s, ROLE_REVIEWER, SCHED_ROLE_END);
    }
    free(diff);
    if (!got && g_abort) {   /* stopped: not tried again until the run is reopened */
        set_oid(k->unreviewed, commit);
        return;
    }
    utf8_sanitize(why);
    cJSON *ev = ev_new("task_review", t->id);
    cJSON_AddStringToObject(ev, "commit", commit);
    cJSON_AddStringToObject(ev, "verdict", got ? str_of(got, "verdict") : "none");
    cJSON *comments = cJSON_DetachItemFromObjectCaseSensitive(got, "comments");
    cJSON_AddItemToObject(ev, "comments", comments ? comments : cJSON_CreateArray());
    cJSON_AddStringToObject(ev, "error", got ? "" : why);
    cJSON_AddStringToObject(ev, "model", s->model[ROLE_REVIEWER] ? s->model[ROLE_REVIEWER] : "");
    cJSON_Delete(got);
    cJSON_Delete(k->verdict);
    k->verdict = cJSON_Duplicate(ev, true);
    if (record(s, ev) && !strcmp(str_of(k->verdict, "verdict"), "changes")
        && t->review_fixes < SCHED_REVIEW_FIXES)
        send_back(s, i, NULL, cJSON_GetObjectItemCaseSensitive(k->verdict, "comments"), why,
                  sizeof why);
    engine_tell(s);
}

bool sched_approve(Sched *s, const char *id, const char *commit, char *err, size_t cap) {
    int i = owner_task(s, id, TS_REVIEW, TS_REVIEW, err, cap);
    if (i < 0) return false;
    Task *k = &s->t[i];
    if (!commit || !*k->commit || strcmp(commit, k->commit)) {
        snprintf(err, cap, "the commit is not the one you were shown: look again");
        return false;
    }
    if (s->opt.reviewer && !sched_verdict(s, id) && strcmp(k->unreviewed, k->commit)) {
        snprintf(err, cap, "the second review has not run yet");
        return false;
    }
    if (!task_still(s, i, err, cap)) return false;
    if (!task_refs_ok(s, i)) {
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    cJSON *ev = ev_new("task_approved", id);
    cJSON_AddStringToObject(ev, "commit", commit);
    if (!record(s, ev)) {
        snprintf(err, cap, "the approval could not be saved");
        return false;
    }
    set_str(&k->review, NULL);
    set_state(s, i, TS_QUEUED, "you approved it: merging next");
    return true;
}

static bool short_text(const char *text, char *err, size_t cap) {
    if (text && *text && strlen(text) <= 4000) return true;
    snprintf(err, cap, "a text of at most 4000 bytes is needed");
    return false;
}

bool sched_comment(Sched *s, const char *id, const char *text, char *err, size_t cap) {
    int i = owner_task(s, id, TS_REVIEW, TS_REVIEW, err, cap);
    return i >= 0 && short_text(text, err, cap) && send_back(s, i, text, NULL, err, cap);
}

bool sched_reject(Sched *s, const char *id, const char *note, char *err, size_t cap) {
    int i = owner_task(s, id, TS_REVIEW, TS_REVIEW, err, cap);
    if (i < 0 || !uncommit(s, i, err, cap)) return false;
    char why[600];
    snprintf(why, sizeof why, "rejected by you%s%.500s", note && *note ? ": " : "",
             note ? note : "");
    utf8_sanitize(why);
    set_str(&s->t[i].failure, why);
    set_state(s, i, TS_FAILED, why);
    return true;
}

/* ---------- a stuck task ---------- */

static bool skip_set(Sched *s, int i, bool skipped) {
    if (s->plan->t[i].skipped == skipped) return true;
    cJSON *ev = ev_new("task_skip", s->plan->t[i].id);
    cJSON_AddBoolToObject(ev, "skipped", skipped);
    if (!record(s, ev)) return false;
    s->plan->t[i].skipped = skipped;
    return true;
}

/* a commit that did not fit the run branch: its next worker merges the tip in */
static bool tip_again(Sched *s, int i) {
    Task *k = &s->t[i];
    char ref[96], tip[OID_MAX];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    if (!*k->commit || *k->tip || s->plan->t[i].state != TS_FAILED) return true;
    if (!LINE(s, s->root, tip, sizeof tip, "rev-parse", "--verify", "-q", ref)) return false;
    if (is_ancestor(s, tip, k->commit)) return true;
    cJSON *ev = ev_new("task_merge", s->plan->t[i].id);
    cJSON_AddStringToObject(ev, "tip", tip);
    if (!record(s, ev)) return false;
    set_oid(k->tip, tip);
    return true;
}

bool sched_retry(Sched *s, const char *id, const char *hint, char *err, size_t cap) {
    int i = owner_task(s, id, TS_FAILED, TS_BLOCKED, err, cap);
    if (i < 0) return false;
    PlanTask *t = &s->plan->t[i];
    Task *k = &s->t[i];
    bool failed = t->state == TS_FAILED, hinted = hint && *hint;
    if ((failed || hinted) && !short_text(hint, err, cap)) return false;
    if (!task_still(s, i, err, cap)) return false;
    if (!k->failure && k->why) set_str(&k->failure, k->why);
    if (!tip_again(s, i) || (hinted && !steer_from(s, id, hint, false)) || !skip_set(s, i, false)) {
        snprintf(err, cap, "the retry could not be set up");
        return false;
    }
    if (failed && !*k->commit && !t->tries) t->tries = 1;   /* a retried task is risky */
    set_state(s, i, TS_QUEUED, hinted ? "retrying with your hint" : "trying again");
    return true;
}

bool sched_skip(Sched *s, const char *id, char *err, size_t cap) {
    int i = owner_task(s, id, TS_FAILED, TS_BLOCKED, err, cap);
    if (i < 0) return false;
    if (skip_set(s, i, true)) return true;
    snprintf(err, cap, "it could not be saved");
    return false;
}

/* a stuck task with a worktree, nothing running in it, HEAD where it was left */
static int fixable(Sched *s, const char *id, char *err, size_t cap) {
    int i = owner_task(s, id, TS_FAILED, TS_BLOCKED, err, cap);
    if (i < 0) return -1;
    char wt[PATH_MAX];
    struct stat st;
    if (!s->t[i].tree || !*s->t[i].ptree || !task_wt(s, i, wt) || lstat(wt, &st)) {
        snprintf(err, cap, "it has no worktree to fix it in");
        return -1;
    }
    if (!task_still(s, i, err, cap) || !approved(s) || !task_refs_ok(s, i)) {
        if (!*err) snprintf(err, cap, "%.200s", s->paused);
        return -1;
    }
    return i;
}

const char *sched_hand_over(Sched *s, const char *id, char *err, size_t cap) {
    int i = fixable(s, id, err, cap);
    if (i < 0) return NULL;
    char unfit[400];
    if (!tip_again(s, i) || (*s->t[i].tip && !merge_start(s, i, unfit, sizeof unfit))) {
        snprintf(err, cap, "the merge could not be started: %.200s", s->giterr);
        return NULL;
    }
    return task_wt(s, i, s->handed) ? s->handed : NULL;
}

bool sched_own_fix(Sched *s, const char *id, char *err, size_t cap) {
    int i = fixable(s, id, err, cap);
    if (i < 0 || !skip_set(s, i, false)) return false;
    s->own_fix = true;
    verify(s, i);
    s->own_fix = false;
    engine_tell(s);
    if (!g_abort && !*s->paused) return true;
    snprintf(err, cap, "stopped before it was checked%s%.200s", *s->paused ? ": " : "", s->paused);
    return false;
}

cJSON *sched_failures(Sched *s, const char *id) {
    cJSON *out = cJSON_CreateArray();
    char err[200];
    cJSON *all = run_events(s->run, err, sizeof err);
    const cJSON *ev;
    cJSON_ArrayForEach(ev, all) {
        if (strcmp(str_of(ev, "e"), "task_gate") || strcmp(str_of(ev, "task"), id)
            || !strcmp(str_of(ev, "result"), "pass")) continue;
        cJSON *one = cJSON_CreateObject();
        cJSON_AddStringToObject(one, "gate", str_of(ev, "gate"));
        cJSON_AddStringToObject(one, "result", str_of(ev, "result"));
        cJSON_AddStringToObject(one, "output", str_of(ev, "output"));
        cJSON_AddItemToArray(out, one);
    }
    cJSON_Delete(all);
    return out;
}

static int id_number(const char *id) { return *id == 'T' ? atoi(id + 1) : 0; }

int sched_next_id(Sched *s) {
    int top = 0;
    for (int i = 0; i < s->plan->n; i++)
        if (id_number(s->plan->t[i].id) > top) top = id_number(s->plan->t[i].id);
    char err[200];
    cJSON *all = run_events(s->run, err, sizeof err);
    const cJSON *ev;
    cJSON_ArrayForEach(ev, all)
        if (id_number(str_of(ev, "task")) > top) top = id_number(str_of(ev, "task"));
    cJSON_Delete(all);
    return top + 1;
}

static bool discard(Sched *s, const char *id, bool force, char *err, size_t cap) {
    int i = owner_task(s, id, TS_FAILED, TS_BLOCKED, err, cap);
    if (i < 0) return false;
    if (!programs_still_off(s)) {
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    if (!task_still(s, i, err, cap)) return false;
    Task *k = &s->t[i];
    if (k->tree && !force && !wt_untouched(s, i)) {
        if (*s->foreign)
            snprintf(err, cap, SCHED_DIRTY ": ignored files nobody provisioned, they may be yours (%.250s)",
                     s->foreign);
        else snprintf(err, cap, SCHED_DIRTY " since the parent last looked: they may be yours");
        return false;
    }
    if (k->tree) {
        char wt[PATH_MAX], ref[32];
        struct stat st;
        task_ref(s, i, ref);
        if (task_wt(s, i, wt)) remove_checkout(s, wt);
        if (!task_wt(s, i, wt) || !lstat(wt, &st)
            || (*ref_val(s->refs, ref) && !ref_move(s, ref, ""))) {
            snprintf(err, cap, "its worktree or branch could not be removed: %.200s", s->giterr);
            return false;
        }
    }
    if (!record(s, ev_new("task_discard", id))) {
        snprintf(err, cap, "it could not be saved");
        return false;
    }
    tree_keep(k);
    k->tree = false;
    return true;
}

bool sched_discard(Sched *s, const char *id, char *err, size_t cap) {
    return discard(s, id, false, err, cap);
}

bool sched_discard_force(Sched *s, const char *id, char *err, size_t cap) {
    return discard(s, id, true, err, cap);
}

/* ---------- the final check ---------- */

static bool run_tip(Sched *s, char tip[OID_MAX]) {
    char ref[96];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    return LINE(s, s->root, tip, OID_MAX, "rev-parse", "--verify", "-q", ref);
}

static bool all_done(const Sched *s) {
    for (int i = 0; i < s->plan->n; i++)
        if (s->plan->t[i].state != TS_DONE) return false;
    return true;
}

bool sched_final_due(const Sched *s) {
    if (*s->paused || s->undone || *s->merged || !all_done(s)) return false;
    char ref[96], tip[OID_MAX];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    const char *val = ref_val(s->refs, ref);
    snprintf(tip, sizeof tip, "%.*s", (int)strcspn(val, " "), val);
    return *tip && strcmp(str_of(s->final, "tip"), tip) && strcmp(s->final_skipped, tip);
}

const cJSON *sched_final_result(const Sched *s) { return s->final; }

#define CHECK_SHOWN 2000   /* bytes of a check's output, from its end */

static const char *tail_of(const char *s, size_t n) {
    size_t len = strlen(s);
    if (len <= n) return s;
    s += len - n;
    while ((*s & 0xC0) == 0x80) s++;   /* not inside a character */
    return s;
}

/* the quote is in what the check printed. A check that printed nothing has
   nothing to quote: its exit status alone ticks no criterion */
static bool quoted(const char *output, const char *quote) {
    if (!strcmp(output, "(no output)") || !output[strspn(output, " \t\r\n")]) return false;
    while (*quote == ' ' || *quote == '\n') quote++;
    size_t n = strlen(quote);
    while (n && (quote[n - 1] == ' ' || quote[n - 1] == '\n')) n--;
    char *q = str_ndup(quote, n);
    bool ok = q && n && (n >= 4 || !strcmp(q, output)) && strstr(output, q);
    free(q);
    return ok;
}

/* each Done criterion, ticked only when a check that passed is named for it and
   the quoted words are really in that check's output */
static cJSON *judged(const cJSON *done, const cJSON *checks, const cJSON *reply) {
    cJSON *out = cJSON_CreateArray();
    const cJSON *d, *c;
    int j = 0;
    cJSON_ArrayForEach(d, done) {
        j++;
        if (!cJSON_IsString(d)) continue;
        char evidence[500] = "", silent[500] = "";
        bool met = false;
        cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(reply, "criteria")) {
            const cJSON *n = cJSON_GetObjectItemCaseSensitive(c, "n"),
                        *at = cJSON_GetObjectItemCaseSensitive(c, "check");
            if (!cJSON_IsNumber(n) || n->valuedouble != j || !cJSON_IsNumber(at)
                || !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "met"))) continue;
            const cJSON *check = at->valueint >= 1 ? cJSON_GetArrayItem(checks, at->valueint - 1) : NULL;
            const char *output = str_of(check, "output"), *quote = str_of(c, "quote");
            if (strcmp(str_of(check, "result"), "pass")) continue;
            if (!output[strspn(output, " \t\r\n")] || !strcmp(output, "(no output)")) {
                if (!*silent) {   /* shown, not ticked, unless another check is quoted */
                    snprintf(silent, sizeof silent, "%.200s: passed with no output: exit status only",
                             str_of(check, "cmd"));
                    utf8_sanitize(silent);
                }
                continue;
            }
            if (!quoted(output, quote)) continue;
            snprintf(evidence, sizeof evidence, "%.200s: %.250s", str_of(check, "cmd"), quote);
            utf8_sanitize(evidence);
            met = true;
            break;
        }
        if (!met) snprintf(evidence, sizeof evidence, "%s", silent);
        cJSON *one = cJSON_CreateObject();
        cJSON_AddStringToObject(one, "text", d->valuestring);
        cJSON_AddBoolToObject(one, "met", met);
        cJSON_AddStringToObject(one, "evidence", evidence);
        cJSON_AddItemToArray(out, one);
    }
    return out;
}

bool sched_final(Sched *s, const PlannerUi *ui) {
    char tip[OID_MAX], why[400] = "";
    if (*s->paused || !all_done(s) || !approved(s) || !refs_record(s) || !run_tip(s, tip))
        return false;
    cJSON *checks = cJSON_CreateArray();
    Buf facts = {0};
    bool stopped = false;
    int n = 0;
    for (int i = -1; i < s->plan->n && !stopped; i++) {
        const char *cmd = i < 0 ? s->plan->gate : s->plan->t[i].acceptance;
        bool seen = i >= 0 && !strcmp(cmd, s->plan->gate);
        for (int j = 0; j < i; j++) seen = seen || !strcmp(cmd, s->plan->t[j].acceptance);
        if (seen) continue;
        status(s, cmd);
        char *out = NULL;
        GateResult r = gate_in_checkout(s, "final", tip, cmd, &out);
        stopped = *s->paused || g_abort;
        if (!stopped && !refs_same(s, why, sizeof why)) {
            pause_refs(s, why);
            stopped = true;
        }
        if (!stopped) {
            char *shown = str_dup(tail_of(out, CHECK_SHOWN));
            if (shown) utf8_sanitize(shown);
            const char *result = r == GATE_PASS ? "pass" : r == GATE_FAIL ? "fail" : "could not run";
            cJSON *one = cJSON_CreateObject();
            cJSON_AddStringToObject(one, "cmd", cmd);
            cJSON_AddStringToObject(one, "result", result);
            cJSON_AddStringToObject(one, "output", shown ? shown : "");
            cJSON_AddItemToArray(checks, one);
            char head[64];
            snprintf(head, sizeof head, "\nCheck %d (%s): $ ", ++n, result);
            buf_str(&facts, head);
            buf_str(&facts, cmd);
            buf_str(&facts, "\n");
            buf_str(&facts, shown ? shown : "");
            buf_str(&facts, "\n");
            free(shown);
        }
        free(out);
    }
    cJSON *goal = run_read_json(s->run, "goal.json"), *reply = NULL;
    const cJSON *done = cJSON_GetObjectItemCaseSensitive(goal, "done"), *d;
    why[0] = 0;
    if (!stopped && cJSON_GetArraySize(done)) {
        Buf all = {0};
        buf_str(&all, "Done criteria:\n");
        int j = 0;
        cJSON_ArrayForEach(d, done) {
            char at[16];
            snprintf(at, sizeof at, "%d. ", ++j);
            buf_str(&all, at);
            buf_str(&all, cJSON_IsString(d) ? d->valuestring : "");
            buf_str(&all, "\n");
        }
        buf_str(&all, facts.s ? facts.s : "");
        Asked a;
        PlannerUi u = asked_begin(&a, s, ROLE_REVIEWER, ui);
        reply = all.bad ? NULL : planner_evidence(s->root, all.s, &u, why, sizeof why);
        sched_role(s, ROLE_REVIEWER, SCHED_ROLE_END);
        free(all.s);
        stopped = !reply && g_abort;
    }
    if (!stopped) {
        utf8_sanitize(why);
        cJSON *ev = ev_new("final", NULL);
        cJSON_AddStringToObject(ev, "tip", tip);
        cJSON_AddItemToObject(ev, "criteria", judged(done, checks, reply));
        cJSON_AddItemToObject(ev, "checks", checks);
        checks = NULL;
        cJSON_AddStringToObject(ev, "error", reply ? "" : why);
        cJSON_Delete(s->final);
        s->final = cJSON_Duplicate(ev, true);
        record(s, ev);
    } else set_oid(s->final_skipped, tip);
    cJSON_Delete(reply);
    cJSON_Delete(goal);
    cJSON_Delete(checks);
    free(facts.s);
    engine_tell(s);
    return !stopped;
}

/* ---------- after done: only on the owner's key press ---------- */

static const char *short_ref(const char *ref) {
    return strncmp(ref, "refs/heads/", 11) ? ref : ref + 11;
}

cJSON *sched_summary(Sched *s) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "from", short_ref(s->from));
    char tip[OID_MAX], *out = NULL;
    size_t len = 0;
    long files = 0, added = 0, removed = 0;
    if (!s->undone && run_tip(s, tip)
        && !GITX(s, s->root, NULL, NULL, &out, &len, "diff-tree", "-r", "-z", "--numstat",
                 "--no-renames", "--no-ext-diff", "--no-textconv", s->start_at, tip) && out)
        for (size_t at = 0; at < len; at += strlen(out + at) + 1, files++) {
            char *end;
            added += strtol(out + at, &end, 10);   /* "-" for a binary file */
            if (*end == '\t') removed += strtol(end + 1, NULL, 10);
        }
    free(out);
    int answers = 0;
    char err[200];
    cJSON *all = run_events(s->run, err, sizeof err);
    const cJSON *ev;
    cJSON_ArrayForEach(ev, all) answers += !strcmp(str_of(ev, "e"), "task_answer");
    cJSON_Delete(all);
    cJSON_AddNumberToObject(o, "files", (double)files);
    cJSON_AddNumberToObject(o, "added", (double)added);
    cJSON_AddNumberToObject(o, "removed", (double)removed);
    cJSON_AddNumberToObject(o, "answers", answers);
    cJSON_AddBoolToObject(o, "merged", *s->merged != 0);
    cJSON_AddBoolToObject(o, "reverted", s->reverted);
    cJSON_AddBoolToObject(o, "undone", s->undone);
    return o;
}

char *sched_full_diff(Sched *s) {
    char tip[OID_MAX];
    return !s->undone && run_tip(s, tip) ? tree_diff(s, s->start_at, tip) : NULL;
}

/* every task is done, or skipped by the owner: that run can be undone */
static bool all_settled(const Sched *s) {
    for (int i = 0; i < s->plan->n; i++)
        if (s->plan->t[i].state != TS_DONE && !s->plan->t[i].skipped) return false;
    return true;
}

bool sched_can_undo(const Sched *s) {
    return !s->undone && !*s->paused && !lanes_busy(s) && all_settled(s);
}

/* the plan is done and its run branch is there */
static bool finished(Sched *s, char *err, size_t cap) {
    if (cap) err[0] = 0;
    if (s->undone) snprintf(err, cap, "this run was undone");
    else if (*s->paused) snprintf(err, cap, "the run is paused: continue it first");
    else if (!all_done(s) || lanes_busy(s)) snprintf(err, cap, "not every task is done");
    else if (!refs_record(s)) snprintf(err, cap, "%.200s", s->paused);
    else return true;
    return false;
}

static bool tree_clean(Sched *s, char *err, size_t cap) {
    char *out = NULL;
    bool ok = programs_still_off(s)
              && !GIT(s, s->root, &out, "status", "--porcelain", "-z", "--untracked-files=normal")
              && out;
    if (!ok) snprintf(err, cap, "the working tree's state cannot be read: %.200s", s->giterr);
    else if (*out) {
        snprintf(err, cap, "the working tree is not clean (%.120s): commit or stash first", out);
        ok = false;
    }
    free(out);
    return ok;
}

/* moves the starting branch from where it is to oid, a descendant; the
   checkout follows when it is the project's own */
static bool owner_advance(Sched *s, const char *oid, char *err, size_t cap) {
    char head[300];
    bool here = LINE(s, s->root, head, sizeof head, "symbolic-ref", "-q", "HEAD")
                && !strcmp(head, s->from);
    if (!here) {
        if (checked_out(s, s->from))
            snprintf(err, cap, "%.80s is checked out in another worktree", short_ref(s->from));
        else if (!ref_move(s, s->from, oid))
            snprintf(err, cap, "%.80s could not be moved: %.200s", short_ref(s->from), s->giterr);
        else return true;
        return false;
    }
    if (GIT(s, s->root, NULL, "merge", "-q", "--ff-only", "--no-overwrite-ignore", "--no-verify",
            "--no-verify-signatures", oid)) {
        snprintf(err, cap, "git refused: %.300s", s->giterr);
        return false;
    }
    char val[OID_MAX + 1];
    snprintf(val, sizeof val, "%s ", oid);
    ref_set(s->refs, s->from, val);
    refs_save(s, NULL, NULL, NULL);
    return true;
}

/* a merge of two commits as a new commit nothing points at yet. 0: made; 1:
   they conflict; -1: git failed */
static int merge_commit(Sched *s, const char *ours, const char *theirs, const char *second,
                        const char *msg, char out[OID_MAX]) {
    char *tree = NULL;
    int code = GIT(s, s->root, &tree, "merge-tree", "--write-tree", ours, theirs);
    if (!code && tree) {
        tree[strcspn(tree, "\n")] = 0;
        if (!commit_tree(s, tree, ours, second, msg, out)) code = -1;
    } else if (code != 1) code = -1;
    free(tree);
    return code;
}

static bool branch_tip(Sched *s, char tip[OID_MAX], char *err, size_t cap) {
    if (!*s->from)
        snprintf(err, cap, "the plan started on a detached HEAD: there is no branch to merge into");
    else if (!LINE(s, s->root, tip, OID_MAX, "rev-parse", "--verify", "-q", s->from))
        snprintf(err, cap, "the branch %.80s is gone", short_ref(s->from));
    else return true;
    return false;
}

bool sched_merge(Sched *s, char *err, size_t cap) {
    if (!finished(s, err, cap)) return false;
    char ours[OID_MAX], run[OID_MAX], merged[OID_MAX], msg[200];
    if (*s->merged) {
        snprintf(err, cap, s->reverted ? "this run was undone" : "it is merged already");
        return false;
    }
    if (!branch_tip(s, ours, err, cap)) return false;
    if (!run_tip(s, run) || is_ancestor(s, run, ours)) {
        snprintf(err, cap, "%.80s holds the run branch already, or it is gone", short_ref(s->from));
        return false;
    }
    if (!tree_clean(s, err, cap)) return false;
    snprintf(msg, sizeof msg, "merge branch '%s'", s->branch);
    int code = merge_commit(s, ours, run, run, msg, merged);
    if (code) {
        if (code == 1)
            snprintf(err, cap, "merging %s into %.80s conflicts: aborted, nothing changed",
                     s->branch, short_ref(s->from));
        else snprintf(err, cap, "the merge failed: %.300s", s->giterr);
        return false;
    }
    if (!owner_advance(s, merged, err, cap)) return false;
    cJSON *ev = ev_new("run_merged", NULL);
    cJSON_AddStringToObject(ev, "commit", merged);
    cJSON_AddStringToObject(ev, "before", ours);
    set_oid(s->merged, merged);
    record(s, ev);
    return true;
}

/* ---------- push and pull request ---------- */

#define HOST_TIMEOUT 300    /* seconds, a push or gh */
#define HOST_SHOWN   2000   /* bytes of their output kept */

/* git push or gh, as the owner's, but in a session of their own with no input:
   neither can stop to ask. *out: the end of what they printed. -1: not run */
static int host_run(const char *dir, const char *const *argv, char *out, size_t cap) {
    static const char *const unset[] = {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR",
                                        "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", NULL};
    *out = 0;
    FILE *f = tmpfile();
    pid_t pid = f ? fork() : -1;
    if (pid == 0) {
        setsid();
        int null = open("/dev/null", O_RDONLY);
        if (null < 0 || dup2(null, 0) < 0 || dup2(fileno(f), 1) < 0 || dup2(fileno(f), 2) < 0
            || chdir(dir)) _exit(127);
        for (int i = 0; unset[i]; i++) unsetenv(unset[i]);
        setenv("GIT_TERMINAL_PROMPT", "0", 1);
        setenv("GH_PROMPT_DISABLED", "1", 1);
        setenv("GH_NO_UPDATE_NOTIFIER", "1", 1);
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0, code = -1;
    if (pid > 0) {
        double until = mono_now() + HOST_TIMEOUT;
        pid_t w;
        while (!(w = waitpid(pid, &st, WNOHANG)) || (w < 0 && errno == EINTR)) {
            if (g_abort || mono_now() > until) kill(-pid, SIGKILL);
            if (fw_tick_hook) fw_tick_hook();
            usleep(50000);
        }
        if (w == pid && WIFEXITED(st)) code = WEXITSTATUS(st);
        long end = !fseek(f, 0, SEEK_END) ? ftell(f) : 0;
        if (end > 0 && !fseek(f, end >= (long)cap ? end - (long)cap + 1 : 0, SEEK_SET)) {
            size_t n = fread(out, 1, cap - 1, f);
            while (n && out[n - 1] == '\n') n--;
            out[n] = 0;
        }
        utf8_sanitize(out);
    }
    if (f) fclose(f);
    return code;
}

/* name is one of the repository's remotes; with name NULL the one the starting
   branch tracks, else origin, else the only one */
static bool remote_pick(Sched *s, const char *name, char *remote, size_t cap) {
    char *list = NULL, set[200] = "", key[200], only[200] = "";
    bool origin = false, tracked = false, found = false;
    int n = 0;
    if (!name && *s->from) {
        snprintf(key, sizeof key, "branch.%.150s.remote", short_ref(s->from));
        if (!LINE(s, s->root, set, sizeof set, "config", "--get", key)) *set = 0;
    }
    if (!GIT(s, s->root, &list, "remote") && list) {
        char *save = NULL;
        for (char *l = strtok_r(list, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
            if (*l == '-' || strlen(l) >= sizeof only) continue;
            n++;
            snprintf(only, sizeof only, "%s", l);
            origin = origin || !strcmp(l, "origin");
            tracked = tracked || !strcmp(l, set);
            found = found || (name && !strcmp(l, name));
        }
    }
    free(list);
    const char *pick = name ? (found ? name : NULL)
                       : tracked ? set : origin ? "origin" : n == 1 ? only : NULL;
    if (pick) snprintf(remote, cap, "%s", pick);
    return pick != NULL;
}

/* without a user or password in it */
static void url_shown(const char *url, char *out, size_t cap);

/* what a program printed, with the user and password of any address cut out */
static void scrub_userinfo(char *text) {
    for (char *p = text; (p = strstr(p, "://")); ) {
        p += 3;
        size_t host = strcspn(p, "/ \t\r\n");
        char *at = NULL;
        for (char *q = p; q < p + host; q++)
            if (*q == '@') at = q;
        if (at) memmove(p, at + 1, strlen(at + 1) + 1);
    }
}

static void url_shown(const char *url, char *out, size_t cap) {
    const char *at = strstr(url, "://"), *host = at ? at + 3 : url, *skip = host;
    for (const char *p = host; at && *p && *p != '/'; p++)
        if (*p == '@') skip = p + 1;
    snprintf(out, cap, "%.*s%s", (int)(host - url), url, skip);
}

bool sched_pr_target(Sched *s, char *remote, size_t rcap, char *url, size_t ucap, char *err,
                     size_t cap) {
    char full[PATH_MAX];
    if (!finished(s, err, cap)) return false;
    if (!remote_pick(s, NULL, remote, rcap))
        snprintf(err, cap, "there is no remote to push to (several, none named origin, or none)");
    else if (!LINE(s, s->root, full, sizeof full, "remote", "get-url", "--push", remote))
        snprintf(err, cap, "the remote %.80s has no address", remote);
    else {
        url_shown(full, url, ucap);
        return true;
    }
    return false;
}

static void pr_open(Sched *s, const char *remote, char *msg, size_t cap) {
    char gh[PATH_MAX], url[PATH_MAX] = "", shown[PATH_MAX] = "", out[HOST_SHOWN], link[300] = "";
    struct stat rs;
    if (stat(s->root, &rs) || !fw_find_program("gh", &rs, false, gh)) {
        snprintf(msg, cap, "pushed %s to %s. gh is not installed: open the pull request yourself",
                 s->branch, remote);
    } else {
        cJSON *goal = run_read_json(s->run, "goal.json");
        char title[201];
        snprintf(title, sizeof title, "%s", *str_of(goal, "text") ? str_of(goal, "text") : s->branch);
        title[strcspn(title, "\n")] = 0;
        utf8_sanitize(title);
        cJSON_Delete(goal);
        Buf body = {0};
        buf_str(&body, "Done criteria:\n");
        const cJSON *c;
        cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(s->final, "criteria")) {
            buf_str(&body, cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "met"))
                           ? "- [x] " : "- [ ] ");
            buf_str(&body, str_of(c, "text"));
            buf_str(&body, "\n");
        }
        const char *argv[16] = {gh, "pr", "create", "--head", s->branch, "--title", title,
                                "--body", body.s ? body.s : ""};
        int n = 9;
        if (*s->from) {
            argv[n++] = "--base";
            argv[n++] = short_ref(s->from);
        }
        /* the repository that was pushed to, when gh can read its address */
        if (LINE(s, s->root, url, sizeof url, "remote", "get-url", "--push", remote)
            && (!strncmp(url, "https://", 8) || !strncmp(url, "ssh://", 6)
                || !strncmp(url, "git@", 4))) {
            url_shown(url, shown, sizeof shown);
            argv[n++] = "--repo";
            argv[n++] = shown;
        }
        int code = host_run(s->root, argv, out, sizeof out);
        free(body.s);
        scrub_userinfo(out);
        for (const char *p = out; (p = strstr(p, "https://")); p++)
            snprintf(link, sizeof link, "%.*s", (int)strcspn(p, " \r\n"), p);
        if (code)
            snprintf(msg, cap, "pushed %s to %s, but gh failed: %.300s", s->branch, remote,
                     tail_of(out, 300));
        else snprintf(msg, cap, "pull request opened: %s", *link ? link : "(gh gave no address)");
        if (code) *link = 0;
    }
    cJSON *ev = ev_new("run_pr", NULL);
    cJSON_AddStringToObject(ev, "remote", remote);
    cJSON_AddStringToObject(ev, "url", link);
    record(s, ev);
}

bool sched_pr(Sched *s, const char *remote, char *msg, size_t cap) {
    char name[200], spec[200], out[HOST_SHOWN];
    if (!finished(s, msg, cap)) return false;
    if (!remote_pick(s, remote, name, sizeof name)) {
        snprintf(msg, cap, "there is no remote of that name");
        return false;
    }
    if (!programs_still_off(s)) {
        snprintf(msg, cap, "%.200s", s->paused);
        return false;
    }
    snprintf(spec, sizeof spec, "refs/heads/%s:refs/heads/%s", s->branch, s->branch);
    const char **argv = calloc(2 * (size_t)s->nover + 32, sizeof *argv);
    if (!argv) {
        snprintf(msg, cap, "out of memory");
        return false;
    }
    int n = 0;
    argv[n++] = s->git;
    argv[n++] = "-C";
    argv[n++] = s->root;
    for (int i = 0; GIT_FIXED[i]; i++) argv[n++] = GIT_FIXED[i];
    for (int i = 0; i < s->nover; i++) {
        argv[n++] = "-c";
        argv[n++] = s->over[i];
    }
    const char *const push[] = {"push", "--no-verify", "--no-follow-tags",
                                "--recurse-submodules=no", name, spec, NULL};
    for (int i = 0; push[i]; i++) argv[n++] = push[i];
    int code = host_run(s->root, argv, out, sizeof out);
    free(argv);
    scrub_userinfo(out);
    if (code) {
        snprintf(msg, cap, "the push failed, nothing was forced: %.400s", tail_of(out, 400));
        return false;
    }
    pr_open(s, name, msg, cap);
    return true;
}

/* ---------- undo ---------- */

static bool revert_merge(Sched *s, char *err, size_t cap) {
    char ours[OID_MAX], spec[OID_MAX + 16], before[OID_MAX], back[OID_MAX], done[OID_MAX], msg[200];
    if (s->reverted) {
        snprintf(err, cap, "this run was undone");
        return false;
    }
    if (!branch_tip(s, ours, err, cap)) return false;
    if (!is_ancestor(s, s->merged, ours)) {
        snprintf(err, cap, "the merge is no longer on %.80s: nothing to revert", short_ref(s->from));
        return false;
    }
    if (!tree_clean(s, err, cap)) return false;
    /* what the merge changed, taken back: a three-way merge of the branch with
       the merge's first parent, from the merge */
    snprintf(spec, sizeof spec, "%s^1^{tree}", s->merged);
    snprintf(msg, sizeof msg, "Revert \"merge branch '%s'\"", s->branch);
    int code = -1;
    if (LINE(s, s->root, before, sizeof before, "rev-parse", "--verify", "-q", spec)
        && commit_tree(s, before, s->merged, NULL, "before the merge", back))
        code = merge_commit(s, ours, back, NULL, msg, done);
    if (code) {
        if (code == 1)
            snprintf(err, cap, "reverting conflicts with later work on %.80s: nothing changed",
                     short_ref(s->from));
        else snprintf(err, cap, "the revert failed: %.300s", s->giterr);
        return false;
    }
    if (!owner_advance(s, done, err, cap)) return false;
    cJSON *ev = ev_new("run_reverted", NULL);
    cJSON_AddStringToObject(ev, "commit", done);
    s->reverted = true;
    record(s, ev);
    return true;
}

static bool remove_run_refs(Sched *s, char *err, size_t cap);

static bool undo(Sched *s, bool force, char *err, size_t cap) {
    if (cap) err[0] = 0;
    if (s->undone) snprintf(err, cap, "this run was undone");
    else if (*s->paused) snprintf(err, cap, "the run is paused: continue it first");
    else if (!all_settled(s) || lanes_busy(s)) snprintf(err, cap, "not every task is done");
    else if (!task_sweep(s, -1)) snprintf(err, cap, "processes of its worker could not be stopped");
    else if (!refs_record(s)) snprintf(err, cap, "%.200s", s->paused);
    if (*err) return false;
    if (*s->merged) return revert_merge(s, err, cap);
    char run[96];
    snprintf(run, sizeof run, "refs/heads/%s", s->branch);
    if (checked_out(s, run)) {
        snprintf(err, cap, "the run branch %s is checked out: switch to another one", s->branch);
        return false;
    }
    if (!programs_still_off(s)) {
        snprintf(err, cap, "%.200s", s->paused);
        return false;
    }
    /* first all of them: nothing is removed if one holds work of the owner's */
    for (int i = 0; i < s->plan->n; i++) {
        char wt[PATH_MAX], ref[32];
        struct stat st;
        task_ref(s, i, ref);
        gone_if_taken(s, i);
        if (!s->t[i].tree || s->t[i].gone || !task_wt(s, i, wt) || lstat(wt, &st)) continue;
        bool done = s->plan->t[i].state == TS_DONE;
        if (!force && (done ? !wt_clean(s, i, wt, ref) : !wt_untouched(s, i))) {
            snprintf(err, cap, "%s: its worktree %.300s has changes of yours%s%.200s%s: move them, then undo",
                     s->plan->t[i].id, wt, *s->foreign ? " (ignored: " : "", s->foreign,
                     *s->foreign ? ")" : "");
            return false;
        }
    }
    if (!remove_run_refs(s, err, cap)) return false;
    s->undone = true;
    record(s, ev_new("run_undone", NULL));
    return true;
}

/* the task worktrees and branches, then the run branch */
static bool remove_run_refs(Sched *s, char *err, size_t cap) {
    char run[96];
    snprintf(run, sizeof run, "refs/heads/%s", s->branch);
    for (int i = 0; i < s->plan->n; i++) {
        const Task *k = &s->t[i];
        if (!k->tree) continue;
        char wt[PATH_MAX], ref[32];
        struct stat st;
        task_ref(s, i, ref);
        gone_if_taken(s, i);
        if (!k->gone) {   /* else what is at its path is not this run's */
            if (!task_wt(s, i, wt)) continue;
            remove_checkout(s, wt);
            if (!lstat(wt, &st)) {
                snprintf(err, cap, "%s: its worktree could not be removed", s->plan->t[i].id);
                return false;
            }
        }
        /* a task branch with commits of someone else stays */
        bool ours = k->gone ? gone_branch_ours(s, i, ref)
                    : !k->let_go && *ref_val(s->refs, ref)
                      && (branch_at(s, ref, k->commit) || branch_at(s, ref, k->base));
        if (ours && !ref_move(s, ref, "")) {
            snprintf(err, cap, "%s: its branch could not be removed: %.200s", s->plan->t[i].id,
                     s->giterr);
            return false;
        }
    }
    if (!ref_move(s, run, "")) {
        snprintf(err, cap, "the run branch could not be removed: %.200s", s->giterr);
        return false;
    }
    return true;
}

/* the owner drops an unfinished plan: its worktrees and branches go, whatever
   the state of its tasks (never after a merge: that is an undo) */
bool sched_drop(Sched *s, char *err, size_t cap) {
    if (cap) err[0] = 0;
    char run[96];
    snprintf(run, sizeof run, "refs/heads/%s", s->branch);
    if (s->undone) snprintf(err, cap, "this run was undone");
    else if (*s->merged) snprintf(err, cap, "it is merged: undo it instead");
    else if (lanes_busy(s)) snprintf(err, cap, "a worker is still running");
    else if (!refs_record(s)) snprintf(err, cap, "%.200s", s->paused);
    else if (checked_out(s, run))
        snprintf(err, cap, "the run branch %s is checked out: switch to another one", s->branch);
    else if (!programs_still_off(s)) snprintf(err, cap, "%.200s", s->paused);
    if (*err) return false;
    if (!remove_run_refs(s, err, cap)) return false;
    s->undone = true;
    record(s, ev_new("run_dropped", NULL));
    return true;
}

bool sched_undo(Sched *s, char *err, size_t cap) {
    return undo(s, false, err, cap);
}

bool sched_undo_force(Sched *s, char *err, size_t cap) {
    return undo(s, true, err, cap);
}

void sched_close(Sched *s) {
    if (!s) return;
    if (s->plan) stop_lanes(s);
    for (int i = 0; i < PLAN_MAX_TASKS; i++) {
        Task *k = &s->t[i];
        free(k->why);
        free(k->failure);
        free(k->review);
        cJSON_Delete(k->verdict);
        cJSON_Delete(k->question);
        cJSON_Delete(k->answers);
        cJSON_Delete(k->pign);
    }
    for (int i = 0; i < s->nover; i++) free(s->over[i]);
    for (int i = 0; i < s->nfilters; i++) free(s->filters[i]);
    for (int i = 0; i < s->ndrivers; i++) free(s->drivers[i]);
    free(s->over);
    free(s->filters);
    free(s->drivers);
    for (int r = 0; r < ROLE_COUNT; r++) {
        free(s->endpoint[r]);
        free(s->model[r]);
    }
    for (int i = 0; i < s->nsteers; i++) free(s->steers[i].text);
    free(s->steers);
    free(s->workers);
    cJSON_Delete(s->refs);
    cJSON_Delete(s->final);
    plan_free(s->plan);
    free(s);
}

/* ---------- opening ---------- */

static bool self_path(char out[PATH_MAX]) {
#ifdef __APPLE__
    char buf[PATH_MAX];
    uint32_t n = sizeof buf;
    return !_NSGetExecutablePath(buf, &n) && realpath(buf, out);
#else
    return realpath("/proc/self/exe", out) != NULL;
#endif
}

/* .fw and its folders are real directories of ours, and git ignores them */
static bool fw_dirs(Sched *s, char *err, size_t cap) {
    static const char *const dirs[] = {".fw", ".fw/wt", ".fw/gate", ".fw/kept", NULL};
    for (int i = 0; dirs[i]; i++) {
        char p[PATH_MAX];
        struct stat st;
        if (!join2(p, s->root, dirs[i]) || (mkdir(p, 0755) && errno != EEXIST)
            || lstat(p, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) {
            snprintf(err, cap, "%s is a link or not a directory of yours", dirs[i]);
            return false;
        }
    }
    char *tracked = NULL;
    bool clear = !GIT(s, s->root, &tracked, "ls-files", "--", ".fw") && tracked && !*tracked;
    free(tracked);
    if (!clear) {
        snprintf(err, cap, ".fw holds files of the repository");
        return false;
    }
    char info[PATH_MAX], file[PATH_MAX];
    if (!join2(info, s->common, "info") || !join2(file, info, "exclude")) {
        snprintf(err, cap, "the repository path is too long");
        return false;
    }
    (void)mkdir(info, 0755);
    int fd = open(file, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    struct stat st;
    char *text = NULL;
    bool ok = fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size < (1 << 20)
              && (text = calloc(1, (size_t)st.st_size + 1))
              && read(fd, text, (size_t)st.st_size) == (ssize_t)st.st_size;
    if (ok) {
        bool there = false;
        for (const char *l = text; l && !there; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
            there = !strncmp(l, ".fw/", 4) && (!l[4] || l[4] == '\n');
        const char *add = *text && text[strlen(text) - 1] != '\n' ? "\n.fw/\n" : ".fw/\n";
        if (!there) ok = write(fd, add, strlen(add)) == (ssize_t)strlen(add);
    }
    free(text);
    if (fd >= 0) close(fd);
    if (!ok) snprintf(err, cap, "cannot add .fw/ to the repository's info/exclude");
    return ok;
}

/* fw/<words of the goal> */
static void branch_name(Sched *s, char *out, size_t cap) {
    cJSON *goal = run_read_json(s->run, "goal.json");
    char slug[41];
    size_t n = 0;
    for (const char *p = str_of(goal, "text"); *p && n < sizeof slug - 1; p++) {
        char c = *p >= 'A' && *p <= 'Z' ? (char)(*p - 'A' + 'a') : *p;
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) slug[n++] = c;
        else if (n && slug[n - 1] != '-') slug[n++] = '-';
    }
    while (n && slug[n - 1] == '-') n--;
    slug[n] = 0;
    cJSON_Delete(goal);
    /* fw/t1 would be a task's branch where case does not count */
    bool taken = slug[0] == 't' && n > 1 && !slug[1 + strspn(slug + 1, "0123456789")];
    if (!n) snprintf(out, cap, "fw/run-%s", run_id(s->run));
    else snprintf(out, cap, "fw/%s%s", taken ? "plan-" : "", slug);
}

static bool open_branch(Sched *s, char *err, size_t cap) {
    if (!*s->branch) {
        branch_name(s, s->branch, sizeof s->branch);
        if (!LINE(s, s->root, s->start_at, sizeof s->start_at, "rev-parse", "--verify", "-q",
                  "HEAD^{commit}")) {
            snprintf(err, cap, "the repository has no commit yet");
            return false;
        }
        if (!LINE(s, s->root, s->from, sizeof s->from, "symbolic-ref", "-q", "HEAD")) *s->from = 0;
        cJSON *now = refs_now(s);
        char ref[96];
        snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
        const cJSON *r;
        bool taken = false;
        cJSON_ArrayForEach(r, now) taken = taken || !strcasecmp(r->string, ref);
        if (!now || taken) {
            snprintf(err, cap, now ? "the branch %s already exists" : "cannot read the refs",
                     s->branch);
            cJSON_Delete(now);
            return false;
        }
        s->refs = now;
        cJSON *ev = ev_new("run_branch", NULL);
        cJSON_AddStringToObject(ev, "branch", s->branch);
        cJSON_AddStringToObject(ev, "base", s->start_at);
        cJSON_AddStringToObject(ev, "from", s->from);
        if (!refs_save(s, NULL, NULL, NULL) || !record(s, ev)) {
            snprintf(err, cap, "cannot write the run");
            return false;
        }
    } else if (!refs_load(s)) {
        snprintf(err, cap, "refs.json of the run is missing or damaged");
        return false;
    }
    char ref[96];
    snprintf(ref, sizeof ref, "refs/heads/%s", s->branch);
    cJSON *now = refs_now(s);
    /* written down but never made: no worker has run yet. One that was made and
       is gone held work: not made again */
    bool make = now && !s->branch_made && !*ref_val(s->refs, ref) && !*ref_val(now, ref);
    bool there = now && *ref_val(now, ref);
    cJSON_Delete(now);
    if (make && !ref_move(s, ref, s->start_at)) {
        snprintf(err, cap, "cannot make the branch %s: %.300s", s->branch, s->giterr);
        return false;
    }
    if ((make || there) && !s->branch_made) {
        if (!record(s, ev_new("branch_made", NULL))) {
            snprintf(err, cap, "cannot write the run");
            return false;
        }
        s->branch_made = true;
    }
    return true;
}

static bool open_run(Sched *s, char *err, size_t cap) {
    if (g_cfg.unsafe || g_cfg.outside_writes) {
        snprintf(err, cap, "a plan does not run with --unsafe or --allow-outside-writes");
        return false;
    }
    if (!sandbox_available()) {
        snprintf(err, cap, "a plan needs the sandbox (only macOS has one)");
        return false;
    }
    s->plan = run_load_plan(s->run, err, cap);
    if (!s->plan) return false;
    if (!plan_hash(s->plan, s->hash) || !run_approved(s->run, s->plan)) {
        snprintf(err, cap, "the plan is not approved");
        return false;
    }
    snprintf(s->root, sizeof s->root, "%s", run_root(s->run));
    struct stat rs;
    if (s->opt.worker_bin ? !realpath(s->opt.worker_bin, s->bin) : !self_path(s->bin)) {
        snprintf(err, cap, "cannot find the flywheel program for the workers");
        return false;
    }
    if (stat(s->root, &rs) || !fw_find_program("git", &rs, false, s->git)) {
        snprintf(err, cap, "git is not on PATH");
        return false;
    }
    char top[PATH_MAX], common[PATH_MAX], real[PATH_MAX], joined[PATH_MAX];
    if (!LINE(s, s->root, top, sizeof top, "rev-parse", "--show-toplevel")
        || !realpath(top, real) || strcmp(real, s->root)
        || !LINE(s, s->root, common, sizeof common, "rev-parse", "--git-common-dir")
        || (*common != '/' && !join2(joined, s->root, common))
        || !realpath(*common == '/' ? common : joined, s->common)) {
        snprintf(err, cap, "the project must be the top directory of a git repository");
        return false;
    }

    if (!programs_off(s)) {
        snprintf(err, cap, CONFIG_UNSAFE);
        return false;
    }
    if (!filters_unused(s, err, cap)) return false;

    /* workers of an earlier life: stopped, then everything they left swept */
    int stuck = 0;
    if (!run_replay(s->run, s->plan, err, cap)) return false;
    for (int i = 0; i < s->plan->n; i++)
        stuck += s->plan->t[i].state == TS_RUNNING || s->plan->t[i].state == TS_PAUSED;
    cJSON *all = run_events(s->run, err, cap);
    if (!all) return false;
    const cJSON *ev;
    /* of gates and setups not known to be over: mark, and the TMPDIR it had */
    cJSON *marks = cJSON_CreateObject();
    if (!marks) {
        cJSON_Delete(all);
        snprintf(err, cap, "out of memory");
        return false;
    }
    cJSON_ArrayForEach(ev, all) {
        replay_one(s, ev);
        const char *mark = str_of(ev, "mark");
        if (strcmp(str_of(ev, "e"), "gate_mark") || !*mark) continue;
        cJSON_DeleteItemFromObjectCaseSensitive(marks, mark);
        if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ev, "done")))
            cJSON_AddStringToObject(marks, mark, str_of(ev, "tmp"));
    }
    cJSON_Delete(all);
    if (s->undone) {
        snprintf(err, cap, "this run was undone");
        cJSON_Delete(marks);
        return false;
    }
    if (!run_resume(s->run, s->plan, worker_stop, NULL, err, cap)) {
        cJSON_Delete(marks);
        return false;
    }
    if (!task_sweep(s, -1)) {
        snprintf(err, cap, "processes of an earlier worker could not be stopped");
        cJSON_Delete(marks);
        return false;
    }
    for (const cJSON *m = marks->child; m; m = m->next) {
        cJSON *over = ev_new("gate_mark", NULL);
        cJSON_AddStringToObject(over, "mark", m->string);
        cJSON_AddBoolToObject(over, "done", true);
        if (!sandbox_sweep_mark(m->string)) {
            snprintf(err, cap, "processes of an earlier gate or setup could not be stopped");
            cJSON_Delete(over);
            cJSON_Delete(marks);
            return false;
        }
        gate_tmp_remove(m->valuestring);
        record(s, over);
    }
    cJSON_Delete(marks);
    if (!fw_dirs(s, err, cap) || !open_branch(s, err, cap)) return false;

    if (*s->ref_pause) {   /* the owner has not said to go on */
        s->refs_moved = true;
        snprintf(s->paused, sizeof s->paused, "%s", s->ref_pause);
        return true;
    }
    /* interrupted in the middle of a task: every ref must still be as it was */
    char why[400];
    if (stuck && !refs_same(s, why, sizeof why)) pause_refs(s, why);
    else {
        cJSON *now = refs_now(s);
        if (now) own_refs_ok(s, now);
        cJSON_Delete(now);
    }
    if (!*s->paused) run_intact(s);
    for (int i = 0; i < s->plan->n && !*s->paused; i++) {
        if (s->plan->t[i].state == TS_PAUSED && !s->t[i].held) set_state(s, i, TS_QUEUED, NULL);
        /* merged, but stopped before its branch went */
        char ref[32];
        task_ref(s, i, ref);
        if (s->plan->t[i].state != TS_DONE || !s->t[i].tree) continue;
        char to[PATH_MAX];
        struct stat st;
        if (!s->t[i].gone && !s->t[i].kept && kept_path(s, i, to) && !lstat(to, &st)) {
            s->t[i].kept = true;   /* moved, but not written down */
            if (!*ref_val(s->refs, ref)) s->t[i].let_go = true;
        }
        gone_if_taken(s, i);
        if (s->t[i].gone) {   /* only its branch can be left */
            if (gone_branch_ours(s, i, ref) && !ref_move(s, ref, ""))
                status(s, "a merged task's branch could not be removed");
            continue;
        }
        if (!s->t[i].let_go && (s->t[i].kept || *ref_val(s->refs, ref))) task_done(s, i);
    }
    drop_stale(s);
    return true;
}

/* lanes, and where each role's requests go, as a worker of this run will find
   them (main.c apply_role): flags first, then the role table */
static bool load_roles(Sched *s, char *err, size_t cap) {
    RoleTable t;
    roles_init(&t);
    if (!roles_load(&t, s->root, err, cap)) return false;
    s->setting = t.lanes < 1 ? 1 : t.lanes > LANES_MAX ? LANES_MAX : t.lanes;
    s->lanes = s->setting;
    for (int r = ROLE_PLANNER; r < ROLE_COUNT; r++) {
        const char *e = !g_cfg.endpoint_flag && t.r[r].endpoint ? t.r[r].endpoint : g_cfg.endpoint;
        const char *m = g_cfg.model_flag ? g_cfg.model : t.r[r].model;
        s->endpoint[r] = e ? str_dup(e) : NULL;
        s->model[r] = m ? str_dup(m) : NULL;
    }
    roles_free(&t);
    /* the plan was just made: a shared server still holds the planner's model */
    if (s->model[ROLE_PLANNER] && same_endpoint(s, ROLE_PLANNER))
        snprintf(s->served, sizeof s->served, "%s", s->model[ROLE_PLANNER]);
    return true;
}

Sched *sched_open(Run *run, const SchedOpts *opt, const SchedUi *ui, char *err, size_t cap) {
    if (cap) err[0] = 0;
    Sched *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->run = run;
    if (opt) s->opt = *opt;
    if (s->opt.gate_timeout_s <= 0) s->opt.gate_timeout_s = SCHED_GATE_TIMEOUT;
    if (s->opt.engine_retry_s <= 0) s->opt.engine_retry_s = SCHED_ENGINE_RETRY;
    if (ui) s->ui = *ui;
    for (int n = 0; n < LANES_MAX; n++) s->lane[n].task = -1;
    s->lanes = s->setting = 1;
    if (!open_run(s, err, cap) || !load_roles(s, err, cap)) {
        sched_close(s);
        return NULL;
    }
    return s;
}

/* ---------- finding a run to resume ---------- */

/* the run directory of a project, named as plan.c names it (FNV-1a of the
   resolved project path); test_unit checks that they agree */
static bool project_runs_dir(const char *root, char *dir, size_t cap) {
    const char *home = getenv("HOME");
    char real[PATH_MAX];
    if (!home || home[0] != '/' || !root || !realpath(root, real)) return false;
    unsigned long long h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)real; *p; p++)
        h = (h ^ *p) * 1099511628211ULL;
    return snprintf(dir, cap, "%s/.config/flywheel/runs/%016llx", home, h) < (int)cap;
}

static int name_later(const void *a, const void *b) {
    return strcmp(*(char *const *)b, *(char *const *)a);   /* newest first */
}

/* approved, not undone or dropped, and something of it left to do */
static bool run_unfinished(Run *run) {
    char err[200];
    Plan *p = run_load_plan(run, err, sizeof err);
    if (!p) return false;
    bool open = run_approved(run, p) && run_replay(run, p, err, sizeof err);
    cJSON *all = open ? run_events(run, err, sizeof err) : NULL;
    const cJSON *ev;
    cJSON_ArrayForEach(ev, all) {
        const char *e = str_of(ev, "e");
        if (!strcmp(e, "run_undone") || !strcmp(e, "run_dropped")) open = false;
    }
    cJSON_Delete(all);
    bool left = false;
    for (int i = 0; open && i < p->n; i++)
        left |= p->t[i].state != TS_DONE && !p->t[i].skipped;
    plan_free(p);
    return open && left;
}

Run *sched_find_run(const char *root, char *err, size_t cap) {
    if (cap) err[0] = 0;
    char dir[PATH_MAX];
    if (!project_runs_dir(root, dir, sizeof dir)) return NULL;
    DIR *d = opendir(dir);
    if (!d) return NULL;
    char **names = NULL;
    int n = 0;
    for (const struct dirent *e; (e = readdir(d)) != NULL;) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char **v = realloc(names, (size_t)(n + 1) * sizeof *v);
        if (!v) break;
        names = v;
        names[n] = str_dup(e->d_name);
        if (names[n]) n++;
    }
    closedir(d);
    qsort(names, (size_t)n, sizeof *names, name_later);
    Run *found = NULL;
    for (int i = 0; i < n; i++) {
        char why[200];
        if (!found) {   /* one in use by another flywheel is not ours to offer */
            Run *run = run_open(root, names[i], why, sizeof why);
            if (run && run_unfinished(run)) found = run;
            else run_close(run);
        }
        free(names[i]);
    }
    free(names);
    return found;
}
