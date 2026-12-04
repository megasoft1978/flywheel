#define _DARWIN_C_SOURCE 1   /* O_NOFOLLOW, usleep, flock */
#define _DEFAULT_SOURCE 1    /* the same on glibc */
/* worker.c — one task of a plan, run as a child flywheel (design/orchestration.md
   5): events, the ask tool, network grants, steering, stopping. The files the
   parent trusts (transcript, steering, grants) must be out of the sandbox's
   reach; this process reads and writes them, its commands cannot. */
#include "flywheel.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>

#define LINES_MAX    (64u << 20)     /* one read of a transcript or steering file */
#define GRANTS_MAX   (256 * 1024)
#define ASK_TEXT_MAX 4000
#define ASK_OPTIONS  4
#define SUMMARY_MAX  2000            /* about the 300 tokens asked for */

static int ev_fd = -1;
static char *steer_path, *grant_path;
static long long steer_at;           /* bytes of the steering file used */
static int steer_line;
static char **steered;               /* every text added, to restore after a prune */
static int nsteered;
static pid_t self_pid;
static unsigned long long self_start;

/* ---------- files ---------- */

static bool put_all(int fd, const char *data, size_t len) {
    while (len) {
        ssize_t w = write(fd, data, len);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        data += w;
        len -= (size_t)w;
    }
    return true;
}

/* The complete lines from byte *offset on, NUL terminated, *len bytes; *offset
   moves past them. NULL: the file cannot be read */
static char *new_lines(const char *path, long long *offset, size_t *len) {
    *len = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    char *buf = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && *offset >= 0) {
        long long left = st.st_size - *offset;
        size_t want = left <= 0 ? 0 : left > (long long)LINES_MAX ? LINES_MAX : (size_t)left;
        buf = malloc(want + 1);
        size_t got = 0;
        while (buf && got < want) {
            ssize_t n = pread(fd, buf + got, want - got, (off_t)(*offset + (long long)got));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += (size_t)n;
        }
        if (buf) {
            size_t keep = got;
            while (keep && buf[keep - 1] != '\n') keep--;
            /* a line too long to ever be read is passed over, not waited on */
            *offset += (long long)(!keep && got == LINES_MAX ? got : keep);
            buf[keep] = 0;
            *len = keep;
        }
    }
    close(fd);
    return buf;
}

cJSON *worker_events_read(const char *path, long long *offset) {
    size_t len;
    char *s = new_lines(path, offset, &len);
    if (!s) return NULL;
    cJSON *all = cJSON_CreateArray();
    for (char *at = s, *end; all && (end = memchr(at, '\n', len - (size_t)(at - s))); at = end + 1) {
        *end = 0;
        cJSON *ev = strlen(at) == (size_t)(end - at) ? cJSON_ParseWithOpts(at, NULL, true) : NULL;
        if (cJSON_IsString(cJSON_GetObjectItemCaseSensitive(ev, "e"))) cJSON_AddItemToArray(all, ev);
        else cJSON_Delete(ev);
    }
    free(s);
    return all;
}

/* ---------- events ---------- */

/* one line per event, with the kernel before this returns. A transcript that
   cannot be written ends the run: the parent would act on half of it */
static bool event_send(const char *kind, cJSON *fields) {
    cJSON *ev = cJSON_CreateObject();
    cJSON_AddStringToObject(ev, "e", kind);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    cJSON_AddNumberToObject(ev, "time", (double)ts.tv_sec + (double)(ts.tv_nsec / 1000000) / 1000);
    while (fields && fields->child) {
        cJSON *item = cJSON_DetachItemViaPointer(fields, fields->child);
        cJSON_AddItemToObject(ev, item->string, item);
    }
    cJSON_Delete(fields);
    char *s = cJSON_PrintUnformatted(ev);   /* newlines in strings are escaped */
    cJSON_Delete(ev);
    size_t len = s ? strlen(s) : 0;
    bool ok = false;
    if (len && ev_fd >= 0) {
        s[len] = '\n';   /* over the NUL: the length is what is written */
        ok = put_all(ev_fd, s, len + 1);
    }
    free(s);
    if (!ok) {
        fprintf(stderr, "flywheel: cannot write the transcript\n");
        g_abort = 1;
    }
    return ok;
}

void worker_event(const char *kind, cJSON *fields) { event_send(kind, fields); }

void worker_first_token(void *ud) {
    (void)ud;
    event_send("first_token", NULL);
}

/* ---------- grants ---------- */

/* The file is the only record: it is read anew for every question about it,
   and changed only under the lock, from what it holds then, so that no copy
   read earlier can bring back an entry used or taken away since. The lock is a
   file of its own beside it, which the rename does not replace. */
static int grants_lock(const char *path) {
    char lock[PATH_MAX];
    if (snprintf(lock, sizeof lock, "%s.lock", path) >= (int)sizeof lock) return -1;
    int fd = open(lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    struct stat st;
    if (fd < 0) return -1;
    int got = fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ? -1 : 0;
    while (!got && flock(fd, LOCK_EX))
        if (errno != EINTR || g_abort) got = -1;
    if (got) {
        close(fd);
        return -1;
    }
    return fd;
}

static void grants_unlock(int fd) {
    flock(fd, LOCK_UN);   /* a child forked since may share it */
    close(fd);
}

/* the array of exact commands the file holds now; NULL if it cannot be read
   (errno ENOENT: there is none) */
static cJSON *grants_read(const char *path) {
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    char *s = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1
        && st.st_size < GRANTS_MAX && (s = calloc(1, (size_t)st.st_size + 1))
        && read(fd, s, (size_t)st.st_size) != (ssize_t)st.st_size) {
        free(s);
        s = NULL;
    }
    close(fd);
    cJSON *doc = s ? cJSON_ParseWithOpts(s, NULL, true) : NULL;
    free(s);
    cJSON *list = cJSON_GetObjectItemCaseSensitive(doc, "network");
    bool ok = cJSON_IsObject(doc) && (!list || cJSON_IsArray(list));
    const cJSON *c;
    if (ok) cJSON_ArrayForEach(c, list) ok = ok && cJSON_IsString(c);
    cJSON *got = !ok ? NULL : list ? cJSON_DetachItemViaPointer(doc, list) : cJSON_CreateArray();
    cJSON_Delete(doc);
    errno = EINVAL;
    return got;
}

/* temp file and rename */
static bool grants_write(const char *path, cJSON *list) {
    cJSON *doc = cJSON_CreateObject();
    cJSON_AddItemReferenceToObject(doc, "network", list);
    char *s = cJSON_PrintUnformatted(doc);
    cJSON_Delete(doc);
    char tmp[PATH_MAX];
    bool ok = s && strlen(s) < GRANTS_MAX
              && snprintf(tmp, sizeof tmp, "%s.%ld.tmp", path, (long)getpid()) < (int)sizeof tmp;
    int fd = -1;
    if (ok) {
        unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        ok = fd >= 0 && put_all(fd, s, strlen(s)) && !fsync(fd);
    }
    if (fd >= 0 && close(fd)) ok = false;
    if (ok && rename(tmp, path)) ok = false;
    if (!ok && fd >= 0) unlink(tmp);
    free(s);
    return ok;
}

/* the entry for exactly this command, -1 if there is none */
static int grant_at(const cJSON *list, const char *cmd) {
    int i = 0;
    const cJSON *c;
    cJSON_ArrayForEach(c, list) {
        if (!strcmp(c->valuestring, cmd)) return i;
        i++;
    }
    return -1;
}

bool worker_granted(const char *cmd) {
    int lock = grant_path ? grants_lock(grant_path) : -1;
    if (lock < 0) return false;
    cJSON *list = grants_read(grant_path);
    grants_unlock(lock);
    bool found = grant_at(list, cmd) >= 0;
    cJSON_Delete(list);
    return found;
}

/* gone from the file before the command runs: a grant is used once, also by a
   worker started again on the same file */
bool worker_grant_take(const char *cmd) {
    int lock = grant_path ? grants_lock(grant_path) : -1;
    if (lock < 0) return false;
    cJSON *list = grants_read(grant_path);
    int at = grant_at(list, cmd);
    bool ok = at >= 0;
    if (ok) {
        cJSON_DeleteItemFromArray(list, at);
        ok = grants_write(grant_path, list);
    }
    grants_unlock(lock);
    cJSON_Delete(list);
    return ok;
}

bool worker_grant_add(const char *path, const char *cmd) {
    int lock = grants_lock(path);
    if (lock < 0) return false;
    cJSON *list = grants_read(path);
    if (!list && errno == ENOENT) list = cJSON_CreateArray();
    bool ok = list != NULL;
    if (ok) {
        cJSON_AddItemToArray(list, cJSON_CreateString(cmd));
        ok = grants_write(path, list);
    }
    grants_unlock(lock);
    cJSON_Delete(list);
    return ok;
}

/* ---------- questions ---------- */

#define ASKED "waiting: the question was sent to the owner and this run ends here"

bool worker_ask_network(const char *call_id, const char *cmd) {
    cJSON *q = cJSON_CreateObject();
    cJSON_AddStringToObject(q, "id", call_id);
    cJSON_AddStringToObject(q, "kind", "network");
    cJSON_AddStringToObject(q, "command", cmd);
    return event_send("question", q);
}

/* the owner reads this: nothing in it may be a control or bidi character. What
   clean_text would change is missing, not repaired */
static bool plain_text(const char *s) {
    char *c = clean_text(s, false, true);
    bool same = c && !strcmp(c, s);
    free(c);
    return same;
}

/* a string argument with some text in it and not too much, else NULL */
static const char *arg_text(const cJSON *args, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(args, key);
    if (!cJSON_IsString(v)) return NULL;
    size_t n = strlen(v->valuestring);
    return n && n <= ASK_TEXT_MAX && v->valuestring[strspn(v->valuestring, " \t\r\n")]
           && plain_text(v->valuestring) ? v->valuestring : NULL;
}

/* fills q from args; NULL, else why not (a static tool result) */
static const char *question_fill(const cJSON *args, const char *cwd, cJSON *q) {
    const char *kind = arg_text(args, "kind");
    if (!kind) return "error: ask needs \"kind\": choice, network or outside_write";
    if (!strcmp(kind, "choice")) {
        const char *text = arg_text(args, "text");
        const cJSON *opts = cJSON_GetObjectItemCaseSensitive(args, "options"), *o;
        const cJSON *rec = cJSON_GetObjectItemCaseSensitive(args, "recommended");
        int n = cJSON_IsArray(opts) ? cJSON_GetArraySize(opts) : 0;
        bool good = text && n >= 2 && n <= ASK_OPTIONS && cJSON_IsNumber(rec)
                    && rec->valuedouble >= 0 && rec->valuedouble < n
                    && rec->valuedouble == (int)rec->valuedouble;
        if (good)
            cJSON_ArrayForEach(o, opts)
                good = good && cJSON_IsString(o) && *o->valuestring
                       && strlen(o->valuestring) <= ASK_TEXT_MAX && plain_text(o->valuestring);
        if (!good)
            return "error: a choice needs \"text\", 2 to 4 \"options\" (strings) and "
                   "\"recommended\" (the index of one, from 0)";
        cJSON_AddStringToObject(q, "kind", kind);
        cJSON_AddStringToObject(q, "text", text);
        cJSON_AddItemToObject(q, "options", cJSON_Duplicate(opts, 1));
        cJSON_AddNumberToObject(q, "recommended", rec->valuedouble);
    } else if (!strcmp(kind, "network")) {
        const char *command = arg_text(args, "command");
        if (!command || strpbrk(command, "\r\n"))
            return "error: a network question needs the exact \"command\" on one line";
        char *fixed = heredoc_fix(command);   /* as the bash tool runs it */
        if (!fixed) return "error: out of memory";
        const char *no = deny_check(fixed, cwd);
        if (!no && worker_granted(fixed))
            no = "already granted: run that exact command with bash and \"network\": true";
        if (!no) {
            cJSON_AddStringToObject(q, "kind", kind);
            cJSON_AddStringToObject(q, "command", fixed);
        }
        free(fixed);
        return no;
    } else if (!strcmp(kind, "outside_write")) {
        const char *path = arg_text(args, "path"), *reason = arg_text(args, "reason");
        if (!path || !reason) return "error: outside_write needs \"path\" and \"reason\"";
        cJSON_AddStringToObject(q, "kind", kind);
        cJSON_AddStringToObject(q, "path", path);
        cJSON_AddStringToObject(q, "reason", reason);
    } else return "error: \"kind\" is choice, network or outside_write";
    return NULL;
}

char *worker_ask(const char *call_id, const char *rawargs, const char *cwd, bool *asked) {
    *asked = false;
    cJSON *args = args_parse_strict(rawargs);
    if (!args) return str_dup("error: bad arguments: not complete valid JSON — resend the whole call");
    cJSON *q = cJSON_CreateObject();
    cJSON_AddStringToObject(q, "id", call_id);
    const char *no = question_fill(args, cwd, q);
    cJSON_Delete(args);
    if (no) {
        cJSON_Delete(q);
        return str_dup(no);
    }
    *asked = event_send("question", q);
    return str_dup(*asked ? ASKED : "error: the question could not be recorded");
}

/* ---------- steering ---------- */

static void ack(int line, const char *text) {
    cJSON *a = cJSON_CreateObject();
    cJSON_AddNumberToObject(a, "line", line);
    cJSON_AddStringToObject(a, "text", text);
    event_send("steer_ack", a);
}

int worker_steer(Msgs *msgs) {
    if (!steer_path) return 0;
    size_t len;
    char *s = new_lines(steer_path, &steer_at, &len);
    if (!s) return 0;   /* nothing written yet */
    int added = 0;
    for (char *at = s, *end; (end = memchr(at, '\n', len - (size_t)(at - s))); at = end + 1) {
        *end = 0;
        steer_line++;
        cJSON *doc = cJSON_ParseWithOpts(at, NULL, true);
        const cJSON *text = cJSON_GetObjectItemCaseSensitive(doc, "text");
        char **more = cJSON_IsString(text) && *text->valuestring
                      ? realloc(steered, (size_t)(nsteered + 1) * sizeof *steered) : NULL;
        if (more) {
            steered = more;
            steered[nsteered] = str_dup(text->valuestring);
            if (steered[nsteered]) {   /* else: not acknowledged, so it is sent again */
                utf8_sanitize(steered[nsteered]);
                msgs_push(msgs, "user", steered[nsteered]);
                ack(steer_line, steered[nsteered]);
                nsteered++;
                added++;
            }
        }
        cJSON_Delete(doc);
    }
    free(s);
    return added;
}

static int times_in(const Msgs *msgs, const char *text) {
    int n = 0;
    for (int i = 0; i < msgs->n; i++)
        n += !strcmp(msgs->v[i].role, "user") && msgs->v[i].content && !strcmp(msgs->v[i].content, text);
    return n;
}

void worker_steer_restore(Msgs *msgs) {
    for (int i = 0; i < nsteered; i++) {
        int wanted = 1;   /* this one and the same text before it */
        for (int k = 0; k < i; k++) wanted += !strcmp(steered[k], steered[i]);
        if (times_in(msgs, steered[i]) < wanted) msgs_push(msgs, "user", steered[i]);
    }
}

/* ---------- start, end ---------- */

/* the parent is gone: stop as on SIGINT; if that does not end the process,
   take its commands along and leave */
static pthread_t main_thread;
static pid_t parent_pid;

static void *watch_parent(void *unused) {
    (void)unused;
    while (getppid() == parent_pid) usleep(100000);
    g_abort = 1;
    pthread_kill(main_thread, SIGINT);   /* also ends a blocking wait */
    for (int i = 0; i < WORKER_STOP_GRACE_MS / 100; i++) usleep(100000);
    sandbox_sweep_task(self_pid, self_start, false);
    _exit(WORKER_EXIT_FAILED);
}

static bool watch_start(void) {
    main_thread = pthread_self();
    sigset_t all, was;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &was);   /* signals stay with the main thread */
    pthread_t t;
    bool ok = !pthread_create(&t, NULL, watch_parent, NULL);
    if (ok) pthread_detach(t);
    pthread_sigmask(SIG_SETMASK, &was, NULL);
    return ok;
}

/* appends; the end of a line a killed worker left is not glued to ours */
static int transcript_open(const char *path) {
    int fd = open(path, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    struct stat st;
    char last = '\n';
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1
                    || (st.st_size && pread(fd, &last, 1, st.st_size - 1) != 1)
                    || (last != '\n' && !put_all(fd, "\n", 1)))) {
        close(fd);
        fd = -1;
    }
    return fd;
}

bool worker_start(const char *transcript, const char *steer, const char *grant_file, pid_t parent,
                  char *err, size_t cap) {
    const char *const files[] = {transcript, steer, grant_file};
    static const char *const flags[] = {"--transcript", "--steer", "--grants"};
    for (int i = 0; i < 3; i++)
        if (files[i] && !sandbox_hides(files[i])) {
            snprintf(err, cap, "%s must be an absolute path the sandbox hides (in ~/.config/flywheel)",
                     flags[i]);
            return false;
        }
    if (!transcript) {
        snprintf(err, cap, "--worker needs --transcript");
        return false;
    }
    if (parent <= 1 || getppid() != parent) {
        snprintf(err, cap, "the parent process is gone");
        return false;
    }
    self_pid = getpid();
    self_start = fw_proc_start(self_pid);
    if (!self_start) {
        snprintf(err, cap, "cannot read this process's start time");
        return false;
    }
    steer_path = steer ? str_dup(steer) : NULL;
    grant_path = grant_file ? str_dup(grant_file) : NULL;
    if (grant_path) {
        cJSON *list = grants_read(grant_path);
        if (!list) {
            snprintf(err, cap, "cannot read the grant file");
            return false;
        }
        cJSON_Delete(list);
    }
    ev_fd = transcript_open(transcript);
    if (ev_fd < 0) {
        snprintf(err, cap, "cannot open the transcript");
        return false;
    }
    sandbox_task_mark(self_pid, self_start);
    g_cfg.strict_box = true;
    parent_pid = parent;
    if (!watch_start()) {
        snprintf(err, cap, "cannot watch the parent process");
        return false;
    }
    return true;
}

void worker_end(const char *finish, const char *summary) {
    if (!sandbox_sweep_task(self_pid, self_start, !g_abort))
        fprintf(stderr, "flywheel: some processes of this task could NOT be stopped\n");
    cJSON *e = cJSON_CreateObject();
    cJSON_AddStringToObject(e, "finish", finish);
    size_t n = summary ? strlen(summary) : 0;
    if (n > SUMMARY_MAX) n = SUMMARY_MAX;
    char *cut = str_ndup(summary ? summary : "", n);
    utf8_sanitize(cut);
    cJSON_AddStringToObject(e, "summary", cut);
    free(cut);
    event_send("run_end", e);
}

/* ---------- the parent's side of stopping ---------- */

/* true once pid no longer is the process that started at start */
static bool gone_within(pid_t pid, unsigned long long start, int ms) {
    for (int waited = 0;; waited += 20) {
        if (fw_proc_start(pid) != start) return true;
        if (waited >= ms) return false;
        usleep(20000);
    }
}

bool worker_sweep(pid_t pid, unsigned long long start) {
    return sandbox_sweep_task(pid, start, false);
}

bool worker_stop(pid_t pid, unsigned long long start, void *ud) {
    if (pid <= 1 || !start || pid == getpid()) return false;
    int grace = ud ? *(const int *)ud : WORKER_STOP_GRACE_MS;
    bool gone = fw_proc_start(pid) != start;
    if (!gone) {
        kill(pid, SIGINT);
        gone = gone_within(pid, start, grace);
    }
    if (!gone) {
        if (fw_proc_start(pid) == start) kill(pid, SIGKILL);
        gone = gone_within(pid, start, 2000);
    }
    /* after the worker, so that it starts nothing more */
    return worker_sweep(pid, start) && gone;
}
