#define _DARWIN_C_SOURCE 1   /* O_NOFOLLOW */
#include "flywheel.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

char *str_dup(const char *s) { return s ? strdup(s) : NULL; }
char *str_ndup(const char *s, size_t n) { return s ? strndup(s, n) : NULL; }

/* reads in chunks: works for pipes (/dev/stdin) where the size is unknown */
char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 4096, len = 0, r;
    char *b = malloc(cap);
    while (b && (r = fread(b + len, 1, cap - len - 1, f)) > 0) {
        len += r;
        if (cap - len < 1024) {
            char *nb = realloc(b, cap *= 2);
            if (!nb) free(b);
            b = nb;
        }
    }
    if (b && ferror(f)) { free(b); b = NULL; }
    if (b) b[len] = 0;
    fclose(f);
    return b;
}

/* code points that reorder or hide text. ZWJ and VS16 build ordinary emoji,
   and tag characters flags, so those only show when strict. */
bool is_hidden_cp(unsigned cp, bool strict) {
    if (cp == 0x200D || cp == 0xFE0F || (cp >= 0xE0000 && cp <= 0xE007F)) return strict;
    return cp == 0x061C || (cp >= 0x200B && cp <= 0x200F) || (cp >= 0x2028 && cp <= 0x202E) ||
           (cp >= 0x2060 && cp <= 0x2069) || cp == 0xFEFF;
}

/* Copy of s that is safe to print: C0, DEL, C1 and invalid UTF-8 become
   visible ^X / \xNN, bidi/zero-width characters <U+XXXX>. Newline and tab
   survive. CR is shown as ^M, except that with crlf a CR before a newline is
   dropped. Run this on anything from the model, a command, the server or the
   project BEFORE adding app styling. */
char *clean_text(const char *s, bool crlf, bool strict) {
    if (!s) s = "";
    char *out = malloc(strlen(s) * 4 + 1), *w = out;
    for (const unsigned char *p = (const unsigned char *)s; *p;) {
        unsigned char c = *p;
        if (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) { *w++ = (char)c; p++; continue; }
        if (c == '\r' && crlf && p[1] == '\n') { p++; continue; }
        if (c < 0x20 || c == 0x7F) { *w++ = '^'; *w++ = (char)(c ^ 0x40); p++; continue; }
        int len = (c >= 0xC2 && c < 0xE0) ? 2 : (c >= 0xE0 && c < 0xF0) ? 3
                : (c >= 0xF0 && c < 0xF5) ? 4 : 0;
        for (int i = 1; i < len; i++)
            if ((p[i] & 0xC0) != 0x80) { len = 0; break; }
        if ((c == 0xE0 && len && p[1] < 0xA0) || (c == 0xED && len && p[1] > 0x9F) ||
            (c == 0xF0 && len && p[1] < 0x90) || (c == 0xF4 && len && p[1] > 0x8F)) len = 0;
        if (!len) { w += sprintf(w, "\\x%02X", c); p++; continue; }
        if (c == 0xC2 && p[1] < 0xA0) { w += sprintf(w, "\\x%02X", p[1]); p += 2; continue; }
        unsigned cp = c & (0x7Fu >> len);
        for (int i = 1; i < len; i++) cp = (cp << 6) | (p[i] & 0x3F);
        if (is_hidden_cp(cp, strict)) { w += sprintf(w, "<U+%04X>", cp); p += len; continue; }
        memcpy(w, p, (size_t)len);
        w += len; p += len;
    }
    *w = 0;
    return out;
}

/* for plain (non-TUI) output: sanitize for a terminal, pass pipes through */
char *tty_text(const char *s, bool crlf) {
    return isatty(1) ? clean_text(s, crlf, false) : str_dup(s ? s : "");
}

void ftrim_mid(char *s, int head, int tail) { (void)s; (void)head; (void)tail; }

void (*fw_tick_hook)(void);

/* server-supplied file names are interpolated into a shell command */
bool safe_repo_filename(const char *s) {
    if (!s || !*s || *s == '-' || *s == '/' || strstr(s, "..")) return false;
    return !s[strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                        "abcdefghijklmnopqrstuvwxyz0123456789._/-")];
}

/* ---- programs on PATH ---- */

/* True if path is the project root or below it. Compared by device and inode
   on each parent, so firmlink and bind aliases of the same directory match. */
bool fw_path_within(const char *path, const struct stat *root) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s", path);
    for (;;) {
        struct stat st;
        if (!stat(p, &st) && st.st_dev == root->st_dev && st.st_ino == root->st_ino) return true;
        if (!strcmp(p, "/") || !*p) return false;
        char *slash = strrchr(p, '/');
        if (!slash) return false;
        if (slash == p) strcpy(p, "/");
        else *slash = 0;
    }
}

/* First program of that name on PATH that is not under root: empty and relative
   entries are skipped, as is anything resolving inside it. out (PATH_MAX) gets
   the file itself, or with entry the PATH entry as found: a shim goes by the
   name it is run as. */
bool fw_find_program(const char *name, const struct stat *root, bool entry, char *out) {
    const char *p = getenv("PATH");
    while (p && *p) {
        size_t n = strcspn(p, ":");
        char dir[PATH_MAX], file[PATH_MAX + 32], real_dir[PATH_MAX], real[PATH_MAX];
        struct stat st;
        if (n && n < sizeof dir && *p == '/') {
            memcpy(dir, p, n);
            dir[n] = 0;
            snprintf(file, sizeof file, "%s/%s", dir, name);
            if (realpath(dir, real_dir) && !fw_path_within(real_dir, root) &&
                realpath(file, real) && !fw_path_within(real, root) &&
                /* run as found, so what leads there is not the project's either */
                (!entry || !fw_path_within(file, root)) &&
                !stat(real, &st) && S_ISREG(st.st_mode) && !access(real, X_OK)) {
                const char *got = entry ? file : real;
                size_t len = strlen(got);
                if (len < PATH_MAX) {
                    memcpy(out, got, len + 1);
                    return true;
                }
            }
        }
        p += n;
        if (*p == ':') p++;
    }
    return false;
}

/* ---- vision ---- */

bool fw_models_blind(const char *models, const char *model, bool listed) {
    cJSON *root = models ? cJSON_Parse(models) : NULL;
    cJSON *data = root ? cJSON_GetObjectItemCaseSensitive(root, "data") : NULL, *el;
    int blind = 0, seeing = 0;
    const cJSON *mine = NULL;
    cJSON_ArrayForEach(el, data) {
        cJSON *id = cJSON_GetObjectItemCaseSensitive(el, "id");
        cJSON *v = cJSON_GetObjectItemCaseSensitive(el, "vision");
        if (cJSON_IsString(id) && !strcmp(id->valuestring, model)) mine = el;
        blind += cJSON_IsFalse(v);
        seeing += cJSON_IsTrue(v);
    }
    /* a name the server does not list: refuse only if nothing it serves sees */
    bool off = mine ? cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(mine, "vision"))
                    : !listed && blind && !seeing;
    cJSON_Delete(root);
    return off;
}

const char *fw_vision_warning(const char *models, const char *model, const char *endpoint) {
    if (!fw_models_blind(models, model, false)) return NULL;
    return !strcmp(endpoint, FW_DEFAULT_ENDPOINT)
        ? "the server runs without vision: images are unavailable; run `flywheel setup`"
        : "the server reports no vision for this model: images are unavailable";
}

/* ---- the engine process ---- */

#ifdef __APPLE__
#define LSOF "/usr/sbin/lsof"
#else
#define LSOF "/usr/bin/lsof"
#endif

bool fw_run_tool(char *const argv[], char *out, size_t cap) {
    int fd[2];
    out[0] = 0;
    if (pipe(fd)) return false;
    pid_t pid = fork();
    if (!pid) {
        int nul = open("/dev/null", O_RDWR);
        if (nul < 0 || dup2(nul, 0) < 0 || dup2(fd[1], 1) < 0 || dup2(nul, 2) < 0) _exit(126);
        close(fd[0]);
        close(fd[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(fd[1]);
    size_t len = 0;
    bool whole = false;
    time_t end = time(NULL) + 10;
    while (pid > 0 && len + 1 < cap && time(NULL) <= end) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(fd[0], &r);
        struct timeval tv = {.tv_sec = 1};
        if (select(fd[0] + 1, &r, NULL, NULL, &tv) <= 0) continue;
        ssize_t n = read(fd[0], out + len, cap - 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { whole = n == 0; break; }
        len += (size_t)n;
    }
    out[len] = 0;
    close(fd[0]);
    if (pid <= 0) return false;
    if (!whole) kill(pid, SIGKILL);   /* our own child */
    int st = 0;
    pid_t w;
    do w = waitpid(pid, &st, 0); while (w < 0 && errno == EINTR);
    return whole && w == pid && WIFEXITED(st) && !WEXITSTATUS(st);
}

/* the log the server writes to, opened without following a link or waiting on a
   pipe. -1 with *why set; nothing in it is changed */
static int open_log(const char *path, const char **why) {
    static char said[PATH_MAX + 80];
    bool whole = path[0] == '/';
    int fd = whole ? open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600) : -1;
    struct stat st;
    const char *bad = NULL;
    if (!whole) bad = "it is not an absolute path";
    else if (fd < 0) bad = errno == ELOOP ? "it is a symbolic link" : strerror(errno);
    else if (fstat(fd, &st)) bad = strerror(errno);
    else if (!S_ISREG(st.st_mode)) bad = "it is not a regular file";
    else if (st.st_uid != getuid()) bad = "it belongs to another user";
    else if (st.st_nlink != 1) bad = "it has another hard link";
    if (!bad) return fd;
    snprintf(said, sizeof said, "cannot use the log %s: %s", path, bad);
    if (fd >= 0) close(fd);
    *why = said;
    return -1;
}

const char *fw_check_log(const char *log) {
    const char *why = NULL;
    int fd = open_log(log, &why);
    if (fd >= 0) close(fd);
    return why;
}

const char *fw_start_detached(char *const argv[], const char *log) {
    static char said[PATH_MAX + 80];
    const char *why = NULL;
    /* it starts from /, where a relative name would mean something else */
    if (argv[0][0] != '/') {
        snprintf(said, sizeof said, "cannot run %s: it is not an absolute path", argv[0]);
        return said;
    }
    int to = open_log(log, &why);
    if (to < 0) return why;
    /* err closes by itself on exec; anything written to it is why there was none */
    int err[2] = {-1, -1}, e = 0;
    pid_t pid = -1;
    if (!ftruncate(to, 0) && !pipe(err) && !fcntl(err[1], F_SETFD, FD_CLOEXEC)) {
        fflush(stdout);
        pid = fork();
    }
    if (pid < 0) e = errno;
    if (!pid) {
        close(err[0]);
        /* forked twice: it is not our child, so it never lingers as our zombie */
        setsid();
        pid_t server = fork();
        if (server > 0) _exit(0);
        if (!server) {
            signal(SIGINT, SIG_IGN);
            signal(SIGHUP, SIG_IGN);
            int in = open("/dev/null", O_RDONLY);
            /* from /: a version manager's shim picks by directory, and the one
               setup was run in must not choose the program */
            if (in >= 0 && dup2(in, 0) >= 0 && dup2(to, 1) >= 0 && dup2(to, 2) >= 0 &&
                !chdir("/")) {
                for (int fd = 3; fd < 1024; fd++)
                    if (fd != err[1]) close(fd);
                execv(argv[0], argv);
            }
        }
        e = errno;
        if (write(err[1], &e, sizeof e) < 0) _exit(126);
        _exit(127);
    }
    close(to);
    if (err[1] >= 0) close(err[1]);
    if (pid > 0) {
        ssize_t n;
        do n = read(err[0], &e, sizeof e); while (n < 0 && errno == EINTR);
        if (n < 0) e = errno;
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    if (err[0] >= 0) close(err[0]);
    if (!e) return NULL;
    snprintf(said, sizeof said, "cannot run %s: %s", argv[0], strerror(e));
    return said;
}

/* lsof's field output for the listeners on port; false when it shows none */
static bool listeners(const EngineOps *o, int port, char *out, size_t cap) {
    char at[32];
    snprintf(at, sizeof at, "-iTCP:%d", port);
    char *av[] = {LSOF, "-nP", at, "-sTCP:LISTEN", "-Fpun", NULL};
    return o->output(av, out, cap) && *out;
}

/* Certain means all of: exactly one process listens on the port, it is ours, it
   answers at 127.0.0.1, its command line is Splash's server for that port, and
   Splash's own lock file for the port names the same pid. */
pid_t fw_splash_pid(const EngineOps *o, int port) {
    char out[16384], v4[32], any[32];
    if (!listeners(o, port, out, sizeof out)) return 0;
    snprintf(v4, sizeof v4, "n127.0.0.1:%d", port);
    snprintf(any, sizeof any, "n*:%d", port);
    long pid = 0;
    bool mine = false, here = false;
    for (char *ln = out, *next; *ln; ln = next) {
        next = ln + strcspn(ln, "\n");
        if (*next) *next++ = 0;
        if (*ln == 'p') {
            long p = strtol(ln + 1, NULL, 10);
            if (p <= 1 || (pid && p != pid)) return 0;
            pid = p;
        } else if (*ln == 'u') {
            if (strtoul(ln + 1, NULL, 10) != (unsigned long)getuid()) return 0;
            mine = true;
        } else if (!strcmp(ln, v4) || !strcmp(ln, any)) here = true;
    }
    if (!pid || !mine || !here || pid == (long)getpid()) return 0;

    char num[24], flag[32], record[32];
    snprintf(num, sizeof num, "%ld", pid);
    char *ps[] = {"/bin/ps", "-ww", "-p", num, "-o", "command=", NULL};
    if (!o->output(ps, out, sizeof out)) return 0;
    snprintf(flag, sizeof flag, " --port %d ", port);
    snprintf(record, sizeof record, "/serve-%d.json", port);
    if (!strstr(out, " -m server.server ") || !strstr(out, flag) || !strstr(out, record)) return 0;

    const char *home = getenv("HOME");
    if (!home) return 0;
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/Library/Application Support/Splash/runtime/serve-%d.lock",
             home, port);
    char *lock = read_file(path);
    cJSON *j = lock ? cJSON_Parse(lock) : NULL;
    free(lock);
    cJSON *lp = cJSON_GetObjectItemCaseSensitive(j, "pid");
    cJSON *lport = cJSON_GetObjectItemCaseSensitive(j, "port");
    bool same = cJSON_IsNumber(lp) && lp->valuedouble == (double)pid &&
                cJSON_IsNumber(lport) && lport->valuedouble == (double)port;
    cJSON_Delete(j);
    return same ? (pid_t)pid : 0;
}

#define SERVE_ARGS 16
static void serve_argv(const ServePlan *p, char *av[SERVE_ARGS]) {
    const char *a[SERVE_ARGS] = {p->splash, "serve", "--model", p->model,
        "--model-dir", p->mdir, "--draft-model", p->ddir, "--port", "8312",
        "--max-concurrent-requests", "1", "--thinking-token-budget", "1024", "--no-webui", NULL};
    for (int i = 0; i < SERVE_ARGS; i++) av[i] = (char *)a[i];
}

/* the command for the user to paste, each word quoted for a shell */
static void print_serve_later(const ServePlan *p) {
    static const char plain[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                "0123456789._/:=-";
    char *av[SERVE_ARGS];
    serve_argv(p, av);
    printf("start later: splash");
    for (int i = 1; av[i]; i++) {
        char *s = clean_text(av[i], false, true);
        if (*s && !s[strspn(s, plain)]) printf(" %s", s);
        else {
            printf(" '");
            for (const char *c = s; *c; c++)
                if (*c == '\'') printf("'\\''");
                else putchar(*c);
            putchar('\'');
        }
        free(s);
    }
    printf(" >" FW_SERVE_LOG " 2>&1 &\n");
}

/* there, not empty, and not one aria2c has yet to finish (name.aria2 beside
   it: the file may already have its full size) */
static bool has_file(const char *dir, const char *name) {
    char path[PATH_MAX], part[PATH_MAX + 8];
    struct stat st, ctl;
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (n >= (int)sizeof path || stat(path, &st) || !S_ISREG(st.st_mode) || !st.st_size)
        return false;
    snprintf(part, sizeof part, "%s.aria2", path);
    return lstat(part, &ctl) != 0;
}
/* model.safetensors, or every shard its index names */
static bool has_weights(const char *dir) {
    if (has_file(dir, "model.safetensors")) return true;
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/model.safetensors.index.json", dir);
    char *s = read_file(path);
    cJSON *j = s ? cJSON_Parse(s) : NULL;
    free(s);
    cJSON *map = cJSON_GetObjectItemCaseSensitive(j, "weight_map"), *el;
    bool all = cJSON_IsObject(map) && map->child;
    cJSON_ArrayForEach(el, map)
        all = all && cJSON_IsString(el) && has_file(dir, el->valuestring);
    cJSON_Delete(j);
    return all;
}

/* 0 ready, 1 no server that we know of, SERVE_BLIND: up, without vision */
#define SERVE_BLIND 2
static int serve_start(const EngineOps *o, const ServePlan *p, bool *ready) {
    char *av[SERVE_ARGS];
    serve_argv(p, av);
    const char *why = o->start(av, FW_SERVE_LOG);
    if (why) {
        printf("serve: cannot start splash: %s\n", why);
        return 1;
    }
    for (int i = 0; i < 90; i++) {
        o->nap();
        char *m = o->models();
        bool ok = m && strstr(m, p->model);
        bool blind = ok && fw_models_blind(m, p->model, true);
        free(m);
        if (!ok) continue;
        if (blind) {
            printf("serve: up, but still without vision; see " FW_SERVE_LOG "\n");
            return SERVE_BLIND;
        }
        printf("serve: " GREEN "ready" RESET " :8312\n");
        *ready = true;
        return 0;
    }
    printf("serve: not ready in 90s — see " FW_SERVE_LOG "\n");
    return 1;
}

/* every failure once the old server has been signalled ends here */
static int left_down(const ServePlan *p) {
    printf("serve: the server may be down now. Once :8312 is free:\n");
    print_serve_later(p);
    return 1;
}

/* the server starts from /: the first model directory that would not survive it */
static const char *relative_dir(const ServePlan *p) {
    return p->mdir[0] != '/' ? p->mdir : p->ddir[0] != '/' ? p->ddir : NULL;
}
static int say_relative(const char *dir) {
    printf("serve: %s is not an absolute path (check HOME): nothing stopped or started\n", dir);
    return 1;
}

/* a server that is up without vision: restart it only if asked and certain */
static int serve_blind(const EngineOps *o, const ServePlan *p, bool can_start, bool *ready) {
    char *name = clean_text(p->model, false, true);
    printf("serve: %s is up " YELLOW "without vision" RESET ": images are unavailable\n", name);
    free(name);
    if (p->refused) {
        printf("  left running: the splash on PATH belongs to this directory's project; run setup "
               "from\n  another directory to restart it\n");
        return 1;
    }
    if (p->dl_failed) {
        printf("  left running: a model download failed; delete config.json in the incomplete model\n"
               "  directory, then run flywheel setup again\n");
        return 1;
    }
    if (!p->may_restart) {
        printf("  left running: setup restarts only the default local server, and not with -e\n");
        return 0;
    }
    /* never stop what could not be started again */
    if (relative_dir(p)) return say_relative(relative_dir(p));
    char path[1200];
    struct stat st;
    snprintf(path, sizeof path, "%s/config.json", p->ddir);
    if (!can_start || stat(path, &st)) {
        printf("  left running: splash, the model or the drafter needed to start it again is "
               "missing\n");
        return 1;
    }
    const char *bare = !has_weights(p->mdir) ? p->mdir : !has_weights(p->ddir) ? p->ddir : NULL;
    if (bare) {
        printf("  left running: the weights in %s are missing or incomplete\n", bare);
        return 1;
    }
    pid_t pid = fw_splash_pid(o, FW_DEFAULT_PORT);
    if (!pid) {
        printf("  cannot tell for certain which process serves 127.0.0.1:8312: nothing stopped.\n"
               "  Stop it yourself (^C where it runs, or find its PID with\n"
               "  `" LSOF " -nP -iTCP:8312 -sTCP:LISTEN` and `kill PID`), "
               "then run flywheel setup.\n");
        return 1;
    }
    const char *why = o->log_check(FW_SERVE_LOG);
    if (why) {
        printf("  left running, nothing stopped: %s\n", why);
        return 1;
    }
    printf("  a restart stops PID %ld and starts the server with flywheel's settings, not the\n"
           "  ones it runs with now\n", (long)pid);
    g_abort = 0;
    if (!o->confirm("restart it with vision?", false) || g_abort) {
        printf("  left running without vision\n");
        return 0;
    }
    /* the answer may have taken a while: the same process, or nothing */
    if (fw_splash_pid(o, FW_DEFAULT_PORT) != pid) {
        printf("serve: the server on :8312 changed: nothing stopped; run flywheel setup again\n");
        return 1;
    }
    if (o->signal(pid, SIGTERM)) {
        printf("serve: cannot stop PID %ld: %s\n", (long)pid, strerror(errno));
        return 1;
    }
    printf("serve: stopping PID %ld\n", (long)pid);
    fflush(stdout);
    /* the port closes first; Splash holds its lock until the process ends */
    for (int i = 0; i < 60; i++) {
        if (o->signal(pid, 0) && errno == ESRCH) {
            char out[4096];
            if (listeners(o, FW_DEFAULT_PORT, out, sizeof out)) {
                printf("serve: PID %ld has exited, but something else now has :8312\n", (long)pid);
                return left_down(p);
            }
            int started = serve_start(o, p, ready);
            if (started == SERVE_BLIND) return 1;   /* up: not down */
            return started ? left_down(p) : 0;
        }
        o->nap();
    }
    printf("serve: PID %ld has not exited after 60s; not forcing it\n", (long)pid);
    return left_down(p);
}

int fw_engine_serve(const EngineOps *o, const ServePlan *p, bool *ready) {
    *ready = false;
    char path[1200];
    struct stat st;
    snprintf(path, sizeof path, "%s/config.json", p->mdir);
    bool can_start = p->splash && !stat(path, &st);
    char *models = o->models();
    bool up = models && strstr(models, p->model);
    bool blind = up && fw_models_blind(models, p->model, true);
    free(models);
    if (blind) return serve_blind(o, p, can_start, ready);
    if (up) {
        if (can_start) printf("serve: %s already " GREEN "up" RESET "\n", p->model);
        return 0;
    }
    if (p->refused) {
        printf("serve: the splash on PATH belongs to this directory's project; run setup from "
               "another directory to start it\n");
        return 1;
    }
    if (p->splash && relative_dir(p)) return say_relative(relative_dir(p));
    if (!can_start) return 0;
    if (!o->confirm("start the server now? (detached, tuned flags)", true)) {
        print_serve_later(p);
        return 0;
    }
    return serve_start(o, p, ready) != 0;
}
