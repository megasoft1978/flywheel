#include "flywheel.h"
#include <limits.h>
#include <sys/stat.h>

static const Profile PROFILES[] = {
    {"ts",
     "npx tsc --noEmit -p .",
     "TypeScript/React/Node engineer",
     "ts,tsx"},
    {"python",
     "python3 -I -m compileall -q -x '(venv|\\.venv|node_modules|__pycache__)' .",
     "Python engineer",
     "py"},
    {"go",
     "go vet -atomic ./...",
     "Go engineer",
     "go"},
    {"rust",
     "cargo check --message-format=short",
     "Rust engineer",
     "rs"},
    {"generic",
     NULL,
     "senior software engineer",
     NULL},
};

static bool exists(const char *cwd, const char *f) {
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", cwd, f);
    struct stat st;
    return stat(p, &st) == 0;
}

const Profile *profile_detect(const char *cwd) {
    if (exists(cwd, "package.json")) return &PROFILES[0];
    if (exists(cwd, "pyproject.toml") || exists(cwd, "setup.py") || exists(cwd, "requirements.txt"))
        return &PROFILES[1];
    if (exists(cwd, "go.mod")) return &PROFILES[2];
    if (exists(cwd, "Cargo.toml")) return &PROFILES[3];
    return &PROFILES[4];
}

/* No pipe in gate_cmd: it would hide the exit status. 126/127 (tool not
   installed) is not a code error. A check that timed out or was killed did not
   pass (unless the user aborted it). npx also exits non-zero
   without TypeScript installed, so ts additionally needs a diagnostic. */
char *gate_run(const Profile *prof, const char *cwd, int timeout_s, bool *failed) {
    *failed = false;
    if (!prof->gate_cmd) return str_dup("");
    int code;
    char *out = run_bash_status(prof->gate_cmd, cwd, timeout_s, &code);
    *failed = code > 0 && code != 126 && code != 127;
    if (!strcmp(prof->name, "ts")) *failed = *failed && strstr(out, "error TS");
    if (!strcmp(prof->name, "go")) *failed = *failed && !strstr(out, "no packages to vet");
    if (code < 0 && !g_abort) *failed = true;
    /* keep both ends: the messages quote about 1800 chars */
    size_t len = strlen(out);
    if (len > 1700) {
        static const char mark[] = "\n...[truncated]...\n";
        memcpy(out + 850, mark, sizeof mark - 1);
        memmove(out + 850 + sizeof mark - 1, out + len - 800, 801);
        utf8_sanitize(out);
    }
    return out;
}

/* ---------- gates of a plan (design/orchestration.md 6) ---------- */

/* the project has a module or package of this name (len bytes, up to a dot) */
static bool own_module(const char *cwd, const char *name, size_t len) {
    static const char *const at[] = {"%.*s", "%.*s.py", "src/%.*s", "src/%.*s.py", NULL};
    size_t top = strcspn(name, ".'\" \r\n");
    if (top > len) top = len;
    if (!top || top > 200) return false;
    for (int i = 0; at[i]; i++) {
        char rel[256];
        snprintf(rel, sizeof rel, at[i], (int)top, name);
        if (exists(cwd, rel)) return true;
    }
    return false;
}

/* a non-zero exit that says a tool or dependency is not there, not that the
   code is wrong */
static bool missing_dependency(const char *out, const char *cwd) {
    static const char *const says[] = {
        ": command not found",
        /* npx and npm */
        "could not determine executable to run", "This is not the tsc command",
        "npm error code ENOTFOUND", "npm ERR! code ENOTFOUND",
        /* go and cargo without their dependencies */
        "no required module provides package", "missing go.sum entry", "module lookup disabled",
        "failed to download", "no matching package named", "Could not resolve host",
        NULL};
    for (int i = 0; says[i]; i++)
        if (strstr(out, says[i])) return true;
    /* make, when a program of a recipe is not there */
    for (const char *l = out; l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        size_t n = strcspn(l, "\n");
        static const char gone[] = ": No such file or directory";
        size_t g = sizeof gone - 1;
        if (!strncmp(l, "make: ", 6) && n > 6 + g && !strncmp(l + n - g, gone, g)
            && strncmp(l + 6, "***", 3)) return true;
    }
    /* node: a package, not a file of the project (a TypeScript diagnostic is
       a code error) */
    static const char *const node[] = {"Cannot find module '", "Cannot find package '", NULL};
    for (int i = 0; node[i] && !strstr(out, "error TS"); i++)
        for (const char *p = out; (p = strstr(p, node[i])); p++) {
            char c = p[strlen(node[i])];
            if (c && c != '.' && c != '/') return true;
        }
    static const char py[] = "No module named ";
    for (const char *p = out; (p = strstr(p, py)); p++) {
        const char *name = p + sizeof py - 1;
        if (*name == '\'') name++;
        if (!own_module(cwd, name, strlen(name))) return true;
    }
    return false;
}

GateResult gate_check(const char *cmd, const char *cwd, int timeout_s, bool network, char **out) {
    if (!sandbox_on()) {
        *out = str_dup("error: no sandbox here — not executed");
        return GATE_COULD_NOT_RUN;
    }
    const char *no = deny_check(cmd, cwd);
    if (no) {
        *out = str_dup(no);
        return GATE_COULD_NOT_RUN;
    }
    bool was = g_cfg.strict_box;
    g_cfg.strict_box = true;
    int code = -1;
    char *o = network ? run_bash_net(cmd, cwd, timeout_s, &code)
                      : run_bash_status(cmd, cwd, timeout_s, &code);
    g_cfg.strict_box = was;
    *out = o;
    if (g_abort || strstr(o, "could NOT be stopped")) return GATE_COULD_NOT_RUN;
    if (!code) return GATE_PASS;
    if (code < 0)   /* timed out or killed: a fail; "error:" is the command not started */
        return strncmp(o, "error:", 6) ? GATE_FAIL : GATE_COULD_NOT_RUN;
    if (code == 126 || code == 127 || !strncmp(o, "sandbox-exec:", 13)
        || missing_dependency(o, cwd)) return GATE_COULD_NOT_RUN;
    return GATE_FAIL;
}
