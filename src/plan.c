#define _DARWIN_C_SOURCE 1   /* O_NOFOLLOW, flock, libproc */
#define _DEFAULT_SOURCE 1    /* flock on glibc */
/* plan.c — task plans and their run state (design/orchestration.md 1-3).
   A plan is model output: parsed and checked here whatever the server already
   enforced. Run state lives in ~/.config/flywheel/runs/<project>/<run-id>/,
   which the sandbox cannot reach; nothing inside the project is read back. */
#include "flywheel.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#ifdef __APPLE__
#include <libproc.h>
#endif

#define PLAN_MAX_JSON  (256 * 1024)
#define PLAN_MAX_TITLE 120
#define PLAN_MAX_TEXT  4000          /* objective and every command */
#define PLAN_MAX_PATH  255
#define STATE_MAX      (32 * 1024 * 1024)   /* any one state file */
#define EVENT_MAX      (1024 * 1024)        /* one event line */
#define RUN_MAX_COUNT  1000

static const char *const STATE_NAMES[TS_COUNT] = {
    "queued", "blocked", "running", "question", "failed", "review", "done", "paused"
};

const char *task_state_name(TaskState s) {
    return (unsigned)s < TS_COUNT ? STATE_NAMES[s] : "?";
}

/* ---------- sha256 (image.c keeps its own private; no crypto dependency) ---------- */

static uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha_block(uint32_t s[8], const unsigned char *p) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t a = ror(w[i-15], 7) ^ ror(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t b = ror(w[i-2], 17) ^ ror(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + a + w[i-7] + b;
    }
    memcpy(v, s, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25)) +
                      ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
        uint32_t t2 = (ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22)) +
                      ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof *v);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) s[i] += v[i];
}

static void sha_hex(const unsigned char *d, size_t n, char out[65]) {
    uint32_t s[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha_block(s, d + i);
    unsigned char t[128] = {0};
    size_t rest = n - i, len = rest + 9 <= 64 ? 64 : 128;
    memcpy(t, d + i, rest);
    t[rest] = 0x80;
    for (int b = 0; b < 8; b++) t[len - 1 - b] = (unsigned char)((uint64_t)n * 8 >> (8 * b));
    for (size_t at = 0; at < len; at += 64) sha_block(s, t + at);
    for (int k = 0; k < 8; k++) snprintf(out + 8 * k, 9, "%08x", s[k]);
}

/* ---------- plan: schema and validation ---------- */

const char *plan_schema(void) {
    return
    "{\"type\":\"object\",\"additionalProperties\":false,"
    "\"required\":[\"tasks\",\"provision\",\"gate\"],\"properties\":{"
    "\"tasks\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":64,\"items\":{"
      "\"type\":\"object\",\"additionalProperties\":false,"
      "\"required\":[\"id\",\"title\",\"objective\",\"files_owned\",\"deps\",\"acceptance\",\"risk\"],"
      "\"properties\":{"
      "\"id\":{\"type\":\"string\",\"pattern\":\"^T[1-9][0-9]{0,2}$\"},"
      "\"title\":{\"type\":\"string\"},"
      "\"objective\":{\"type\":\"string\"},"
      "\"files_owned\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":3,\"items\":{\"type\":\"string\"}},"
      "\"deps\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},"
      "\"acceptance\":{\"type\":\"string\"},"
      "\"risk\":{\"type\":\"string\",\"enum\":[\"low\",\"high\"]}}}},"
    "\"provision\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"dirs\"],"
      "\"properties\":{"
      "\"dirs\":{\"type\":\"array\",\"maxItems\":16,\"items\":{\"type\":\"string\"}},"
      "\"setup\":{\"type\":\"string\"}}},"
    "\"gate\":{\"type\":\"string\"}}}";
}

/* T<n>: it names a directory, a worktree and a branch */
static bool task_id_ok(const char *s) {
    if (!s || s[0] != 'T' || s[1] < '1' || s[1] > '9') return false;
    size_t n = strspn(s + 1, "0123456789");
    return n <= 3 && !s[1 + n];
}

/* a key from the model, shown: at most 40 characters, control ones and quotes as \xHH */
static void show_key(char *out, size_t cap, const char *s) {
    size_t o = 0;
    for (size_t i = 0; s[i] && i < 40; i++) {
        unsigned char c = (unsigned char)s[i];
        char piece[5] = {(char)c, 0};
        if (c < 0x20 || c >= 0x7F || c == '"' || c == '\\')
            snprintf(piece, sizeof piece, "\\x%02x", c);
        if (o + strlen(piece) + 1 > cap) break;
        memcpy(out + o, piece, strlen(piece));
        o += strlen(piece);
    }
    out[o] = 0;
}

/* an object holding only these keys, none twice; false with why set otherwise */
static bool only_keys(const cJSON *o, const char *const *keys, char *why, size_t cap) {
    if (!cJSON_IsObject(o)) {
        snprintf(why, cap, "is not an object");
        return false;
    }
    unsigned seen = 0;
    for (const cJSON *c = o->child; c; c = c->next) {
        int i = 0;
        while (keys[i] && strcmp(keys[i], c->string)) i++;
        if (!keys[i]) {
            char shown[161];
            show_key(shown, sizeof shown, c->string);
            snprintf(why, cap, "has an unknown field \"%s\"", shown);
            return false;
        }
        if (seen & (1u << i)) {
            snprintf(why, cap, "has a field twice");
            return false;
        }
        seen |= 1u << i;
    }
    return true;
}

/* model text that will be shown or run: nothing in it may hide or reorder */
static bool text_ok(const char *s, size_t max, bool one_line, bool strict) {
    size_t n = strlen(s);
    if (!n || n > max || (one_line && strpbrk(s, "\n\t"))) return false;
    if (!s[strspn(s, " \t\n")]) return false;
    char *c = clean_text(s, false, strict);
    bool same = c && !strcmp(c, s);
    free(c);
    return same;
}

static char *get_text(const cJSON *o, const char *key, size_t max, bool one_line, bool strict) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (!cJSON_IsString(v) || !text_ok(v->valuestring, max, one_line, strict)) return NULL;
    return str_dup(v->valuestring);
}

/* A path below the project: relative, printable ASCII (a filesystem folds other
   spellings together), no empty, "." or ".." part, nothing of git's or ours.
   With root, no part of it may be a link, and its end must be what is wanted. */
static const char *path_bad(const char *p, const char *root, bool want_dir) {
    size_t len = strlen(p);
    if (!len || len > PLAN_MAX_PATH) return "is empty or too long";
    for (const unsigned char *c = (const unsigned char *)p; *c; c++)
        if (*c < 0x20 || *c >= 0x7F || *c == '\\') return "has a character that is not allowed";
    if (*p == '/' || *p == '~' || *p == '-') return "is not a plain relative path";
    for (const char *s = p;;) {
        size_t n = strcspn(s, "/");
        if (!n || (n == 1 && *s == '.') || (n == 2 && !strncmp(s, "..", 2)))
            return "has an empty, \".\" or \"..\" part";
        /* trailing dots and spaces are dropped by some filesystems */
        if (s[n - 1] == '.' || s[n - 1] == ' ') return "has a part ending in a dot or space";
        if ((n == 4 && !strncasecmp(s, ".git", 4)) || (n == 3 && !strncasecmp(s, ".fw", 3)) ||
            (n == 6 && !strncasecmp(s, ".envrc", 6)))
            return "is reserved";
        if (!s[n]) break;
        s += n + 1;
    }
    if (!root) return NULL;
    char full[PATH_MAX];
    int at = snprintf(full, sizeof full, "%s/", root);
    if (at < 0 || (size_t)at + len >= sizeof full) return "is too long";
    memcpy(full + at, p, len + 1);
    for (char *s = full + at;;) {
        char *slash = strchr(s, '/');
        if (slash) *slash = 0;
        struct stat st;
        if (lstat(full, &st)) return errno == ENOENT ? NULL : "cannot be checked";
        if (S_ISLNK(st.st_mode)) return "goes through a symbolic link";
        if (slash || want_dir) {
            if (!S_ISDIR(st.st_mode)) return "needs a directory where there is a file";
        } else if (!S_ISREG(st.st_mode)) return "is not a regular file";
        else if (st.st_nlink > 1) return "has several hard links";
        if (!slash) return NULL;
        *slash = '/';
        s = slash + 1;
    }
}

/* the same file, or one inside the other; case does not tell two apart */
static bool paths_clash(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b), n = la < lb ? la : lb;
    if (strncasecmp(a, b, n)) return false;
    return la == lb || (la < lb ? b[n] : a[n]) == '/';
}

void plan_free(Plan *p) {
    if (!p) return;
    for (int i = 0; i < p->n; i++) {
        PlanTask *t = &p->t[i];
        free(t->title);
        free(t->objective);
        free(t->acceptance);
        for (int f = 0; f < t->nfiles; f++) free(t->files[f]);
    }
    for (int i = 0; i < p->ndirs; i++) free(p->dirs[i]);
    free(p->setup);
    free(p->gate);
    free(p);
}

static int plan_index(const Plan *p, const char *id) {
    for (int i = 0; i < p->n; i++)
        if (!strcmp(p->t[i].id, id)) return i;
    return -1;
}

PlanTask *plan_task(Plan *p, const char *id) {
    int i = plan_index(p, id);
    return i < 0 ? NULL : &p->t[i];
}

#define BAD(...) do { snprintf(err, cap, __VA_ARGS__); return false; } while (0)

static bool parse_task(const cJSON *o, int at, const char *root, Plan *p, char *err, size_t cap) {
    static const char *const keys[] = {"id", "title", "objective", "files_owned", "deps",
                                       "acceptance", "risk", NULL};
    char keyerr[200];
    if (!only_keys(o, keys, keyerr, sizeof keyerr)) BAD("task %d %s", at + 1, keyerr);
    const char *why;
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(o, "id");
    if (!cJSON_IsString(id) || !task_id_ok(id->valuestring))
        BAD("task %d: id must be T1 to T999", at + 1);
    if (plan_index(p, id->valuestring) >= 0) BAD("task id %s is used twice", id->valuestring);

    PlanTask *t = &p->t[p->n++];   /* from here plan_free owns what is in it */
    snprintf(t->id, sizeof t->id, "%s", id->valuestring);
    t->title = get_text(o, "title", PLAN_MAX_TITLE, true, false);
    if (!t->title) BAD("%s: title must be one line of plain text", t->id);
    t->objective = get_text(o, "objective", PLAN_MAX_TEXT, false, false);
    if (!t->objective) BAD("%s: objective is missing, too long or not plain text", t->id);
    t->acceptance = get_text(o, "acceptance", PLAN_MAX_TEXT, false, true);
    if (!t->acceptance)
        BAD("%s: acceptance must be a command without hidden or control characters", t->id);
    const cJSON *risk = cJSON_GetObjectItemCaseSensitive(o, "risk");
    if (!cJSON_IsString(risk) ||
        (strcmp(risk->valuestring, "low") && strcmp(risk->valuestring, "high")))
        BAD("%s: risk must be \"low\" or \"high\"", t->id);
    t->risk_high = risk->valuestring[0] == 'h';

    const cJSON *files = cJSON_GetObjectItemCaseSensitive(o, "files_owned"), *f;
    int n = cJSON_IsArray(files) ? cJSON_GetArraySize(files) : 0;
    if (n < 1 || n > PLAN_MAX_FILES) BAD("%s: files_owned needs 1 to %d paths", t->id, PLAN_MAX_FILES);
    cJSON_ArrayForEach(f, files) {
        if (!cJSON_IsString(f)) BAD("%s: files_owned holds a non-string", t->id);
        why = path_bad(f->valuestring, root, false);
        if (why) {
            char *shown = clean_text(f->valuestring, false, true);
            snprintf(err, cap, "%s: file \"%.120s\" %s", t->id, shown, why);
            free(shown);
            return false;
        }
        for (int i = 0; i < t->nfiles; i++)
            if (paths_clash(t->files[i], f->valuestring)) BAD("%s: lists a file twice", t->id);
        t->files[t->nfiles++] = str_dup(f->valuestring);
    }
    return true;
}

static bool parse_deps(const cJSON *o, int at, Plan *p, char *err, size_t cap) {
    PlanTask *t = &p->t[at];
    const cJSON *deps = cJSON_GetObjectItemCaseSensitive(o, "deps"), *d;
    if (!cJSON_IsArray(deps)) BAD("%s: deps must be a list", t->id);
    cJSON_ArrayForEach(d, deps) {
        int i = cJSON_IsString(d) ? plan_index(p, d->valuestring) : -1;
        if (i < 0) BAD("%s: depends on an unknown task", t->id);
        if (i == at) BAD("%s: depends on itself", t->id);
        if (t->deps & (UINT64_C(1) << i)) BAD("%s: lists %s twice", t->id, p->t[i].id);
        t->deps |= UINT64_C(1) << i;
    }
    return true;
}

/* no cycle, and no file shared between two tasks neither of which waits */
static bool check_graph(const Plan *p, char *err, size_t cap) {
    uint64_t before[PLAN_MAX_TASKS];   /* every task that must finish first */
    for (int i = 0; i < p->n; i++) before[i] = p->t[i].deps;
    for (bool more = true; more;) {
        more = false;
        for (int i = 0; i < p->n; i++) {
            uint64_t all = before[i];
            for (int j = 0; j < p->n; j++)
                if (before[i] & (UINT64_C(1) << j)) all |= before[j];
            if (all != before[i]) { before[i] = all; more = true; }
        }
    }
    for (int i = 0; i < p->n; i++)
        if (before[i] & (UINT64_C(1) << i)) BAD("dependency cycle through %s", p->t[i].id);
    for (int i = 0; i < p->n; i++)
        for (int j = i + 1; j < p->n; j++) {
            if ((before[i] & (UINT64_C(1) << j)) || (before[j] & (UINT64_C(1) << i))) continue;
            for (int a = 0; a < p->t[i].nfiles; a++)
                for (int b = 0; b < p->t[j].nfiles; b++)
                    if (paths_clash(p->t[i].files[a], p->t[j].files[b]))
                        BAD("%s and %s share \"%.120s\" and can run together: add a dependency",
                            p->t[i].id, p->t[j].id, p->t[i].files[a]);
        }
    return true;
}

static bool parse_plan(const cJSON *doc, const char *root, Plan *p, char *err, size_t cap) {
    static const char *const keys[] = {"tasks", "provision", "gate", NULL};
    static const char *const pkeys[] = {"dirs", "setup", NULL};
    char keyerr[200];
    if (!only_keys(doc, keys, keyerr, sizeof keyerr)) BAD("the plan %s", keyerr);

    const cJSON *tasks = cJSON_GetObjectItemCaseSensitive(doc, "tasks"), *o;
    int n = cJSON_IsArray(tasks) ? cJSON_GetArraySize(tasks) : 0;
    if (n < 1 || n > PLAN_MAX_TASKS) BAD("tasks needs 1 to %d entries", PLAN_MAX_TASKS);
    int i = 0;
    cJSON_ArrayForEach(o, tasks)
        if (!parse_task(o, i++, root, p, err, cap)) return false;
    i = 0;
    cJSON_ArrayForEach(o, tasks)
        if (!parse_deps(o, i++, p, err, cap)) return false;
    if (!check_graph(p, err, cap)) return false;

    p->gate = get_text(doc, "gate", PLAN_MAX_TEXT, false, true);
    if (!p->gate) BAD("gate must be a command without hidden or control characters");

    const cJSON *prov = cJSON_GetObjectItemCaseSensitive(doc, "provision"), *d;
    if (!only_keys(prov, pkeys, keyerr, sizeof keyerr)) BAD("provision %s", keyerr);
    const cJSON *dirs = cJSON_GetObjectItemCaseSensitive(prov, "dirs");
    if (!cJSON_IsArray(dirs) || cJSON_GetArraySize(dirs) > PLAN_MAX_DIRS)
        BAD("provision.dirs must be a list of at most %d paths", PLAN_MAX_DIRS);
    cJSON_ArrayForEach(d, dirs) {
        if (!cJSON_IsString(d)) BAD("a provision directory is not a string");
        char *dir = str_dup(d->valuestring);
        size_t len = strlen(dir);
        while (len && dir[len - 1] == '/') dir[--len] = 0;   /* "src/" is "src" */
        p->dirs[p->ndirs++] = dir;
        const char *why = path_bad(dir, root, true);
        if (why) BAD("a provision directory %s", why);
        /* a provisioned directory is written while a task may own a file in it */
        for (int t = 0; t < p->n; t++)
            for (int f = 0; f < p->t[t].nfiles; f++)
                if (paths_clash(dir, p->t[t].files[f]))
                    BAD("provision directory %.120s overlaps %s's file %.120s", dir, p->t[t].id,
                        p->t[t].files[f]);
    }
    const cJSON *setup = cJSON_GetObjectItemCaseSensitive(prov, "setup");
    if (setup && !cJSON_IsNull(setup) && !(cJSON_IsString(setup) && !*setup->valuestring)) {
        p->setup = get_text(prov, "setup", PLAN_MAX_TEXT, false, true);
        if (!p->setup) BAD("provision.setup must be a command without hidden or control characters");
    }
    return true;
}

/* cJSON would end a string at \u0000 and drop the rest unseen */
static bool has_nul_escape(const char *s) {
    for (; (s = strchr(s, '\\')) != NULL; s += s[1] ? 2 : 1)
        if (!strncmp(s + 1, "u0000", 5)) return true;
    return false;
}

Plan *plan_parse(const char *json, const char *root, char *err, size_t cap) {
    char real[PATH_MAX];
    if (cap) err[0] = 0;
    if (!json || strlen(json) > PLAN_MAX_JSON) {
        snprintf(err, cap, "the plan is missing or larger than %d bytes", PLAN_MAX_JSON);
        return NULL;
    }
    if (root && !realpath(root, real)) {
        snprintf(err, cap, "cannot resolve the project directory");
        return NULL;
    }
    cJSON *doc = has_nul_escape(json) ? NULL : cJSON_ParseWithOpts(json, NULL, true);
    if (!doc) {
        snprintf(err, cap, "the plan is not valid JSON");
        return NULL;
    }
    Plan *p = calloc(1, sizeof *p);
    if (p && !parse_plan(doc, root ? real : NULL, p, err, cap)) {
        plan_free(p);
        p = NULL;
    }
    cJSON_Delete(doc);
    return p;
}

/* the model's fields only, in a fixed order: what is stored and what is hashed */
char *plan_json(const Plan *p) {
    cJSON *doc = cJSON_CreateObject(), *tasks = cJSON_AddArrayToObject(doc, "tasks");
    for (int i = 0; i < p->n; i++) {
        const PlanTask *t = &p->t[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", t->id);
        cJSON_AddStringToObject(o, "title", t->title);
        cJSON_AddStringToObject(o, "objective", t->objective);
        cJSON *files = cJSON_AddArrayToObject(o, "files_owned");
        for (int f = 0; f < t->nfiles; f++)
            cJSON_AddItemToArray(files, cJSON_CreateString(t->files[f]));
        cJSON *deps = cJSON_AddArrayToObject(o, "deps");
        for (int j = 0; j < p->n; j++)
            if (t->deps & (UINT64_C(1) << j))
                cJSON_AddItemToArray(deps, cJSON_CreateString(p->t[j].id));
        cJSON_AddStringToObject(o, "acceptance", t->acceptance);
        cJSON_AddStringToObject(o, "risk", t->risk_high ? "high" : "low");
        cJSON_AddItemToArray(tasks, o);
    }
    cJSON *prov = cJSON_AddObjectToObject(doc, "provision");
    cJSON *dirs = cJSON_AddArrayToObject(prov, "dirs");
    for (int i = 0; i < p->ndirs; i++) cJSON_AddItemToArray(dirs, cJSON_CreateString(p->dirs[i]));
    if (p->setup) cJSON_AddStringToObject(prov, "setup", p->setup);
    cJSON_AddStringToObject(doc, "gate", p->gate);
    char *s = cJSON_PrintUnformatted(doc);
    cJSON_Delete(doc);
    return s;
}

bool plan_hash(const Plan *p, char out[65]) {
    char *s = plan_json(p);
    if (!s) return false;
    sha_hex((const unsigned char *)s, strlen(s), out);
    free(s);
    return true;
}

/* ---------- approval ---------- */

typedef struct { char *s; size_t n, cap; } Text;

static void text_add(Text *t, const char *s) {
    size_t n = strlen(s);
    if (t->n + n + 1 > t->cap) {
        size_t cap = (t->n + n + 1) * 2;
        char *ns = realloc(t->s, cap);
        if (!ns) return;
        t->s = ns;
        t->cap = cap;
    }
    memcpy(t->s + t->n, s, n + 1);
    t->n += n;
}

/* one command on one line, whole: a newline or tab inside shows as ^J, ^I */
static void add_command(Text *out, const char *label, const char *cmd) {
    char *c = clean_text(cmd, false, true);
    text_add(out, label);
    text_add(out, ": ");
    for (const char *s = c; s && *s; s++) {
        char one[2] = {*s, 0};
        text_add(out, *s == '\n' ? "^J" : *s == '\t' ? "^I" : one);
    }
    text_add(out, "\n");
    free(c);
}

char *plan_commands_text(const Plan *p) {
    Text out = {0};
    for (int i = 0; i < p->ndirs; i++) add_command(&out, "dir", p->dirs[i]);
    if (p->setup) add_command(&out, "setup", p->setup);
    add_command(&out, "gate", p->gate);
    for (int i = 0; i < p->n; i++) add_command(&out, p->t[i].id, p->t[i].acceptance);
    return out.s;
}

/* a file the approved commands are likely to run or obey */
static bool config_path(const char *path) {
    static const char *const names[] = {
        "makefile", "gnumakefile", "package.json", "cargo.toml", "go.mod", "pyproject.toml",
        "setup.py", "setup.cfg", "tox.ini", "pytest.ini", "conftest.py", "cmakelists.txt",
        "build.gradle", "build.gradle.kts", "pom.xml", "meson.build", "gemfile", "rakefile",
        "build.rs", "build.zig", "package.swift", "justfile", NULL};
    static const char *const parts[] = {
        ".config.", ".test.", ".spec.", "_test.", "tsconfig", NULL};
    static const char *const exts[] = {".sh", ".mk", ".cmake", NULL};
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    size_t blen = strlen(base);
    for (int i = 0; names[i]; i++)
        if (!strcasecmp(base, names[i])) return true;
    for (int i = 0; parts[i]; i++)
        if (strstr(base, parts[i])) return true;
    for (int i = 0; exts[i]; i++) {
        size_t elen = strlen(exts[i]);
        if (blen >= elen && !strcasecmp(base + blen - elen, exts[i])) return true;
    }
    if (!strncmp(base, "test_", 5)) return true;
    for (const char *s = path; s < base; s += strcspn(s, "/") + 1) {
        size_t n = strcspn(s, "/");
        if ((n == 4 && !strncasecmp(s, "test", 4)) || (n == 5 && !strncasecmp(s, "tests", 5)) ||
            (n == 7 && !strncasecmp(s, "scripts", 7)) || (n == 9 && !strncasecmp(s, "__tests__", 9)))
            return true;
    }
    return false;
}

bool plan_owns_config(const PlanTask *t) {
    for (int i = 0; i < t->nfiles; i++)
        if (config_path(t->files[i])) return true;
    return false;
}

/* ---------- run directory ---------- */

struct Run {
    int dir;                  /* the run directory */
    int lock;                 /* flock held while the run is open */
    char id[64];
    char path[PATH_MAX];
    char root[PATH_MAX];      /* the project, resolved */
};

const char *run_id(const Run *r) { return r->id; }
const char *run_root(const Run *r) { return r->root; }
const char *run_dir(const Run *r) { return r->path; }

/* a directory of ours below dfd, never through a link */
static int sub_dir(int dfd, const char *name, bool make) {
    if (make && mkdirat(dfd, name, 0700) && errno != EEXIST) return -1;
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || st.st_uid != getuid())) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}

/* a plain file of ours under one name, never through a link or onto a pipe */
static int state_file(int dfd, const char *name, int flags, off_t *size) {
    int fd = openat(dfd, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    if (size) *size = st.st_size;
    return fd;
}

/* read(2); tests replace it to make a read fail or end early */
ssize_t (*plan_read_fn)(int, void *, size_t) = read;

/* the whole file, NUL terminated; NULL with errno set. A file that ends before
   the size it had when it was opened is an error (EIO), never a shorter state */
static char *state_read(int dfd, const char *name, size_t *len) {
    off_t size;
    int fd = state_file(dfd, name, O_RDONLY, &size);
    if (fd < 0) return NULL;
    char *buf = size <= STATE_MAX ? malloc((size_t)size + 1) : NULL;
    size_t n = 0;
    while (buf && n < (size_t)size) {
        ssize_t got = plan_read_fn(fd, buf + n, (size_t)size - n);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            int keep = got < 0 ? errno : EIO;
            close(fd);
            free(buf);
            errno = keep;
            return NULL;
        }
        n += (size_t)got;
    }
    close(fd);
    if (!buf) { errno = EFBIG; return NULL; }
    buf[n] = 0;
    if (len) *len = n;
    return buf;
}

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

/* temp file and rename: a crash leaves the old content or the new one. A link
   at name is replaced, not followed. */
static bool state_write(int dfd, const char *name, const char *data) {
    size_t len = strlen(data);
    if (len > STATE_MAX) return false;
    char tmp[96];
    snprintf(tmp, sizeof tmp, ".%s.%ld.tmp", name, (long)getpid());
    unlinkat(dfd, tmp, 0);   /* left by a crash; we hold the run's lock */
    int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = put_all(fd, data, len) && !fsync(fd);
    if (close(fd)) ok = false;
    if (ok && renameat(dfd, tmp, dfd, name)) ok = false;
    if (!ok) unlinkat(dfd, tmp, 0);
    else (void)fsync(dfd);
    return ok;
}

/* ~/.config/flywheel/runs/<hash>, the hash as for allow rules. Links the owner
   made up to ~/.config/flywheel are followed; none below it. The state must not
   sit inside the project. Returns its descriptor, or -1 with err set. */
static int runs_dir(const char *root, bool make, char real_root[PATH_MAX], char *path,
                    size_t pcap, char *err, size_t cap) {
    const char *home = getenv("HOME");
    struct stat rs, st;
    if (!home || home[0] != '/') {
        snprintf(err, cap, "HOME is not set to an absolute path");
        return -1;
    }
    if (!root || !realpath(root, real_root) || stat(real_root, &rs)) {
        snprintf(err, cap, "cannot resolve the project directory");
        return -1;
    }
    char base[PATH_MAX], real[PATH_MAX];
    if (snprintf(base, sizeof base, "%s/.config", home) >= (int)sizeof base - 16) {
        snprintf(err, cap, "HOME is too long");
        return -1;
    }
    if (make) mkdir(base, 0755);
    strcat(base, "/flywheel");
    if (make) mkdir(base, 0700);
    if (!realpath(base, real) || stat(real, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) {
        snprintf(err, cap, "cannot use %s", base);
        return -1;
    }
    /* The owner's home as the project is fine: the state is under
       ~/.config/flywheel, which the sandbox closes to commands (SBX_SECRETS) and
       the file tools refuse as a credential store, and the hash names the real
       directory, so no other project's state is in the way. Any other project
       that holds it, "/" above all, is refused. */
    struct stat hs;
    bool is_home = strcmp(real_root, "/") && !stat(home, &hs) && hs.st_dev == rs.st_dev
                   && hs.st_ino == rs.st_ino;
    if (!is_home && fw_path_within(real, &rs)) {
        snprintf(err, cap, "run state would be inside the project, where the model can write it");
        return -1;
    }
    unsigned long long h = 14695981039346656037ULL;   /* FNV-1a, as perm_project_file */
    for (const unsigned char *p = (const unsigned char *)real_root; *p; p++)
        h = (h ^ *p) * 1099511628211ULL;
    char hash[17];
    snprintf(hash, sizeof hash, "%016llx", h);
    int top = open(real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int runs = top < 0 ? -1 : sub_dir(top, "runs", make);
    int proj = runs < 0 ? -1 : sub_dir(runs, hash, make);
    if (proj < 0) snprintf(err, cap, "cannot open the run directory: %s", strerror(errno));
    else if (snprintf(path, pcap, "%s/runs/%s", real, hash) >= (int)pcap) {
        snprintf(err, cap, "the run directory path is too long");
        close(proj);
        proj = -1;
    }
    if (top >= 0) close(top);
    if (runs >= 0) close(runs);
    return proj;
}

static bool run_lock(Run *r, char *err, size_t cap) {
    r->lock = state_file(r->dir, "lock", O_RDWR | O_CREAT, NULL);
    if (r->lock < 0) {
        snprintf(err, cap, "cannot open the run lock: %s", strerror(errno));
        return false;
    }
    if (flock(r->lock, LOCK_EX | LOCK_NB)) {
        snprintf(err, cap, "the run is in use by another flywheel");
        close(r->lock);
        r->lock = -1;
        return false;
    }
    return true;
}

void run_close(Run *r) {
    if (!r) return;
    if (r->lock >= 0) {
        flock(r->lock, LOCK_UN);   /* a child forked since may share it */
        close(r->lock);
    }
    if (r->dir >= 0) close(r->dir);
    free(r);
}

static bool run_id_ok(const char *id) {
    size_t n = id ? strlen(id) : 0;
    return n && n < 64 && id[0] != '-' && !id[strspn(id, "0123456789-")];
}

/* a crash in the middle of an append leaves a line with no end: it never
   became an event, and the next one must not be glued to it */
static bool cut_torn_tail(Run *r) {
    size_t len = 0;
    char *s = state_read(r->dir, "events.jsonl", &len);
    if (!s) return errno == ENOENT;
    size_t keep = len;
    while (keep && s[keep - 1] != '\n') keep--;
    free(s);
    if (keep == len) return true;
    int fd = state_file(r->dir, "events.jsonl", O_WRONLY, NULL);
    bool ok = fd >= 0 && !ftruncate(fd, (off_t)keep);
    if (fd >= 0) close(fd);
    return ok;
}

static Run *run_at(const char *root, const char *id, char *err, size_t cap) {
    if (cap) err[0] = 0;
    if (id && !run_id_ok(id)) {
        snprintf(err, cap, "not a run id");
        return NULL;
    }
    Run *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->dir = r->lock = -1;
    char base[PATH_MAX];
    int proj = runs_dir(root, !id, r->root, base, sizeof base, err, cap);
    if (proj < 0) { free(r); return NULL; }

    if (id) {
        snprintf(r->id, sizeof r->id, "%s", id);
        r->dir = sub_dir(proj, r->id, false);
    } else {
        char stamp[32] = "0";
        time_t now = time(NULL);
        struct tm tm;
        if (localtime_r(&now, &tm)) strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tm);
        for (int i = 0; r->dir < 0 && i < 100; i++) {
            snprintf(r->id, sizeof r->id, "%s-%ld-%d", stamp, (long)getpid(), i);
            if (!mkdirat(proj, r->id, 0700)) r->dir = sub_dir(proj, r->id, false);
            else if (errno != EEXIST) break;
        }
    }
    int e = errno;
    close(proj);
    if (r->dir < 0) snprintf(err, cap, "cannot open the run: %s", strerror(e));
    else if (snprintf(r->path, sizeof r->path, "%s/%s", base, r->id) >= (int)sizeof r->path)
        snprintf(err, cap, "the run directory path is too long");
    else if (run_lock(r, err, cap)) {
        if (cut_torn_tail(r)) return r;
        snprintf(err, cap, "cannot use events.jsonl");
    }
    run_close(r);
    return NULL;
}

Run *run_create(const char *root, char *err, size_t cap) { return run_at(root, NULL, err, cap); }

Run *run_open(const char *root, const char *id, char *err, size_t cap) {
    if (!id) {
        snprintf(err, cap, "not a run id");
        return NULL;
    }
    return run_at(root, id, err, cap);
}

/* goal.json and the like: a plain name directly in the run directory */
static bool json_name_ok(const char *n) {
    size_t len = strlen(n);
    return len > 5 && len < 64 && !strcmp(n + len - 5, ".json") &&
           strspn(n, "abcdefghijklmnopqrstuvwxyz_-") == len - 5;
}

bool run_write_json(Run *r, const char *name, const cJSON *doc) {
    if (!json_name_ok(name)) return false;
    char *s = cJSON_PrintUnformatted(doc);
    bool ok = s && state_write(r->dir, name, s);
    free(s);
    return ok;
}

cJSON *run_read_json(Run *r, const char *name) {
    if (!json_name_ok(name)) return NULL;
    char *s = state_read(r->dir, name, NULL);
    cJSON *doc = s ? cJSON_ParseWithOpts(s, NULL, true) : NULL;
    free(s);
    return doc;
}

bool run_task_dir(Run *r, const char *id, char *out, size_t cap) {
    if (!task_id_ok(id)) return false;
    int fd = sub_dir(r->dir, id, true);
    if (fd < 0) return false;
    close(fd);
    int n = snprintf(out, cap, "%s/%s", r->path, id);
    return n > 0 && (size_t)n < cap;
}

bool run_save_plan(Run *r, const Plan *p) {
    char *s = plan_json(p);
    bool ok = s && state_write(r->dir, "plan.json", s);
    free(s);
    return ok;
}

Plan *run_load_plan(Run *r, char *err, size_t cap) {
    char *s = state_read(r->dir, "plan.json", NULL);
    if (!s) {
        snprintf(err, cap, "cannot read plan.json: %s", strerror(errno));
        return NULL;
    }
    Plan *p = plan_parse(s, r->root, err, cap);
    free(s);
    return p;
}

/* ---------- events ---------- */

/* one line, written whole or not at all, on disk before this returns */
bool run_event(Run *r, const cJSON *ev) {
    if (!cJSON_IsString(cJSON_GetObjectItemCaseSensitive(ev, "e"))) return false;
    cJSON *copy = cJSON_Duplicate(ev, true);
    cJSON_DeleteItemFromObjectCaseSensitive(copy, "t");
    cJSON_AddNumberToObject(copy, "t", (double)time(NULL));
    char *s = cJSON_PrintUnformatted(copy);   /* newlines in strings are escaped */
    cJSON_Delete(copy);
    size_t len = s ? strlen(s) : 0;
    off_t size = 0;
    int fd = len && len < EVENT_MAX
             ? state_file(r->dir, "events.jsonl", O_WRONLY | O_APPEND | O_CREAT, &size) : -1;
    bool ok = false;
    if (fd >= 0 && (size_t)size + len + 1 <= STATE_MAX) {
        s[len] = '\n';   /* over the NUL: the length is what is written */
        ok = put_all(fd, s, len + 1) && !fsync(fd);
        if (!ok && ftruncate(fd, size)) { /* the next open cuts what is left */ }
    }
    if (fd >= 0) close(fd);
    free(s);
    return ok;
}

cJSON *run_events(Run *r, char *err, size_t cap) {
    if (cap) err[0] = 0;
    size_t len = 0;
    char *s = state_read(r->dir, "events.jsonl", &len);
    if (!s) {
        if (errno == ENOENT) return cJSON_CreateArray();
        snprintf(err, cap, "cannot read events.jsonl: %s", strerror(errno));
        return NULL;
    }
    cJSON *all = cJSON_CreateArray();
    int line = 1;
    for (char *at = s, *end; all && (end = memchr(at, '\n', len - (size_t)(at - s))); at = end + 1) {
        *end = 0;
        cJSON *ev = strlen(at) == (size_t)(end - at) ? cJSON_ParseWithOpts(at, NULL, true) : NULL;
        if (!cJSON_IsString(cJSON_GetObjectItemCaseSensitive(ev, "e"))) {
            snprintf(err, cap, "events.jsonl is damaged at line %d", line);
            cJSON_Delete(ev);
            cJSON_Delete(all);
            all = NULL;
        } else cJSON_AddItemToArray(all, ev);
        line++;
    }
    free(s);
    return all;
}

static bool send_event(Run *r, cJSON *ev) {
    bool ok = ev && run_event(r, ev);
    cJSON_Delete(ev);
    return ok;
}

static cJSON *new_event(const char *kind, const char *task) {
    cJSON *ev = cJSON_CreateObject();
    cJSON_AddStringToObject(ev, "e", kind);
    if (task) cJSON_AddStringToObject(ev, "task", task);
    return ev;
}

bool run_task_state(Run *r, const PlanTask *t) {
    if ((unsigned)t->state >= TS_COUNT) return false;
    /* replay refuses these, so the event is not written at all */
    int counts[] = {t->tries, t->review_fixes, t->merge_fixes, t->slot};
    for (int i = 0; i < 4; i++)
        if (counts[i] < 0 || counts[i] > RUN_MAX_COUNT) return false;
    cJSON *ev = new_event("state", t->id);
    cJSON_AddStringToObject(ev, "state", STATE_NAMES[t->state]);
    cJSON_AddNumberToObject(ev, "tries", t->tries);
    cJSON_AddNumberToObject(ev, "review_fixes", t->review_fixes);
    cJSON_AddNumberToObject(ev, "merge_fixes", t->merge_fixes);
    cJSON_AddNumberToObject(ev, "slot", t->slot);
    return send_event(r, ev);
}

/* when the process started, in a unit of the system's own; 0 if there is no
   such process (or it is only waiting to be reaped) */
unsigned long long fw_proc_start(pid_t pid) {
    if (pid <= 0) return 0;
#ifdef __APPLE__
    struct proc_bsdinfo bi;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi ||
        bi.pbi_status == 5 /* SZOMB */) return 0;
    return (unsigned long long)bi.pbi_start_tvsec * 1000000ULL + bi.pbi_start_tvusec;
#else
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    char *s = read_file(path);
    char *at = s ? strrchr(s, ')') : NULL;   /* the name may hold anything */
    unsigned long long start = 0;
    if (at && at[1] == ' ' && at[2] != 'Z') {
        at += 2;                                       /* field 3 */
        for (int f = 3; at && f < 22; f++) at = strchr(at + 1, ' ');
        if (at) start = strtoull(at + 1, NULL, 10);    /* field 22 */
    }
    free(s);
    return start;
#endif
}

bool run_worker(Run *r, const char *id, pid_t pid) {
    if (!task_id_ok(id) || pid <= 1) return false;
    cJSON *ev = new_event("worker", id);
    cJSON_AddNumberToObject(ev, "pid", (double)pid);
    cJSON_AddNumberToObject(ev, "start", (double)fw_proc_start(pid));
    return send_event(r, ev);
}

static const char *ev_str(const cJSON *ev, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(ev, key);
    return cJSON_IsString(v) ? v->valuestring : "";
}

static double ev_num(const cJSON *ev, const char *key, double max) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(ev, key);
    return cJSON_IsNumber(v) && v->valuedouble >= 0 && v->valuedouble <= max ? v->valuedouble : -1;
}

static bool replay(const cJSON *all, Plan *p, char *err, size_t cap) {
    for (int i = 0; i < p->n; i++) {
        PlanTask *t = &p->t[i];
        t->state = TS_QUEUED;
        t->tries = t->review_fixes = t->merge_fixes = t->slot = 0;
    }
    const cJSON *ev;
    int line = 0;
    cJSON_ArrayForEach(ev, all) {
        line++;
        if (strcmp(ev_str(ev, "e"), "state")) continue;   /* others are for their readers */
        PlanTask *t = plan_task(p, ev_str(ev, "task"));
        if (!t) continue;                                 /* dropped from the plan since */
        int s = 0;
        while (s < TS_COUNT && strcmp(STATE_NAMES[s], ev_str(ev, "state"))) s++;
        double tries = ev_num(ev, "tries", RUN_MAX_COUNT),
               review = ev_num(ev, "review_fixes", RUN_MAX_COUNT),
               merge = ev_num(ev, "merge_fixes", RUN_MAX_COUNT),
               slot = ev_num(ev, "slot", RUN_MAX_COUNT);
        if (s == TS_COUNT || tries < 0 || review < 0 || merge < 0 || slot < 0)
            BAD("events.jsonl has a bad state at line %d", line);
        t->state = (TaskState)s;
        t->tries = (int)tries;
        t->review_fixes = (int)review;
        t->merge_fixes = (int)merge;
        t->slot = (int)slot;
    }
    return true;
}

bool run_replay(Run *r, Plan *p, char *err, size_t cap) {
    cJSON *all = run_events(r, err, cap);
    bool ok = all && replay(all, p, err, cap);
    cJSON_Delete(all);
    return ok;
}

bool run_resume(Run *r, Plan *p, RunStopFn stop, void *ud, char *err, size_t cap) {
    cJSON *all = run_events(r, err, cap);
    if (!all || !replay(all, p, err, cap)) {
        cJSON_Delete(all);
        return false;
    }
    /* every worker ever recorded, whether or not its task is still planned:
       pid and start time together name one process, so a reused pid is never
       signalled; a finished worker's commands are swept by their mark */
    const cJSON *ev;
    bool ok = true;
    cJSON_ArrayForEach(ev, all) {
        if (strcmp(ev_str(ev, "e"), "worker")) continue;
        double pid = ev_num(ev, "pid", INT_MAX), start = ev_num(ev, "start", 9e15);
        if (pid <= 1 || start <= 0 || (pid_t)pid == getpid()) continue;
        if (fw_proc_start((pid_t)pid) == (unsigned long long)start) {
            if (!stop || !stop((pid_t)pid, (unsigned long long)start, ud) ||
                fw_proc_start((pid_t)pid) == (unsigned long long)start) {
                snprintf(err, cap, "worker %ld of an earlier run is still alive", (long)pid);
                ok = false;
                break;
            }
        }
        /* a worker that is gone may have left commands behind, still writing its
           worktree: they carry its name, whether it is alive or not */
        if (!sandbox_sweep_task((pid_t)pid, (unsigned long long)start, false)) {
            snprintf(err, cap, "commands of worker %ld of an earlier run are still running",
                     (long)pid);
            ok = false;
            break;
        }
    }
    cJSON_Delete(all);
    for (int i = 0; ok && i < p->n; i++) {
        PlanTask *t = &p->t[i];
        if (t->state != TS_RUNNING) continue;
        t->state = TS_QUEUED;
        if (!run_task_state(r, t)) {
            snprintf(err, cap, "cannot write events.jsonl");
            ok = false;
        }
    }
    return ok;
}

bool run_approve(Run *r, const Plan *p) {
    char hash[65];
    if (!plan_hash(p, hash)) return false;
    cJSON *ev = new_event("approval", NULL);   /* the log first: no silent approval */
    cJSON_AddStringToObject(ev, "sha256", hash);
    if (!send_event(r, ev)) return false;
    cJSON *doc = cJSON_CreateObject();
    cJSON_AddStringToObject(doc, "sha256", hash);
    bool ok = run_write_json(r, "approval.json", doc);
    cJSON_Delete(doc);
    return ok;
}

bool run_approved(Run *r, const Plan *p) {
    char hash[65];
    cJSON *doc = run_read_json(r, "approval.json");
    bool ok = plan_hash(p, hash) && !strcmp(ev_str(doc, "sha256"), hash);
    cJSON_Delete(doc);
    return ok;
}
