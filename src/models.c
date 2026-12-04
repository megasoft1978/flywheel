#define _DARWIN_C_SOURCE 1   /* O_NOFOLLOW, strncasecmp */
#define _DEFAULT_SOURCE 1    /* the same on glibc */
/* models.c — model profiles and the role table (design/orchestration.md 8).
   Profile values come from design/research-notes.md 1; what it does not say is
   left unset and nothing is sent for it. The role table says where code is
   sent, so it lives in ~/.config/flywheel/models.json, which the sandbox cannot
   reach; it is never read from the project. */
#include "flywheel.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <strings.h>
#include <sys/stat.h>

#define ROLES_FILE     "models.json"
#define ROLES_MAX_JSON (64 * 1024)
#define MAX_ENDPOINT   400       /* chat() adds the path in 512 bytes */
#define MAX_MODEL      199

/* ---------- profiles ---------- */

/* temperature, top_p, top_k, min_p, presence_penalty, repetition_penalty:
   one set for the three Qwen cards */
#define QWEN_THINKING {1.0, 0.95, 20, 0, 0, 1.0}
#define QWEN_PLAIN    {0.7, 0.80, 20, 0, 1.5, 1.0}

/* context 0, TOOLS_UNKNOWN and SPEC_UNSET: not known. Speculative decoding is
   to be measured per engine, so no profile sets it yet. */
static const ModelProfile PROFILES[] = {
    {.name = "Qwen4-35B-A3B", .efforts = {"xhigh", "high", "low"}, .def_effort = "high",
     .can_disable = true, .thinking = QWEN_THINKING, .plain = QWEN_PLAIN,
     .context = 1048576, .tools = TOOLS_QWEN_XML},
    {.name = "Qwen3.8-27B", .efforts = {"xhigh", "medium", "low"}, .def_effort = "xhigh",
     .can_disable = true, .thinking = QWEN_THINKING, .plain = QWEN_PLAIN,
     .context = 262144, .tools = TOOLS_QWEN_XML},
    {.name = "Qwen3.8-Flash-Next", .efforts = {"xhigh", "medium", "low"}, .def_effort = "xhigh",
     .can_disable = true, .thinking = QWEN_THINKING, .plain = QWEN_PLAIN},
};

/* name as a whole part of a model id (a repository, directory or file name) */
static bool id_names(const char *id, const char *name) {
    size_t n = strlen(name);
    for (const char *s = id; *s; s++)
        if (!strncasecmp(s, name, n) && (s == id || !isalnum((unsigned char)s[-1])) &&
            !isalnum((unsigned char)s[n]))
            return true;
    return false;
}

const ModelProfile *model_profile(const char *model) {
    if (!model) return NULL;
    /* the name `flywheel setup` serves Qwen3.8-27B under */
    if (!strcmp(model, "local/qwen-pi4")) model = "Qwen3.8-27B";
    for (size_t i = 0; i < sizeof PROFILES / sizeof *PROFILES; i++)
        if (id_names(model, PROFILES[i].name)) return &PROFILES[i];
    return NULL;
}

bool effort_word(const char *s) {
    static const char *const words[] = {"off", "low", "medium", "high", "xhigh"};
    for (size_t i = 0; s && i < sizeof words / sizeof *words; i++)
        if (!strcmp(s, words[i])) return true;
    return false;
}

bool profile_effort_ok(const ModelProfile *p, const char *effort) {
    if (!p || !effort) return false;
    if (!strcmp(effort, "off")) return p->can_disable;
    for (int i = 0; i < PROFILE_MAX_EFFORTS && p->efforts[i]; i++)
        if (!strcmp(effort, p->efforts[i])) return true;
    return false;
}

static void add_set(cJSON *body, const char *key, double v) {
    if (v >= 0) cJSON_AddNumberToObject(body, key, v);
}

/* Thinking is switched by one field only, reasoning_effort or enable_thinking:
   templates refuse a pair that disagrees. */
void profile_request(const ModelProfile *p, const char *effort, cJSON *body) {
    if (!profile_effort_ok(p, effort)) effort = p->def_effort;
    bool off = effort && !strcmp(effort, "off");
    if (off) {
        cJSON *kw = cJSON_AddObjectToObject(body, "chat_template_kwargs");
        cJSON_AddFalseToObject(kw, "enable_thinking");
    } else if (effort) cJSON_AddStringToObject(body, "reasoning_effort", effort);
    const Sampling *s = off ? &p->plain : &p->thinking;
    add_set(body, "temperature", s->temperature);
    add_set(body, "top_p", s->top_p);
    add_set(body, "top_k", s->top_k);
    add_set(body, "min_p", s->min_p);
    add_set(body, "presence_penalty", s->presence_penalty);
    add_set(body, "repetition_penalty", s->repetition_penalty);
}

/* ---------- role table ---------- */

static const char *const ROLE_NAMES[ROLE_COUNT] = {NULL, "planner", "worker", "reviewer"};

const char *role_name(Role r) {
    return r > ROLE_NONE && r < ROLE_COUNT ? ROLE_NAMES[r] : NULL;
}

Role role_parse(const char *name) {
    for (int r = ROLE_NONE + 1; name && r < ROLE_COUNT; r++)
        if (!strcmp(name, ROLE_NAMES[r])) return (Role)r;
    return ROLE_NONE;
}

void roles_init(RoleTable *t) {
    memset(t, 0, sizeof *t);
    t->lanes = 1;
}

void roles_free(RoleTable *t) {
    for (int r = 0; r < ROLE_COUNT; r++) {
        free(t->r[r].endpoint);
        free(t->r[r].model);
        free(t->r[r].effort);
    }
    roles_init(t);
}

#define BAD(...) do { snprintf(err, cap, __VA_ARGS__); return false; } while (0)

/* printed to terminals and sent in requests: visible ASCII only */
static bool visible(const char *s, size_t max) {
    size_t n = 0;
    while (n <= max && s[n] > ' ' && s[n] < 0x7F) n++;
    return n && n <= max && !s[n];
}

/* what both loading and saving require */
static bool roles_check(const RoleTable *t, char *err, size_t cap) {
    if (t->lanes < 1 || t->lanes > LANES_MAX) BAD("lanes must be 1 to %d", LANES_MAX);
    for (int r = ROLE_NONE + 1; r < ROLE_COUNT; r++) {
        const RoleCfg *c = &t->r[r];
        const char *name = ROLE_NAMES[r];
        if (c->endpoint && (!visible(c->endpoint, MAX_ENDPOINT) ||
                            (strncmp(c->endpoint, "http://", 7) &&
                             strncmp(c->endpoint, "https://", 8))))
            BAD("%s: endpoint must be an http:// or https:// URL", name);
        if (c->model && !visible(c->model, MAX_MODEL))
            BAD("%s: model must be a name without spaces", name);
        if (c->effort && !effort_word(c->effort))
            BAD("%s: effort must be off, low, medium, high or xhigh", name);
        const ModelProfile *p = model_profile(c->model);
        if (p && c->effort && !profile_effort_ok(p, c->effort))
            BAD("%s: %s does not allow effort %s", name, p->name, c->effort);
    }
    return true;
}

/* an object holding only these keys, none twice */
static bool known_keys(const cJSON *o, const char *const *keys) {
    if (!cJSON_IsObject(o)) return false;
    unsigned seen = 0;
    for (const cJSON *c = o->child; c; c = c->next) {
        int i = 0;
        while (keys[i] && strcmp(keys[i], c->string)) i++;
        if (!keys[i] || (seen & (1u << i))) return false;
        seen |= 1u << i;
    }
    return true;
}

static bool take_string(const cJSON *o, const char *key, char **out) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (!v) return true;
    if (!cJSON_IsString(v)) return false;
    *out = str_dup(v->valuestring);
    return *out != NULL;
}

static bool parse_roles(const cJSON *doc, RoleTable *t, char *err, size_t cap) {
    static const char *const keys[] = {"lanes", "roles", NULL};
    static const char *const names[] = {"planner", "worker", "reviewer", NULL};
    static const char *const fields[] = {"endpoint", "model", "effort", NULL};
    if (!known_keys(doc, keys))
        BAD("expected an object with only \"lanes\" and \"roles\", each once");
    const cJSON *lanes = cJSON_GetObjectItemCaseSensitive(doc, "lanes");
    if (lanes) {
        double d = cJSON_IsNumber(lanes) ? lanes->valuedouble : 0;
        if (!(d >= 1 && d <= LANES_MAX) || d != (int)d) BAD("lanes must be 1 to %d", LANES_MAX);
        t->lanes = (int)d;
    }
    const cJSON *roles = cJSON_GetObjectItemCaseSensitive(doc, "roles");
    if (roles && !known_keys(roles, names))
        BAD("\"roles\" may hold only planner, worker and reviewer, each once");
    for (int r = ROLE_NONE + 1; roles && r < ROLE_COUNT; r++) {
        const cJSON *o = cJSON_GetObjectItemCaseSensitive(roles, ROLE_NAMES[r]);
        if (!o) continue;
        if (!known_keys(o, fields))
            BAD("%s: expected only endpoint, model and effort, each once", ROLE_NAMES[r]);
        if (!take_string(o, "endpoint", &t->r[r].endpoint) ||
            !take_string(o, "model", &t->r[r].model) ||
            !take_string(o, "effort", &t->r[r].effort))
            BAD("%s: endpoint, model and effort must be strings", ROLE_NAMES[r]);
    }
    return roles_check(t, err, cap);
}

/* cJSON would end a string at \u0000 and drop the rest unseen */
static bool nul_escape(const char *s) {
    for (; (s = strchr(s, '\\')) != NULL; s += s[1] ? 2 : 1)
        if (!strncmp(s + 1, "u0000", 5)) return true;
    return false;
}

static bool config_dir(char dir[PATH_MAX], char file[PATH_MAX], char *err, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') BAD("HOME is not set to an absolute path");
    if (snprintf(dir, PATH_MAX, "%s/.config/flywheel", home) >= PATH_MAX - 64)
        BAD("HOME is too long");
    snprintf(file, PATH_MAX, "%s/" ROLES_FILE, dir);
    return true;
}

/* root is the project: what is inside it the model can write. NULL: no check */
static bool outside_project(const char *dir, const char *root, char *err, size_t cap) {
    if (!root) return true;
    struct stat rs;
    char real[PATH_MAX];
    if (stat(root, &rs)) BAD("cannot resolve the project directory");
    /* a project that holds the whole home is fine: the sandbox closes .config/flywheel (SBX_SECRETS) */
    const char *home = getenv("HOME");
    char rhome[PATH_MAX];
    if (home && realpath(home, rhome) && fw_path_within(rhome, &rs)) return true;
    if (!realpath(dir, real)) BAD("cannot use %s: %s", dir, strerror(errno));
    if (fw_path_within(real, &rs))
        BAD("the role table would be inside the project, where the model can write it");
    return true;
}

bool roles_load(RoleTable *t, const char *root, char *err, size_t cap) {
    roles_init(t);
    if (cap) err[0] = 0;
    char dir[PATH_MAX], file[PATH_MAX];
    if (!config_dir(dir, file, err, cap)) return false;
    /* links the owner made up to the directory are followed, not the file */
    int fd = open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) return true;
    if (fd < 0) BAD("cannot read %s: %s", file, strerror(errno));
    struct stat st;
    static char buf[ROLES_MAX_JSON + 2];
    size_t n = 0;
    ssize_t got = 0;
    bool plain = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid();
    while (plain && n <= ROLES_MAX_JSON) {
        got = read(fd, buf + n, ROLES_MAX_JSON + 1 - n);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        n += (size_t)got;
    }
    close(fd);
    if (!plain || got < 0) BAD("cannot read %s: not a plain file of yours", file);
    if (!outside_project(dir, root, err, cap)) return false;
    buf[n] = 0;
    cJSON *doc = n <= ROLES_MAX_JSON && strlen(buf) == n && !nul_escape(buf)
                 ? cJSON_ParseWithOpts(buf, NULL, true) : NULL;
    if (!doc) BAD("%s: not valid JSON, or larger than %d bytes", file, ROLES_MAX_JSON);
    char why[320] = "";
    bool ok = parse_roles(doc, t, why, sizeof why);
    cJSON_Delete(doc);
    if (!ok) {
        roles_free(t);   /* nothing of a bad file is used */
        BAD("%s: %s", file, why);
    }
    return true;
}

/* temp file and rename: a crash leaves the old table or the new one */
static bool put_file(const char *file, const char *data) {
    char tmp[PATH_MAX + 32];
    snprintf(tmp, sizeof tmp, "%s.%ld.tmp", file, (long)getpid());
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t len = strlen(data);
    bool ok = true;
    while (ok && len) {
        ssize_t w = write(fd, data, len);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) ok = false;
        else { data += w; len -= (size_t)w; }
    }
    if (ok && fsync(fd)) ok = false;
    if (close(fd)) ok = false;
    if (ok && rename(tmp, file)) ok = false;
    if (!ok) unlink(tmp);
    return ok;
}

bool roles_save(const RoleTable *t, const char *root, char *err, size_t cap) {
    if (cap) err[0] = 0;
    if (!roles_check(t, err, cap)) return false;
    char dir[PATH_MAX], file[PATH_MAX], base[PATH_MAX];
    if (!config_dir(dir, file, err, cap)) return false;
    snprintf(base, sizeof base, "%s/.config", getenv("HOME"));
    mkdir(base, 0755);
    mkdir(dir, 0700);
    if (!outside_project(dir, root, err, cap)) return false;

    cJSON *doc = cJSON_CreateObject();
    cJSON_AddNumberToObject(doc, "lanes", t->lanes);
    cJSON *roles = cJSON_AddObjectToObject(doc, "roles");
    for (int r = ROLE_NONE + 1; r < ROLE_COUNT; r++) {
        const RoleCfg *c = &t->r[r];
        if (!c->endpoint && !c->model && !c->effort) continue;
        cJSON *o = cJSON_AddObjectToObject(roles, ROLE_NAMES[r]);
        if (c->endpoint) cJSON_AddStringToObject(o, "endpoint", c->endpoint);
        if (c->model) cJSON_AddStringToObject(o, "model", c->model);
        if (c->effort) cJSON_AddStringToObject(o, "effort", c->effort);
    }
    char *s = cJSON_Print(doc);
    cJSON_Delete(doc);
    bool ok = s && put_file(file, s);
    free(s);
    if (!ok) BAD("cannot write %s: %s", file, strerror(errno));
    return true;
}

/* ---------- the /models screen ---------- */

bool roles_valid(const RoleTable *t, char *err, size_t cap) {
    if (cap) err[0] = 0;
    return roles_check(t, err, cap);
}

/* "host:port · local" for this machine, "· remote" for another; NULL or "": the
   chat's own engine. The URL is as roles_check accepted it: visible ASCII */
void models_engine_label(const char *endpoint, char *out, size_t cap) {
    if (!endpoint || !*endpoint) {
        snprintf(out, cap, "chat engine");
        return;
    }
    const char *host = strstr(endpoint, "://");
    host = host ? host + 3 : endpoint;
    size_t n = strcspn(host, "/?#");
    /* user:pass@host: the host is what follows the last @, and it is never "local" */
    const char *at = memchr(host, '@', n);
    bool userinfo = at != NULL;
    while (at) {
        const char *more = memchr(at + 1, '@', n - (size_t)(at + 1 - host));
        if (!more) break;
        at = more;
    }
    if (at) {
        n -= (size_t)(at + 1 - host);
        host = at + 1;
    }
    bool local = !userinfo && ((n >= 9 && !strncmp(host, "127.0.0.1", 9) && (n == 9 || host[9] == ':'))
              || (n >= 9 && !strncasecmp(host, "localhost", 9) && (n == 9 || host[9] == ':'))
              || (n >= 5 && !strncmp(host, "[::1]", 5) && (n == 5 || host[5] == ':')));
    snprintf(out, cap, "%.*s · %s", (int)n, host, local ? "local" : "remote");
}

bool models_test(const char *endpoint, ModelsFetch fetch, char *out, size_t cap) {
    if (!endpoint || !*endpoint) {
        snprintf(out, cap, "no engine of its own: it uses the chat's");
        return false;
    }
    if (!visible(endpoint, MAX_ENDPOINT) ||
        (strncmp(endpoint, "http://", 7) && strncmp(endpoint, "https://", 8))) {
        snprintf(out, cap, "not an http:// or https:// URL");
        return false;
    }
    char url[MAX_ENDPOINT + 16];
    snprintf(url, sizeof url, "%s/models", endpoint);
    char *body = (fetch ? fetch : http_get_url)(url);
    cJSON *doc = body ? cJSON_Parse(body) : NULL;
    free(body);
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(doc, "data");
    if (!cJSON_IsArray(data)) {
        cJSON_Delete(doc);
        char label[MAX_ENDPOINT + 16];
        models_engine_label(endpoint, label, sizeof label);
        snprintf(out, cap, "no answer from %s", label);
        return false;
    }
    int n = cJSON_GetArraySize(data);
    const char *first = cJSON_GetStringValue(
        cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(data, 0), "id"));
    char name[80] = "";
    for (size_t i = 0; first && first[i] && i < sizeof name - 1; i++)
        name[i] = (unsigned char)first[i] >= 0x20 && (unsigned char)first[i] < 0x7F ? first[i] : '?';
    snprintf(out, cap, "answers · %d model%s%s%s", n, n == 1 ? "" : "s", *name ? ": " : "", name);
    cJSON_Delete(doc);
    return true;
}
