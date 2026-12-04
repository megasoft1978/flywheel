/* Fuzz target: plan parsing and validation (src/plan.c). A plan is model
   output: whatever the bytes, plan_parse returns a valid plan or an error, and
   a plan that parsed survives its own round trip with the same hash. */
#include "../src/flywheel.h"
#include <stdint.h>

Cfg g_cfg;
volatile sig_atomic_t g_abort = 0;

#define T1 "{\"id\":\"T1\",\"title\":\"x\",\"objective\":\"do x\",\"files_owned\":[\"src/a.c\"]," \
           "\"deps\":[],\"acceptance\":\"make test\",\"risk\":\"low\"}"
#define T2 "{\"id\":\"T2\",\"title\":\"y\",\"objective\":\"do y\",\"files_owned\":[\"src/b.c\",\"c.h\"]," \
           "\"deps\":[\"T1\"],\"acceptance\":\"make\",\"risk\":\"high\"}"

const char *const fuzz_seeds[] = {
    "{\"tasks\":[" T1 "],\"provision\":{\"dirs\":[]},\"gate\":\"make\"}",
    "{\"tasks\":[" T1 "," T2 "],\"provision\":{\"dirs\":[\"node_modules\"],\"setup\":\"npm ci\"},"
    "\"gate\":\"make test\"}",
    "{\"tasks\":[],\"provision\":{},\"gate\":\"\"}",
    "{\"tasks\":[{\"id\":\"../x\",\"files_owned\":[\"/etc/passwd\"],\"deps\":[\"T9\"]}]}",
    NULL,
};

const char *const fuzz_tokens[] = {
    "{", "}", "[", "]", "\"", ":", ",", "\\", "\\u0000", "\\u00e9", "\"id\"", "\"deps\"",
    "\"files_owned\"", "\"tasks\"", "\"provision\"", "\"dirs\"", "\"setup\"", "\"gate\"",
    "\"acceptance\"", "\"risk\"", "\"T1\"", "\"T2\"", "\"..\"", "\"/\"", "\"a/../b\"",
    "null", "true", "1e999", "-1", " ", "\n", "\x01", "\x7f", "\xff", "\xc3",
    NULL,
};

static void check(bool ok) { if (!ok) abort(); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *raw = malloc(size + 1);
    if (!raw) return 0;
    memcpy(raw, data, size);
    raw[size] = 0;

    char err[300];
    Plan *p = plan_parse(raw, NULL, err, sizeof err);
    if (!p) {
        check(err[0] != 0);
    } else {
        check(p->n >= 0 && p->n <= PLAN_MAX_TASKS);
        for (int i = 0; i < p->n; i++) {
            check(*p->t[i].id);
            check(plan_task(p, p->t[i].id) == &p->t[i]);
        }
        /* what is stored and hashed parses again, to the same plan */
        char *json = plan_json(p), h1[65], h2[65];
        check(json != NULL);
        Plan *q = plan_parse(json, NULL, err, sizeof err);
        check(q != NULL);
        check(plan_hash(p, h1) && plan_hash(q, h2) && !strcmp(h1, h2));
        plan_free(q);
        free(json);
        plan_free(p);
    }
    free(raw);
    return 0;
}
