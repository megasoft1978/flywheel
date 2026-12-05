#ifndef FLYWHEEL_H
#define FW_VERSION "0.2"
#define FLYWHEEL_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../third_party/cjson/cJSON.h"

/* who a process works for in a plan; none: plain chat */
typedef enum { ROLE_NONE, ROLE_PLANNER, ROLE_WORKER, ROLE_REVIEWER, ROLE_COUNT } Role;

typedef struct {
    char *endpoint;      /* e.g. http://127.0.0.1:8312/v1 */
    char *model;
    char *cwd;           /* working dir for bash tool */
    char *prompt_file;   /* -f */
    char *once;          /* positional one-shot prompt */
    char *transcript;    /* path for JSONL transcript, NULL = off */
    int   maxturns;      /* default 60 */
    int   wall;          /* seconds, default 0=off */
    int   cmd_timeout;   /* default 30 */
    int   req_timeout;   /* seconds left for one request, 0=default (set from -W) */
    int   gate_every;    /* default 8, 0=off */
    int   max_gates;     /* default 1 */
    bool  loop_escape;   /* set by the loop breaker: sample warmer */
    bool  pick_model;    /* no -m, FW_MODEL or config model: not yet picked */
    bool  quiet;         /* once-mode: minimal output */
    bool  yes;           /* auto-confirm setup prompts */
    bool  outside_writes;/* --allow-outside-writes only: throwaway containers */
    bool  unsafe;        /* --unsafe only: run commands without the sandbox */
    bool  endpoint_flag; /* -e was given */
    bool  model_flag;    /* -m was given */
    Role  role;          /* --role only: send the model profile's request fields */
    char *effort;        /* with a role; NULL: the profile's default */
    bool  worker;        /* --worker: one task of a plan (worker.c) */
    bool  resumed;       /* --resumed: the worker's earlier edits are there */
    char *start_at;      /* --start-at: the commit a worker reads project instructions from */
    int   max_tokens;    /* --max-tokens, FW_MAX_TOKENS: output tokens per reply, 0 = 12000 */
    bool  localhost_net; /* --allow-localhost only: sandboxed commands may use the loopback */
    bool  strict_box;    /* workers and gates: git data read-only, sandbox required,
                            nothing outlives a command (a worker: its run) */
} Cfg;

extern Cfg g_cfg;
extern volatile sig_atomic_t g_abort;   /* Esc pressed / SIGINT during request */
extern void (*fw_tick_hook)(void);      /* TUI render tick during streaming */

/* msgs.c — conversation store */
#define IMG_MAX_COUNT 64          /* server limit, per request */
#define IMG_MAX_TOTAL 32000000    /* server limit, bytes of data URIs */
typedef struct {
    char *url;           /* data: URI, sent to the server, never logged */
    char *source;        /* path or URL the user gave */
    char sha256[65];     /* of the bytes sent (after any downscale) */
    size_t size;         /* ditto */
} ImagePart;             /* built by image.c */
typedef struct { ImagePart *v; int n; } Images;

typedef struct {
    char *role;          /* system|user|assistant|tool */
    char *content;       /* may be NULL */
    char *tool_call_id;  /* tool msgs only */
    cJSON *tool_calls;   /* assistant msgs only: raw array, owned */
    Images images;       /* owned; content becomes a parts array when n > 0 */
    bool images_seen;    /* the server has accepted a request with them */
} Msg;

typedef struct { Msg *v; int n, cap; } Msgs;
void  msgs_init(Msgs *);
void  msgs_push(Msgs *, const char *role, const char *content);
void  msgs_push_tool(Msgs *, const char *tool_call_id, const char *content);
void  msgs_push_assistant(Msgs *, const char *content, cJSON *tool_calls);
void  msgs_insert(Msgs *, int at, const char *role, const char *content);
void  msgs_trunc(Msgs *, int n);
void  msgs_free(Msgs *);
cJSON *msgs_to_json(Msgs *);
void  image_part_free(ImagePart *);
/* moves *p into set (zeroing *p); NULL on success, else why not (*p kept).
   conv (may be NULL) counts toward the limits and must not contain set */
const char *images_add(Images *set, ImagePart *p, const Msgs *conv);
Images images_copy(const Images *);
void  images_free(Images *);
cJSON *images_log_json(const Images *);   /* [{path,sha256,size}] for transcripts */

/* http.c — one streamed (or plain) chat completion */
typedef struct {
    void (*on_text)(const char *piece, void *ud);   /* streamed content deltas */
    void (*on_think)(const char *piece, void *ud);  /* streamed reasoning deltas */
    void *ud;
    bool stream;
    void (*on_first)(void *ud);   /* first content, reasoning or tool-call delta */
} StreamCb;

typedef struct {
    char *content;        /* final content (may be NULL) */
    char *reasoning;      /* may be NULL */
    cJSON *tool_calls;    /* array or NULL */
    char *finish;         /* "stop"|"length"|"tool_calls"|... */
    int   prompt_tokens, completion_tokens;
    double secs;
    double gen_secs;      /* from the first delta to the end; 0 if none came */
    char *error;          /* set on failure */
    int   status;         /* HTTP status; 0: no reply came */
    int   retry_after;    /* seconds of a Retry-After header; -1: none */
} ChatResp;

ChatResp *chat(Msgs *, StreamCb *);   /* NULL on curl/parse error -> ->error */

/* what a request differs from chat()'s in */
typedef struct {
    const cJSON *tools;        /* instead of the built-in tools; NULL or empty: none */
    const char *schema_name;
    const char *schema;        /* JSON schema, asked for as response_format; NULL: none.
                                  A server may ignore or refuse it */
} ChatAsk;
ChatResp *chat_ask(Msgs *, StreamCb *, const ChatAsk *);   /* NULL ask: chat() */
void      chat_resp_free(ChatResp *);
char     *http_get(const char *path); /* GET endpoint+path, malloc'd body or NULL */
char     *http_get_url(const char *url); /* GET absolute URL, malloc'd body or NULL */
extern bool http_unreachable; /* the last request found no server to connect to */
#define HTTP_RETRY_AFTER_MAX 60     /* seconds: the longest wait a server can ask for */
/* a Retry-After value (seconds or an HTTP date) as seconds from now, at most
   the maximum; -1: not usable. After a 503 with one, chat() and chat_ask() hold
   the next request to that server back until then (abortable) */
int http_retry_after(const char *value);

/* models.c — model profiles and the role table (design/orchestration.md 8) */
#define PROFILE_MAX_EFFORTS 4
#define LANES_MAX 4
typedef enum { TOOLS_UNKNOWN, TOOLS_QWEN_XML } ToolSyntax;
typedef enum { SPEC_UNSET, SPEC_ON, SPEC_OFF } SpecDecoding;

typedef struct {         /* a value below 0 is unknown and not sent */
    double temperature, top_p, top_k, min_p, presence_penalty, repetition_penalty;
} Sampling;

typedef struct {
    const char *name;
    const char *efforts[PROFILE_MAX_EFFORTS];  /* reasoning_effort values it takes */
    const char *def_effort;
    bool can_disable;        /* effort "off": enable_thinking=false */
    Sampling thinking, plain;
    long context;            /* the model's own window in tokens, 0 unknown */
    ToolSyntax tools;        /* how the model writes tool calls */
    SpecDecoding speculative;
} ModelProfile;

const ModelProfile *model_profile(const char *model);  /* by model id; NULL unknown */
bool  effort_word(const char *);   /* off, low, medium, high or xhigh */
bool  profile_effort_ok(const ModelProfile *, const char *effort);
/* adds thinking control and sampling to a request body. An effort that is NULL
   or not allowed becomes the profile's default */
void  profile_request(const ModelProfile *, const char *effort, cJSON *body);

typedef struct { char *endpoint, *model, *effort; } RoleCfg;  /* NULL: unset */
typedef struct {
    RoleCfg r[ROLE_COUNT];   /* by Role; [ROLE_NONE] is unused */
    int lanes;               /* 1 to LANES_MAX, default 1 */
} RoleTable;

const char *role_name(Role);          /* NULL for ROLE_NONE */
Role  role_parse(const char *name);   /* ROLE_NONE: not a role */
void  roles_init(RoleTable *);
void  roles_free(RoleTable *);        /* frees the strings, then as roles_init */
/* ~/.config/flywheel/models.json; no file is an empty table. root is the
   project: a table inside it is refused (NULL skips). false: err says why and
   the table is empty */
bool  roles_load(RoleTable *, const char *root, char *err, size_t cap);
bool  roles_save(const RoleTable *, const char *root, char *err, size_t cap);  /* atomic */
/* what roles_load and roles_save require of a table; false: err says why */
bool  roles_valid(const RoleTable *, char *err, size_t cap);
/* "host:port · local" (this machine) or "· remote"; NULL or "": "chat engine" */
void  models_engine_label(const char *endpoint, char *out, size_t cap);
/* the /models screen's t: GET <endpoint>/models through fetch (NULL: http_get_url;
   tests pass a stub). true: it lists models; out says what came of it */
typedef char *(*ModelsFetch)(const char *url);
bool  models_test(const char *endpoint, ModelsFetch fetch, char *out, size_t cap);

/* tools.c */
bool  sandbox_available(void);        /* a working kernel sandbox (macOS only) */
bool  sandbox_on(void);               /* available and not --unsafe */
void  sandbox_disable_for_test(bool off);
/* commands run sandboxed unless --unsafe; run_bash_net also allows network and
   is only for a command the user just approved for that */
char *run_bash_net(const char *cmd, const char *cwd, int timeout_s, int *code);
char *run_bash(const char *cmd, const char *cwd, int timeout_s); /* never NULL */
/* *code = exit status, -1 if timed out or killed */
char *run_bash_status(const char *cmd, const char *cwd, int timeout_s, int *code);
/* `bash script a1 a2` for code the model may have written. Unless --unsafe: in
   the same sandbox, never with network, in the fresh directory work, which with
   work/tmp (made here) is all it can write; ro stays readable. With --unsafe
   work and ro are ignored. stdout and stderr (newest tail kept) are malloc'd.
   false: not run, *err says why and *out is NULL */
bool  run_script(const char *script, const char *a1, const char *a2, const char *work,
                 const char *ro, int timeout_s, char **out, char **err);
/* no sandboxed command can read or write the absolute path (there or not):
   it is in ~/.config/flywheel or another closed store */
bool  sandbox_hides(const char *path);
/* from now on every command of this process is named for (pid, start) */
void  sandbox_task_mark(pid_t pid, unsigned long long start);
/* kill every process of the commands named for (pid, start), detached ones
   too; grace lets finishing ones finish. false: some are still alive */
bool  sandbox_sweep_task(pid_t pid, unsigned long long start, bool grace);
/* Each command of a parent's gate or setup has a mark of its own. fn is told it
   before the command starts (done false: false there means do not run it) and
   again once nothing of it is left (done true). NULL: no watcher */
void  sandbox_mark_watch(bool (*fn)(const char *mark, const char *tmp, bool done, void *ud),
                        void *ud);
/* kill what is left of a command by its mark. false: some are still alive */
bool  sandbox_sweep_mark(const char *mark);
/* name below the directory dir and all it holds: no link followed, no other
   device entered, read-only and immutable parts made writable first */
bool  fw_remove_tree_at(int dir, const char *name);
char *deny_check(const char *cmd, const char *cwd);              /* NULL=ok, else static reason */
char *heredoc_fix(const char *cmd);                              /* returns new or copy */
bool  cmd_is_write(const char *cmd);

/* permission rules: builtin safe reads + ~/.config/flywheel/allow +
   ~/.config/flywheel/projects/<project>.allow (never read from the project) */
bool  perm_allowed(const char *cmd);   /* rule match — no prompt needed */
#define GATE_PERM "gate: "             /* rule-file prefix of a remembered gate */
bool  perm_gate_allowed(const char *cmd);  /* may this gate run unasked? */
void  perm_load(void);                 /* load rule files once */
void  perm_add_rule(const char *rule); /* remember + persist per project */
bool  perm_project_file(char *out, size_t cap); /* path of this project's rules */
char *perm_prefix(const char *cmd);    /* derived prefix rule for "always" (malloc'd) */
void  perm_free(void);

/* the planner's read-only tools (design/orchestration.md 3): confined to root,
   no links out, no git data, no secrets. Every result is malloc'd text */
char *tool_list_dir(const char *root, const char *path);          /* path NULL: root */
char *tool_read_file(const char *root, const char *path, long offset, long limit); /* 0: all */
char *tool_search(const char *root, const char *pattern, const char *path);
cJSON *ro_tool_defs(void);                    /* their "tools" array; caller owns */
/* the dispatch: any other name than those three is refused, nothing run */
char *ro_tool_run(const char *root, const char *name, const char *rawargs);
/* every file those tools would show, dependency and build trees passed over.
   fn returns false to stop. false: not all were visited */
typedef bool (*RoFileFn)(const char *rel, long long size, void *ud);
bool  ro_walk(const char *root, RoFileFn fn, void *ud);

/* args.c — lenient tool-call arg extraction */
char *args_extract_command(const char *raw_args_json);  /* malloc'd, never NULL ("" on fail) */
char *args_extract_key(const char *raw_args_json, const char *key);  /* malloc'd, never NULL */
const char *resolve_confined(const char *cwd, const char *path, char *out, size_t cap, bool for_write);
char *tool_write_file(const char *cwd, const char *path, const char *content);   /* malloc'd status */
char *tool_edit_file(const char *cwd, const char *path, const char *old_str, const char *new_str);
/* tests only: runs between the path checks of a file tool and its I/O */
extern void (*fw_file_hook)(void);
cJSON *args_parse_strict(const char *raw);  /* complete JSON object or NULL */
void  args_note_repair(const char *kind);               /* bumps repair stats */

/* sim.c */
double sim_ratio(const char *a, const char *b);         /* 0..1, caps at 700 chars each */

/* recent tool calls, for the loop breaker */
#define MAXRECENT 16
typedef struct {
    char *cmds[MAXRECENT];
    char *outs[MAXRECENT];
    int n;
} Recent;
void rec_push(Recent *r, const char *cmd, const char *out);
void rec_clear(Recent *r);
const char *detect_loop(const Recent *r, int *clen);

/* profile.c */
typedef struct {
    const char *name;
    const char *gate_cmd;        /* NULL = no gate */
    const char *persona;         /* system-prompt engineer phrase */
    const char *write_exts;      /* unused v1 */
} Profile;
const Profile *profile_detect(const char *cwd);
/* runs the profile's check; *failed from its exit status. Never NULL. */
char *gate_run(const Profile *, const char *cwd, int timeout_s, bool *failed);

/* a command the owner approved with a plan (its gates and setup): deny check,
   then the strict sandbox, no network unless network. Only exit 0 passes; a
   timeout fails; no sandbox, a refusal, exit 126/127 or a missing tool or
   dependency is "could not run". *out is malloc'd, never NULL */
typedef enum { GATE_PASS, GATE_FAIL, GATE_COULD_NOT_RUN } GateResult;
GateResult gate_check(const char *cmd, const char *cwd, int timeout_s, bool network, char **out);

/* plan.c — task plans and run state (design/orchestration.md 1-3) */
#define PLAN_MAX_TASKS 64         /* deps are a bit per task */
#define PLAN_MAX_FILES 3
#define PLAN_MAX_DIRS  16
typedef enum {
    TS_QUEUED, TS_BLOCKED, TS_RUNNING, TS_QUESTION, TS_FAILED, TS_REVIEW, TS_DONE, TS_PAUSED,
    TS_COUNT
} TaskState;

typedef struct {
    char id[8];                   /* T1 to T999 */
    char *title, *objective;
    char *files[PLAN_MAX_FILES];  /* project-relative */
    int nfiles;
    unsigned long long deps;      /* bit i: waits for t[i] */
    char *acceptance;             /* shell command */
    bool risk_high;
    /* runtime: never read from the model, rebuilt from events.jsonl */
    bool skipped;                 /* failed or blocked, and the owner left it */
    TaskState state;
    int tries, review_fixes, merge_fixes, slot;
} PlanTask;

typedef struct {
    PlanTask t[PLAN_MAX_TASKS];
    int n;
    char *dirs[PLAN_MAX_DIRS];    /* dependency directories to provision */
    int ndirs;
    char *setup;                  /* may be NULL */
    char *gate;                   /* project gate command */
} Plan;

const char *plan_schema(void);    /* JSON schema for the server */
/* json is untrusted. root (the project) also checks its paths on disk; NULL
   skips that. NULL with err saying why */
Plan *plan_parse(const char *json, const char *root, char *err, size_t cap);
extern ssize_t (*plan_read_fn)(int, void *, size_t);   /* run state reads; tests replace it */
char *plan_json(const Plan *);    /* canonical, without runtime fields; malloc'd */
bool  plan_hash(const Plan *, char out[65]);  /* SHA-256 of plan_json */
void  plan_free(Plan *);
PlanTask *plan_task(Plan *, const char *id);
/* every command approval covers, one per line, escaped, never cut; malloc'd */
char *plan_commands_text(const Plan *);
/* owns a script, build or test file the commands may rely on: risky */
bool  plan_owns_config(const PlanTask *);
const char *task_state_name(TaskState);

/* ~/.config/flywheel/runs/<project-hash>/<run-id>/; an open Run holds its lock.
   An edited plan must not give a dropped task's id to a new task. */
typedef struct Run Run;
Run  *run_create(const char *root, char *err, size_t cap);
Run  *run_open(const char *root, const char *id, char *err, size_t cap);
void  run_close(Run *);
const char *run_root(const Run *);            /* the project, resolved */
const char *run_id(const Run *);
const char *run_dir(const Run *);
bool  run_write_json(Run *, const char *name, const cJSON *);  /* e.g. goal.json; atomic */
cJSON *run_read_json(Run *, const char *name);
bool  run_task_dir(Run *, const char *id, char *out, size_t cap);  /* makes T<n>/ */
bool  run_save_plan(Run *, const Plan *);
Plan *run_load_plan(Run *, char *err, size_t cap);
bool  run_approve(Run *, const Plan *);
bool  run_approved(Run *, const Plan *);  /* check before every task start and gate */
/* events.jsonl: ev needs a string "e"; "t" is added. ev stays the caller's */
bool  run_event(Run *, const cJSON *ev);
cJSON *run_events(Run *, char *err, size_t cap);  /* array; NULL if damaged */
bool  run_task_state(Run *, const PlanTask *);    /* records state and counters */
bool  run_worker(Run *, const char *id, pid_t pid);
bool  run_replay(Run *, Plan *, char *err, size_t cap);  /* state from events */
/* stop(pid, start, ud) must recheck fw_proc_start(pid) == start before every
   signal it sends: the pid may have exited and been reused since it was read.
   It returns true once pid is gone. */
typedef bool (*RunStopFn)(pid_t pid, unsigned long long start, void *ud);
/* replay, stop workers still alive, then put running tasks back to queued.
   false: err, nothing requeued unless a write failed part way */
bool  run_resume(Run *, Plan *, RunStopFn stop, void *ud, char *err, size_t cap);
unsigned long long fw_proc_start(pid_t);          /* 0: no such live process */

/* agent.c — shared driver for --once and interactive tasks */
typedef struct {
    int turns, calls, prunes, gates, resets;
    int prompt_tokens;          /* latest request prompt tokens (context fill) */
    int completion_tokens;      /* cumulative completion tokens this task */
    double secs;                /* cumulative generation secs */
    double tok_per_sec;         /* latest/average generation tok/s */
    const char *finish;         /* NULL while running, else "done"|"aborted"|... */
    bool check_skipped;         /* the user declined the verification gate */
} AgentStats;

typedef struct {
    void (*emit_text)(const char *, void *);        /* agent text to UI */
    void (*emit_think)(const char *, void *);
    void (*emit_tool)(const char *name, const char *detail, void *); /* about to run */
    void (*emit_out)(const char *out, void *);      /* tool result */
    void (*emit_status)(const char *, void *);      /* status-line text */
    void (*emit_event)(const char *kind, const char *detail, void *); /* prune/gate/reset/done */
    void (*emit_stats)(const AgentStats *, void *); /* live telemetry updates */
    /* around each model request, true before it and false after; emit_first at
       its first delta. A scheduler gives the chat a lane in between */
    void (*emit_request)(bool begin, void *);
    void (*emit_first)(void *);
    /* NULL = auto-approve (non-interactive; refused with no sandbox
       and no --unsafe). gate: cmd is the verification
       gate; it is never set for anything the model asked for */
    bool (*approve_cmd)(const char *cmd, bool gate, void *);
    void *ud;
    bool interactive;
    bool deliverable;           /* the task expects files: nag until written */
} Ui;

/* runs the task to DONE/cap; returns finish string (static); out_summary filled if non-NULL */
const char *agent_run(Msgs *, Ui *, char *out_summary, size_t);

/* a request error worth sending again (server busy, connection lost) */
bool chat_error_transient(const char *error);
/* a 503 with Retry-After uses none of the attempts, up to this much waiting for
   one request */
#define AGENT_BUSY_MAX_S 600

/* worker.c — a worker is a child `flywheel --worker`, one-shot, running one
   task (design/orchestration.md 5). It writes one JSON object per line to its
   --transcript, each with "e" (kind) and "time" (epoch seconds):
     run_start   pid, model
     turn_start  turn
     first_token (once per request: again after a retried one)
     turn_end    turn, completion_tokens, prompt_tokens (the context size),
                 gen_secs (from the first token), finish, content
     tool_start  id, name, arguments (the string the model sent)
     tool_end    id, status (exit status; -1 killed or timed out; for the other
                 tools 0 ok, 1 error; null: not executed), output
     question    id, kind, and for choice: text, options, recommended (index);
                 for network: command; for outside_write: path, reason
     steer_ack   line (of the steering file, from 1), text
     engine_wait the request failed and is sent again: status (HTTP; 0: no
                 reply), seconds (the wait), down (no server to connect to),
                 loading (the server says it is loading a model)
     run_end     finish, summary (the last reply)
   Strings come from the model and its commands: clean_text them before a
   terminal sees them. The steering file holds lines {"text": "..."}; the grant
   file {"network": ["exact command", ...]}, each entry removed when used; it
   is changed only under flock on <file>.lock (worker_grant_add for the parent,
   and never while that task's worker is alive). */
#define WORKER_EXIT_DONE     0
#define WORKER_EXIT_FAILED   1    /* as any other status: not done */
#define WORKER_EXIT_REFUSED  2    /* it did not start */
#define WORKER_EXIT_WAITING  3    /* it asked a question */
#define WORKER_STOP_GRACE_MS 5000

/* the child. transcript and steer/grants (may be NULL) must be absolute paths
   the sandbox hides. parent: getppid() as main() started; the process stops
   itself once that one is gone. false: err says why, nothing started */
bool  worker_start(const char *transcript, const char *steer, const char *grants, pid_t parent,
                   char *err, size_t cap);
void  worker_event(const char *kind, cJSON *fields);   /* takes fields (may be NULL) */
void  worker_first_token(void *ud);
int   worker_steer(Msgs *);              /* adds new steering lines; returns how many */
void  worker_steer_restore(Msgs *);      /* puts back what a prune or reset cut */
bool  worker_granted(const char *cmd);      /* as the grant file says now */
bool  worker_grant_take(const char *cmd);   /* use it up; false: do not run */
/* the parent: add one exact command to the grant file at path, made if absent */
bool  worker_grant_add(const char *path, const char *cmd);
/* the ask tool: the result for the model; *asked: a question was recorded */
char *worker_ask(const char *call_id, const char *rawargs, const char *cwd, bool *asked);
bool  worker_ask_network(const char *call_id, const char *cmd);
void  worker_end(const char *finish, const char *summary);  /* sweeps, then run_end */

/* the parent. The events of a transcript from byte *offset on, complete lines
   only: an array (caller owns), *offset moved past them. Lines that are not
   events are passed over. NULL: the file cannot be read */
cJSON *worker_events_read(const char *path, long long *offset);
/* a RunStopFn: SIGINT, then after the grace (*ud as int milliseconds, NULL:
   WORKER_STOP_GRACE_MS) SIGKILL, then every process of its commands. Reaping a
   child stays the caller's. false: something is still alive */
bool  worker_stop(pid_t pid, unsigned long long start, void *ud);
/* for a worker that is gone, however it ended: kill what its commands left */
bool  worker_sweep(pid_t pid, unsigned long long start);

/* sched.c — runs an approved plan (design/orchestration.md 4 and 6): worktree
   and branch per task, provisioning, worker, snapshot, gates, commit, merge
   into the run branch. Workers run side by side in lanes (the role table's
   count, at most what the engine says it serves); a task starts when its deps
   are merged and no running task has its files. It never touches another branch
   of the owner and never pushes. Only the parent moves refs; a change it did
   not make pauses the run. One thread: while a gate or setup command runs only
   fw_tick_hook is called. The last diff and worker summary of a task are in
   T<n>/diff and T<n>/summary of the run. */
#define SCHED_RETRIES     2     /* after a failed gate */
#define SCHED_MERGE_FIXES 1
#define SCHED_REVIEW_FIXES 1    /* the second review sends a task back once */
#define SCHED_DIFF_MAX    60000 /* bytes of a diff the second review reads */
#define SCHED_LARGE_DIFF  150   /* changed lines: more is risky */
#define SCHED_GATE_TIMEOUT 600  /* seconds, a gate or the setup command */
/* an engine that fails a worker: no task retry is used, the next start waits,
   doubling, and after this many outages in a row the run pauses */
#define SCHED_ENGINE_RETRY     5    /* seconds, the first wait */
#define SCHED_ENGINE_RETRY_MAX 60
#define SCHED_ENGINE_TRIES     8

typedef struct Sched Sched;
typedef struct PlannerUi PlannerUi;   /* below, with planner.c */
typedef struct {
    const char *worker_bin;     /* NULL: this executable */
    int max_turns, wall_s, cmd_timeout_s;   /* of a worker; 0: its defaults */
    int gate_timeout_s;         /* 0: SCHED_GATE_TIMEOUT */
    int engine_retry_s;         /* 0: SCHED_ENGINE_RETRY */
    bool reviewer;              /* the host calls sched_review: it gets a lane first */
} SchedOpts;

/* what the meter says of the engine (design/orchestration.md 7) */
typedef enum {
    ENGINE_ALL_BUSY,     /* every lane has a request */
    ENGINE_LANE_IDLE,    /* a lane has none: why */
    ENGINE_SWAPPING,     /* loading another model: secs so far, for role */
    ENGINE_DOWN          /* it fails or does not answer: secs until the next try */
} EngineState;
typedef struct {
    EngineState state;
    int lanes, busy;     /* in use; of them with a worker, planner or reviewer */
    int secs;
    Role role;           /* ENGINE_SWAPPING; else ROLE_NONE */
    char why[200];       /* ENGINE_LANE_IDLE; else "". Task ids are the plan's */
} SchedEngine;

/* Every member may be NULL. They must not call back into the scheduler. Text
   that came from a model or its commands is as is: clean_text it */
typedef struct {
    /* a task's state changed; why may be "" */
    void (*on_task)(const PlanTask *, const char *why, void *ud);
    void (*on_worker)(const char *task, const cJSON *event, void *ud);  /* one transcript event */
    void (*on_status)(const char *what, void *ud);   /* the parent's step now running */
    /* the engine state, whenever it changed (secs too) by the end of a call */
    void (*on_engine)(const SchedEngine *, void *ud);
    void *ud;
} SchedUi;

typedef enum {
    SCHED_BUSY,          /* call sched_step again, after a short wait */
    SCHED_NEEDS_OWNER,   /* nothing can run: a question, failed, blocked or review */
    SCHED_PAUSED,        /* see sched_why; sched_continue goes on */
    SCHED_DONE           /* every task is done */
} SchedStatus;

/* run must hold an approved plan and stays the caller's. Stops and sweeps the
   workers of an earlier life. NULL with err. Refused with --unsafe,
   --allow-outside-writes or no sandbox */
Sched *sched_open(Run *run, const SchedOpts *, const SchedUi *, char *err, size_t cap);
/* one step: reads the workers, verifies the finished ones, starts the next.
   Gates, provisioning and git run inside it, so it can take long */
SchedStatus sched_step(Sched *);
/* the part of a step that is safe during a chat turn: workers that ended without
   work to check, new workers. Never a gate, merge, setup or review */
void  sched_poll(Sched *);
const Plan *sched_plan(const Sched *);            /* with the runtime fields */
const char *sched_branch(const Sched *);          /* the run branch */
const char *sched_why(const Sched *);             /* why paused; "" if not */
const char *sched_task_why(const Sched *, const char *id);
const cJSON *sched_question(const Sched *, const char *id);   /* NULL: none open */
/* answers a TS_QUESTION task. grant: allow the one command of a network
   question; an outside write cannot be granted */
bool  sched_answer(Sched *, const char *id, const char *answer, bool grant, char *err, size_t cap);
/* to a running worker between turns, else into the task's next brief */
bool  sched_steer(Sched *, const char *id, const char *text);
/* the owner lets exactly the plan's setup command use the network. From then on
   it sees only the commit the plan started at: worktrees and gate checkouts are
   provisioned there and only then moved on, so it never runs on what a worker
   wrote, and dependencies the tasks add are not installed */
bool  sched_setup_network(Sched *, const char *cmd);
/* the owner has seen why: go on. After a ref change, the refs as they are now
   are accepted; nothing is repaired */
bool  sched_continue(Sched *);
/* a planner or reviewer request of the same run: it takes a lane from BEGIN to
   END (no worker is stopped for it); TOKEN: its first token came */
typedef enum { SCHED_ROLE_BEGIN, SCHED_ROLE_TOKEN, SCHED_ROLE_END } SchedRoleStep;
void  sched_role(Sched *, Role, SchedRoleStep);
/* 1 to LANES_MAX from now on; what the engine serves still caps it. Running
   workers are not stopped */
void  sched_set_lanes(Sched *, int lanes);
/* the running workers; async-signal-safe, for a parent that is dying */
int   sched_worker_pids(const Sched *, pid_t *out, int max);
void  sched_stop(Sched *);     /* stops the workers, tasks back to queued, pauses */
void  sched_close(Sched *);    /* stops the workers; the run can be opened again */

/* Second review (6.7, 6.8). A TS_REVIEW task waits for the owner; first the
   reviewer role reads its diff. The task it would read now, or NULL */
const char *sched_review_next(const Sched *);
/* that review, one request. "changes" goes back to the worker once; every other
   outcome leaves the task to the owner. Blocks while the model replies */
void  sched_review(Sched *, const PlannerUi *);
/* what it said of the commit now waiting, or NULL: {"verdict":"pass"|"changes"|
   "none","comments":[{"file","line","text"}],"error","model"} */
const cJSON *sched_verdict(const Sched *, const char *id);
const cJSON *sched_last_verdict(const Sched *, const char *id);  /* also of a commit sent back */
bool  sched_review_ready(const Sched *, const char *id);  /* the owner may look */
const char *sched_commit(const Sched *, const char *id);   /* waiting for review; else "" */
char *sched_diff(Sched *, const char *id);   /* of that commit; malloc'd, as git gave it */
/* The owner's answers; false with err. commit: the one the owner was shown */
bool  sched_approve(Sched *, const char *id, const char *commit, char *err, size_t cap);
bool  sched_comment(Sched *, const char *id, const char *text, char *err, size_t cap);
bool  sched_reject(Sched *, const char *id, const char *note, char *err, size_t cap);

/* A failed or blocked task (section 7, "Stuck"): the owner's explicit choice */
bool  sched_retry(Sched *, const char *id, const char *hint, char *err, size_t cap);
bool  sched_skip(Sched *, const char *id, char *err, size_t cap);
/* the worktree for the owner to fix, with a conflicting merge started in it;
   NULL with err. sched_own_fix then snapshots and gates it like a worker's */
const char *sched_hand_over(Sched *, const char *id, char *err, size_t cap);
bool  sched_own_fix(Sched *, const char *id, char *err, size_t cap);
/* its checks that did not pass, in order: [{"gate","result","output"}] */
cJSON *sched_failures(Sched *, const char *id);
int   sched_next_id(Sched *);   /* the number no task of this run has had */
/* before a task is split: its worktree and branch go. Refused (err starts with
   SCHED_DIRTY) when the worktree holds changes the parent has not seen, the
   owner's hand fixes: sched_discard_force throws them away too, after the
   owner said so */
#define SCHED_DIRTY "its worktree has changes"
bool  sched_discard(Sched *, const char *id, char *err, size_t cap);
bool  sched_discard_force(Sched *, const char *id, char *err, size_t cap);

/* Finish (6.10) and "After done". Due: every task done and the run branch not
   yet checked as it is */
bool  sched_final_due(const Sched *);
/* the gate and every acceptance on a clean checkout of the run branch, then the
   Done criteria; false: stopped before it was complete */
bool  sched_final(Sched *, const PlannerUi *);
/* NULL, or {"tip","checks":[{"cmd","result","output"}],"criteria":[{"text",
   "met","evidence"}],"error"} */
const cJSON *sched_final_result(const Sched *);
/* {"from" (branch the plan started on, "" if detached),"files","added",
   "removed","answers","merged","reverted","undone"}; the caller's */
cJSON *sched_summary(Sched *);
/* each of these only on the owner's key press. merge: into the starting branch,
   refused on a dirty tree; a conflict changes nothing */
bool  sched_merge(Sched *, char *err, size_t cap);
/* where sched_pr would push; url without any user or password */
bool  sched_pr_target(Sched *, char *remote, size_t rcap, char *url, size_t ucap, char *err,
                      size_t cap);
/* pushes the run branch to remote, never by force, and opens a pull request
   with gh. true: pushed; msg says what came of it */
bool  sched_pr(Sched *, const char *remote, char *msg, size_t cap);
char *sched_full_diff(Sched *);   /* start of the plan to the run branch; malloc'd */
/* before merge: the run branch and worktrees go. after: a revert commit. A
   worktree with changes of the owner's is kept and the undo refused */
bool  sched_undo(Sched *, char *err, size_t cap);
/* the same, after the owner said their changes in the worktrees may go */
bool  sched_undo_force(Sched *, char *err, size_t cap);
/* the owner drops an unfinished plan: task worktrees and branches and the run
   branch go (changes in them with them: ask first). Refused after a merge or
   while a worker runs; recorded as run_dropped */
bool  sched_drop(Sched *, char *err, size_t cap);
/* every task is done or skipped, nothing runs and the run is not paused or
   undone already: sched_undo may be tried (it can still refuse) */
bool  sched_can_undo(const Sched *);

/* The owner stops one running task: its worker is stopped, its worktree kept,
   and it waits as paused (no retry used) until sched_resume_task */
bool  sched_stop_task(Sched *, const char *id, char *err, size_t cap);
bool  sched_resume_task(Sched *, const char *id, char *err, size_t cap);
/* what a task has changed so far (a running one: its worktree against its
   base, without touching it); else the last diff of the run. malloc'd or NULL */
char *sched_task_diff(Sched *, const char *id);
/* The newest approved run of the project with something left to do, opened
   (it holds its lock; sched_open resumes it: replay, stop a live worker, requeue).
   NULL: none, or only ones another flywheel holds. A dropped run records
   run_dropped through run_event and is not found again */
Run  *sched_find_run(const char *root, char *err, size_t cap);

/* planner.c — read the project, agree the goal, ask what is unclear, emit a
   plan (design/orchestration.md 3). It changes nothing in the project. */
#define GOAL_MAX_ITEMS 12
#define PLANNER_MAX_QUESTIONS 4
#define PLANNER_MAX_OPTIONS 3           /* free text is the fourth choice */
#define PLANNER_ANSWER_MAX 1000

typedef struct {
    char *text;
    char *in[GOAL_MAX_ITEMS], *out[GOAL_MAX_ITEMS], *done[GOAL_MAX_ITEMS];
    int nin, nout, ndone;               /* at least one done criterion */
} PlanGoal;

typedef struct {
    char *question;
    char *label[PLANNER_MAX_OPTIONS];
    char *detail[PLANNER_MAX_OPTIONS];  /* may be "" */
    int n, recommended;                 /* 2 or 3 options; recommended: an index */
} PlanQuestion;

typedef enum { ANSWER_PLANNER, ANSWER_OPTION, ANSWER_TEXT } AnswerKind;
typedef struct {
    AnswerKind kind;                    /* ANSWER_PLANNER: "let the planner decide" */
    int option;                         /* ANSWER_OPTION: index */
    char text[PLANNER_ANSWER_MAX];      /* ANSWER_TEXT: UTF-8 */
} PlanAnswer;

typedef enum { GOAL_ACCEPT, GOAL_REDRAFT, GOAL_CANCEL } GoalChoice;

/* Every member may be NULL. Strings passed in come from the model: clean_text
   them before a terminal sees them (on_tool's detail is already cleaned). */
struct PlannerUi {
    void (*on_status)(const char *what, void *ud);   /* the step now running */
    void (*on_tool)(const char *name, const char *detail, void *ud);
    void (*on_text)(const char *piece, void *ud);
    void (*on_think)(const char *piece, void *ud);
    /* may edit *g in place (see plan_goal_parse). NULL: accept */
    GoalChoice (*confirm_goal)(PlanGoal *g, void *ud);
    /* question i of n; *a starts as ANSWER_PLANNER. false: the owner cancels.
       NULL: the planner decides them all */
    bool (*ask)(const PlanQuestion *q, int i, int n, PlanAnswer *a, void *ud);
    /* a reply was still unusable after one automatic retry. what: "goal",
       "questions" or "plan". true: one more try. NULL: give up */
    bool (*bad_reply)(const char *what, const char *error, void *ud);
    void *ud;
};

typedef enum { PLANNER_OK, PLANNER_CANCELLED, PLANNER_BAD, PLANNER_FAILED } PlannerResult;

/* Runs the whole planning conversation for run's project, on the planner role
   of the role table (g_cfg is restored on return). Writes goal.json, the
   question and answer events, and plan.json into run; never approves. *plan is
   the caller's, set only on PLANNER_OK; otherwise err says why. */
PlannerResult planner_run(Run *run, const char *request, const PlannerUi *ui, Plan **plan,
                          char *err, size_t cap);
/* the project's files within about budget_tokens tokens; malloc'd, never NULL */
char *planner_repo_map(const char *root, int budget_tokens);
cJSON *plan_goal_json(const PlanGoal *);          /* {"text","in","out","done"}; caller owns */
/* replaces *g with the goal in json; false (g untouched) with err */
bool  plan_goal_parse(const char *json, PlanGoal *g, char *err, size_t cap);
void  plan_goal_free(PlanGoal *);                 /* the strings; g is zeroed */

/* planner.c — single requests without tools. NULL with err */
#define REVIEW_MAX_COMMENTS 8
/* the reviewer role on a task's diff: {"verdict":"pass"|"changes",
   "comments":[{"file","line","text"}]} */
cJSON *planner_review(const char *root, const PlanTask *, const char *diff, const PlannerUi *,
                      char *err, size_t cap);
/* the reviewer role on the Done criteria and check output in facts:
   {"criteria":[{"n","met","check","quote"}]}, not yet checked */
cJSON *planner_evidence(const char *root, const char *facts, const PlannerUi *, char *err,
                        size_t cap);
/* the planner role: 2 or more smaller tasks doing what the failed one did */
Plan *planner_split(const char *root, const PlanTask *, const char *failure, const PlannerUi *,
                    char *err, size_t cap);

/* tui.c */
void tui_repl(void);
void tui_run_task(const char *prompt);              /* interactive-session task runner */
void tui_cleanup(void);
void g_msgs_link(Msgs *);                           /* share conversation with the TUI */

/* main.c — init/setup + system-prompt rebuild (TUI calls these) */
int   fw_do_init(void);
int   fw_do_setup(void);
char *fw_build_system(bool interactive);
/* models = a /models body or NULL; takes the only model served, if none was given */
void  fw_pick_model(const char *models);
void  fw_no_server(char *out, size_t cap);          /* what to tell the user */

/* bench.c — suite runner; argv[0]=suite-dir, argv[1]=tag, rest=task ids */
int   fw_copy_file(const char *src, const char *dst);  /* binary-safe, keeps mode */
int   fw_do_bench(int argc, char **argv);

/* util */
char *str_dup(const char *);
char *str_ndup(const char *, size_t);
char *read_file(const char *path);                  /* NULL on fail */
void  ftrim_mid(char *s, int head, int tail);       /* keep head+tail chars, mark middle */
void  utf8_sanitize(char *s);                       /* tools.c — JSON-safe bytes */
bool  is_hidden_cp(unsigned cp, bool strict);       /* reorders or hides text */
char *clean_text(const char *s, bool crlf, bool strict); /* terminal-safe copy, malloc'd */
char *tty_text(const char *s, bool crlf);           /* clean_text only if stdout is a tty */

#define DIM   "\033[2m"
#define BOLD  "\033[1m"
#define RED   "\033[31m"
#define GREEN "\033[32m"
#define YELLOW "\033[33m"
#define BLUE  "\033[34m"
#define CYAN  "\033[36m"
#define MAGENTA "\033[35m"
#define GRAY  "\033[90m"
#define RESET "\033[0m"
#define CLR_LINE "\033[2K\r"

bool safe_repo_filename(const char *s);

/* tui.c: a program on PATH the project cannot have supplied (out: PATH_MAX).
   find_tool gives the file itself, find_tool_entry the PATH entry as found */
bool find_tool(const char *name, char *out);
bool find_tool_entry(const char *name, char *out);

/* util.c: the checks behind them; root is the project's directory */
struct stat;
bool fw_path_within(const char *path, const struct stat *root);
bool fw_find_program(const char *name, const struct stat *root, bool entry, char *out);

/* ---- util.c: vision, and the engine behind the default endpoint ---- */
#define FW_DEFAULT_PORT 8312
#define FW_DEFAULT_ENDPOINT "http://127.0.0.1:8312/v1"
#define FW_SERVE_LOG "/tmp/flywheel-serve.log"

/* true only when the /models body says model cannot take images. listed: only
   its own entry counts; else a name not listed is blind if nothing sees */
bool fw_models_blind(const char *models, const char *model, bool listed);
/* the one line a session starts with, or NULL */
const char *fw_vision_warning(const char *models, const char *model, const char *endpoint);

typedef struct {          /* everything that touches processes; tests stub it */
    bool  (*output)(char *const argv[], char *out, size_t cap);  /* fw_run_tool */
    int   (*signal)(pid_t pid, int sig);                          /* kill */
    const char *(*log_check)(const char *log);                    /* fw_check_log */
    const char *(*start)(char *const argv[], const char *log);    /* fw_start_detached */
    char *(*models)(void);                      /* GET /models, malloc'd or NULL */
    void  (*nap)(void);                         /* one second */
    bool  (*confirm)(const char *q, bool dflt);
} EngineOps;

typedef struct {
    const char *splash;               /* absolute path, NULL if none can be run */
    const char *model, *mdir, *ddir;  /* what to serve */
    bool may_restart;                 /* default endpoint, not given by -e */
    bool refused;                     /* installed, but not one to run from here */
    bool dl_failed;                   /* a download did not finish */
} ServePlan;

/* argv[0] absolute, no shell; false if it fails, times out or overflows out */
bool  fw_run_tool(char *const argv[], char *out, size_t cap);
/* NULL if log can be written to: a plain file of ours under one name. Else
   why not. Creates it if absent, changes nothing in it */
const char *fw_check_log(const char *log);
/* in its own session, deaf to ^C and hangup, output to log (emptied first).
   NULL once the program is running, else why it is not */
const char *fw_start_detached(char *const argv[], const char *log);
/* the Splash server of this user listening on 127.0.0.1:port, or 0 unless certain */
pid_t fw_splash_pid(const EngineOps *, int port);
/* setup's serve step: 0 ok, 1 failed; *ready: it started a server that answers */
int   fw_engine_serve(const EngineOps *, const ServePlan *, bool *ready);

/* board.c — the text of the TUI's plan views (design/orchestration.md 3, 7),
   with no terminal I/O. Every result is malloc'd, safe to print (model text is
   escaped) and made of lines ending in \n, except the strip and needs-you line */
int   board_width(const char *);               /* terminal cells */
char *board_clip(const char *, int width);     /* cut at width, ending in … */
const char *board_icon(const Plan *, int i);   /* a queued task that waits is 🔒 */
/* one line: lead, a dot per task, done count, then word or, with word NULL,
   the engine's meter (e may be NULL). Done tasks fold into ✅×N to fit cols */
char *board_strip(const Plan *, const SchedEngine *e, double tps, const char *lead,
                  const char *word, int cols);
/* "slot N idle: why" or ""  */
char *board_idle(const SchedEngine *, int cols);
/* the strip with a ▲ under task sel: *col is the cell of its dot, -1 if none */
char *board_strip_at(const Plan *, const SchedEngine *e, double tps, const char *lead,
                     const char *word, int cols, int sel, int *col);
/* the line under the strip for the picked task sel: ▲ at col, id, title, enter opens */
char *board_pick(const Plan *, int sel, int col, int cols);
/* what waits for the owner, "" if nothing; paused: sched_why */
char *board_needs(const Plan *, const char *paused, int cols);
char *board_goal(const PlanGoal *);
char *board_graph(const Plan *, int lanes, int cols);
char *board_list(const Plan *, int lanes, int cols);
/* at most max_rows lines */
char *board_light(const Plan *, const char *name, int cols, int max_rows);
/* the approval screen's body: every command whole */
char *board_approval(const Plan *);
/* one command on one line, whole and escaped, as plan_commands_text shows it */
char *board_command(const char *);
/* per task, optional: why (a question, failure), ctx percent of the window or -1 */
typedef struct { const char *why; int ctx; } BoardCell;
/* ctrl-b: five columns (queued, running, needs you, review, done), or under 60
   columns the same groups stacked; sel (or -1) is marked. Lines end in \n */
char *board_full(const Plan *, const SchedEngine *, const char *name, int cols, int sel,
                 const BoardCell *cells, int *sel_row);   /* sel_row: its first line, or 0 */
/* dir U D L R: the task the cursor goes to; sel when it cannot. Stacked: one list */
int   board_move(const Plan *, int sel, char dir, int cols);
typedef struct {
    const char *why, *wt, *branch;   /* wt: "" if it has none */
    int slot, secs;                  /* secs: -1 unknown */
    double tps;
    int ctx_pct;                     /* -1 unknown */
    long ctx_limit;                  /* tokens, 0 unknown */
} BoardTaskInfo;
/* the task detail above the transcript tail; model text escaped */
char *board_task(const Plan *, int i, const BoardTaskInfo *, int cols);
/* "── transcript tail ──" and the last max_lines events of a worker's transcript;
   *prompt_tokens: the last turn's, -1 if none */
char *board_tail(const char *transcript, int max_lines, int cols, long *prompt_tokens);
/* the resume screen's body for a run replayed into p */
char *board_resume(const Plan *, const char *goal, long age_s);
/* the /models screen's body; sel 0-2 a role, 3 the lanes; note: a line under it */
char *board_models(const RoleTable *, int sel, int cols, const char *note);
/* a copy of p without task id: what waited for it waits for what it waited
   for. NULL: why in err */
Plan *board_drop(const Plan *, const char *id, const char *root, char *err, size_t cap);
/* a copy of p with task id replaced by the tasks of parts, numbered from next:
   they wait for what it waited for, its dependents for all of them */
Plan *board_split(const Plan *, const char *id, const Plan *parts, int next, const char *root,
                  char *err, size_t cap);
void  board_diffstat(const char *diff, long *added, long *removed);
/* task i waiting for the owner; why: risky for what; verdict: sched_verdict */
char *board_review(const Plan *, int i, const char *why, const cJSON *verdict, const char *diff);
/* failures: sched_failures */
char *board_stuck(const Plan *, int i, const char *why, const cJSON *failures);
char *board_logs(const cJSON *failures, const char *why);
/* final: sched_final_result; summary: sched_summary */
char *board_final(const Plan *, const cJSON *final);
bool  board_suite_ok(const cJSON *final);
char *board_done(const Plan *, const char *goal, const char *branch, const cJSON *final,
                 const cJSON *summary);
#endif
