/*
 * Fuzzes the netopeer2 server's NETCONF RPC handling over its real transport.
 *
 * The server (src/main.c, built into libnetopeer2 as np2_server()) runs in-process on top of an in-process
 * sysrepo with the netopeer2 YANG modules installed by np2_sr_setup(). A libnetconf2 client session connects
 * to the server's UNIX socket. Each input is the body of an <rpc> (everything inside the envelope), sent as one
 * NETCONF message; the server parses it, dispatches it to the sysrepo RPC callbacks (get, get-config,
 * edit-config, lock, get-data, establish-subscription, ...) and the harness reads the reply.
 *
 * Each input's result depends only on that input. After every input the running, startup and candidate datastores
 * are put back to the baseline taken at start-up (sr_replace_config()), so edit-config / copy-config / delete-config
 * effects do not accumulate, and the NETCONF client session is closed after any input that could leave a lock,
 * subscription or confirmed commit on it (the server then drops them) or that did not get a plain reply. What
 * survives, listed in the PR: the server process and its threads, the sysrepo repository and installed modules, the
 * counters the server keeps for netconf-monitoring, stored notifications (replay), and libyang/libnetconf2
 * process-wide state.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <ftw.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libyang/libyang.h>
#include <nc_client.h>
#include <sysrepo.h>

#include "netopeer2.h"

#define RPC_PREFIX "<rpc message-id=\"1\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">"
#define RPC_SUFFIX "</rpc>"

static char g_sock[300];
static struct nc_session *g_sess;
static char g_arg_p[300], g_arg_f[300], g_arg_U[320];
static sr_conn_ctx_t *g_conn;
static sr_session_ctx_t *g_ds_sess[3]; /* running, startup, candidate */
static const sr_datastore_t g_ds[3] = {SR_DS_RUNNING, SR_DS_STARTUP, SR_DS_CANDIDATE};
static struct lyd_node *g_baseline;
static char g_dir[256];

static int
rm_cb(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb;
    (void)flag;
    (void)ftw;
    remove(path);
    return 0;
}

static void
rm_rf(const char *path)
{
    nftw(path, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

/* every process leaves its repository and shared memory directory behind when it dies on a crash: remove those
 * of processes that no longer exist so they cannot pile up (or collide) in the temporary directory */
static void
remove_stale_dirs(const char *tmp, int self)
{
    DIR *d = opendir(tmp);
    struct dirent *e;
    char path[512];
    int pid;

    if (!d) {
        return;
    }
    while ((e = readdir(d))) {
        if ((sscanf(e->d_name, "np2fuzz-%d", &pid) == 1) && ((pid == self) || (kill(pid, 0) && (errno == ESRCH)))) {
            snprintf(path, sizeof path, "%s/%s", tmp, e->d_name);
            rm_rf(path);
        }
    }
    closedir(d);
}

static void
cleanup_dir(void)
{
    rm_rf(g_dir);
}

/* Whether the input can leave state on the NETCONF session: <lock>, <lock-partial>, the (establish-, modify-,
 * kill-, ...) subscription RPCs and <commit> (confirmed commit). This is only used to skip closing a session that
 * cannot hold any, never to reject an input: XML element names are literal (no entity or escape can spell them), so
 * a substring test cannot miss one, and a false positive only costs a reconnect. */
static int
may_hold_session_state(const uint8_t *data, size_t size)
{
    return memmem(data, size, "lock", 4) || memmem(data, size, "subscri", 7) || memmem(data, size, "commit", 6);
}

/* put the datastores back to the baseline */
static void
reset_datastores(void)
{
    struct lyd_node *dup;
    int i;

    for (i = 0; i < 3; ++i) {
        dup = NULL;
        if (g_baseline && lyd_dup_siblings(g_baseline, NULL, LYD_DUP_RECURSIVE, &dup)) {
            abort();
        }
        if (sr_replace_config(g_ds_sess[i], NULL, dup, 10000)) {
            abort();
        }
    }
}

static void *
server_thread(void *arg)
{
    char *argv[] = {"netopeer2-server", "-d", "-v0", "-t10", "-p", g_arg_p, "-f", g_arg_f, "-U", g_arg_U, NULL};

    (void)arg;
    np2_server(10, argv);
    return NULL;
}

static void
sleep_ms(long ms)
{
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};

    nanosleep(&ts, NULL);
}

static int
connect_session(void)
{
    int i;

    for (i = 0; i < 200 && !g_sess; ++i) {
        g_sess = nc_connect_unix(g_sock, NULL);
        if (!g_sess) {
            sleep_ms(50);
        }
    }
    return g_sess ? 0 : -1;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    char tmpl[256], path[400];
    const char *tmp = getenv("TMPDIR");
    sr_conn_ctx_t *conn = NULL;
    sr_session_ctx_t *sess = NULL;
    sr_data_t *data = NULL;
    pthread_t th;
    int i;

    (void)argc;
    (void)argv;

    if (!tmp) {
        tmp = "/tmp";
    }
    remove_stale_dirs(tmp, (int)getpid());
    snprintf(tmpl, sizeof tmpl, "%s/np2fuzz-%d", tmp, (int)getpid());
    if (mkdir(tmpl, 0700)) {
        abort();
    }
    snprintf(g_dir, sizeof g_dir, "%s", tmpl);
    atexit(cleanup_dir);

    /* isolated sysrepo repository and shared memory */
    snprintf(path, sizeof path, "%s/repo", tmpl);
    setenv("SYSREPO_REPOSITORY_PATH", path, 1);
    snprintf(path, sizeof path, "%s/shm", tmpl);
    mkdir(path, 0700);
    setenv("SYSREPO_SHM_DIR", path, 1);
    snprintf(path, sizeof path, "np2fuzz%d", (int)getpid());
    setenv("SYSREPO_SHM_PREFIX", path, 1);

    snprintf(g_sock, sizeof g_sock, "%s/np2.sock", tmpl);
    snprintf(g_arg_p, sizeof g_arg_p, "%s/np2.pid", tmpl);
    snprintf(g_arg_f, sizeof g_arg_f, "%s/srv", tmpl);
    snprintf(g_arg_U, sizeof g_arg_U, "unix-socket:%s", g_sock);
    mkdir(g_arg_f, 0700);

    if (np2_sr_setup(NULL, NULL, 0600)) {
        fprintf(stderr, "np2_sr_setup failed\n");
        abort();
    }

    if (pthread_create(&th, NULL, server_thread, NULL)) {
        abort();
    }
    pthread_detach(th);

    for (i = 0; i < 200 && access(g_arg_p, F_OK); ++i) {
        sleep_ms(50);
    }
    if (access(g_arg_p, F_OK)) {
        fprintf(stderr, "server did not start\n");
        abort();
    }

    /* enable the hidden UNIX socket endpoint, as the upstream tests do, and take the baseline of the datastores */
    if (sr_connect(SR_CONN_DEFAULT, &conn)) {
        abort();
    }
    for (i = 0; i < 3; ++i) {
        if (sr_session_start(conn, g_ds[i], &g_ds_sess[i])) {
            abort();
        }
    }
    sess = g_ds_sess[0];
    if (sr_set_item_str(sess, "/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='unix-socket']/"
            "libnetconf2-netconf-server:unix/hidden-path", NULL, NULL, 0) || sr_apply_changes(sess, 0)) {
        abort();
    }
    if (sr_get_data(sess, "/*", 0, 0, 0, &data) || !data) {
        abort();
    }
    if (lyd_dup_siblings(data->tree, NULL, LYD_DUP_RECURSIVE, &g_baseline)) {
        abort();
    }
    sr_release_data(data);
    g_conn = conn;
    reset_datastores();

    if (nc_client_init()) {
        abort();
    }
    /* the harness only sends raw messages, no schema retrieval needed on connect */
    nc_client_set_new_session_context_autofill(0);
    if (connect_session()) {
        fprintf(stderr, "client connect failed\n");
        abort();
    }
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *msg, *reply;
    uint32_t len;
    NC_MSG_TYPE t;
    int i;

    if (connect_session()) {
        abort();
    }

    len = (sizeof RPC_PREFIX - 1) + size + (sizeof RPC_SUFFIX - 1);
    msg = malloc(len);
    memcpy(msg, RPC_PREFIX, sizeof RPC_PREFIX - 1);
    memcpy(msg + sizeof RPC_PREFIX - 1, data, size);
    memcpy(msg + sizeof RPC_PREFIX - 1 + size, RPC_SUFFIX, sizeof RPC_SUFFIX - 1);

    t = nc_send_msg(g_sess, msg, len, 5000, NULL);
    if ((t == NC_MSG_ERROR) || (t == NC_MSG_WOULDBLOCK)) {
        /* the previous input made the server close the session (e.g. close-session): retry on a fresh one */
        nc_session_free(g_sess, NULL);
        g_sess = NULL;
        if (connect_session()) {
            abort();
        }
        t = nc_send_msg(g_sess, msg, len, 5000, NULL);
    }
    free(msg);
    /* nc_send_msg() documents NC_MSG_RPC on success but returns NC_MSG_RAW */
    if ((t == NC_MSG_ERROR) || (t == NC_MSG_WOULDBLOCK)) {
        goto reopen;
    }

    /* read the reply (skipping notifications); a missing reply or a closed session means a fresh session */
    for (i = 0; i < 100; ++i) {
        reply = NULL;
        t = nc_recv_msg(g_sess, 5000, &reply);
        free(reply);
        if (t != NC_MSG_NOTIF) {
            break;
        }
    }

    if ((t == NC_MSG_REPLY) && !may_hold_session_state(data, size)) {
        /* a plain reply and no element that could leave a lock, subscription or confirmed commit on the session:
         * keep it, a new one costs ~17 ms of server accept latency (50 vs 600 exec/s) */
        reset_datastores();
        return 0;
    }

reopen:
    /* closing the session drops its locks, subscriptions and pending confirmed commit on the server; then restore
     * the datastores */
    nc_session_free(g_sess, NULL);
    g_sess = NULL;
    reset_datastores();
    return 0;
}
