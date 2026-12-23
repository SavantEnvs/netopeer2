/*
 * Fuzzes the netopeer2-cli startup file loaders: the input is the content of ~/.netopeer2-cli/config.xml
 * (FUZZ_CLI_CONFIG, load_config()) or of ~/.netopeer2-cli/history (FUZZ_CLI_HISTORY, load_history()).
 * The CLI finds its directory through getpwuid(); the harness answers with a private temp directory (mocking
 * the environment) so nothing outside it is read or written.
 *
 * Each input's result depends only on that input: after every call the process-global state the loaders change
 * is put back (the CLI options, the libnetconf2 client's SSH keypairs, auth preferences, known-hosts mode and
 * schema search path, the linenoise history). The loaded configuration is also stored back with
 * store_config() / store_history(), so the writers run on whatever the loaders accepted.
 */
#define _GNU_SOURCE
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nc_client.h>

#include "configuration.h"
#include "linenoise/linenoise.h"

int done; /* referenced by cli/commands.c (defined in cli/main.c upstream) */

static char g_home[300];
static char g_file[400];
static struct cli_opts g_opts0;
#ifdef NC_SSH
static int16_t g_pref0[3];
static const NC_SSH_AUTH_TYPE g_pref_type[3] = {NC_SSH_AUTH_PUBLICKEY, NC_SSH_AUTH_PASSWORD, NC_SSH_AUTH_INTERACTIVE};
#endif

/* put back everything an input could have changed in this process */
static void
reset_state(void)
{
    free(opts.config_editor);
    opts = g_opts0;
    nc_client_set_schema_searchpath(NULL);
#ifdef NC_SSH
    int i;

    while (nc_client_ssh_get_keypair_count() > 0) {
        nc_client_ssh_del_keypair(0);
    }
    for (i = 0; i < 3; ++i) {
        nc_client_ssh_set_auth_pref(g_pref_type[i], g_pref0[i]);
    }
    nc_client_ssh_set_knownhosts_mode(NC_SSH_KNOWNHOSTS_STRICT);
    nc_client_ssh_ch_set_knownhosts_mode(NC_SSH_KNOWNHOSTS_STRICT);
#endif
#ifdef FUZZ_CLI_HISTORY
    /* keep a single sentinel entry, so the history never depends on an earlier input (it only drops a duplicate
     * of the LAST entry) */
    linenoiseHistorySetMaxLen(1);
    linenoiseHistoryAdd("\x01", NULL);
    linenoiseHistorySetMaxLen(100);
#endif
}

struct passwd *
getpwuid(uid_t uid)
{
    static struct passwd pw;

    (void)uid;
    pw.pw_name = "fuzz";
    pw.pw_dir = g_home;
    return &pw;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    char dir[400];
    const char *tmp = getenv("TMPDIR");

    (void)argc;
    (void)argv;
    snprintf(g_home, sizeof g_home, "%s/np2cli-XXXXXX", tmp ? tmp : "/tmp");
    if (!mkdtemp(g_home)) {
        abort();
    }
    snprintf(dir, sizeof dir, "%s/.netopeer2-cli", g_home);
    mkdir(dir, 0700);
#ifdef FUZZ_CLI_HISTORY
    snprintf(g_file, sizeof g_file, "%s/history", dir);
#else
    snprintf(g_file, sizeof g_file, "%s/config.xml", dir);
#endif
    nc_client_init();
    g_opts0 = opts;
#ifdef NC_SSH
    for (int i = 0; i < 3; ++i) {
        g_pref0[i] = nc_client_ssh_get_auth_pref(g_pref_type[i]);
    }
#endif
    reset_state();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *f = fopen(g_file, "wb");

    if (!f) {
        abort();
    }
    if (size && (fwrite(data, 1, size, f) != size)) {
        abort();
    }
    fclose(f);

#ifdef FUZZ_CLI_HISTORY
    load_history();
    store_history();
#else
    load_config();
    store_config();
#endif
    reset_state();
    return 0;
}
