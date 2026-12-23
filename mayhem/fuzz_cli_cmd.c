/*
 * Fuzzes the netopeer2-cli command-line parsing: one input is one CLI line, dispatched exactly like cli/main.c
 * does (first word -> commands[] entry -> handler(line)). Only the RPC commands are allowed: without a NETCONF
 * session each of them parses its whole option list (files, filters, datastores, subscription parameters) and
 * then stops at its "not connected" check. Excluded because they change process-global state or the system:
 * connect/listen/disconnect, auth, cert (runs c_rehash), knownhosts, editor, searchpath, outputformat, verb,
 * monitor, quit/exit and the help-like commands.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nc_client.h>

#include "commands.h"

int done;
extern int opterr;

static const char *allowed[] = {
    "cancel-commit", "commit", "copy-config", "delete-config", "delete-sub", "discard-changes", "edit-config",
    "edit-data", "get", "get-config", "get-data", "get-schema", "kill-session", "kill-sub", "lock", "modify-sub",
    "raw-xml", "resync-sub", "subscribe", "unlock", "user-rpc", "validate", NULL
};

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    nc_client_init();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *line, *cmd, *tmp_config_file = NULL;
    const char *start;
    size_t i, j, len;

    /* a CLI line is a C string (linenoise returns one) */
    if (!size || memchr(data, 0, size) || memchr(data, '\n', size)) {
        return -1;
    }
    line = strndup((const char *)data, size);

    /* isolate the command word, as cli/main.c does */
    for (i = 0; line[i] == ' '; ++i) {}
    start = line + i;
    for (len = 0; start[len] && (start[len] != ' '); ++len) {}
    cmd = strndup(start, len);

    for (j = 0; allowed[j]; ++j) {
        if (!strcmp(cmd, allowed[j])) {
            break;
        }
    }
    if (allowed[j]) {
        for (i = 0; commands[i].name; ++i) {
            if (!strcmp(cmd, commands[i].name)) {
                commands[i].func(start, &tmp_config_file);
                break;
            }
        }
    }
    free(cmd);
    free(line);
    return 0;
}
