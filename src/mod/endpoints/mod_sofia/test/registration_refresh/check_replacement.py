import argparse
import pathlib
import tempfile
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--source", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2] / "sofia_reg.c")
arguments = parser.parse_args()
source = arguments.source.read_text()
temporary = tempfile.TemporaryDirectory(prefix="registration-replacement-model-")
output = pathlib.Path(temporary.name)
start = source.index('if (auth_res != AUTH_RENEWED || !multi_reg) {')
opening = source.index('{', start)
level = 1
end = opening + 1
while level:
    level += (source[end] == '{') - (source[end] == '}')
    end += 1
early = source[start:end]
marker = source.index('\n\t\tif (!update_registration && sofia_reg_reg_count', end)
deferred = '\n\t\tif (registration_delete_sql) {'
start = source.index(deferred, end) if deferred in source[end:marker] else source.rindex('\n\t\tif (sql) {', end, marker)
late = source[start:marker]
declaration = 'char *registration_delete_sql = NULL;' if deferred in source else ''
program = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define AUTH_RENEWED 1
#define SWITCH_TRUE 1

typedef struct {
    pthread_mutex_t *dbh_mutex;
} sofia_profile_t;

static int registered;
static int missing_reads;
static int blocked_reads;
static int deletes;
static int inserts;
static int updates;
static int allocations;

static void switch_mutex_lock(pthread_mutex_t *mutex) {
    assert(pthread_mutex_lock(mutex) == 0);
}

static void switch_mutex_unlock(pthread_mutex_t *mutex) {
    assert(pthread_mutex_unlock(mutex) == 0);
}

static char *switch_mprintf(const char *format, ...) {
    char *result = strdup(format);
    assert(result);
    allocations++;
    return result;
}

static void *read_contact(void *argument) {
    pthread_mutex_t *mutex = argument;
    int result = pthread_mutex_trylock(mutex);
    if (result == EBUSY) {
        blocked_reads++;
        return NULL;
    }
    assert(result == 0);
    if (!registered) missing_reads++;
    switch_mutex_unlock(mutex);
    return NULL;
}

static void observe_contact(sofia_profile_t *profile) {
    pthread_t reader;
    assert(pthread_create(&reader, NULL, read_contact, profile->dbh_mutex) == 0);
    assert(pthread_join(reader, NULL) == 0);
}

static void sofia_glue_execute_sql_now(sofia_profile_t *profile, char **sql, int dynamic) {
    assert(dynamic && sql && *sql);
    switch_mutex_lock(profile->dbh_mutex);
    if (!strncmp(*sql, "delete", 6)) {
        registered = 0;
        deletes++;
    } else if (!strncmp(*sql, "insert", 6)) {
        registered = 1;
        inserts++;
    } else {
        assert(!strncmp(*sql, "update", 6));
        registered = 1;
        updates++;
    }
    switch_mutex_unlock(profile->dbh_mutex);
    observe_contact(profile);
    free(*sql);
    *sql = NULL;
    allocations--;
}

static int replacement(int multi_reg, int multi_reg_contact, int auth_res) {
    pthread_mutexattr_t attributes;
    pthread_mutex_t mutex;
    sofia_profile_t storage = { &mutex };
    sofia_profile_t *profile = &storage;
    const char *to_user = "user", *reg_host = "test.invalid";
    const char *contact_str = "stable-contact", *call_id = "stable-call-id";
    char *sql = NULL;
    @DECLARATION@
    int between;
    int renewing = multi_reg && auth_res == AUTH_RENEWED;
    registered = 1;
    missing_reads = blocked_reads = deletes = inserts = updates = allocations = 0;
    assert(pthread_mutexattr_init(&attributes) == 0);
    assert(pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE) == 0);
    assert(pthread_mutex_init(&mutex, &attributes) == 0);
    @EARLY@
    between = registered;
    observe_contact(profile);
    sql = switch_mprintf(renewing ? "update sip_registrations" : "insert into sip_registrations");
    @LATE@
    observe_contact(profile);
    assert(registered == 1 && allocations == 0 && sql == NULL);
    assert(deletes == !renewing && inserts == !renewing && updates == renewing);
    assert(pthread_mutex_destroy(&mutex) == 0);
    assert(pthread_mutexattr_destroy(&attributes) == 0);
    printf("multi=%d contact=%d renewed=%d between=%d missing=%d blocked=%d writes=%d/%d/%d\n",
           multi_reg, multi_reg_contact, auth_res, between, missing_reads, blocked_reads, deletes, inserts, updates);
    if (!multi_reg) return between == 1 && missing_reads == 0 && blocked_reads > 0;
    return renewing ? between == 1 && missing_reads == 0 : between == 0 && missing_reads > 0;
}

int main(void) {
    int ok = 1;
    ok &= replacement(0, 0, 0);
    ok &= replacement(0, 0, AUTH_RENEWED);
    ok &= replacement(1, 0, 0);
    ok &= replacement(1, 1, 0);
    ok &= replacement(1, 0, AUTH_RENEWED);
    return ok ? 0 : 1;
}
'''.replace('@DECLARATION@', declaration).replace('@EARLY@', early).replace('@LATE@', late)
c = output / 'registration-replacement-model.c'
c.write_text(program)
binary = output / 'registration-replacement-model'
subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread', str(c), '-o', str(binary)], check=True, timeout=20)
result = subprocess.run([str(binary)], timeout=5)
temporary.cleanup()
raise SystemExit(result.returncode)
