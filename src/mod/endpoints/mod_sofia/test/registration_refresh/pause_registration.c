#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef int (*sql_confirm_fn)(void *, const char *, uint32_t, int);
typedef int (*mutex_unlock_fn)(void *);

static _Thread_local int registration_delete_completed;
static pthread_once_t core_functions_once = PTHREAD_ONCE_INIT;
static sql_confirm_fn next_sql_confirm;
static mutex_unlock_fn next_mutex_unlock;

static void resolve_core_functions(void)
{
    next_sql_confirm = (sql_confirm_fn)dlsym(RTLD_NEXT, "switch_sql_queue_manager_push_confirm");
    next_mutex_unlock = (mutex_unlock_fn)dlsym(RTLD_NEXT, "switch_mutex_unlock");
}

static void pause_registration(void)
{
    int marker = open("/race/entered", O_WRONLY | O_CREAT | O_EXCL, 0666);
    if (marker < 0) abort();
    close(marker);
    struct timespec start, now, interval = {0, 1000000};
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (access("/race/release", F_OK) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec >= 10) {
            marker = open("/race/pause-expired", O_WRONLY | O_CREAT, 0666);
            if (marker >= 0) close(marker);
            break;
        }
        nanosleep(&interval, NULL);
    }
}

int switch_sql_queue_manager_push_confirm(void *manager, const char *sql, uint32_t position, int duplicate)
{
    pthread_once(&core_functions_once, resolve_core_functions);
    if (!next_sql_confirm) abort();
    const char prefix[] = "delete from sip_registrations where sip_user='";
    int armed = sql && strncmp(sql, prefix, sizeof(prefix) - 1) == 0 && unlink("/race/arm") == 0;
    int result = next_sql_confirm(manager, sql, position, duplicate);
    if (armed && result == 0) registration_delete_completed = 1;
    return result;
}

int switch_mutex_unlock(void *mutex)
{
    pthread_once(&core_functions_once, resolve_core_functions);
    if (!next_mutex_unlock) abort();
    int completed = registration_delete_completed;
    registration_delete_completed = 0;
    int result = next_mutex_unlock(mutex);
    if (completed && result == 0) pause_registration();
    return result;
}
