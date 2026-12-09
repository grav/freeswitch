import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time
import unittest


CORE_SOURCE = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t profile = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static pthread_mutex_t cache = PTHREAD_MUTEX_INITIALIZER;
static atomic_int present = 1;

void *profile_mutex(void) { return &profile; }
int switch_mutex_lock(void *mutex) { return pthread_mutex_lock(mutex); }
int switch_mutex_unlock(void *mutex)
{
    if (mutex == (void *)(uintptr_t)0x5678) return 83;
    return pthread_mutex_unlock(mutex);
}
int raw_contact(void) { return atomic_load(&present); }
int switch_core_add_registration(const char *user, const char *realm, const char *token,
                                 const char *url, uint32_t expires, const char *ip,
                                 const char *port, const char *proto, const char *metadata)
{
    if (!user || !realm || !token || !url || expires != 600 || !ip || !port || !proto || !metadata) abort();
    return 0;
}
int contact(void)
{
    switch_mutex_lock(&profile);
    int result = raw_contact();
    switch_mutex_unlock(&profile);
    return result;
}
int probe_contact(void)
{
    int locked = pthread_mutex_trylock(&profile);
    if (locked != 0 && locked != EBUSY) abort();
    printf("blocked=%d\n", locked == EBUSY);
    fflush(stdout);
    if (locked == EBUSY) switch_mutex_lock(&profile);
    int result = raw_contact();
    switch_mutex_unlock(&profile);
    return result;
}
int switch_sql_queue_manager_push_confirm(void *manager, const char *sql, uint32_t position, int duplicate)
{
    if (manager != (void *)(uintptr_t)0x1234 || position != UINT32_C(0xf0012345) || duplicate != 0) abort();
    pthread_mutex_lock(&cache);
    switch_mutex_unlock(&cache);
    if (strstr(sql, "sip_registrations") && strstr(sql, "where sip_user='test'")) {
        if (strncmp(sql, "delete ", 7) == 0) atomic_store(&present, 0);
        if (strncmp(sql, "insert ", 7) == 0 || strstr(sql, "; insert ")) atomic_store(&present, 1);
    }
    int result = strstr(sql, "where sip_user='error'") ? 57 : 0;
    memset((char *)sql, '?', strlen(sql));
    free((char *)sql);
    return result;
}
'''

DRIVER_SOURCE = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern void *profile_mutex(void);
extern int switch_mutex_lock(void *);
extern int switch_mutex_unlock(void *);
extern int switch_sql_queue_manager_push_confirm(void *, const char *, uint32_t, int);
extern int raw_contact(void);
extern int contact(void);
extern int probe_contact(void);
extern int switch_core_add_registration(const char *, const char *, const char *, const char *, uint32_t,
                                        const char *, const char *, const char *, const char *);
static const char *directory;
static const char *mode;

static void path(char *output, size_t size, const char *name)
{
    if (snprintf(output, size, "%s/%s", directory, name) >= (int)size) abort();
}
static void boundary(void)
{
    char file[4096];
    path(file, sizeof(file), "core-boundary");
    int descriptor = open(file, O_CREAT | O_WRONLY, 0600);
    if (descriptor < 0) abort();
    close(descriptor);
    if (switch_core_add_registration("test", "test.local", "token", "url", 600,
                                      "127.0.0.1", "7443", "wss", "metadata") != 0) abort();
}
static void *unrelated_unlock(void *argument)
{
    (void)argument;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mutex);
    switch_mutex_unlock(&mutex);
    pthread_mutex_destroy(&mutex);
    return NULL;
}
static void execute(const char *sql)
{
    switch_mutex_lock(profile_mutex());
    switch_sql_queue_manager_push_confirm((void *)(uintptr_t)0x1234, strdup(sql), UINT32_C(0xf0012345), 0);
    const char prefix[] = "delete from sip_registrations where sip_user='";
    if (strncmp(sql, prefix, sizeof(prefix) - 1) == 0) {
        pthread_t unrelated;
        if (pthread_create(&unrelated, NULL, unrelated_unlock, NULL) != 0) abort();
        pthread_join(unrelated, NULL);
    }
    switch_mutex_unlock(profile_mutex());
}
static void *writer(void *argument)
{
    (void)argument;
    execute("delete from sip_presence where sip_user='test'");
    execute("delete from sip_registrations where expires > 0");
    if (strcmp(mode, "gap") != 0) boundary();
    if (strcmp(mode, "serialized") == 0) switch_mutex_lock(profile_mutex());
    if (strcmp(mode, "combined") == 0) {
        execute("delete from sip_registrations where sip_user='test'; insert into sip_registrations where sip_user='test'");
    } else {
        execute("delete from sip_registrations where sip_user='test'");
        boundary();
        execute("insert into sip_registrations where sip_user='test'");
    }
    if (strcmp(mode, "serialized") == 0) switch_mutex_unlock(profile_mutex());
    return NULL;
}
static void *probe(void *argument)
{
    (void)argument;
    printf("probe=%d\n", probe_contact());
    fflush(stdout);
    return NULL;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    directory = argv[1];
    mode = argv[2];
    int sql_error = strcmp(mode, "return-error") == 0;
    if (sql_error || strcmp(mode, "unlock-error") == 0) {
        char *sql = strdup(sql_error ? "delete from sip_registrations where sip_user='error'" :
                                      "delete from sip_registrations where sip_user='test'");
        int result = switch_sql_queue_manager_push_confirm((void *)(uintptr_t)0x1234, sql, UINT32_C(0xf0012345), 0);
        int unlocked = switch_mutex_unlock((void *)(uintptr_t)0x5678);
        return result == (sql_error ? 57 : 0) && unlocked == 83 ? 0 : 3;
    }
    pthread_t writing, probing;
    if (pthread_create(&writing, NULL, writer, NULL) != 0) abort();
    char entered[4096];
    path(entered, sizeof(entered), "entered");
    while (access(entered, F_OK) != 0) usleep(1000);
    printf("state=%d\n", raw_contact());
    fflush(stdout);
    if (pthread_create(&probing, NULL, probe, NULL) != 0) abort();
    pthread_join(writing, NULL);
    pthread_join(probing, NULL);
    printf("after=%d\n", contact());
    return 0;
}
'''


class PauseRegistrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="registration-hook-tests-")
        cls.root = Path(cls.directory.name)
        (cls.root / "core.c").write_text(CORE_SOURCE)
        (cls.root / "driver.c").write_text(DRIVER_SOURCE)
        cls.compile("-shared", "-fPIC", "core.c", "-pthread", "-o", "libhook_model.so")
        cls.compile("driver.c", "-L.", "-lhook_model", "-pthread", "-Wl,-rpath,$ORIGIN", "-o", "driver")

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @classmethod
    def compile(cls, *arguments):
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *arguments], cwd=cls.root,
                       check=True, capture_output=True, timeout=20)

    def prepare_hook(self, name):
        race = self.root / name
        race.mkdir()
        (race / "arm").touch()
        source = Path(__file__).with_name("pause_registration.c").read_text()
        (self.root / "hook.c").write_text(source.replace('"/race/', f'"{race}/'))
        self.compile("-shared", "-fPIC", "hook.c", "-ldl", "-pthread", "-o", "hook.so")
        return race

    def check_model(self, mode, state, during, boundary_before_pause):
        race = self.prepare_hook(mode)
        process = subprocess.Popen([str(self.root / "driver"), str(race), mode],
                                   env={**os.environ, "LD_PRELOAD": str(self.root / "hook.so")},
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            deadline = time.monotonic() + 3
            while not (race / "entered").exists():
                self.assertIsNone(process.poll(), "Model exited before reaching the mutation boundary")
                self.assertLess(time.monotonic(), deadline, "Mutation boundary was not reached")
                time.sleep(0.001)
            self.assertEqual((race / "core-boundary").exists(), boundary_before_pause)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                self.assertTrue(selector.select(timeout=3))
                self.assertEqual(process.stdout.readline(), f"state={state}\n".encode())
                self.assertTrue(selector.select(timeout=3))
                self.assertEqual(process.stdout.readline(), f"blocked={int(during is None)}\n".encode())
                if during is not None:
                    self.assertTrue(selector.select(timeout=3))
                    self.assertEqual(process.stdout.readline(), f"probe={during}\n".encode())
            (race / "release").touch()
            output, error = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, error.decode())
            if during is None:
                self.assertIn(b"probe=1\n", output)
            self.assertIn(b"after=1\n", output)
            self.assertFalse((race / "pause-expired").exists())
        finally:
            (race / "release").touch()
            if process.poll() is None:
                process.kill()
            process.communicate()

    def test_existing_gap_is_observed_after_actual_delete_and_unlock(self):
        self.check_model("gap", state=0, during=0, boundary_before_pause=False)

    def test_moving_delete_after_old_core_boundary_does_not_hide_gap(self):
        self.check_model("delayed", state=0, during=0, boundary_before_pause=True)

    def test_outer_registration_mutex_permits_independent_release(self):
        self.check_model("serialized", state=0, during=None, boundary_before_pause=True)

    def test_combined_replacement_remains_reachable(self):
        self.check_model("combined", state=1, during=1, boundary_before_pause=True)

    def test_preload_is_inert_in_the_python_entrypoint_without_core_symbols(self):
        race = self.prepare_hook("entrypoint")
        result = subprocess.run([sys.executable, "-c", "pass"],
                                env={**os.environ, "LD_PRELOAD": str(self.root / "hook.so")},
                                capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue((race / "arm").exists())
        self.assertFalse((race / "entered").exists())

    def test_native_error_results_are_forwarded_without_entering_pause(self):
        for mode in ["return-error", "unlock-error"]:
            with self.subTest(mode=mode):
                race = self.prepare_hook(mode)
                result = subprocess.run([str(self.root / "driver"), str(race), mode],
                                        env={**os.environ, "LD_PRELOAD": str(self.root / "hook.so")},
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertFalse((race / "entered").exists())


if __name__ == "__main__":
    unittest.main()
