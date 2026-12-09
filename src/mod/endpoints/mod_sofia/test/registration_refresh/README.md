# Single-registration refresh regression

The Linux `mod_sofia` test list includes `test/test_registration_refresh.sh`.
It runs three layers of coverage:

1. `check_replacement.py` compiles the actual DELETE preparation and SQL execution fragments from `sofia_reg.c` into a pthread concurrency model. It checks initial authentication and authenticated renewal in single-registration mode, both multi-registration deletion policies, multi-registration renewal, and SQL string ownership. Readers must not observe a missing single-registration contact. Multi-registration ordering must remain unchanged. This is a source-fragment model, not a loaded-module test.
2. `test_pause_registration.py` checks the native pause hook against a fake core: the vulnerable interleaving, a mutex-protected replacement, combined statements, unrelated SQL, SQL errors, and a queue-owned SQL buffer. These tests validate the hook, not FreeSWITCH itself.
3. `run_native.py` starts an isolated, built and installed FreeSWITCH and exercises real WSS registration, `sofia_contact`, and originate over ESL. It uses only Python's standard library, a C compiler, OpenSSL, and Linux `ldd`. No development headers are needed to compile the test hook.

## Run

With FreeSWITCH built and installed, including `mod_sofia` with WSS support, `mod_commands`, `mod_event_socket`, `mod_logfile`, and `mod_dptools`:

```sh
FREESWITCH_BIN=/usr/local/freeswitch/bin/freeswitch ./test/test_registration_refresh.sh
```

Run only the wire regression:

```sh
python3 test/registration_refresh/run_native.py \
  --freeswitch /usr/local/freeswitch/bin/freeswitch \
  --mode forced --output-dir /tmp/registration-refresh-results
```

Run the local models without starting FreeSWITCH:

```sh
python3 test/registration_refresh/check_replacement.py
python3 -m unittest discover -s test/registration_refresh -p test_pause_registration.py -v
```

For a negative control, `check_replacement.py --source /path/to/unmodified/sofia_reg.c` must fail the single-registration cases. The native forced test must also fail against an unmodified installed module; it does not switch expectations to accept the original bug.

## Native assertion

The unhooked control overlaps 20 refreshes with lookups and originates. Its overlap observations are diagnostic; a run without a naturally occurring gap is not proof that the race is absent.

The forced test arms a test-only `LD_PRELOAD` hook after successful registration and a delivered INVITE. The hook pauses the refresh thread immediately after its confirmed DELETE and database-mutex unlock. While paused, two other ESL connections attempt a contact lookup and an originate. The controller releases the refresh after the probes finish or 500 ms, without waiting for a blocked lookup before releasing the writer. A 10-second hook safety expiry is a test failure, not a successful release.

On an unmodified module, the probes can observe `error/user_not_registered` and `USER_NOT_REGISTERED`, with no INVITE. With the fix, readers using the profile mutex wait until replacement completes. The lookup must return the same contact and exactly one INVITE must reach the client, which replies busy. The same contact and delivered-INVITE assertions are checked before and after the refresh. Originate timeout, socket timeouts, and assertions are not relaxed for the patched module.

The runner launches only its own FreeSWITCH child process. It uses fresh configuration, database, runtime and certificate directories, binds only loopback, and refuses occupied test ports: SIP 16060, WSS 17443, and ESL 18021. It terminates the child and removes temporary keys and databases on exit. Logs and JSON observations remain in the printed output directory; an existing mode directory is never overwritten. Run this on a test host, not a production host.
