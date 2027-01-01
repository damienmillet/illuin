# M0 acceptance verification

## Run the complete verification

From the repository root on Linux x86_64:

```bash
python3 scripts/verify_m0_acceptance.py
```

The command builds `target/x86_64-unknown-linux-musl/release/illuin`, proves that it is a static-pie binary below 25 MiB, and executes every M0 acceptance scenario. Any failed assertion or unmet threshold produces a non-zero exit. No scenario is silently skipped.

Requirements:

- Linux x86_64 for the default build and `/proc` RSS measurements
- Python 3.12; only the standard library is used
- `curl` and `file`
- `musl-gcc`, provided by the `musl-tools` package on Debian/Ubuntu
- The Rust target: `rustup target add x86_64-unknown-linux-musl`

To reuse an existing static x86_64 Linux binary and save a successful JSON report:

```bash
python3 scripts/verify_m0_acceptance.py \
  --binary target/x86_64-unknown-linux-musl/release/illuin \
  --report /tmp/m0-acceptance-results.json
```

All application listeners, HTTP targets, and notification receivers use ephemeral loopback ports. Credentials are synthetic and temporary. The command does not contact real notification providers or expose a service publicly.

## Coverage

| M0 criterion | Explicit verification |
|---|---|
| Clean static startup and performance | Starts `./illuin` from a directory containing only the binary, checks `/healthz` and `/readyz`, measures cold starts below 2 seconds, verifies binary size below 25 MiB, waits for initial checks, and measures RSS below 20 MiB with 20 monitors and below 15 MiB with 50 monitors, all at 60-second intervals |
| Retry and notification deduplication | Uses `retries = 3`; proves no incident or notification after failures one and two, exactly one incident and one `down` webhook after failure three, and exactly one `up` webhook after recovery |
| Invalid TOML | Refuses startup before creating a database, checks seven semantic errors against their exact source lines, and checks a syntax error against line 1 |
| Dashboard/API parity | Uses documented `curl` requests for create, edit, pause, resume, and run-check; verifies the authenticated dashboard after each action, the persisted state, the 409 response while paused, and the persisted manual-check result |
| Brutal restart | Kills the process with `SIGKILL` during an ongoing incident, compares SQLite rows before and after, proves scheduled checks resume, keeps the same incident, and produces no duplicate initial or recovery notification |
| Backup and restore | Compares versioned JSON exports after a stopped-service SQLite file copy and after JSON restore, then starts both restored databases; verifies that the file copy preserves users/deliveries while format-version-1 JSON intentionally excludes them |

The restart test restores both the persisted monitor state and its current incident before resuming the scheduler. The backup test also covers RFC 3339 resolution timestamps and legacy SQLite timestamps during startup retention.

## Cleanup and failure injection

Run the harness unit tests:

```bash
python3 -m unittest discover -s scripts/tests -v
```

Inject a failure after the clean-start scenario:

```bash
python3 scripts/verify_m0_acceptance.py --fail-after clean-start
```

That command is expected to exit non-zero with `Injected failure after clean-start`. The harness prints log tails, kills every managed process, stops fixture threads, removes its temporary directory, and verifies cleanup before propagating the error. The same cleanup runs after success and after any other failed assertion. Other injection points are `performance`, `api-parity`, `retry-restart`, and `backup`.

CI runs the unit tests and the complete command in the `M0 Acceptance` job on every pull request.

## Recorded results

Two consecutive complete runs passed on 2027-01-01 with Linux x86_64, Python 3.12.16, and the static-pie musl release binary. Ranges below are the actual values from those runs, not targets:

| Measurement | Run 1 | Run 2 | Required threshold |
|---|---:|---:|---:|
| Binary size | 16,216,864 bytes | 16,216,864 bytes | < 26,214,400 bytes |
| Clean cold start | 77.249 ms | 74.285 ms | < 2,000 ms |
| Cold start, 20 monitors | 115.360 ms | 105.906 ms | < 2,000 ms |
| RSS, 20 monitors | 9,956 KiB | 9,956 KiB | < 20,480 KiB |
| Cold start, 50 monitors | 176.708 ms | 212.733 ms | < 2,000 ms |
| RSS, 50 monitors | 10,116 KiB | 9,944 KiB | < 15,360 KiB |
| Restart cold start | 33.341 ms | 33.253 ms | < 2,000 ms |

Both runs also recorded:

- Seven line-aware semantic errors and one line-aware syntax error, with startup refused.
- No incident after two failures, one incident on the third, and exactly one `down`/`up` notification pair.
- Three retry-check rows preserved across `SIGKILL`; the scheduled monitor advanced from two to four checks without losing earlier rows.
- The same incident ID before and after restart, with no duplicate notification.
- JSON format version 1 with two monitors, ten checks, and one incident; identical export documents after both restore paths; both restored databases started successfully.
- Verified cleanup after both successful runs. A separate full-harness failure-injection run exited 1 as intended and left zero temporary roots or managed processes.

## Limitations

- The default builder and RSS reader support Linux x86_64. `--binary` accepts another static x86_64 Linux binary. ARM64, macOS, and Windows binaries are not executed by this command; their release builds remain separate platform-specific checks. Unsupported platforms fail explicitly rather than skipping RSS or behavior checks.
- Performance values depend on the host, but the thresholds are fixed and are never relaxed to make a run pass.
- The brutal-restart injection covers an ongoing incident and subsequent recovery. It does not claim to exercise every instruction-level crash window, including the already documented provider-accept/SQLite-commit ambiguity for external HTTP delivery.
- JSON restore is intentionally not a byte-for-byte SQLite copy: users, sessions, tokens, notification credentials, and notification-delivery history are excluded as documented in the README.
