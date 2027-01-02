# M1 acceptance verification

## Run the complete verification

From the repository root on Linux x86_64:

```bash
python3 scripts/verify_m1_acceptance.py
```

The command builds `target/x86_64-unknown-linux-musl/release/illuin`, proves that it is a static-pie binary below 25 MiB, executes every M1 evidence category and critical process scenario, and runs the complete M0 acceptance command as a regression check. Any failed assertion, missing required test, or unmet threshold produces a non-zero exit. No scenario is silently skipped.

Requirements:

- Linux x86_64 for the default build and process scenarios
- Python 3.12; only the standard library is used by the harness
- `curl`, `file`, and a Rust toolchain with the workspace dependencies
- `musl-gcc`, provided by `musl-tools` on Debian/Ubuntu
- The Rust target: `rustup target add x86_64-unknown-linux-musl`

To reuse an existing static x86_64 Linux binary and save a successful JSON report:

```bash
python3 scripts/verify_m1_acceptance.py \
  --binary target/x86_64-unknown-linux-musl/release/illuin \
  --report /tmp/m1-acceptance-results.json
```

All application listeners, HTTP targets, DNS/TLS/notification fixtures, and webhook receivers use ephemeral loopback ports. Credentials are synthetic and temporary. The command does not contact real notification providers or expose a service publicly.

## Coverage

| M1 capability | Explicit verification |
|---|---|
| Push/heartbeat | Process-level token redaction, missing/wrong/valid tokens, pause conflict, missed-heartbeat incident, recovery, rotation, plus required API/runtime tests |
| DNS A/AAAA/CNAME/TXT | Required checker test executes every record type, expected-value mismatch, NXDomain, and timeout against a local UDP DNS fixture |
| TLS expiration | Required local TLS tests distinguish valid, expiring/degraded, expired/invalid, and timeout behavior |
| Detailed timings and p50/p95 | Process-level REST/dashboard parity with three real HTTP samples, connect/TTFB phases, SVG and accessible table, plus required timing/percentile/storage tests |
| Retention and hourly aggregates | Required retention, uptime, aggregate, timeline, and restart-idempotence tests |
| Maintenance and timezone semantics | Process-level creation, enforcement, manual-check conflict, deletion and state restoration; required daily/weekly recurrence, local-time, DST-gap, DST-fold, overlap, and restart tests. Interval-based checks remain instant-based and timezone-independent |
| Pause/resume | Process-level push pause/resume and M0 dashboard/API regression |
| Acknowledgement and prolonged-down reminders | Required notification-schedule test proves restart persistence, acknowledgement stopping reminders, and exact recovery deduplication |
| SMTP email | Required local SMTP fixture receives incident, reminder, recovery, and test messages; authentication/startTLS failures are redacted; restart deduplication is required |
| Telegram | Required local fixture verifies every payload type, errors, rate limits, timeouts, redaction, and restart deduplication; the hard-coded hosted endpoint is never contacted |
| Notification chain test | Required REST test proves authentication, channel selection, safe partial results, and no incident side effects |
| Status-page CRUD and curation | Process-level create/list/get/update/delete, associations, draft/public transitions, and private-monitor exclusion |
| 90-bar timeline | Process-level count of exactly 90 visual buckets and 90 text-alternative entries, plus required ordering/classification tests |
| Auto/light/dark/OLED themes | Process-level selection and cookie persistence for all four themes, plus required embedded-CSS and contrast tests |
| SVG badges and JSON metrics | Process-level public/private behavior, state, uptime periods, cache headers, SVG accessibility, and redaction |
| Groups, search, and status filters | Process-level REST/dashboard parity for query, group, and status, plus required literal-filter tests |
| Latency charts | Process-level embedded SVG, accessible table, and REST percentiles, plus required empty/single-sample/phase tests |
| Scoped API tokens | Process-level read/write authorization, metadata redaction, revocation, and persistence across two restarts, plus required central-authorization/storage tests |
| Owner/admin/viewer roles | Process-level allow/deny matrix and session persistence, plus required direct-request-forgery and scoped-token role tests |
| One-shot `check` | Process-level exit codes 0, 1, and 2, JSON states, credential redaction, and proof that no server listener opens |
| `doctor` | Process-level valid report, occupied-port failure, invalid-TOML failure, explicit optional statuses, and proof that missing databases are not created |
| MCP read/write | Required protocol tests cover authentication, initialize/tools/list, every read tool, read-token write denial, write lifecycle, manual run-check, and credential redaction |
| Backup and restore | Complete M0 file-copy/JSON-restart regression plus the required versioned backup round-trip test |
| `curl … | sh` installer | Eight mocked installation tests cover systemd installation, version matching, idempotence, cleanup, architectures, and invalid input; no real root/systemd changes |
| Automatic dashboard dark mode | Process-level rendered light/dark palette ratios for text, links, buttons, focus, controls, and every state, plus the required Rust contrast test; Chromium evidence is linked below |
| Documentation | Fourteen pages built and all local links/fragments/navigation checked; external reachability is a separate explicit command |
| Health and readiness | Every process scenario requires `/healthz` and `/readyz`; the M0 regression also proves clean-directory startup |
| M0 regressions | The complete `scripts/verify_m0_acceptance.py` command must report all six scenario groups and verified cleanup |

The harness requires every test listed in `REQUIRED_TESTS` to appear as passed in the actual `cargo test --workspace` output. A missing or renamed test fails the command instead of silently reducing coverage. The catalog unit test also rejects duplicate or omitted evidence categories.

## Cleanup and failure injection

Run the harness unit tests:

```bash
python3 -m unittest discover -s scripts/tests -v
```

Inject a failure immediately after fixture startup:

```bash
python3 scripts/verify_m1_acceptance.py --fail-after start
```

That command is expected to exit non-zero with `Injected failure after start`. The harness prints available log tails, kills every managed process, stops fixture threads, removes its temporary directory, and verifies cleanup before propagating the error. The same cleanup runs after success and every other failed assertion. Other injection points are `rust-coverage`, `push`, `status`, `tokens`, `cli`, `m0`, and `installer-docs`.

CI runs the unit tests and the complete command in the `M1 Acceptance` job on every pull request.

## Recorded results

Two consecutive complete runs passed on 2027-01-02 with Linux x86_64, Python 3.12, and the same static-pie musl release binary. These are actual results from the final harness, not targets:

| Measurement | Run 1 | Run 2 | Required result |
|---|---:|---:|---|
| Binary size | 16,220,960 bytes | 16,220,960 bytes | < 26,214,400 bytes |
| Rust tests passed | 231 | 231 | All workspace tests |
| Required M1 evidence categories | 21 | 21 | All present and passed |
| Python harness/installer tests | 14 | 14 | All passed |
| Documentation pages | 14 | 14 | Build and local links passed |
| Real latency samples | 3 | 3 | REST/dashboard parity |
| Cleanup | Verified | Verified | No process, thread, or temporary directory remains |

Run timestamps were `2027-01-02T08:03:13.499965+00:00` and `2027-01-02T08:03:39.680296+00:00`. Both runs also recorded:

- Exactly one missed-heartbeat incident followed by recovery, with token redaction and rotation.
- Ninety timeline buckets, all four themes, public/private badge and metrics behavior, and filter/chart parity.
- Read/write token behavior and revocation persistence across two restarts, plus the owner/admin/viewer matrix.
- `check` exit codes 0/1/2 without a listener; doctor success, occupied-port and invalid-config failures without database creation.
- Every M0 scenario group, including performance, restart deduplication, and backup/restore.
- A separate full-command failure-injection run exited non-zero as intended and left zero `illuin-m1-*` temporary directories.

## Limitations

- The default builder and process scenarios support Linux x86_64. `--binary` accepts another static x86_64 Linux binary. ARM64, macOS, and Windows binaries are not executed by this command; unsupported platforms fail explicitly rather than skipping checks.
- DNS, TLS, SMTP, Telegram, MCP, DST, retention, and reminder evidence comes from the required Rust tests and their local fixtures. Telegram's hosted endpoint is never called; this is an explicit boundary, not a skipped assertion.
- The Python harness verifies rendered dashboard palette ratios. Chromium computed-style, keyboard, and 200% reflow evidence is recorded in [PR #161](https://github.com/damienmillet/illuin/pull/161). NVDA/VoiceOver validation was unavailable and is not claimed.
- Documentation local links are checked by this command. External URL reachability is run separately with `python3 docs/check_links.py --external` to preserve the loopback-only acceptance boundary.
- OAuth/OIDC and other M2 features are outside this M1 command. Uptime Kuma import is intentionally excluded at the user's request.
- The M0 regression inherits the documented crash-window and external-provider commit limitations in [the M0 guide](m0-acceptance.md#limitations); no distributed exactly-once delivery is claimed.
