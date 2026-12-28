# Rust gateway and PAM helper

The two binaries are opt-in. The existing image, Compose file, Python helper,
installer and SSH configuration still select the Python implementation. No live
migration or deployment is part of this branch.

The branch incorporates the Python 1.1.2 release and the separate push
delivery fixes from master. The default paired run extracts the pinned
1.1.2 server and helper directly from local Git. The merged Python code
can be tested independently. The reference commit must be available locally.

## Architecture

* `core` signs the exact method, path, time, nonce and body bytes with ring HMAC.
  The crate uses subtle for constant-time comparison of equal-length tags and
  checks all three TOTP time steps. All three crates forbid unsafe code in their
  own source. This does not extend to dependencies or system libraries.
* `server` runs Axum on Tokio. PostgreSQL owns nonces, device enrollment,
  requests, policy, credentials and append-only logs. Authentication commits
  the nonce separately. Decision and consume transactions lock both users in
  ID order, then the request and approving device. Only the first consume
  succeeds. Authentik polling releases connections between checks.
* `admin/access.rs` resolves proxy identity before bearer access and preserves
  immutable provisioning scope. `admin/resources.rs` selects SQL identifiers
  from fixed model definitions and binds request values. The settings, groups,
  lockout and factor handlers live in `admin.rs`.
* `registration.rs` requires full admin for anything that gives a device an
  approval key and alerts the devices that could already approve.
* `device.rs` verifies raw Ed25519 or SPKI P-256 signatures. Phone streams
  replay pending events in pages and recheck device identity before sending.
  Redis mirrors pending state and signals rechecks. A Redis message cannot
  grant access. `push.rs` separates FCM, UnifiedPush and ntfy delivery.
  `names.rs` limits reverse lookups and requires matching forward resolution.
* `pam` uses a monotonic deadline across start, poll and consume. In PAM mode
  it reads the private root-owned configuration and ignores ordinary environment
  overrides. Local fallback uses a fresh, bound cache. Writers lock the same
  per-user file as Python, preserve spent factors and atomically replace the
  file after syncing. A failed consume is always a denial. Accounts listed in
  `PUSHGATE_FAIL_CLOSED_USERS` never use offline codes or cached outage access.
  A launcher can add protected accounts with repeated `--fail-closed-user USER`
  or disable all fallback with `--online-only`. Login time is capped at 50 seconds
  to leave room for the calling service. A qualifying outage can reach cache
  policy immediately. The helper does not retry an initial request.
  It writes JSON lines to stderr and, in PAM context, to the local authpriv
  syslog socket. `auth_start` has a null outcome until a decision exists.
  `auth_decision`, `cache_fallback`, `offline_code` and `preflight` use fixed
  reasons and report elapsed milliseconds. Treat the identity fields as private.
  Preflight prints its API result on stdout and never starts a login.
  The helper stops when its caller exits. A failed snapshot write can still
  admit a live approved push, but an offline spend requires persistence.
* The server reads process settings with the existing prefixes. Supply settings
  via the service environment. This binary does not load a working-directory
  dotenv file. The standalone default listen address is loopback port 8000.
  `PUSHGATE_LISTEN` sets the bind address. The image uses port 8000 on all
  container interfaces and runs as numeric user 65532. It includes the existing
  admin web build. The OpenAPI contract covers all 67 release operations.
  The comparison checks it against the running Python API.

## Isolated build and verification

Run from the repository root with Rust 1.95 and four Cargo jobs. Set
`CARGO_TARGET_DIR` to an absolute scratch directory outside Git. Use a non-root
test account with bubblewrap, user namespaces, PostgreSQL server tools under
`pg_config --bindir`, Python 3.12, uv, Docker and GNU time. The tests use temporary
directories, fresh loopback ports and a private Unix socket. The Docker backend
test starts an isolated Redis process with networking disabled. Cache the Redis
image named in `deploy/docker-compose.yml` locally before testing. The comparison uses the Python
3.12 release dependency lock and a separate hashed test dependency lock.

```sh
export CARGO_BUILD_JOBS=4
# Optional on multi-version hosts. Select the production major for disposable databases.
export PUSHGATE_TEST_PG_BINDIR=/usr/lib/postgresql/16/bin
export PUSHGATE_TEST_PYTHON="$CARGO_TARGET_DIR/py312rel/bin/python"
uv venv --python 3.12 "$CARGO_TARGET_DIR/py312rel"
uv pip install --require-hashes --only-binary=:all: --python "$PUSHGATE_TEST_PYTHON" -r requirements.lock -r rust/qa/requirements-test.lock
cd rust
cargo build --workspace --locked --release
cargo rustc --locked --release -p pushgate-pam --target x86_64-unknown-linux-gnu -- -C target-feature=+crt-static
cargo fmt --check
cargo clippy --release --workspace --all-targets --locked -- -D warnings
cargo test --workspace --release --locked -- --include-ignored --test-threads=1
cd ..
docker build -f Dockerfile.rust .
"$PUSHGATE_TEST_PYTHON" rust/qa/e2e.py --mode both --python-source release
"$PUSHGATE_TEST_PYTHON" rust/qa/e2e.py --mode both --python-source merged
```

The static Linux x86-64 helper is under
`$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/pushgate-pam`. The normal
Cargo build alone produces a dynamically linked helper. The static build uses
glibc and embedded WebPKI trust roots. Test NSS, DNS, CA trust and the actual
target architecture before installing it.

### Comparing the two implementations

Use `--mode python` for uvicorn and the selected Python helper, `--mode rust`
for the Rust server and static helper, or `--mode both` for Python first, then Rust,
schema handoffs and benchmarks. Run from the repository root. The driver
uses private network namespaces, temporary PostgreSQL Unix sockets, disposable
Redis containers and local mock delivery. PAM launcher tests map the test
user to root in a nested namespace containing only fixture configuration.
They do not call the system PAM stack. Uvicorn runs with `--no-proxy-headers`
so loopback clients have the same trust as external clients. The fixture
starts in UTC. Additional cases use four PostgreSQL time zones for replay and
trusted-session checks. The template is prepared once per private cluster by
the release migration after reading and hashing the fixture backup.

To include edge readiness, pass `--ready-script /path/to/readyz.py` with a
trusted copy of the deployment sidecar. The driver runs a temporary copy
against each gateway. It expects HTTP 200 when healthy and 503 when the
database is unavailable or the gateway has stopped. Without this argument
the driver checks only the application routes. The Rust server also answers
`/readyz` directly. It returns 200 when PostgreSQL reports a writable
transaction and 503 when read-only or unavailable. The probe shares one
result for a second and allows three seconds for the pool and query together.
`/healthz` remains a process check. The release and Rust both support direct
readiness. The sidecar test starts Python outside the image and does
not demonstrate that Python commands run inside the Rust image.

The paired driver compares collected case names, treats skips as errors and
keeps failures visible while gathering the other runtime's results. It checks
CLI output and exit codes, cache state, HTTP and WebSocket behavior, syslog,
Redis events, authentication records and append-only audit rows. The unchanged
installer, Python helper unit tests and SDK TLS tests run in both passes as
shared controls. Only the process tests exercise the selected binary.
Cross-runtime tests additionally transfer a pending login between the two
servers and verify the decision, consume and replay result after restart.
A separate test starts both gateways concurrently with the same disposable
PostgreSQL and Redis instances. It exercises both directions without a Rust
migration and compares the public column definitions before and after.

The command exits unsuccessfully on any failed suite or performance regression.
Run the two comparisons separately. The pristine release is expected to report
differences where master added stricter origin checks and a transient delivery
retry, or the branch fixed older behavior. The driver keeps those failures
visible and still runs the Rust cases, handoff tests and benchmark.
The original Python helper allowed path separators in a pending request ID.
Both branch helpers now reject these IDs before polling. The comparison
requires a denial exit code and exactly one network request. The release
comparison runs the original helper straight from Git.

Server RSS is sampled after health and every 10 ms under load. Helper RSS
is the maximum per invocation reported by GNU time. Each workload prints
p50, p95 and p99 milliseconds, throughput and RSS in KiB. A single run is
sensitive to host contention. Compare repeated measurements before rollout.

## Release behavior

The Rust server signs every response to an authenticated integration request,
including a replay conflict and later refusals. The response MAC covers the
request nonce, HTTP status and exact response bytes using the release's
`pushgate-response-v1` format. Device decisions have their own signature
protocol. The helper verifies any supplied tag before it accepts a successful
reply or updates a cache. `PUSHGATE_REQUIRE_SIGNED_RESPONSES=true` also rejects
unsigned success replies. The default preserves compatibility with old servers.
Enable the requirement on clients only when every serving edge signs responses.

On a database prepared by the release's backup-verified audit migration,
normal startup reads the version-one `audit_schema` receipt. It uses the
existing `auth_events`, `auth_outcomes` and `auth_export_receipts` tables.
PostgreSQL startup requires all three tables and the receipt even when
`PUSHGATE_AUDIT_REQUIRE_MIGRATION=false`. This matches 1.1.2. Built-in roles
are initialized as before. Normal startup never runs DDL.

For an upgrade rehearsal on a disposable database, use the existing release
backup tool to produce a verified manifest and its adjacent `database.dump`.
The explicit Rust upgrade command is now
`pushgate-server --migrate --backup /path/to/manifest.json`. The earlier
ungated `--migrate` invocation no longer writes anything. The command checks
the target name, verification flag, time window and archive checksum before
the transaction. It adds the release tables and append-only guards, backfills
the first decision and historical snapshots, then commits the receipt with the
data. No migration is necessary when switching gateways on a prepared schema.

A transition, its authentication log, the first terminal outcome and event
share one transaction. A later timeout or revocation preserves that first
outcome. The history records push attempts, delivery status, WebSocket
writes, device receipts, duplicates, consumption and refused attempts.
A login request is sent to each device once. `PUSHGATE_PUSH_RETRY_COUNT` resends
it only to a device whose send failed, never after an accepted one. While the
push provider is unreachable (no connection, 502 or 503) resends continue, at
most 30 seconds apart, until the request is decided or expires. Zero turns
resends off. The shared ntfy topic also gets each request once.
`PUSHGATE_AUDIT_RETENTION_DAYS` sets the minimum retention, starting at 365.
There is no automatic deletion. `PUSHGATE_AUDIT_GRAYLOG_HOST` enables the
TCP exporter. It uses port 5514 by default and records transport success
or failure. A transport receipt does not prove downstream indexing.

## Edge packaging

The default Docker target runs only the Rust gateway. Use the `edge` target
when the app and Python readiness process share an image. It uses the pinned
release's dependency lock and helper modules for the sidecar, health probes
and smoke client. It contains no Python ASGI app. The build reads the lock and
selected support modules from this checkout. No extra build context is needed.

```sh
export PUSHGATE_TEST_EDGE_IMAGE="pushgate-local:edge$$"
docker build -f Dockerfile.rust --target edge -t "$PUSHGATE_TEST_EDGE_IMAGE" .
```

For existing Compose files the edge entrypoint recognizes the exact command
`uvicorn server.app.main:create_app --factory --host IP --port PORT` and
executes the Rust binary on that address. The independent
`python /opt/readyz.py IP READY_PORT APP_PORT` command still runs the
mounted Python script. For an explicit native app launch, merge these fields
into the server service, keeping its existing environment, user, security
options and network settings. Set the address to the intended service IP
when using host networking.

```yaml
services:
  server:
    entrypoint: ["/usr/local/bin/pushgate-server"]
    command: []
    environment:
      PUSHGATE_LISTEN: "${EDGE_IP}:8000"
      PUSHGATE_AUDIT_REQUIRE_MIGRATION: "true"
```

The standalone image listens on all container interfaces by default.
The edge image defaults to loopback until configured. Avoid using a
host-wide bind for the edge app.

To test, set `PUSHGATE_TEST_READY` and `PUSHGATE_TEST_SMOKE` to absolute
paths to trusted deployment copies of `readyz.py` and `smoke.py`. With the
test environment from the build section, run the following from the repository
root. No ports are published.

```sh
"$PUSHGATE_TEST_PYTHON" -m pytest -q -s rust/qa/edge.py
```

The test verifies Rust as PID 1, both readiness probes, signed login and
PostgreSQL history. It also runs `rust/qa/rehearse.py` inside the image and
compares schema dumps. For the candidate step of an isolated release
rehearsal, pipe that script into `--entrypoint python -i IMAGE -` with the
existing disposable socket mount, test environment file and networking
disabled. It starts Rust and prints the status/count record used by the
release workflow. Set `PUSHGATE_TEST_PYTHON_SOURCE=release` only for the
reference image when running the isolated Compose proof. The test verifies
the actual PID 1 executable for each image.


## Security parity matrix

| Area | Observed on Rust | Remaining evidence |
| --- | --- | --- |
| HTTP and SDK | The OpenAPI document matches the release and the harness exercises all 67 method/path pairs. Existing clients exercised users, groups, policies, roles, keys, devices, integrations, provisioning and logs. | Visiting a route does not prove every payload, error or header. Some framework-generated validation details can differ. |
| Login | HMAC body binding, stale timestamps, replay, competing decisions, single consume, client deadline, duplicate shortening, lockout, device revocation, trusted sessions and offline factors passed. | Constant-time primitives and mismatch vectors are covered. No CPU timing analysis or independent cryptographic review was performed. |
| PAM | Static CLI tested against both gateway implementations and local HTTP mocks. Checks include redirects, HTTP errors, malformed success, switched IDs, delayed consume, backup replay and TOTP. Native tests cover permissions, stale snapshots and races. | No root-owned PAM stack, real SSH login, launcher install, private trust store or cross-architecture test. Some transport errors deny more conservatively. |
| Push | Signed Ed25519 and P-256 flows, WebSocket snapshots and rotation, mock FCM retry, mock DNS, Redis TTL and resolution, port sweep from 0 through 65536, invalid userinfo and malformed allowlists passed. | No real phone, live provider, private CA delivery, network partition or multi-edge failover. Registration also validates endpoints on enrollment and admin writes. The input sweep is deterministic. No long-running coverage-guided fuzz campaign was run. |
| Storage | Both an empty database and a Python-created database accepted repeated explicit migrations. Python reopened the resulting schema, saw a Rust-created record and rejected an audit update. The legacy database has 17 tables. The release test uses all 20 tables and compares immutable event details with Python snapshots. | PostgreSQL only. No production data, Patroni failover, legacy production upgrades or SQLite server parity. |
| Administration | Proxy CSRF, explicit CORS, rate limits, secret redaction, ownership and concurrent reservations passed against the Rust process. | Exact syslog behavior, custom proxy settings and all malformed requests still need differential coverage. |

The native Python suite and the paired process tests are separate evidence.
The adapter in `rust/qa/test_contracts.py` exercises release assertions through
HTTP with PostgreSQL state checks. Other tests exercise the actual CLI, device
stream, Redis, signature verification, event export and image command vectors.
The test runner reports each count independently to avoid double counting.

## Benchmark

The driver uses a shared HTTP client, eight warmups and 300 signed preflights
per concurrency level. Each PAM measurement starts 100 fresh helpers against
the matching gateway. Both servers use the same migrated schema. The figures
exclude external TLS, phone delivery, human response and database failover.
Repeat on the intended hardware before making capacity decisions.

## Proposed rollout and rollback

1. Review the diff and close the gaps above. Record the current image digest,
   proxy targets, launcher path and file modes. Verify independent console
   access and a recent full backup before an authorized service change.
2. Rehearse on an isolated restore of the prepared release database with
   the exact candidate digest. Use normal startup without `--migrate`.
   Compare schema dumps and exercise both servers with shared Redis,
   concurrent consume, lockout, delivery, DNS, certificates and failover.
   The legacy migration can invalidate non-expiring enrollment tokens and
   mark old approvals consumed on schemas without that column.
3. On a disposable SSH guest keep a console open. Install the static file
   beside the Python helper, owned by root with mode 0755. Use the existing
   root-owned configuration and cache. Run preflight through the sanitized
   launcher. Exercise approval, denial, timeouts, stale cache and single use
   from a second session before considering a production change.
4. After explicit authorization, use the managed image rollout for one drained
   edge. Keep its existing port and other edges unchanged. Use the already
   compatible schema. Route only a designated test integration to that edge.
   Verify health, admin access, real phone delivery, deny, expiry, revoke,
   single consume, audit and cross-edge reconciliation before restoring traffic.
   Repeat one edge at a time. Change the client launcher on one separately
   approved canary only after server checks pass. Keep the old launcher available.
5. For any incorrect allow, missing audit, replay, lost push, or unexpected
   denial, drain the canary and route to unchanged healthy edges. Restore the
   original launcher selection through the same configuration owner. Preserve
   the cache, replay counters, tombstones and database. Verify a fresh login,
   denial, repeated consume rejection and audit entry. If a migration ran,
   keep the migrated state and fix forward. Never start an older image on it.
   No migration or live rollback was performed by this work.

### Deferred SSH pilot

This SSH extension is off by default. Configure `PUSHGATE_SSH_APPROVALS` only after every serving replica understands the protocol. It holds a JSON object with a broker client ID in `broker`, the exact SSH peer address in `source`, and a `targets` map from canonical system names to distinct destination client IDs. Both integrations must bind the same principal and approver. The destination must bind its own system and the broker must have no system binding. Clear the mapping before retiring the feature.

The broker signs `POST /api/v1/auth/ssh` with the account, approver, system, sshd service, source, 12-hour session length, numeric lease generation and a digest of its one-use proof. The response and the signed request poll report an immutable Unix deadline 30 minutes from filing. A real device decision is mandatory. Ordinary consume and trusted-session reuse exclude these requests. Only the configured destination signs `POST /api/v1/auth/ssh/redeem` for its login, with the matching fields, request ID, proof and lease expiry measured from the decision. Both calls require nonce-bound signed responses. The native helper's online-only `--redeem-ssh` mode reads its private input from stdin. It emits a success marker only after validating consumption. A transport error, invalid response or replay denies admission.

Run `rust/qa/test_deferred.py` with the disposable PostgreSQL fixture and both compiled binaries. The late case waits over one minute before approval and again before redemption.

### Deferred SSH groups

An optional groups map in the SSH approvals policy gives each group an ordered
hosts list and a max_hours integer from 1 to 12. Every name needs a distinct
target integration. The signed SSH filing uses the group name as system,
a required plain reason, whole hours in session_ttl_seconds and a members
map containing a different random proof digest for each configured host.
The gateway builds the complete phone line from policy and rejects text
that would be shortened or changed on the phone.

The pending window lasts 30 minutes. Approval starts the group clock.
Each SSHLEASE2 destination presents its own proof and the exact end time.
The helper advertises a 12 hour capability ceiling regardless of duration.
Every redemption locks the approval, rechecks the device, policy and
destination, records that member as spent and writes an audit event.
The broker polls before each command. Signed POST /api/v1/auth/ssh/revoke
by the filing integration closes any remaining uses. Omit groups to keep
only the original single destination behavior.
