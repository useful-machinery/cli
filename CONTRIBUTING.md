# Contributing

Thank you for your interest in Useful Machinery CLI.

## Read-only mirror

This repository is a read-only mirror. Its public Git history contains mirror commits,
so maintainers cannot merge pull requests directly into this repository.

Public Discussions are welcome for bug reports, design feedback, documentation
problems, and feature requests. Maintainers may incorporate a proposal and publish it
through the normal mirror process, but starting a Discussion does not guarantee that a
patch will be adopted.

## Adding a command

Choose the path and verb before copying an existing command. The full rules and rationale
are in [Command grammar](docs/output-style.md#command-grammar); use this decision table for
the common choices:

| Decision | Rule |
|---|---|
| Available leaf verb | Use only a verb in the [Verb lexicon](docs/output-style.md#command-names), the closed set the grammar suite admits. Amend the style guide before introducing another verb; an existing command is not precedent. `detach` is a prohibited command verb. |
| Print one / print many / interact | Use `show` / `list` / `view`. Use `validate` and `retry` for those literal operations. |
| Mint an entity | Use `issue` when the immediate sibling family contains `revoke`; otherwise use `create`. |
| Change attributes | Use `update`, also when the name is the only attribute it changes (`runner pool update POOL --name NAME`); there is no `rename` verb. |
| Join or end an integration | Use `connect` for a leaf that joins a service to its owner and `disconnect` for the leaf that ends it. |
| Sever a binding | Use `remove`, never `detach`. |

Compose recurring flags from the shared argument types in `src/cli.rs`: `JsonArgs` for
`--json`, `HttpOptions` for `--allow-insecure-http`, `PrincipalAuthenticationArgs` or
`RequiredServiceAuthenticationArgs` for `--api-key-file`, `PaginationArgs` for
`--limit` plus `--cursor`, `WaitTimeoutArgs` for `--timeout`, and `NamedInputArgs` for
named inputs. Use `CommonArgs` wherever JSON, authentication, and HTTP policy co-occur so
their relative order remains structural. Help equality follows this semantic option
identity, not the long spelling alone: the same shared type and parameterization has the
same help, while `JsonArgs` result families, streaming JSON output, and
`PaginationArgs` bounds have their repository-owned parameterized help. If a flag will
recur and has no shared type yet, introduce one rather than declaring the flag on each
leaf.

Require `--yes` for leaves ending in `delete`, `decline`, `disconnect`, `end`, `leave`,
`remove`, or `revoke`, except `project webhook secret revoke`, which takes none. Of other
leaves only `org credential declare`, `project update` for `--clear-repository` alone, and
`runner prune` take it. `runner prune` previews without `--yes`.
`org credential declare`, `project update` and `account credential disconnect` check it
themselves.
Reversible modes such as `runner disable` and `runner drain` do not take `--yes`.

Every `list` leaf paginates unless the API-limited exception is recorded in
[`docs/output-style.md`](docs/output-style.md). For a paginated leaf, expose
`--limit` and `--cursor` together through `PaginationArgs`, which also supplies
the exact `Pagination:` after-help from the style guide. Use its bound parameter
for a family whose maximum differs from the standard 200 items.

[`cli::grammar_tests::cli_grammar_conforms`](src/cli/grammar_tests.rs) checks command
grammar across the parser's command tree, and
[`cli::tests::customer_command_surface_is_exact_and_has_no_operator_entrypoint`](src/cli.rs)
checks the customer command paths. The process suite exercises the installed executable
with [`installed_command_tree_follows_the_command_grammar`](tests/cli/command_tree.rs) and
[`installed_command_tree_has_the_declared_paths_visibility_and_options`](tests/cli/command_tree.rs).
Help prose is not a product contract and has no
snapshot tests. Prefer structural conformance checks for cross-command rules and focused
integration tests for command behavior.

## Development checks

If you inspect or modify a local copy, run the canonical check from the repository root:

```sh
./scripts/check
```

Use Devenv 2.3.1, matching the executable pinned in `.github/workflows/check.yml`.
Devenv 2.2.2's embedded Nix evaluator can intermittently fail with invalid store paths
on fresh Linux installations; upgrading only the external Nix executable does not fix
that evaluator. To run with the exact CI version without changing your profile:

```sh
nix shell github:cachix/devenv/2418e1b43797c44de5166176622c8d8fa0149871 \
  --command ./scripts/check
```

The project uses its standalone devenv environment to provide the minimum Rust toolchain
declared in `Cargo.toml` and the pinned Node 24 line used by the private PiJsonV1
extension project. In Devenv, `USEFUL_NATIVE_FREE_NODE` points to the Node 26 executable.
`./scripts/check` enters that environment through the clean boundary
and runs the same formatting, linting, testing, source-boundary, and release packaging checks
used by CI. The canonical check performs a
locked npm install before checking the extension; run
`./scripts/check-pi-json-v1-extension` for that focused path.

To qualify a replacement `useful` executable, run the process suite from this directory.
Supply the installed executable or a launcher that forwards arguments, signals, standard
streams and exit status to the implementation.

```sh
devenv shell -- scripts/test-e2e /absolute/path/to/useful
```

The standalone Cargo project under `tests/` builds the Rust test driver and its fixtures.
It has no production crate dependency. The driver launches the supplied file for commands,
snapshots, PTYs and runner sessions. It reads expected release metadata from
`USEFUL_TEST_VERSION` and `USEFUL_TEST_BUILD_IDENTITY` (development defaults
`0.0.0-dev` and `unknown`). Set these to the version and identity used to build a release.
Pass nextest filters after the executable to run a subset. Run the full selection on each
supported OS to exercise its platform-specific cases. Some fixtures replace `PATH`
with test tools, so a script launcher should use an absolute interpreter path.
Both `./scripts/check` and the private `cli-nix` check run the full selection, including
the checkpoint cases, against an all-features build of the same source. `cli-nix` also
runs two smoke tests against the installed package.

The driver checks candidate behavior beyond command output.

- `version --json` names the launched file. Its `executablePath` and the supplied path
  must be the same file once both are canonicalized, so a launcher reports itself and not
  the interpreter or bundle it starts.
- The launched process owns the run, and its ownership ends when the process exits. The
  driver observes ownership only through `useful workflow run show RUN --json`, which
  reports `recovery.status` as `active` while a live process owns the run. The driver can
  end ownership by killing the launched process. A launcher must replace itself with the
  implementation so that the process the driver kills owns the run.
- The terminal tests give the candidate a pseudo-terminal without making it the process's
  controlling terminal. After changing its window size, the driver sends `SIGWINCH` to the
  candidate, which reads the new size from standard output. A separate test changes the
  size without sending a signal and checks that a regular key redraw uses the new size.
  The driver checks on Linux that the terminal has no foreground process group. The driver
  sends keys as bytes on standard input in raw mode, with Ctrl-C as `\x03` and Esc as a lone
  `\x1b` byte.
  The driver interprets terminal output as xterm output through `vt100`. An unsupported
  control sequence fails the session. The sole exception is the standalone `\x1b[59m`
  underline-colour reset. `scripts/compare-executables` compares the screens recorded by
  terminal tests, so different escape sequences can draw an equivalent screen.
  The driver reads each frame as a synchronized update, `\x1b[?2026h` to `\x1b[?2026l`.
  While an update is open a wait sees the screen as it was when the update opened. A
  candidate that paints the alternate screen must complete at least one update, or the
  session fails. A test can pause output reads during a large redraw to hold the candidate
  inside that draw.
- `USEFUL_TEST_POLL_INTERVAL_MILLISECONDS` is an upper bound on the interval between a
  waiting command's polls of Cloud. The driver sets it on most commands. A build that
  ignores it reaches the same results at the production cadence, where about fifty cases
  take 5 s or more and two take over half of nextest's two-minute limit. The Rust CLI
  honors it in a build with `test-fixtures`, which `--all-features` enables.
- `USEFUL_TEST_CONTROL_SNAPSHOT_BOUND_MILLISECONDS` replaces the bound `useful runner serve`
  gives a control-socket snapshot in a build with `test-fixtures`. The driver sets it on
  the runner whose assignment answer is cut to the response limit. A build that ignores
  it answers within its own bound or closes the request, and the driver asks again if it closes.
- For `account show`, the driver checks a 20 s deadline for the whole HTTP exchange,
  including receipt of headers and reading the body. A response body over 1 MiB is
  refused before its HTTP status is reported. The driver uses a second listener to check
  that the candidate does not follow redirects.
- The device-login `slow_down` case leaves the test poll override unset and checks that
  the candidate adds 5 s to the polling interval and keeps polling. The driver checks an
  inclusive limit of 65,536 bytes per issued token.
- The driver names the credential file's two lock files, without taking either lock. A
  sign-out with no saved credential leaves only `credentials.json.lock` and
  `credentials.json.refresh.<64 hexadecimal digits>.lock` beside the credential path,
  each with mode `0600`. A symbolic link at `credentials.json.lock` is refused without
  being followed.
- A local workflow run accepts 256 named inputs, with up to 1 MiB per text or JSON input
  file. The driver gives a text input through a symbolic link and expects an oversized
  or non-regular file to be refused. Cloud create accepts integration context with up to 32 entries,
  64 characters per key and 16 KiB encoded. It refuses an integration-context source
  over 128 KiB on standard input before the writer closes the stream.
- On Linux, the driver sends standard output from `account show` and `account update`
  to `/dev/full` and expects exit 1. The update sends its keyed request once. It also
  checks that an unknown `runner doctor --check` name exits 2 with standard error at
  `/dev/full`.
- The driver's Gateway refuses any runner frame rejected by
  `tests/fixtures/runner-protocol/runner-protocol-v1.schema.json`.
- The driver's Gateway chooses the welcome's ping, pong and lease policy, and the lease
  tests wait in real time on the shortest schedule the protocol allows, with renewal at
  20 s and lease loss at 60 s after acceptance with a 300 s grace. The candidate bases
  its lease timing on its own acceptance and renewal request, independent of frame `sentAt`.
- The local command cancellation tests wait in real time for the 10 s grace before force.
  The host condition tests wait for the host check's 60 s bound. On Linux the driver checks
  process liveness by pid.
- When a detached writer outlives a command, the driver checks the completed run, the
  published diagnostic's retained byte cap and truncation, and the writer's broken pipe
  when capture closes.
- The disk reclaim tests wait in real time for the runner to read free disk space at least
  every 30 s and immediately after reclaim removes bytes. Reclaim aims for twice the
  configured minimum free space. The two live tests place the work root and cache together
  on a separate Linux tmpfs at `/dev/shm` when it has room for the fixture. The Linux Nix
  sandbox supplies a private mount there. Other fixture files use the driver's usual
  temporary directory. On hosts without a suitable mount, the tests use the shared
  filesystem and repeat a trial at most once when an independent free-space reading shows
  that the shared filesystem invalidated it.
- The runner fetches offered sources from the loopback `http://` URL returned by the
  source-credentials route, using HTTP Basic authorization with `x-access-token:<token>`.
  For a GitLab offer it fetches only through the assignment-scoped loopback `readUrl`,
  never from the canonical repository URL the answer also names.
- `runner serve` uses the file it was launched as to run a tree's `useful workflow`
  commands. The commands inherit the runner's environment, including `USEFUL_*` and
  variables the workflow passes through, with `USEFUL_HOME` set to the run's home.
  The runner sets `USEFUL_RUNNER_DISK_GATE` and `USEFUL_RUNNER_STEP_FENCE` when disk
  gating is configured and clears both from its inherited environment otherwise. The
  workflow command removes both from the step's environment. The driver supplies an
  existing absolute fence path and exercises refusal with missing and relative paths.
- The candidate accepts the loopback `http://` capability URLs the test Gateway issues
  for tree files, run records and run-input downloads, and uploads results to the loopback
  `http://` capability URLs it issues for result delivery.
- The driver sends one LF-terminated JSON request at a time to the configured control
  socket, including `reload_credential`. The runner returns one LF-terminated JSON answer
  that validates against `schemas/runner-control-v1.schema.json`. The driver also serves
  scripted answers to the candidate's commands to exercise their reads.
- The candidate exports traces as `http/protobuf` to the loopback `http://` collector the
  OTLP environment variables name. It reports a setting the tests refuse (another
  protocol, a timeout over 30 s, a malformed header or privacy value) once, by its
  classification, and exports nothing. While a collector leaves a request unanswered the
  candidate queues at most 128 ended spans, reports `queue_saturated` once when the queue
  is full, and still admits, finishes and stops work. It writes JSON-line records to
  stderr and to `logs/runner.log` beside the runner state. The driver reads both and seeds
  log files to exercise append, rotation and retention.
- The driver reads and plants files in the configured work root, including
  `<bootId>/<assignmentId>/workspace`, the sibling `private` directory, the lock, step
  fence, owner, attempt, retained-parent and cleanup markers. The constants in
  `tests/cli/runner_work_root.rs` and `tests/cli/runner_prune.rs` give their names and
  contents. The driver reads the workflow Git helper to identify its `/tmp/.szg-*` alias,
  which links to the assignment's `private` directory and disappears when the assignment
  ends.
- The driver reads and plants login and token files under `.runner-agent-login` beside
  the state, including tokens for an explicit side under
  `assignments/<assignmentId>/step-credentials/<required side>/<provider>-<issued side>.token`.
  The sibling readiness record `.runner-agent-logins.json` validates against
  `schemas/runner-credentials-v3.schema.json`. The driver uses version 2 access token
  messages with `side` and version 2 credential reports with `picks`.
- The driver answers `POST /v1/runner/credentials/host-declarations` with the Bedrock fixture.
  It checks the bearer, selected provider names and model-check reports, and checks readiness
  through sync, a closed HTTP connection and a switch to host mode. It observes which
  variables reach the scheduled and on-demand checks and which reach a live step.
- The driver answers `POST /v1/runner/credentials/token-failure` after the Claude Code
  stand-in reports a provider failure. It observes the member key in the agent's
  environment, the next finalizer's key and the runner's pick report. A recorded refusal
  or exhaustion with a reset makes the next step pick the organization key.
- The workflow doctor tests check that a missing Codex key offers `connect openai` and that
  a workflow tree with an undeclared caller makes no key or declaration reads.
- The login check starts the harness in a directory it creates under the runner's `TMPDIR`
  and removes afterwards.
- The driver installs a stand-in `pi` that re-executes the driver. The stand-in reads the
  `GENERATED_CONFIG_JSON` line from the extensions named `pi-json-v1-input-extension.ts`
  and `pi-json-v1-result-extension.ts`. It exchanges JSON frames with the result socket,
  each prefixed by a four-byte big-endian length. The driver checks that Pi receives
  `--AGENT-DIR` as a model value and reads the literal system prompt from the staged file.
- The driver reads `stdout.bin` and `stderr.bin` under
  `attempts/<n>/invocations/<20-digit id>/`. It reads `metadata.json`, `session/` and
  `protocol-rejection.json` in the invocation directory under
  `attempts/<n>/diagnostics/pi-json-v1/`.
- The driver waits in real time for Pi's 30 s settlement grace, 60 s result socket receive
  deadline and 10 s cancellation grace. One result test holds the stand-in's corrected
  request until the candidate's `--json` activity on stderr reports `turn_completed`.
- The driver installs a stand-in `claude` that re-executes the driver. The stand-in reads
  one line of standard input and expects standard input to stay open. It writes through
  `<session id>.jsonl` and `<session id>` under `projects/<slug>` in the configuration
  directory.
- The stand-in starts the one server that the `--mcp-config` file names with that entry's
  `command`, `args` and `env`, and calls `submit` over MCP. When its script asks, it runs the
  `Stop` hook supplied through `--settings` before and after the scripted submissions.
- The driver reads `permission-mode.json`, `metadata.json` and `session/` in the invocation
  directory under `attempts/<n>/diagnostics/claude-code-stream-json-v1/`. For result steps,
  it also reads `result-record.json`.
- `USEFUL_TEST_CLAUDE_CODE_QUIET_BOUND_MILLISECONDS` is an upper bound on the Claude Code
  quiet bound. The driver waits in real time for the 30 s force delay after it and the
  10 s cancellation grace.
- The driver installs a stand-in `codex` on `PATH`. The candidate probes it with `--version`
  and `app-server generate-json-schema --out ../schemas` in an isolated environment. It
  launches the stand-in with `--dangerously-bypass-hook-trust -c projects={"<cwd>"={trust_level="trusted"}}`
  followed by `-c sqlite_home="<dir>" app-server --strict-config --listen stdio://`, with the
  working directory and SQLite directory JSON-quoted. The driver compares the
  newline-delimited JSON frames by method and parameters. The stand-in echoes the
  candidate's request IDs. The driver reads `metadata.json` and, for result steps,
  `result-record.json` under
  `attempts/<n>/diagnostics/codex-app-server-v1/invocation-<ulid>/` and waits in real time
  for the 30 s write deadline, 30 s settlement grace and 10 s cancellation grace.
  The driver removes each of six review and sandbox capabilities from the exported schemas
  in turn and checks for `unsupported_codex_capability`. It also checks the sandbox
  diagnostic on a verified thread start, a successful start with network and writable-root
  warnings and redacted root paths, and refusal of an unknown thread sandbox type.
- A runner discovers its harnesses on `PATH` once at startup and uses those installations
  for later assignments. The driver offers the three-agent workflow with the capacity
  vector in `tests/cli/runner_harness.rs`. The runner sends `turn/interrupt` to a started
  Codex step during graceful shutdown. The driver checks that both the Codex process and
  its stubborn descendant have stopped when the Gateway receives the terminal frames.
- On Linux, when the driver sends SIGKILL to the serving process during a guarded tree
  step, the step and its descendants stop.

The programs in `tests/native-free/` use only the Node 26 standard library to hold a run
and to start, stop and clean up a step's process group as this contract and the canonical
repository's `docs/product/workflow-execution.md` describe, and `./scripts/check` runs
them with `scripts/check-native-free-evidence`.

The driver sets `USEFUL_TEST_BINARY` to the supplied executable and unsets
`USEFUL_TEST_INTERNAL_WORKER_EXECUTABLE`. `USEFUL_TEST_ENVIRONMENT_WITNESS` is an
input to the driver's own fixtures only.

The reviewed command inventory is `tests/fixtures/command-tree.txt`. The driver gets
the verb lexicon from [`docs/output-style.md`](docs/output-style.md#command-names). It
walks the installed help and checks hidden commands directly. Within `Options:`, it
parses long options and their placeholders from declarations with six leading spaces
(`      --name`) or a short option prefix (`  -X, --name`). It checks the relative
order of common flags, required flags in the `Usage:` line, and one `Pagination:`
heading for a paginated command. It probes retired options on each path and expects
earlier or conflicting command lines to exit 2 before contacting Cloud. It executes the 13 design
scenarios in `tests/fixtures/command-scenarios.json` in a disposable signed-out checkout.
Stateful cases separately use the IDs, key files, artifacts and receipts earlier commands
produced.

Twenty-five additional cases use the checkpoint gates to order workflow processes or use
the hold seam to stand in for a live owner. Run them against a qualification build with
`scripts/test-e2e /absolute/path/to/useful --features candidate-checkpoints`. For Rust,
`scripts/test-e2e-rust` builds the qualification executable and runs the driver with the
checkpoint cases enabled. Pass nextest arguments to it to select a subset.

To compare a rewrite with the Rust CLI, use the Rust qualification build as the reference.
From this directory in the development shell, run `scripts/compare-executables /path/to/rust/useful
/path/to/candidate/useful --features candidate-checkpoints`. The tool compares help and
usage errors from the command-tree corpus and the process suite's transcripts of buffered,
completed invocations and of the screens its terminal tests record. It reports differences
in the two nextest exit statuses as well.
Exit `0` means the comparison found no differences, `1` means it found differences, and
`2` means a usage or tool error. `scripts/test-e2e` consumes
`USEFUL_TEST_TRANSCRIPT_DIRECTORY` before starting nextest and passes the directory privately
to the test driver, keeping the variable out of the candidate's environment. Run this
comparison separately from `./scripts/check`. The tool reports intended differences too.
Decide which differences to accept as part of the rewrite.

Fixtures wait for connected runner status, read `state.json` for committed finalizer
success before releasing the next finalizer, and record terminal panels once the expected
content is visible. The comparator normalizes archive end-clock times, including times
clipped by an ellipsis. The named transcript exclusions cover differences such as
independently read streams, a changing workspace age, and competing overview and assignment
reads. These tests still run in nextest with their assertions. See
[`EXCLUDED_TESTS` in the comparison script](scripts/compare-executables).

A test that signals a live run can record different progress on two runs of one
executable. Before reading such a difference as the candidate's, run the comparison
again or compare the Rust build with itself.

For a checkpoint gate, the driver supplies a path in one of the variables below. At the
named point the candidate creates an empty sibling file with the listed extension and
waits until the supplied path exists. A candidate that waits 30 s without seeing the path
fails the command. The driver also sends SIGKILL while the candidate waits at each gate,
then uses `workflow run show` and `workflow run view` to read the run and `resume` or
`retry` to continue it.

| Variable | Extension | Point in the command |
| --- | --- | --- |
| `USEFUL_TEST_RUN_LOCK_GATE` | `.inspected` | After inspecting a run, before taking its lock |
| `USEFUL_TEST_CHILD_START_GATE` | `.starting` | Before preparing a stage's child |
| `USEFUL_TEST_SETTLED_GATE` | `.settled` | After execution settles, before the first read of withdrawals, in an attempt that is not a quiet child |
| `USEFUL_TEST_RELEASE_GATE` | `.releasing` | In an attempt that ends the run: under the controls lock, after spending withdrawals, before the final record |
| `USEFUL_TEST_BEGIN_GATE` | `.beginning` | Before a new attempt that does not continue an edge takes the controls lock to check for an outstanding withdrawal |

For the hold seam, the driver launches the candidate without arguments. It sets
`USEFUL_TEST_HOLD_RUNS` to run directories joined like entries in `PATH` and
`USEFUL_TEST_HOLD_RUNS_RELEASE` to a path with no extension. The candidate handles the
hold before parsing arguments. It keeps the default signal dispositions, takes ownership
of every named run as a command that continues the run would, and leaves the runs
unchanged. Once it owns them all, it creates an empty `<release>.held` file and waits
for the release path to exist. It exits 0 when released and exits 1 if it fails to take
ownership of a named run or if 30 s pass without release. The driver can also end the
hold by killing the candidate.

The engine Git cases need Git with SHA-256 repository and sparse-index support to build
the fixtures. The driver listens on loopback and checks that a settlement snapshot of
the sparse index sends no request for its missing tree.

The process suite exercises approval, upgrade, interruption and cancellation through the
supplied executable, using PTY and process-lifecycle observations. The workspace suite
also runs the execution crate's tests of the injected Rust TUI lifecycle and the Linux
guard's private registration handshake.

From the platform root, the three pinned-harness scripts accept
`--cli /absolute/path/to/useful`. Run `scripts/pi-json-v1-conformance`,
`scripts/claude-code-stream-json-v1-conformance` and
`scripts/codex-app-server-v1-conformance` to qualify the candidate with the pinned
executables. The candidate tests drive Pi's mixed workflow and Codex and Claude
Code response exports with local provider fixtures. The default native gates also
exercise the implementation's internal adapters. Real-service runner and workflow
qualification adds Gateway and Coordinator interoperability evidence.

The workspace nextest run covers the crates' tests and `tests/architecture.rs` with the
checked-in `.config/nextest.toml` policy. It selects the locked workspace with all targets
and all features. The process suite runs only through the standalone driver. Nix runs
both suites and injects the package version and build identity into the build under test
and the driver's `USEFUL_TEST_VERSION` and `USEFUL_TEST_BUILD_IDENTITY`. The local suite
uses development defaults and reuses the binary from the process suite to package and
verify the release archive. The Nix package and release builds compile optimized binaries.
Clippy runs in the local suite and as the package's `clippy` and `e2eClippy` passthru
derivations, over the workspace and the standalone driver.

Nextest gives each selected test its own process, preventing a child forked by one test from
inheriting another test's open descriptors. This isolation does not prevent races among processes
created within one test, and it does not change production process behavior.

The process suite runs as one unpartitioned nextest selection with four test threads by
default. A Rust qualification run on an eight-CPU host passed 2,557 tests in 1,086.367 s,
with 13 skipped. The private CI `cli` shard builds one derivation at a time, so partitions
in that shard would still run in sequence.

## Rust baseline upgrades

`package.rust-version` in `Cargo.toml` is the single Rust baseline declaration. Express
it as the selected stable `MAJOR.MINOR` release line. The development and MSRV
toolchains, production Nix package, and GitHub macOS candidate build derive their
compiler from that value. Keep it as the single declaration for those builds.

Advance the baseline directly when the project intentionally adopts a newer compiler or
dependency requirement. Before a bump, confirm that the release line is available from
the pinned Rust overlay and from rustup on the macOS candidate runner. Update
`Cargo.lock` only when the new baseline changes dependency resolution or when the same
change deliberately refreshes dependencies. Because the CLI is pre-release, replace the
old baseline rather than retaining parallel support.

Whenever `Cargo.lock` or the Rust release in `Cargo.toml` changes, run
`scripts/generate-third-party-notices` and commit the regenerated `THIRD-PARTY-NOTICES.txt`
and `third-party-notices/toolchain/rust-COPYRIGHT-library.txt`. `./scripts/check` fails when the file is stale.

Treat a higher source-build requirement as breaking release intent in the canonical
private journal. Validate a bump with `./scripts/check`, the monorepo dependency-state
check, and `nix flake check`. The canonical build produces each supported target
with the candidate version.

## Release policy and archived notes

Keep the Cargo fallback in `Cargo.toml` and `Cargo.lock` at `0.0.0-dev`. Candidate
versions use `0.MINOR.PATCH`. The minor comes from the canonical commit's
`cli-release/version.toml`, and the patch counts first-parent commits on canonical
`main` since that minor was set.

`changes/` is a frozen legacy archive. Do not add, modify, move, or delete fragments.
The canonical private repository's append-only journal is the source of release notes.
Public notes describe present-tense user behavior. Keep credentials, private URLs,
customer or incident details, and premature vulnerability details out of them. Use a
public category for user-visible security fixes. Run `./scripts/check-change-fragments`
to validate the frozen archive offline.

The canonical build appends this source tree to public `main`. The GitHub `Check`
workflow builds the macOS candidate for that push using the commit's
`Source-Revision` and `Useful-Version` trailers. Linux builds and candidate archive
storage run in the canonical pipeline. Repair a failed candidate in the canonical
repository so a new delivery can append the fix. Verify any archive downloaded from
GitHub Releases against its `SHA256SUMS`.

## Security reports

Do not report vulnerabilities, credentials, or other sensitive details in a public
Discussion. Follow `SECURITY.md` instead.
