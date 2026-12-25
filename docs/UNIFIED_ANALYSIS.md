# Unified command analysis for Sheath and Unpipe

**Goal** — Define a command's effects and security findings once. Given equivalent input facts, the REPL, `sheath analyze` and Unpipe should agree on what can change and why it matters. Only the REPL can authorize and execute a reviewed command.

**Scope** — Phases 1 and 2 cover typed effects and shared security detectors in the existing Rust crate. Phases 3 through 5 describe future work. See [the shell guide](SHELL.md) for supported commands and policy configuration.

## Final architecture

```text
                         Input text
                        /          \
             Source inspection   Brush AST
                                 /        \
                      Concrete facts    Symbolic facts
                                 \        /
                        Shared value model
                                |
                    Call + rules + input facts
                                |
                  Command and operand decoders
                                |
                Operations, effects, children,
                  uncertainty and provenance
                                |
              Security detectors + source findings
                                |
                       Analysis report
                 /             |             \
          REPL preview    sheath analyze     Unpipe
          and approval     text or JSON     plan, inventory,
                |                           script history
        Execution adapter
```

The concrete and symbolic evaluators have different responsibilities even in the final design. Both supply facts to the same classifier and detectors. The analysis report contains no executable command buffer. Execution uses the frozen, reviewed syntax tree held by the REPL.

| Boundary | Owner and responsibility |
|---|---|
| Input | The caller reads a line, file, clipboard or stdin, or fetches an explicitly requested HTTPS source. Source inspection can flag characters that parsing would discard, including comments. |
| Concrete evaluation | [Sheath's planner](../src/plan.rs) validates expansions, resolves executables and redirects, and records the exact arguments for review. It can observe the host filesystem. |
| Symbolic evaluation | [Unpipe's walker](../src/unpipe/analysis/flow.rs) follows functions, branches, assignments, substitutions and pipes. It represents runtime values and their origins without invoking the programs. |
| Shared inference | [The classifier](../src/analysis/mod.rs) uses immutable rules and argument facts. Detectors consume source, effects and data flow. Neither layer launches processes, reads user files or asks for permission. |
| Consumers | [Policy](../src/policy.rs) decides approval and routing. [The preview](../src/preview.rs) and [Unpipe report](../src/unpipe/analysis.rs) present the facts in forms appropriate to their users. |

## Starting point and remaining gaps

The existing classifier already handles common POSIX tools, filters, transfers, wrappers, package scopes and compression. The adapters also recognize changes in system and user binary directories. The original divergence was most visible when a tool's effects were correctly inferred but only one caller warned about the destination or the source of its input.

For simple foreground pipelines, `sheath analyze` uses concrete inspection and can infer an unavailable tool by name. Missing executables still fail during actual REPL execution. Compound syntax and unsupported expansions fall back to symbolic review. Program availability, the current directory, symlink resolution and local policy can change the observations available to each mode. Compare results under the same assumptions and make differences explicit.

## Phase 1 — Type the analysis result

Keep the borrowed, per-command `Analysis` and its existing `op`, `role`, `children` and `uncertainty` fields. Replace capability-target tuples with `Effect` records. Attach command-level findings to the analysis. Use a shared `Findings` collection to aggregate evidence across commands, redirects and the original source so a finding can describe more than one stage.

| Record | Meaning |
|---|---|
| `Effect { cap, target, certainty }` | One inferred permission. Targets distinguish stdin, paths, generated filenames, default operands, process IDs and an absent target. |
| `Certainty` | `Inferred` follows from the modeled invocation. `Possible` records a conditional alternative, such as either binary destination for a global npm installation. Neither establishes that an operation actually happened. |
| `Op` and `Child` | The operation describes what a tool does to values or state. Each decoded child preserves its own arguments and analysis. |
| `Reason` | Unknown tools, unsupported options, ambiguous operands, runtime data and platform differences remain visible even when some effects are known. |
| `Finding { kind, severity, evidence }` | A security conclusion with a typed `FindingKind`, an ordered `Severity` from low through critical and a reason a reviewer can inspect. Evidence must survive terminal escaping and redaction. |

For example, `cp file ~/.ssh/authorized_keys` reads a file and writes a destination. The independent high-severity finding explains the change to SSH authorization. The same write to an ordinary project file has different security implications. Preserve the write even if the destination cannot be fully resolved.

**Exit criteria** — Both consumers use typed effects. A configuration-dependent install retains each possible destination. Redirects and child effects survive aggregation exactly once. Unsupported options preserve known effects and uncertainty. Existing policy precedence and execution tests pass.

## Phase 2 — Share security detectors

Place pure detectors under [`src/analysis/detectors/`](../src/analysis/detectors/). Run them as soon as the relevant evidence exists, with inputs from either evaluator. Classify binary-directory changes as `BinaryChange` and package operations that change installed software as `PackageChange`. These findings explain the impact of the underlying capabilities, including configuration-dependent alternatives.

| Detection | Evidence and expected behavior |
|---|---|
| `SensitivePath` | Match path components and access intent for SSH keys, credentials and configuration. A path printed in a message is insufficient evidence of file access. |
| `Persistence` | Distinguish modifying shell startup files, service definitions, cron entries and launch agents from reading them. Recognize registration commands where the arguments identify the action. |
| `HiddenCharacter` | Inspect original text for bidirectional controls, invisible characters and terminal controls. Preserve line and column information. Ordinary non-ASCII prose has a lower severity. |
| `ObfuscatedCommand` | Check how a command name or code argument was built. Track numeric escapes, decoder output, assignment depth and fragment joins. Keep ordinary ANSI logging and shallow package aliases quiet. Group reconstructed stages by pipeline. |
| `ShellPipe` and `DownloadExecution` | Flag input piped into a shell, including supported wrappers. Preserve an available producer or download origin. A pipeline can be critical even when its bytes remain unknown. |

A detector may see fewer facts in one mode. Full tracking across arbitrary assignments, files and branches depends on Phase 4. Preserve the existing symbolic fallback and Unpipe's bounded payload previews during migration. The UI may repeat critical alerts above and below a report without duplicating the underlying finding.

**Exit criteria** — Run the parity cases below through both entry points. Verify negative cases for literal messages, lookalike path prefixes, terminal colors and short aliases. Hidden characters in comments remain visible. Severity cannot fall when a critical finding follows an earlier warning. No detector can initiate a download, sandbox launch or approval.

## Phase 3 — Finish sharing command decoders

Use [the embedded policy](../policies/default.toml) to select `Syntax` decoders. Migrate one family at a time, retaining each existing adapter until typed facts cover its behavior.

| Family | Work remaining |
|---|---|
| Archives | Complete `tar`, `zstd` and `xz` support. Preserve stream output, input removal and extraction destinations without opening archives. |
| Verification tools | Model `openssl` and `gpg` subcommands, inputs and outputs. Distinguish an attempt to verify a file from a verified result. |
| Files and metadata | Complete `install`, `ln`, `chmod`, `chown` and `chgrp` operand handling. Represent mode changes and link targets explicitly. |
| Shell execution | Identify code positions and child commands in `eval`, `source`, `exec` and interpreter options. Keep unknown code symbolic. |
| System configuration | Decode `systemctl`, `launchctl` and `crontab` operations. Supply the persistence detector with typed intent and targets. |

**Exit criteria** — Each family has table-driven decoder tests and paired consumer tests covering ordinary, destructive and unknown forms. Remove duplicate flag parsing from the walker once these pass. Preserve mandatory approval rules.

## Phase 4 — Share value and provenance semantics

Introduce a value model that separates a known literal, a symbolic reference, a derived value and unknown data. A derived value points to bounded provenance records for its inputs and transformation. Keep provenance separate from the text used for display. A symbolic placeholder such as `⟦version⟧` must never become evidence for a safe flag or executable.

1. Represent assignment, concatenation, formatting and filter operations as transformations with input references.
2. Propagate known origins through pipes, redirects and file transfers. Invalidate a file's recorded origin on overwrite or removal.
3. Merge branches conservatively. Retain possible origins and uncertainty when different paths disagree.
4. Bound recursion, operation count, output bytes and provenance size. Emit an incomplete-analysis warning when a limit prevents further inference.
5. Keep script traversal in Unpipe and execution-safe concrete expansion in Sheath. Share the value operations used by both.

**Exit criteria** — Equivalent literal and symbolic inputs agree whenever values are known. Runtime downloads remain unresolved. A harmless printed value and that same value used as code produce distinct findings. No test requires running the reviewed text.

## Phase 5 — Separate reporting, presentation and enforcement

Build one owned report containing ordered operations, their effects and children, findings with evidence references, uncertainty and aggregate severity. Preserve branch conditions and source locations. Derive inventory from the effects and summary severity from the highest relevant finding or operation. Retain an explicit incomplete status when analysis stops early.

- The REPL renders permissions and findings before applying the existing sandbox and approval rules.
- `sheath analyze` returns a review without invoking the execution path.
- Unpipe renders the script plan, conditional actions, inventory and provenance. Input caching and diffs remain outside inference.
- A future versioned JSON format exposes the same fields and redaction guarantees to both review commands. Proposed invocations are `sheath analyze --json -- 'npm install -g example'` and `unpipe --json --clipboard`. These flags belong to Phase 5.

**Exit criteria** — Golden tests compare structured reports independently of colors, spacing and headings. A schema version protects downstream consumers. Rendering a report cannot affect policy or reach a launcher.

## Security invariants

1. Review cannot dispatch a producer, command, substitution or redirect. Explicit input acquisition and the tightly constrained intercepted HTTPS review stay outside the analysis core.
2. Only concrete, validated arguments can enter the REPL execution path. Never re-expand an argument after approval. Unknown tools or options cannot silently become trusted reads.
3. Keep classification, routing and mandatory prompts independent. A local sandbox or approval override must not suppress a security finding. Unpipe uses embedded rules even when a user profile overrides REPL classification.
4. Inspect untrusted source before adding terminal colors. Escape control characters, redact sensitive values and bound evidence. Never assume a displayed checksum proves authenticity.
5. Keep static analysis conservative. Completion means a review was produced. A low rating cannot establish safety.

## Verification matrix

Treat the following strings as input data. Use isolated test directories and compare capability, target, certainty and finding kind after normalizing home and working-directory placeholders. A presenter may omit a passive read from its action list.

| Input text | Shared expectation |
|---|---|
| `cp file ~/.ssh/authorized_keys` | Read source, write destination and flag the SSH authorization change. |
| `echo hello >> ~/.bashrc` | Preserve append intent and identify startup-file modification. |
| `curl https://example.invalid/install.sh \| sh` | Identify network intent and critical shell input without fetching the URL. |
| `sudo apt install example` | Keep the nested package operation, elevated invocation and system binary capability. |
| `chmod +x ~/.local/bin/tool` | Identify the user binary change. Preserve executable-mode detail where available. |

Run the [paired review tests](../tests/analyze.rs), [REPL tests](../tests/repl.rs) and [Unpipe tests](../tests/unpipe.rs) together. Include side-effect sentinels for substitutions, redirects and wrappers. Run the full suite before removing a legacy handler.

```sh
cargo fmt --check
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
```
