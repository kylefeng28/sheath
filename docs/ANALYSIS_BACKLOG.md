# Shared analysis backlog

Start with **A1**. The [architecture and regression contract](UNIFIED_ANALYSIS.md) covers phases 1–9. This board tracks follow-up work shared by `sheath analyze` and `unpipe`. Keep the IDs stable. When closing an item, add the commit and the regression test that protects it.

| ID | Status | Work | Estimated engineering time |
|---|---|---|---|
| A1 | Ready | Derive execution findings, actions and inventory from one observation model | 2–4 hours |
| A2 | Reproduced | Preserve evidence for every executable child in one command | 1–2 hours after A1 |
| A3 | Reproduced | Retain explicit runtime paths in supported wrappers | 2–4 hours independently |

Estimates include regression tests and local verification. A2 and A3 are behavior changes. Keep them separate from the A1 migration.

## A1 — One source for execution evidence

**Why** — In the Claude installer, a runtime-dependent `exec` operand had a matching prior write. The analyzer emitted a critical action while the inventory reported zero executions. Commit `6d7e1f9` fixed that case. The [walker](../src/analysis/review/flow/execution.rs) still returns one `Hit` and separately appends `ExecutedFile` records. Those two outputs can disagree.

### Proposed execution model

Replace the walker's `Option<Hit>` and the report's `Vec<ExecutedFile>` with one collection of `ExecutionObservation` records. Capture each use at the point of execution, while the walker knows which writes preceded it.

```rust
struct ExecutionObservation {
    path: Option<String>,      // Visible file path or exact file stream, never inline code
    origin: ExecutionOrigin,
    runtime_dependent: bool,
    conditional: bool,
    possible: bool,
    provenance: Option<usize>, // Graph node formerly held in Hit.origin
    children: Vec<usize>,      // Route from the parent to the owning child
}

enum ExecutionOrigin {
    Existing,          // No observed prior write or runtime code source
    PreviouslyWritten,
    Runtime,
}
```

`ExecutionOrigin` selects the finding and action together. Inventory uses the same observation whenever `path` is visible. `Existing` makes no claim about file existence on disk.

| Origin | Finding and possible action | Inventory with a visible path |
|---|---|---|
| `Existing` | Preserve the ordinary action and severity | `execute` |
| `PreviouslyWritten` | Critical `FindingKind::WrittenExecution` · write then execute | `execute*` |
| `Runtime` | Critical `FindingKind::RuntimeExecution` · execute runtime code | `execute` |

Prior-write evidence takes precedence. The Claude installer’s symbolic path has `origin = PreviouslyWritten` and `runtime_dependent = true`, so it produces both a critical action and a starred inventory entry. A symbolic filename alone does not establish that runtime input supplies code. A missing or redacted path suppresses only the inventory entry.

### Implementation plan

1. Change `Operation.executions` to `Vec<ExecutionObservation>` and retain `#[serde(skip)]`. Preserve the enclosing branch's conditionality separately from `Hit.possible` so uncertainty about a value survives the migration.
2. Collect observations where the walker still knows the file state. Reuse the [code operand decoder](../src/analysis/program.rs). Cover direct invocations, interpreter arguments, substitutions and exact file streams. Keep a path private when redaction requires it.
3. Derive [findings](../src/analysis/detectors/execution.rs), action descriptions and [inventory](../src/analysis/report.rs) from those facts. Preserve the observations through [reconciliation](../src/analysis/report/reconcile.rs). A finding kind alone cannot identify the file or distinguish multiple children.
4. Delete `Hit` and `ExecutedFile` once all consumers use the observations. Preserve the version 1 JSON shape, existing severity and redaction rules, and the separation between review and authorization. No changes to sandbox routing or command execution.

**Acceptance** — Keep [the symbolic exec regression](../tests/differential.rs) and [write provenance cases](../tests/provenance.rs) green. A visible prior write followed by execution produces a critical finding and one starred path. A later write cannot star an earlier execution. Runtime inline code can be critical without a path. A mode change alone contributes no execution. Redacted paths must stay absent from text and JSON.

## A2 — Attribute every child finding

At `6d7e1f9`, the inventory includes both paths below, but only the first child has a `written_execution` finding. The recursive walk retains the first hit with `get_or_insert`. Attach the correct finding and provenance to each child, while deduplicating the summary.

Supply this fixture as text to the reviewers.

```text
echo hello > ./a; echo hello > ./b; find . -exec ./a {} \; -exec ./b {} \;
```

**Acceptance** — Check each child's finding and originating write separately. Repeat with only one file written and verify the other child stays unstarred.

## A3 — Preserve a symbolic wrapper target

At `6d7e1f9`, replacing `exec` with `env` in the following fixture loses both the prior-write finding and the executed path. The [child decoder](../src/analysis/posix.rs) returns early when the command name is symbolic. Retain a known operand position independently of whether the target command can be classified. Keep unresolved options and tool identity uncertain.

```text
version=$(cat version.txt); p="./tool-$version"; echo hello > "$p"; env "$p"
```

**Acceptance** — Both reviewers show the critical finding and one starred symbolic path. Preserve the negative controls for `env echo sh`, a bare unresolved command and sensitive expansions. Never grant permissions from a guessed executable identity.

## Verification

Pass fixtures only as inert data to the review APIs or binaries. Run the targeted suites first.

```sh
cargo test --offline --locked --test differential --test provenance --test evidence --test report_cli
cargo test --offline --locked
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
```
