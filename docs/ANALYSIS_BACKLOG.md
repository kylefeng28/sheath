# Shared analysis backlog

Start with **A2**. The [architecture and regression contract](UNIFIED_ANALYSIS.md) covers phases 1–9. This board tracks follow-up work shared by `sheath analyze` and `unpipe`. Keep the IDs stable. When closing an item, add the commit and the regression test that protects it.

| ID | Status | Work | Estimated engineering time |
|---|---|---|---|
| A1 | Done in `0c2955b` | Derive execution findings, actions and inventory from one observation model | 2–4 hours |
| A2 | Reproduced | Preserve evidence for every executable child in one command | 1–2 hours after A1 |
| A3 | Reproduced | Retain explicit runtime paths in supported wrappers | 2–4 hours independently |

Estimates include regression tests and local verification. A2 and A3 are behavior changes. Keep them separate from the A1 migration.

## A1 — One source for execution evidence

**Why** — In the Claude installer, a runtime-dependent `exec` operand had a matching prior write. The analyzer emitted a critical action while the inventory reported zero executions. Commit `6d7e1f9` fixed that case. Commit `0c2955b` replaced the [walker](../src/analysis/review/flow/execution.rs)'s separate `Hit` and `ExecutedFile` records with shared [execution observations](../src/analysis/detectors/execution.rs).

### Execution model

The walker captures each use while it knows which writes preceded it. These internal types are omitted from version 1 JSON.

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

### Regression coverage

- [`execution_observations_keep_findings_and_inventory_in_sync`](../tests/differential.rs) checks both reviewers for runtime inline code, exact file streams, later writes and mode changes.
- [`exec_keeps_a_runtime_path_when_the_child_cannot_be_decoded`](../tests/differential.rs) checks the critical finding and starred symbolic path together.
- [`reconciliation_keeps_execution_origin_when_the_path_is_private`](../src/analysis/report/reconcile.rs) checks that redaction hides the path while preserving provenance, runtime dependence and uncertainty.
- [`written_content_reaching_execution_is_critical_in_both_reviews`](../tests/provenance.rs) traces findings back to the originating write.

## A2 — Attribute every child finding

At `6d7e1f9`, the inventory includes both paths below, but only the first child has a `written_execution` finding. After A1 the walker retains all observations, but `check_execution` still selects the first finding with `find_map`. Attach the correct finding and provenance to each child, while deduplicating the summary.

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
