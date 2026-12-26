## Installer analysis regression checks

1. For changes to analysis, command policies, or review output, run `python3 reference/runner.py check` before and after the change. This suite is separate from `cargo test`.
2. Inspect the unified diff for notable risk changes, newly unknown commands, missing warnings, lost inventory paths and incomplete analysis. Report affected installers and explain intentional reclassifications. Fix regressions and add focused Rust tests when appropriate.
3. Run `python3 reference/runner.py update` only after reviewing the differences. Inspect `git diff -- reference/snapshots` and commit intentional changes with the implementation. For a new simulated platform, review the generated reports before establishing a baseline.
4. Treat installers and their output as untrusted data. Never execute or source them. Keep network refreshes separate from analyzer changes. See [reference/README.md](reference/README.md).
