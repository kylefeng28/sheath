# Real installer regression tests

Run `python3 reference/runner.py check` from the repo root. This Python suite runs separately from `cargo test`. It needs Python 3.9+, Cargo and cached Rust dependencies. Use `--binary /path/to/unpipe` to skip the offline build.

The default matrix runs `darwin-arm64`, `linux-x86`, `linux-x86_64` and `linux-aarch64` on any host. Repeat `--platform` to select a subset or try a new target.

```sh
python3 reference/runner.py check --platform linux-aarch64 --platform darwin-arm64
python3 reference/runner.py check --platform linux-riscv64
python3 reference/runner.py update --platform linux-riscv64
```

Review the generated reports before accepting a new platform. Add it to `PLATFORMS` in [runner.py](runner.py) to include it in future default checks. The runner passes the OS and architecture to unpipe and verifies the reported target. Architecture is the literal response to `uname -m`. Some installers reject `x86` but support `x86_64`. Other probes such as libc detection can remain unresolved.

1. **Check** verifies the pinned bytes, builds unpipe and passes each installer to `unpipe --inventory -` on stdin. It saves current reports in `target/unpipe-reports/<os>-<arch>/` and prints unified diffs against [snapshots](snapshots). Exit codes are 0 for a match, 1 for differences or missing baselines and 2 for errors.
2. **Review** risk levels, actions, warnings, unresolved commands and inventory changes. A matching snapshot records current behavior, including false positives and analysis limits. It provides no assurance that the installer is safe.
3. **Accept** intentional changes with `python3 reference/runner.py update`. Inspect `git diff -- reference/snapshots` before committing. For a new target inspect the current reports first, then add the new snapshot directory. Each target has its own baseline because platform branches affect analysis.

The runner uses an empty working directory, a temporary home, no inherited environment and no colors. It strips trailing whitespace while preserving action order, paths and severity. It never runs installer commands or invokes unpipe's URL cache.

The initial `darwin-arm64` reports for Codex, Hermes, mise, Pi-hole, rustup and uv already contain “Analysis limit reached”. Review changes to those warnings alongside any added or missing actions.

## Refresh upstream inputs separately

1. Edit the source URLs in [urls.json](urls.json) to add or change a source.
2. Run `python3 reference/runner.py refresh` with curl and network access. This fetches every URL over HTTPS, validates the entire batch before replacing files and updates [manifest.json](manifest.json). It leaves snapshots alone.
3. Run `python3 reference/runner.py verify` for an offline integrity check. Inspect `git diff -- reference` for upstream changes.
4. Run `python3 reference/runner.py check`, review the differences and update the affected baselines. Commit inputs, manifest and reviewed snapshots together. The default update covers all four targets.

SHA-256 covers the original bytes of each non-executable `*-install.sh` fixture. Initial UTC timestamps come from the supplied files' modification times. Refresh records the local download time. These timestamps do not indicate upstream publication dates. Checksums detect local drift and do not authenticate upstream publishers.
