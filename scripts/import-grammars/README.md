# Offline command grammar pilot

Run `cargo test --offline --locked --lib pinned_pilot` to compare the shared
Rust analyzer with the reviewed subset in [pilot.json](pilot.json). The
fixture is test data. No installer, completion callback or Go code runs.

## Reproduce the fixture

1. Prepare a local directory with two source checkouts named
   [carapace-bin](https://github.com/carapace-sh/carapace-bin/tree/939caa11374568f3d9ad20ee215699d20cd7bc44)
   and [annotations](https://github.com/binpash/annotations/tree/207899df2d8478fd3410b7ec8d28927836ddd73e).
   Use the revisions in [sources.json](sources.json).
2. Run `python3 scripts/import-grammars/audit.py /path/to/parent`. The script
   checks the listed files against their SHA-256 hashes and compares the
   deterministic result with the fixture.
3. For an upstream change, review sources, licenses and lock updates first.
   Pass `--update` to regenerate the fixture, inspect the diff and rerun the
   Rust test. See [NOTICES](NOTICES).

## What can be reused

The reader recognizes a restricted set of literal Cobra root flag registrations
and selected path hints in Go source. Counts below measure those registrations
at the pinned revisions. It does not load a live Carapace specification,
evaluate callbacks, follow inherited flags or infer a complete grammar.

| Command | Registrations | Comparison with shared analysis |
| --- | ---: | --- |
| git | 25 | `-C` takes a directory. Rust applies repeated changes in order and interprets each subcommand. A value for `-c` can affect execution. |
| grep | 49 | PaSh distinguishes pattern text (`-e`) from pattern input (`-f`). Rust handles attached values, `-m`, stdin and the option terminator. Optional color values need separate handling. |
| rg | 107 | `--pre` consumes a string. The grammar cannot establish what program runs. The analyzer retains uncertainty. |
| chmod | Darwin 10, Unix 15 | Both have recursive mode. Permission expressions such as `a+rX` require mode parsing in Rust. |
| dd | Darwin 0, Unix 2 | Multipart callbacks hide the difference between reading `if=` and overwriting `of=`. A future decoder must split only the first equals sign. This remains unresolved. |

Keep the import comparison-only. Flag arity helps locate operands, but a file
completion hint cannot authorize reads, writes, deletion or execution. New
syntax still needs explicit Rust effects, uncertainty tests and review of
installer snapshots before changing permissions.
