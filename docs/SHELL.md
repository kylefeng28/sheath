# sheath

Run `cargo run` to start the REPL. Type `exit` or press Ctrl-D to leave.

**Commands run with your normal user privileges.** This prototype estimates
permissions from syntax and asks for approval. It does not enforce filesystem
or network restrictions. Use trusted input only. The REPL reads approvals
from the same stdin as commands, so piped input can supply its own approval.

Try these one at a time.

```sh
ls ~/Downloads | grep something
cat < Cargo.toml | grep name
ls ~/Downloads | grep something > /tmp/a.txt
ping 8.8.8.8
uname
```

Sheath looks up every executable in PATH and prints the whole pipeline to
stderr before starting it. Recognized read-only commands run immediately.
A write, network request, unknown executable in PATH, or unsupported option
requires one approval for the entire pipeline. Only `y` or `Y` approves.
Missing commands stop the pipeline.

The initial rules in `src/policy.rs` recognize a subset of system utilities
and flags. Executables outside system directories are treated as unknown
except for Homebrew's GNU grep directory on Apple Silicon. The preview uses
the paths as typed. It cannot predict implicit file accesses, resolve symlinks
securely, or guarantee which executable will run if PATH contents change.

One input line can contain a simple command or a foreground pipeline, with
`<` on the first stage and `>` on the last. Use plain words, fully quoted
arguments, or unquoted `~/` paths. Unsupported forms include command lists,
substitutions, variables, globs, background jobs, and append redirects.

Run `cargo test` for policy and REPL tests.
