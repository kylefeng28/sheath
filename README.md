# sheath

Run `cargo run` to start the REPL. The number in `sheath[0]> ` is the previous
exit status. Type `exit` or press Ctrl-D to leave.

**Commands run with your normal user privileges.** Sheath estimates permissions
from syntax and asks for approval. It does not enforce filesystem or network
restrictions. Use trusted input only. Piped input can supply its own approval.

Try these lines individually. Answer `n` to preview an operation without running it.

```sh
ls ~/Downloads | grep something
cat < Cargo.toml | grep name
echo hello >> /tmp/sheath.log
find . -exec echo {} \;
if false; then echo skipped; else echo selected; fi
```

## Reviewing a command

Sheath prints the preview on stderr, between horizontal rules. It uses cyan
for command origins, green for reads and yellow for operations requiring
review. Setting `NO_COLOR` or redirecting stderr disables preview colors.

A pipeline runs automatically when all commands are recognized and trusted,
every capability is read-only, and no sensitive paths or variables are involved.
Otherwise one `y` or `Y` approves the entire pipeline. Rejection sets status 130.
A missing executable stops the pipeline with status 127.

- Builtins include `cd`, `pwd`, `echo`, `true`, `false`, `which`, `command` and
  `export NAME=value`. They implement a subset of Bash options.
- An explicit path such as `/bin/echo` bypasses builtin lookup. Both PATH and
  explicit binaries are classified as system, user or untrusted. Untrusted
  executables always trigger a warning and confirmation.
- Wrappers such as `env` and `find -exec` can launch children. Interpreters such
  as `python3` can execute scripts. Both require approval. Sheath doesn't
  inspect the child commands or script contents.

## Editing the policy

[policies/default.toml](policies/default.toml) is embedded at build time.
Set `SHEATH_POLICY` to load a complete replacement at startup, for example
`SHEATH_POLICY=policies/default.toml cargo run`. A malformed policy stops startup.
Only use a policy you trust.

The first matching `[[when]]` rule wins. Put specific flags before general
rules. Each rule selects one named role or a direct capability list.
For example, this rule gives a tool the existing read role, skips a search
pattern, and treats subsequent operands as paths.

```toml
[[when]]
tool = ["mygrep"]
role = "read"
flags = "in"
skip = 1
```

| Setting | Meaning |
|---|---|
| `system_dirs`, `user_dirs` | Exact trusted executable directories. Symlinks leaving the directory require review unless a user link resolves under `user_link_roots`, such as Homebrew's Cellar. |
| `protected`, `safe_env` | Direct access under a protected path prompts even for reads. Expanding an unlisted variable prompts and hides argument and target values in the preview. |
| `any_arg`, `first_only` | Match exact arguments, optionally just the first one. |
| `flags`, `long_flags` | Allowed short flag letters and long options without values. Unsupported options prompt. Omitting `flags` applies capabilities to the whole command without inferring paths. |
| `skip`, `default_path`, `destination` | Skip leading operands, infer a missing path, or apply separate capabilities to the last operand. |

Use `read_meta` for metadata, `read_dir` for listings and `read_file` for file
contents. `write_file` includes creation or truncation, `append_file` describes
append intent, and `delete_file` describes removal. Directories use `create_dir`
and `delete_dir`. Other capabilities are `network`, `run_command`, `run_script`
and `set_env`.

These rules describe likely operations. They cannot verify executable identity,
prevent files changing after review, discover every implicit or recursive access,
or filter the environment inherited by programs. Command output, errors, history
and executable names can still reveal sensitive information.

## Shell subset

One line accepts a foreground pipeline with `<` on the first stage and `>` or
`>>` on the last. Single-line `if`/`elif`/`else`/`fi` accepts one pipeline per
condition and branch. Sheath reviews only the selected branch. Declining a
condition cancels the statement.

Brush expands `~`, `~/dir`, `$NAME` and `${NAME}` before review. Double quotes
preserve spaces and single quotes keep text literal. Redirects must expand
to one path. Command substitution, arithmetic, globs, background jobs and
general command lists remain unsupported.

Tab completes commands and filenames. Ctrl-B/F moves backward/forward,
Ctrl-P/N walks session history, Ctrl-L clears the screen, and Ctrl-C cancels
input. Approval answers are excluded from history.

Run `cargo test` for policy and REPL tests.
