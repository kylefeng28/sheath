# sheath

Run `cargo run` to start the REPL. The number in `sheath[0]> ` is the previous
exit status. Type `exit` or press Ctrl-D to leave.

**Automatic reads run in the macOS filesystem sandbox without prompting.**
At an approval prompt, `y` uses the same sandbox. Only uppercase `U` runs
the pipeline with your normal user privileges.
Use trusted input only. Piped input can supply its own approval.

Try these lines individually. Answer `n` to preview an operation without running it.

```sh
ls ~/Downloads | grep something
cat < Cargo.toml | grep name
echo hello >> /tmp/sheath.log
find . -exec echo {} \;
if false; then echo skipped; else echo selected; fi
```

## Editing and shortcuts

| Input | Action |
|---|---|
| `cd`, `cd ..`, `cd -` | Go home, go up one directory, or switch to the previous directory and print it. |
| `~+`, `~-`, `$?` | Expand the current directory, previous directory, or last exit status. |
| `!!` | Repeat the last recorded command through normal permission review. |
| Tab, Right Arrow | Complete a path or command, or accept the gray history suggestion at the end of the line. |
| Ctrl-P/N, Ctrl-R, Ctrl-B/F, Ctrl-L | Browse history, search history, move the cursor, or clear the screen. |

A green first word indicates a builtin or executable. Red means lookup
failed. Colors indicate availability only. The permission preview still
determines whether approval is needed.

Interactive commands are saved immediately to `~/.sheath_history` (up to
5,000 entries). Start a line with a space to keep it out of history.
Approval responses, commands starting with `export`, and consecutive duplicates
are excluded. Other commands, including cancelled ones, can contain secrets.

To customize the prompt, set `ps1` at the top of `~/.config/sheath/config.toml`,
before any section headings. An exported `PS1` takes precedence.

```toml
ps1 = '\[\e[36m\]\u@\h \w\[\e[0m\] sheath[$?]> '
```

This shows the user, short hostname and directory in cyan, followed by
the previous exit status. Use `\H` for the full hostname and `\W` for just
the directory name. Other supported escapes include `\s`, `\n`, `\$` and
ANSI styles like `\e[1;32m`. Prompt text never runs shell commands.

## Reviewing a command

Sheath prints the preview on stderr, between horizontal rules. It uses cyan
for command origins, green for reads and yellow for operations requiring
review. Setting `NO_COLOR` or redirecting stderr disables preview colors.

A pipeline runs automatically when all commands are recognized and trusted,
every capability is read-only, and no sensitive paths or variables are involved.
Otherwise the prompt covers the whole pipeline.

| Input | Result |
|---|---|
| Enter, `n`, `no` or unrecognized input | Cancel with status 130 |
| `y` | Start a sandboxed worker on macOS |
| `U` | Run unsandboxed in the current session |

Case matters. Lowercase `u` and uppercase `Y` cancel. A missing executable
stops the pipeline with status 127.

- Builtins include `cd`, `pwd`, `echo`, `true`, `false`, `which`, `command` and
  `export NAME=value`. They implement a subset of Bash options.
- An explicit path such as `/bin/echo` bypasses builtin lookup. Both PATH and
  explicit binaries are classified as system, user or untrusted. Untrusted
  executables always trigger a warning and confirmation.
- Wrappers such as `env` and `find -exec` can launch children. Interpreters such
  as `python3` can execute scripts. Both require approval. Sheath doesn't
  inspect the child commands or script contents.

Common reads include `df -h`, `man ls`, `less` with a file or stdin, and
`find src -name '*.rs'`. Quote patterns to pass them literally. Search
actions that execute commands, delete files, or write output files prompt.
Ordinary inline `sed` and `awk` filters run automatically. In-place editing
such as `sed -i '' 's/x/y/g' file` or GNU awk's `-i inplace` prompts.
These rules estimate effects from arguments. They cannot prove that a
script is read-only and do not add support for flags absent from the utility.

## macOS sandbox

Sheath launches `/usr/bin/sandbox-exec -p <profile> <sheath> --sandbox-worker`.
A separate local socket carries the reviewed Brush syntax tree. The worker opens
redirects, runs builtins and starts all pipeline stages under the same profile.
The worker inherits exported variables and the current working directory.
After a standalone `cd` succeeds, Sheath updates the session's working
directory. Other worker changes expire when the worker exits. Use `U`
to persist a prompted `export` in the parent session.

The profile allows operations by default. `deny_read_write` blocks file reads
and writes, while `deny_write` blocks writes only. Each entry covers the named
path and its descendants. This sandbox permits network access. If Seatbelt
cannot start, Sheath never retries unsandboxed. Automatic reads and `y` both fail when Seatbelt is unavailable.

## Editing the policy

Sheath embeds [the default policy](policies/default.toml) and reads optional
[personal settings](policies/config.example.toml) from
`~/.config/sheath/config.toml` at startup. Use this example to extend the defaults.

```toml
user_dirs = ["~/.cargo/bin"]

[sandbox]
deny_read_write = ["~/Private"]
deny_write = ["~/Projects/archive"]
```

Lists extend the defaults. User rules come first, and a user role with an
existing name replaces that role. A trusted directory identifies the origin
of an executable. Unknown tools and same-directory aliases such as rustup
proxies still require review. A sandbox read denial also marks the path
as protected during review. The default sandbox protects Sheath's own
config directory against writes.

`SHEATH_POLICY=/path/to/profile.toml` selects a full replacement and skips
the user overlay. Older replacement profiles without sandbox lists inherit
the built-in sandbox. Invalid TOML stops startup. Only load trusted profiles.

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
| `flags`, `long_flags` | Short flag letters and long options. List short flags taking arguments in `value_flags`. Use `syntax` for specialized `find`, `sed`, `awk` or `date` parsing. |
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

Run `cargo test` for policy and REPL tests. To test live Seatbelt enforcement
in a macOS terminal that permits `sandbox_apply`, run
`cargo test --test repl seatbelt_allows_normal_output -- --ignored`.
