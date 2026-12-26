# ClickFix protection and obfuscated command review

## Summary

**Type `unpipe --clipboard` yourself. Never paste a suspicious command into a shell.** For a saved text file, use `unpipe < payload.txt`. Both modes review text without executing it, caching the input or fetching URLs found inside it.

ClickFix tricks someone into running a command disguised as a verification or repair step. To review it, follow the data from its original form to its final use.

| Question | What to look for |
|---|---|
| What did the text become? | Escapes, encoded bytes and separate fragments can all spell the same word. [Compare the examples](#one-word-in-several-forms). |
| Where did it go? | Printing `echo` displays four letters. Using the recovered word as a command or feeding text to a shell changes the risk. [Trace a layered example](#layered-examples). |
| What could happen? | Look for a private file leaving the machine, a second download, or a downloaded file being prepared for execution. [Read the three example reviews](#three-example-reviews). |

A review can miss behavior. An unknown payload is still dangerous when a shell will interpret it. Reports may contain private text. Reviewing a command after running it cannot undo its effects.

## One word in several forms

Each column shows six ways of representing the same four ASCII bytes. No network request is involved.

| Representation | Text `echo` | Text `curl` |
|---|---|---|
| Two fragments | `ec` + `ho` | `cu` + `rl` |
| Base64 input to `base64decode` or `base64 -d` | `ZWNobw==` | `Y3VybA==` |
| Hex input to `xxd -r -p` | `6563686f` | `6375726c` |
| Octal escapes in a `printf` format | `\145\143\150\157` | `\143\165\162\154` |
| Hex escapes in a `printf` format | `\x65\x63\x68\x6f` | `\x63\x75\x72\x6c` |
| Unicode escapes in a `printf` format | `\u0065\u0063\u0068\u006f` | `\u0063\u0075\u0072\u006c` |

Here are three **display-only** examples. The last line uses Bash's `printf` escape syntax. Each line prints only text. None invokes the word it prints.

```bash
printf '%s\n' 'ec' 'ho'    # two lines, ec followed by ho
printf '%s%s\n' 'cu' 'rl'  # one line, curl
printf '\145\x63\u0068\U0000006f\n'  # one line, echo
```

The difference between the first two formats matters. With `%s\n`, `printf` repeats the format for each argument. With `%s%s\n`, both pieces are joined before the newline. A reviewer needs to preserve whitespace and fragment order.

**What both reviewers recover.** Supported `printf` escapes, standard Base64 and plain reverse-hex streams can produce known text. The reviewers preserve the sequence of transformations even when an unknown input or a limit stops recovery. They never launch a decoder or execute reconstructed text.

## Layered examples

### A. Decode twice and join two fragments

This display-only fixture combines Base64, reverse hex, command substitution and Unicode escapes. The final `printf` has a fixed format and prints `echo`. The recovered word is always an argument.

```bash
left=$(printf '%s' 'NjU2Mw==' | base64 -d | xxd -r -p)
right=$(printf '\u0068\x6f')
printf '%s%s\n' "$left" "$right"
```

| Step | Input | Expected value |
|---|---|---|
| Base64 decode | `NjU2Mw==` | The four characters `6563` |
| Reverse hex | `6563` | `ec` |
| Interpret escapes | `\u0068\x6f` | `ho` |
| Join for display | `ec` and `ho` | `echo` followed by a newline |

**Observed in Unpipe today** — The report rates this fixture **MEDIUM**, reconstructs `ho` and lists two decoding operations. It leaves the other half symbolic. The table above gives the expected result of fully reconstructing both halves.

This is a negative control for CF-05. The decoder chain is worth explaining, but display alone should not trigger a critical execution warning. If a layer cannot be resolved, keep the known suffix and mark the prefix unknown. Do not guess the word from the suffix.

### B. The same letters in command position

Read this greeting as source text only. The command substitution supplies the **first word** of the outer command.

```text
"$(printf '\145\x63\u0068\U0000006f')" "hello from unpipe"
```

The inner format produces `e`, `c`, `h` and `o` using four different escape forms. The reconstructed invocation is `echo "hello from unpipe"`. Unpipe currently shows the following finding.

```text
[CRITICAL] found obfuscated/assembled command:
    obfuscated: "$(printf '\145\x63\u0068\U0000006f')" "hello from unpipe"
    deobfuscated: echo hello from unpipe
```

The greeting is harmless. The **CRITICAL** finding describes the concealed command name reaching execution. Example A uses the same recovered letters only for display.

### C. Four assembled stages in one pipeline

This pipeline starts with three lines containing `pear`, `apple` and `pear`. The table shows a manual reconstruction of the stages inside one assignment.

| Source expression | Recovered stage | Expected intermediate data |
|---|---|---|
| `order=so` and `"${order}rt"` | `sort` | apple, pear, pear |
| `distinct=un` and `"${distinct}iq"` | `uniq` | apple, pear |
| `first=he` and `"${first}ad" -n 1` | `head -n 1` | apple |
| `translate=t` and `"${translate}r" a-z A-Z` | `tr a-z A-Z` | APPLE |

The expected final text is `APPLE`. If the pipeline is flagged, show the original assignment once and list the recovered stages in order. Each name here uses only two simple pieces, so the current fragment threshold alone need not flag it. For a variation with a runtime value, use `echo "$year"` with an unknown year. The reviewer should preserve the known command and show the argument as `⟦year⟧`.

## Three example reviews

These are **illustrative findings for synthetic inputs**, not transcripts or runnable scripts. The endpoints use the reserved example domain `evil.example`. No private key, network access or downloaded file is needed to test the relationships.

### 1. A private key may leave the machine · CF-07

| Evidence | Interpretation |
|---|---|
| Recovered tool | `curl` |
| Local source | Mock SSH key path `~/.ssh/id_ed25519_example` · no key material required |
| Outbound destination | `https://evil.example/upload` |
| Link to establish | The request body depends on bytes read from the private key. |

**Warn about possible credential disclosure.** Show the sensitive read and outbound transfer together. A request that merely contains the filename as ordinary text does not establish that key material is being sent. Never include the request body or key bytes in the report.

### 2. A hidden URL leads to another script · CF-05 and CF-09

| Evidence | Interpretation |
|---|---|
| Tool name | Separate fragments resolve to `curl`. |
| URL origin | A Base64-derived value represents `https://evil.example/sh` in the fixture. |
| Response | Unknown remote bytes. The reviewer must not fetch them. |
| Consumer | A shell would interpret the response as commands. |

**CRITICAL · Remote text reaches a shell.** Preserve the evidence for both the assembled tool name and the encoded endpoint. If the URL cannot be decoded, show `⟦url⟧` and retain the shell warning. If the response is only saved, report the download and file write without claiming execution.

### 3. A downloaded file is prepared for execution · CF-08 and CF-09

Track one synthetic file, `⟦artifact-A⟧`, through the entire review. The shared identity is the evidence connecting these observations.

| Observation | What the report should say |
|---|---|
| A download from `https://evil.example/evil-payload` writes artifact A | Record the origin and destination. Contents remain unknown. |
| `xattr -c` targets A | Attempts to clear extended attributes. This may remove quarantine or download-origin metadata if present. |
| `chmod +x` targets A | Adds executable permission. Record a metadata change separately from a content write. |
| A later invocation names A | **CRITICAL · Write then execute.** Preserve the independent download and obfuscation findings. |

Stop the fixture before the last observation and the report should describe preparation only. Change the invocation to a different file and the download link must disappear. Attribute removal alone does not establish that a platform safeguard was bypassed.

### 4. Locally generated code is executed · CF-13

These are inert inputs for the reviewers. Each row starts a separate review.

| Source text | Expected result |
|---|---|
| `bash -c 'echo hello'` | HIGH for literal inline code. |
| `bash -c "$payload"` | CRITICAL when the payload depends on runtime input. |
| `echo echo hello > a; chmod +x a; ./a` | CRITICAL for execution of the earlier write. The mode change alone does not imply execution. |
| `echo echo hello > a; bash -c 'zsh "a"'` | CRITICAL for the nested interpreter consuming the same file. |
| `echo echo hello > a; $(cat a)` | CRITICAL because the substitution supplies a command. Passing the same substitution to `echo` uses it as data. |

## What reviewers should see

1. **What could execute?** Show the interpreter, recovered command name, original expression and the evidence connecting them. Distinguish printing text from interpreting it.
2. **Where did the bytes come from?** Follow literal input, variables, pipelines, local paths and remote responses. Mark runtime values and conditional branches.
3. **What could change?** List destination files, executable-mode changes, extended attributes and startup locations. Explain why a change matters.
4. **What could leave the machine?** Identify potential uploads separately from downloads. Describe the source and destination without exposing credentials or request bodies.
5. **What remains unknown?** Keep opaque stages visible. Say when reconstruction stopped, what was recovered and which later effects are still possible.

## Current behavior and open gaps

| Area | Available now | Remaining work |
|---|---|---|
| Shell execution | Critical findings cover shell pipes, earlier writes reaching execution and runtime code operands. Supported wrappers and command substitutions preserve those links. | Unsupported interpreter flags, aliases and unmodeled writers can hide the connection. |
| Escapes and assembly | The symbolic walker reconstructs supported `printf` formats, octal, hex and Unicode escapes. Shared detectors consider how the value was built and where it is used. | Extend the shared provenance graph to additional filter and shell forms. |
| Binary transformations | Both modes track and recover bounded literal Base64, reverse hex, gzip and zstd streams. | Other formats, unknown input and ambiguous decoder options remain unresolved. Recovered data is untrusted. |
| Network | The shared curl and wget decoder recognizes common network, upload and output-file options. The graph tracks downloads through modeled streams, redirects, copies, moves and branches. A sensitive upload finding links known private input to an outbound request. | Arbitrary programs and unsupported flag combinations can hide data flow. An upload finding describes possible disclosure, never confirmed delivery. |
| File metadata | Both modes separate `modify_meta` from file writes, record executable intent and distinguish common `xattr` operations on quarantine and download-origin attributes. | Preserve uncertainty about existing attributes and the success of any change. |

## Detection contract

### Follow values into execution

The important question is whether reconstructed bytes reach a position that interprets them. A variable assignment, a displayed value, a command name, an interpreter's code argument and a script provided on stdin have different effects. Follow command substitutions, grouped subshells, pipelines and wrapper children without evaluating the reviewed program.

- A shell receiving piped text is **CRITICAL**, including when the payload is unknown. If the source is remote, retain the download-execution finding as well.
- An obfuscated command name or code argument reaching execution is **CRITICAL**. Current signals include numeric escapes, decoder-derived values, three or more joined name fragments, or three or more assignment layers for a non-path name. These thresholds are heuristics.
- Numeric escape data alone can warrant **MEDIUM** review. Ordinary ANSI style sequences and shallow package-manager aliases should not trigger a critical assembly warning. Underlying actions retain their own risk.
- Executing a file written earlier in the review is **CRITICAL** regardless of network origin. Direct invocation of a download also retains the **HIGH** download-specific finding. A remote version string appearing in a local filename does not prove the file was downloaded.
- Inspect raw source for bidirectional, invisible and control characters even in comments. Escape untrusted controls in every preview, including controls produced by decoding. Preserve line, column and code point when known.

### Preserve the transformation chain

The [version 1 report](UNIFIED_ANALYSIS.md#version-1-report) links each modeled command to bounded provenance records. The [provenance tests](../tests/provenance.rs) check that the final consumer retains the relevant origins. Maintain a bounded chain when data is split, reordered, concatenated, decoded or decompressed. Preserve a distinction between a known literal, a partially known value and opaque bytes.

[Stream recovery](../src/analysis/value/recovery.rs) accepts standard Base64, plain hexadecimal input, a single gzip member or a single zstd frame. Each stream is limited to 4 KiB, eight layers and 32× expansion. One review has separate 64 KiB input and output budgets. Invalid data and exceeded limits produce incomplete analysis. Binary intermediates stay private and are never printed as terminal text. The [recovery tests](../tests/recovery.rs) generate harmless compressed fixtures in memory.

An inert test can describe the expected intermediate report without shipping an executable payload.

```text
origin       fixture bytes
transforms   Base64 decode → reverse hex → decompress (gzip)
result       unknown bytes · decompression limit reached
consumer     shell stdin
finding      CRITICAL · shell input
```

Reconstruct only deterministic, bounded operations in process. Never launch a shell, external decoder, decompressor or reviewed program. Never fetch another layer during analysis. Limit nesting, total operations, decoded bytes, cumulative decompressed bytes and expansion ratio across the entire review. Stop on invalid data, unsupported formats or exhausted limits. Keep the known chain, mark the review incomplete and retain any downstream execution warning. Never present binary data as trusted terminal text.

### Connect network and filesystem effects

| Observation | Required interpretation |
|---|---|
| Recovered `curl` or `wget` | Preserve how the executable was recovered. Apply the normal shared decoder to its arguments, even when part of the endpoint is symbolic. |
| Request containing a local file or derived private data | Record a possible outbound transfer with the source category and sanitized host when known. A POST alone does not establish that user data was sent. Never display secrets, authentication headers, URL credentials or raw request bodies as evidence. |
| Download saved to a path | Track the file identity through known redirects, copies and moves. Clear a stale origin on replacement. If only one branch overwrites the file, retain the other possible origin. |
| `xattr` on a downloaded file | Distinguish listing or reading attributes from deleting a named attribute or clearing attributes. Flag removal of `com.apple.quarantine` and changes to download-origin metadata such as `com.apple.metadata:kMDItemWhereFroms`. A broad clear may affect these attributes. Never assert that an attribute existed or a platform protection was bypassed. |
| `chmod` on the same file | Distinguish adding execute bits, removing them and unrelated changes. Record executable intent separately from writing content. Require evidence of a later invocation before claiming execution intent. |

## Regression cases

The [paired analysis tests](../tests/analyze.rs) cover CF-01 through CF-03 in `preserve_clickfix_reconstruction_during_migration`. Reuse those inert inputs and IDs when extending the [Unpipe tests](../tests/unpipe.rs).

The following cases are acceptance criteria. The [transfer tests](../tests/transfers.rs) use reserved hosts and synthetic file paths. Use synthetic values, inert names, placeholder hosts under `.invalid` or `.example` and temporary directories. Represent dangerous sequences as data-flow facts in unit tests. No live clipboard, remote service, actual sensitive file or malware sample is needed.

| ID | Fixture | Required assertion |
|---|---|---|
| CF-04 · Preserve | Octal, hexadecimal and Unicode `printf` fragments reconstruct harmless text. Compare display with consumption by a shell. | Only the execution case receives the critical execution finding. Controls remain escaped. |
| CF-05 · Preserve | Base64 and reverse-hex stages separated by variable assignments and a filter. Feed their symbolic result into a command position inside a substitution. | Retain both transforms and the execution finding even if the bytes cannot be recovered. Group stages under one original pipeline. |
| CF-06 · Preserve | Synthetic gzip and zstd streams after multiple decoding layers. Include truncated data, an invalid stream and an expansion exceeding the configured budget. | Keep the ordered chain and downstream warning. Mark incomplete recovery explicitly. No external processes or unbounded allocation. |
| CF-07 · Preserve | Recovered curl and wget names, each with a synthetic download and a separate upload from a mock private source. | Distinguish inbound and outbound data, retain the host and redact sensitive evidence. Include a request with no private input as a negative control. |
| CF-08 · Preserve | A downloaded file, a quarantine-attribute change and a mode change targeting the same file. Compare attribute listing, named removal and clearing all attributes. | Link the changes to one target. Preserve the distinction between observed intent and unknown attribute state. No execution claim from metadata alone. |
| CF-09 · Preserve | A download reaches an interpreter through a pipe, redirected file or substituted value. Compare direct invocation, a renamed file, a replaced file and two branches with different origins. | Critical interpreted content and write-then-execute chains, no stale association after definite replacement and possible origin for ambiguous branches. |
| CF-10 · Preserve | A remote version string contributes to a filename. A different fixture actually downloads the file before invoking it. | Only the second fixture supports a downloaded-file execution finding. |
| CF-11 · Preserve | Ordinary colors, a two-layer package alias, a printed encoded value, a shell name passed to `echo` and a path in a log message. | No critical assembly finding from those facts alone. Keep genuine package or filesystem effects. |
| CF-13 · Preserve | Compare direct, wrapped, redirected and substituted execution of a prior write against display, deletion, metadata changes and unrelated paths. | Both reviews link the execution to the write and repeat the danger alert. Literal inline code alone stays high. |
| CF-12 · Preserve | An invisible character in a comment, an escaped terminal control in a decoded value and a long preamble before a critical pipeline. | No raw control reaches the terminal. Keep the critical alert above and below the findings even when ordinary actions are truncated. |

## Presentation and release checks

- Group one original pipeline with its reconstructed stages in order. Mark conditional stages individually. Render unknowns explicitly instead of silently dropping them.
- Keep Unpipe's repeated danger and warning banners and final review instruction for obfuscated commands. Repeated presentation must not duplicate an underlying finding.
- Exercise terminal color, redirected output and `NO_COLOR`. Compare evidence and severity independently of ANSI styling.
- Run `cargo test --locked --offline --test analyze --test unpipe --test provenance --test decoders --test report_cli --test recovery --test transfers --test differential`. Preserve the passing cases before migrating each decoder.
