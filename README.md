# sheath
A proposed security and sandbox model for interactive shells

See the [information flow policy proposal](docs/INFORMATION_FLOW.md) for planned credential and executable protections.

## Try it

```sh
$ git clone https://github.com/kylefeng28/sheath
$ cargo run
sheath: Ctrl-X Ctrl-P selects a sandbox for one command. Builtins run in the shell.
sheath [0]>
```

<details>
<summary>Click to expand analysis of claude install script (<code>unpipe https://claude.ai/install.sh</code>)</summary>

```sh
sheath [0]> unpipe https://claude.ai/install.sh
── unpipe · Script review ───────────────────────────────
  Source   https://claude.ai/install.sh
  Script   SHA-1 add17f7d094ea6bc01974210a9479510309dc3d4
  History  First review · no previous snapshot
Show the script before going on? [y/N] n
  Host     darwin/arm64
  Risk     CRITICAL    REVIEW ONLY

Warnings
  ! Runtime value from https://downloads.claude.ai/claude-code-releases/latest cannot be resolved statically
  ! Runtime value from https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.json cannot be resolved statically
  ! Runtime value from https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.zst.json cannot be resolved statically

Script messages (untrusted)
  │ Failed to get a valid version from downloads.claude.ai (got unexpected content).
  │ This can happen if the download service is unreachable or not available in your region - see https://www.anthropic.com/supported-countries
  │ Platform darwin-arm64 not found in manifest
  │ Download failed
  │ Checksum verification failed
  │ Setting up Claude Code...
  │ ⟦red⟧Installation was killed before it could finish (exit code ⟦install_code⟧).⟦reset⟧
  │ <U+2705> Installation complete!

Possible actions  Unresolved branches are conditional
    1. [low]      non-ASCII text · 2 character(s)
                  246:66 U+2014 · # Signal deaths (exit code 128+N) print nothing of their own <U+2014> bash shows
                  260:7 U+2705 · echo "<U+2705> Installation complete!"
    2. [low]      create directory · mkdir -p $HOME/.claude/downloads
    3. [medium]   download · https://downloads.claude.ai/claude-code-releases/latest -> <captured>  [conditional]
    4. [medium]   download · https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.json -> <captured>  [conditional]
    5. [medium]   download · https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.zst.json -> <captured>  [conditional]
    6. [medium]   download · https://downloads.claude.ai/claude-code-releases/⟦version⟧/darwin-arm64/claude.zst -> $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64.zst  [conditional]
    7. [low]      compare SHA-256 · $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64.zst  [conditional]
                  expected sha256: ⟦zst_checksum⟧
                  expected value derived from https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.zst.json
                  file downloaded from https://downloads.claude.ai/claude-code-releases/⟦version⟧/darwin-arm64/claude.zst
    8. [medium]   decompress (zstd) · $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64.zst -> <stream>  [conditional]
    9. [medium]   write filtered output · head -c ⟦size⟧ -> $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional]
   10. [low]      compare SHA-256 · $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional]
                  expected sha256: ⟦checksum⟧
                  expected value derived from https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.json
   11. [high]     remove files · rm -f $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64.zst  [conditional]
   12. [medium]   download · https://downloads.claude.ai/claude-code-releases/⟦version⟧/darwin-arm64/claude -> $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional]
   13. [high]     remove files · rm -f $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional] (x3)
   14. [low]      compare SHA-256 · $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional]
                  expected sha256: ⟦checksum⟧
                  expected value derived from https://downloads.claude.ai/claude-code-releases/⟦version⟧/manifest.json
                  file downloaded from https://downloads.claude.ai/claude-code-releases/⟦version⟧/darwin-arm64/claude
   15. [medium]   change permissions · chmod +x $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64  [conditional]
   16. [high]     execute · $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64 install ⟦runtime⟧  [conditional]
   17. [CRITICAL] found obfuscated/assembled command:
       obfuscated: echo "${red}Installation was killed before it could finish (exit code $install_code).${reset}" >& 2
       deobfuscated: echo ⟦red⟧Installation was killed before it could finish (exit code ⟦install_code⟧).⟦reset⟧  [conditional]

Inventory · files and network
  Reads 2 · writes 2 · modifies 1 · removes 2 · directories 1
  Use unpipe --inventory for paths
  Network   5 request(s) to downloads.claude.ai
  chmod +x  $HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64

No script commands executed. Static analysis may miss behavior.
```

</details>

<details>
<summary>Click to expand analysis of mise install script (<code>unpipe https://mise.run</code>)</summary>

```sh
sheath [0]> unpipe https://mise.run
── unpipe · Script review ───────────────────────────────
  Source   https://mise.run/
  Script   SHA-1 f437df2a3e4a467b8ac935370289e77fd69382b9
  History  First review · no previous snapshot
Show the script (529 lines) before going on? [y/N] n
  Host     darwin/arm64
  Risk     HIGH    REVIEW ONLY

Warnings
  ! Runtime value from https://mise.jdx.dev/releases.tsv cannot be resolved statically

Script messages (untrusted)
  │ cannot compare installed mise version; set MISE_VERSION explicitly
  │ mise: $HOME/.local/bin/mise is already at ⟦existing_version⟧, keeping installed version
  │ mise: installing mise...
  │ mise: failed to download https://mise.jdx.dev/v⟦version⟧/mise-v⟦version⟧-macos-arm64⟦musl⟧.tar.gz
  │ mise: could not download from mise.jdx.dev, trying GitHub Releases
  │ mise: failed to download https://github.com/jdx/mise/releases/download/v⟦version⟧/mise-v⟦version⟧-macos-arm64⟦musl⟧.tar.gz
  │ mise: no checksum found for ⟦cache_name⟧, refusing to install it unverified
  │ mise: checksum mismatch for ⟦cache_name⟧
  … showing the first 8 messages

Possible actions  Unresolved branches are conditional
    1. [medium]   download · https://mise.jdx.dev/releases.tsv -> <captured>  [conditional]
    2. [high]     inspect shared libraries (may execute target) · ldd ⟦candidate⟧  [conditional]
    3. [high]     options require review · head -1  [conditional]
    4. [high]     archive options require review · tar --version (x3)
    5. [high]     execute · $HOME/.local/bin/mise version  [conditional]
    6. [low]      create scratch directory · $UNPIPE_TMP/tmp1
    7. [high]     execute · ⟦runtime⟧  [conditional] (x3)
    8. [low]      read or inspect · dirname $UNPIPE_TMP/tmp1/⟦filename⟧  [conditional]
    9. [high]     options require review · shasum -c
   10. [low]      create directory · mkdir -p $HOME/.local/bin
   11. [high]     remove files · rm -f $HOME/.local/bin/mise (in ⟦runtime⟧)  [conditional]
   12. [low]      create scratch directory · $UNPIPE_TMP/tmp2
   13. [high]     archive options require review · tar --no-same-owner -xf $UNPIPE_TMP/tmp1/⟦filename⟧  [conditional]
   14. [medium]   change permissions · chown 0:0 mise/bin/mise  [conditional]
   15. [medium]   change permissions · chmod 755 mise/bin/mise  [conditional]
   16. [medium]   move · $UNPIPE_TMP/tmp2/mise/bin/mise -> $HOME/.local/bin/mise
   17. [high]     remove files · rm -rf $UNPIPE_TMP/tmp1 (in /)
   18. [high]     remove files · rm -rf $UNPIPE_TMP/tmp2 (in /)
   19. [high]     sensitive path or startup configuration · info "echo \"eval \\\"\\\$($install_path activate zsh)\\\"\" >> \"${ZDOTDIR-$HOME}/.zshrc\""  [conditional]
   20. [high]     sensitive path or startup configuration · echo "$@" >& 2  [conditional] (x2)
   21. [high]     sensitive path or startup configuration · info "echo \"eval \\\"\\\$($install_path activate bash)\\\"\" >> ~/.bashrc"  [conditional]

Inventory · files and network
  Reads 2 · writes 1 · modifies 1 · removes 4 · directories 3
  Use unpipe --inventory for paths
  Network   1 request(s) to mise.jdx.dev
  chmod +x  $UNPIPE_TMP/tmp2/mise/bin/mise

No script commands executed. Static analysis may miss behavior.
```

</details>

## Features
- bash/POSIX-compatible shell via [brush](https://github.com/reubeno/brush) and [rustyline](https://github.com/kkawakam/rustyline)
- `unpipe` feature: Intercept `curl | sh` pipe-to-shell and analyze shell scripts for intent, obfuscated/assembled commands that might mask malicious payloads, before running them
  - Projects like [uv](https://docs.astral.sh/uv/getting-started/installation/#installation-methods), [homebrew](https://brew.sh/), [rustup](https://rustup.rs/) all advise users to install by piping a script directly into your shell like `curl -fsSL <some_url> | sh`.
  - This is by far the most convenient way to distribute across a variety of different macOS/Unix/Linux distros and check system prerequisites, dependencies, etc.
  - We are often told "Read the script before running", but how many people actually read the script and understand what it does? Even if you read it one time, are you going to read it again when updating your installation or setting it up on a new computer?
  - `unpipe` will cached and store the sha256 hash for remote scripts, so you can diff if to see what changed.
- Sandboxing via `sandbox-exec`/seatbelt on macOS or [nono](https://github.com/nolabs-ai/nono) (macOS/Linux)

See [docs/SHELL.md](./docs/SHELL.md) for more information.

## Acknowledgement and Prior Art
sheath is based on countless hours and years of prior work and innovation.
- [tirith](https://github.com/sheeki03/tirith) - provides bindings for bash, zsh, and fish to intercept pasted commands, `curl | sh`, etc and scans for obfuscated payloads, Unicode homograph attacks, terminal injection via ANSI escape sequences, Unicode bidi overrides
- AUR helpers like [yay](https://github.com/jguer/yay)/[paru](https://github.com/morganamilo/paru) - prompts users to review diffs of `PKGBUILD` scripts when installing and updating from AUR
- [vet](https://github.com/vet-run/vet) - replaces `curl | sh` with an safer, interactive workflow: it fetches the script, shows the diff since the last run, lints with [shellcheck](https://github.com/koalaman/shellcheck), before prompting the user to run the script or not
- [plash](http://plash.beasts.org/index.html) and [pola-shell](http://plash.beasts.org/pola-shell.html) - experimental tools and an interactive shell for running programs with the principle of least authority. Discontinued in the late 2000s after Linux got proper kernel-level sandboxing primitives like seccomp
- Proper kernel-level sandboxing such as:
  - OpenBSD `pledge` and `unveil`, Linux seccomp, bubblewrap, landlock, firejail
  - Mandatory Access Control (MAC) policies like SELinux/AppArmor/LSM on Linux and seatbelt/`sandbox-exec`/TrustedBSD on macOS

## Why another sandbox model?
Existing sandboxing, security solutions, and isolation techniques include:
- Sandbox frameworks like [Microsoft MXC](https://github.com/microsoft/mxc) and [Nvidia Openshell](https://github.com/NVIDIA/openshell)
- Sandbox runtimes for AI agents like Anthropic srt, codex sandbox, [nono](https://github.com/nolabs-ai/nono)
- Kernel-level Mandatory Access Control (MAC) like SELinux/AppArmor and landlock for Linux and seatbelt/sandbox-exec on macOS
- Userspace namespace isolation like bubblewrap, firejail for Linux (Shared host kernel; isolated namespaces, bind mounts, and syscall filtering via seccomp; near-zero overhead)
- Running processes as a dedicated unpriviledged, non-login system user (Common for nginx, postgres, redis, etc)
- Running processes in containers like docker/podman (Shared host kernel; isolated CPU, memory, IO limits; low overhead)
- Running processes in VMs like qemu/kvm/Virtualization.framework or higher-level frameworks like lima/microsandbox (Separate guest kernel; high memory overhead; low attack surface)

These existing isolation techniques are very effective for applications and services with known requirements, especially running them in reproducable dev environments and production hosts.

But the most powerful and widely used component of a system is often left unprotected: the shell.
- Nothing protects you or a script from running `rm -rf` on the wrong directory
- Nothing protects against malicious `.git/hooks` running automatically in your shell's git status prompt
- Nothing prevents inexperienced users or agents from running `curl | sh` and untrusted binaries directly on the system
- Nothing warns or protects against running malicious node `package.json` install scripts, `Makefiles`, etc
- Nothing protects your `~/.ssh` keys and secret APIs keys from being read by random processes

Sandboxes exist, but the best security practices and sandboxes are useless if the shell remains unsandboxed, as it is able to run any command with full user permissions and no protection.

The traditional advice given to users is:
- "Only run code from authors you trust."
- "If you need to run code from an untrusted source, read the code and run it in a sandbox or isolated environment. Don't copy and paste `curl | sh` or other commands blindly."
- "If you don’t trust not to to bad things, just don’t run it."

This advice was very useful historically, when code was written by hand, and it was sensible advice to avoid downloading programs from sketchy websites, and people had a good sense of what sites were safe and which ones to avoid.

While the advice still is useful to some extent, unfortunately, in 2026, we are living in a world of AI coded slop and malicious actors everywhere, and it is increasingly hard to tell what is safe and what is not when everything is distributed through the same exact Github, npm, cargo, etc.

- Many projects like [homebrew](https://brew.sh/), [rustup](https://rustup.rs/), [uv](https://docs.astral.sh/uv/getting-started/installation/), [mise](https://mise.jdx.dev/installing-mise.html#mise-run) all still primarily use `curl | sh` or `irm | iex` as the primary installation method
- Unfortunately, new users users to run `curl | sh` and `irm | iex`. Inexperienced users and agents will blindly copy and paste these into a terminal. Even experienced users might be so used to the habit of running these without a second thought.
- The Github repos, upstream dependencies, or maintainers themselves might also be compromised by bad actors. Supply chain attacks are becoming increasingly common. See [peacenotwar (2022)](https://en.wikipedia.org/wiki/Peacenotwar) which wiped the user's disk, [xz utils backdoor (2024)](https://en.wikipedia.org/wiki/XZ_Utils_backdoor), [Arch Linux AUR package takeovers (2026)](https://www.truesec.com/hub/blog/supply-chain-attack-compromising-arch-linux-aur-packages-infostealer-rootkit) in which attackers injected rootkits into build scripts, [shai-hulud npm worm (2025-2026)](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/) which publishes the user's secret API keys to the Internet. The last one is particularly concerning since a maintainer's stolen API keys would be used to publish more infected npm packages and spread the worm further.
- There seems to be new CVEs and 0-day vulnerabilities every other week; "don't run code you don't trust" is useful advice when the Linux kernel or the Java JVM or PHP itself has a vulnerabilty that has been sitting there just waiting to be exploited by an attacker.

Specifically, there are some fundamental realities that we must recognize:

- Most people are not security experts or even think about it. They are not going to set up sandboxes to run commands and programs that they’ve gotten in the habit of running and implicitly trust to be safe.
  - Novice users do not have the knowledge or experience to understand what commands and scripts do; they are just going to blindly run commands on their computer anyway and might not even know the risk
  - Experienced users might be more wary of the risk, but they do not have time or the commitment to review every single shell script, Makefile, npm package.json script, etc on their system
- Trust is not a one-time "trust and forget" thing. You may trust the authors and may have vetted the code yourself, but the authors themselves or the upstream dependencies might get compromised. A `git pull` and `npm update` is all it takes to become compromised.
- Some security-conscious users may try set up SELinux/AppArmor and have their AI agents and programs run in bubblewrap/landlock/firejail, docker containers, etc. But this often ends up being very hard to maintain effective policies that are not too restrictive and not overly permissive
- You might even have the perfect setup where not a single network packet enters or leaves your concrete-encased system with your knowledge and you review every single line of code on your system (which you may have compiled from source). You write a bash cleanup script which does `sudo rm -rf "$prefix/*"` to clean up some temporary files. Unfortunately, you realize that you had forgotten to set `$prefix`, or worse, you put a space between `$prefix` and `/*`. Congratulations, you have now wiped your system due to user error. Hopefully you weren't working on a [multi-million dollar project](https://thenextweb.com/news/how-pixars-toy-story-2-was-deleted-twice-once-by-technology-and-again-for-its-own-good) right?

Some other specifics with the current Linux/Unix permission model:
- Traditional unix permissions like `chmod rwx` are not sufficiently fine-grained; `w` permission on a file doesn’t distinguish write file content and append to file; delete file is granted by `w` permission on the directory, not the the file; files can be made immutable by doing `chattr +i` but it also prevents even root from deleting it.
- Processes inherit the same permission as their user; this is called "ambient permission". This means a malicious or buggy python or node script can read your private documents, read your SSH and API keys, publish them to the internet, or just delete all your files on your drive (peacenotwar, shai-hulud, malicious AUR scripts)
