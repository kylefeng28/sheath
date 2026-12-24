# sheath
A proposed security and sandbox model for interactive shells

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

## Proposed interactive shell
- A mostly bash-compatible shell implementing a subset of bash syntax, including file redirects (`>`, `<`), and pipes (`|`), operators (`&&`, `||`), and builtins
- A parser and policy resolver for standard and common commands like `cat`, `ls`, `find`, `grep`, `sed`, `awk`, `curl` that determines the appropriate permissions for least privilege. These are based on factors such as:
  - Executable integrity classification (system, user, untrusted)
  - File protection level (system, protected, workspace)

## Permission model (draft)

This is a work in progress.

**Fine-grained file capabilities**:
  - Read file capabilities: `read_meta` for file metadata, `read_dir` for directory listing, `read_file` for file contents
  - Write file capabilities: `write_file` for creating a file, replacing contents, or truncating, `append_file` for append-only intent, and `delete_file` for removal
  - Directory modification capabilities: `create_dir` and `delete_dir`
  - Other capabilities: `network`, `run_command`, `run_script`, `set_env`

**Command permissions**:
- Binary executables in `PATH` and explicit binaries are classified as system (e.g. `/bin`, `/sbin`, `/usr/bin`), user (e.g. `~/.local/bin`), workspace (e.g. project scripts or build artifacts, e.g. `./target/{debug,release}/my-rust-binary`, `./build/a.out`), or untrusted. Untrusted executables always trigger a warning and confirmation.
- Wrappers such as `env`, `find -exec`, and `xargs` spawn child processes.
- Interpreters such as `python3` can execute scripts. Both require approval.
