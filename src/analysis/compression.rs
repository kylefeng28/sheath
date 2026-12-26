//! Archive member names are data. Only the archive and destination directory
//! can be inferred without opening the archive.
use super::{Analysis, Call, Cap, Compression, Decoder, Op, Reason, Stream, Target};

impl<'a> Analysis<'a> {
    pub(super) fn compression(&mut self, call: Call<'a, '_>) {
        let zip = call.tool == "zip";
        let unzip = call.tool == "unzip";
        let zstd = matches!(call.tool, "zstd" | "unzstd" | "zstdcat");
        let xz = matches!(call.tool, "xz" | "unxz" | "xzcat");
        let mut output = None;
        let mut decompress = matches!(
            call.tool,
            "gunzip" | "bunzip2" | "zcat" | "unzip" | "unxz" | "xzcat" | "unzstd" | "zstdcat"
        );
        let mut stdout = matches!(call.tool, "zcat" | "xzcat" | "zstdcat");
        let mut keep = zip || unzip || zstd;
        let mut inspect = false;
        let mut recursive = false;
        let mut destination = ".";
        let mut files = Vec::new();
        let mut args = call.args.iter().copied();
        while let Some(arg) = args.next() {
            if arg == "--" {
                files.extend(args);
                break;
            }
            if arg == "-" || !arg.starts_with('-') {
                files.push(arg);
                continue;
            }
            if (xz || zstd) && (arg.starts_with("-T") || arg.starts_with("--threads=")) {
                if arg == "-T" && args.next().is_none() {
                    self.unsure(Reason::Ambiguous);
                }
                continue;
            }
            if zstd && arg.starts_with("-o") {
                output = arg
                    .strip_prefix("-o")
                    .filter(|s| !s.is_empty())
                    .or_else(|| args.next());
                if output.is_none() {
                    self.unsure(Reason::Ambiguous);
                }
                continue;
            }
            if unzip && arg.starts_with("-d") {
                if let Some(dir) = arg
                    .strip_prefix("-d")
                    .filter(|s| !s.is_empty())
                    .or_else(|| args.next())
                {
                    destination = dir;
                } else {
                    self.unsure(Reason::Ambiguous);
                }
                continue;
            }
            if let Some(option) = arg.strip_prefix("--") {
                match option {
                    "decompress" | "uncompress" if !zip && !unzip => decompress = true,
                    "stdout" | "to-stdout" if !zip && !unzip => stdout = true,
                    "keep" if !zip && !unzip => keep = true,
                    "rm" if zstd => keep = false,
                    "compress" if xz || zstd => decompress = false,
                    "list" | "test" if !zip && !unzip => inspect = true,
                    "verbose" | "quiet" | "force" => {}
                    _ => self.unsure(Reason::Unsupported),
                }
                continue;
            }
            for flag in arg[1..].chars() {
                match flag {
                    'q' | '0'..='9' => {}
                    'r' if zip => recursive = true,
                    'm' if zip => keep = false,
                    'j' | 'u' | 'f' if zip || unzip => {}
                    'o' | 'n' if unzip => {}
                    'l' | 't' | 'v' if unzip => inspect = true,
                    'p' | 'c' if unzip => stdout = true,
                    _ if zip || unzip => self.unsure(Reason::Unsupported),
                    'd' => decompress = true,
                    'z' if xz || zstd => decompress = false,
                    'c' => stdout = true,
                    'k' => keep = true,
                    'l' | 't' => inspect = true,
                    'f' | 'v' | 'n' | 'N' => {}
                    _ => self.unsure(Reason::Unsupported),
                }
            }
        }
        let bzip = matches!(call.tool, "bzip2" | "bunzip2");
        self.op = Op::Compression(if inspect {
            Compression::Inspect
        } else if unzip && !stdout {
            Compression::Extract
        } else {
            Compression::Transform(if !decompress {
                Stream::Compress
            } else if zstd {
                Stream::Decode(Decoder::Zstd)
            } else if xz {
                Stream::Xz
            } else if bzip {
                Stream::Bzip2
            } else if unzip {
                Stream::Zip
            } else {
                Stream::Decode(Decoder::Gzip)
            })
        });
        if zip || unzip {
            let Some((&archive, inputs)) = files.split_first() else {
                self.unsure(Reason::Ambiguous);
                return;
            };
            if unzip {
                self.effect(Cap::ReadFile, Target::Path(archive));
                if !inspect && !stdout {
                    self.effect(Cap::WriteFile, Target::Path(destination));
                }
            } else {
                if archive != "-" {
                    let output = if std::path::Path::new(archive).extension().is_none() {
                        Target::Suffixed(archive, ".zip")
                    } else {
                        Target::Path(archive)
                    };
                    self.effect(Cap::WriteFile, output);
                }
                for &file in inputs {
                    if file == "-" {
                        self.effect(Cap::ReadFile, Target::Stdin);
                        continue;
                    }
                    if recursive {
                        self.effect(Cap::ReadDir, Target::Path(file));
                    }
                    self.effect(Cap::ReadFile, Target::Path(file));
                    if !keep {
                        self.effect(Cap::DeleteFile, Target::Path(file));
                    }
                }
            }
            return;
        }
        if let Some(path) = output {
            if stdout || inspect {
                self.unsure(Reason::Ambiguous);
            }
            if path != "-" {
                self.effect(Cap::WriteFile, Target::Path(path));
            }
        }
        if files.is_empty() {
            self.effect(Cap::ReadFile, Target::Stdin);
        }
        for file in files {
            if file == "-" {
                self.effect(Cap::ReadFile, Target::Stdin);
                continue;
            }
            self.effect(Cap::ReadFile, Target::Path(file));
            if inspect || stdout {
                continue;
            }
            if output.is_some() {
                if !keep {
                    self.effect(Cap::DeleteFile, Target::Path(file));
                }
                continue;
            }
            let (suffix, short) = if bzip {
                (".bz2", ".tbz2")
            } else if xz {
                (".xz", ".txz")
            } else if zstd {
                (".zst", ".tzst")
            } else {
                (".gz", ".tgz")
            };
            let output = if !decompress {
                Target::Suffixed(file, suffix)
            } else if let Some(base) = file.strip_suffix(suffix) {
                Target::Path(base)
            } else if let Some(base) = file.strip_suffix(short) {
                Target::Suffixed(base, ".tar")
            } else {
                self.unsure(Reason::Unsupported);
                Target::None
            };
            self.effect(Cap::WriteFile, output);
            if !keep {
                self.effect(Cap::DeleteFile, Target::Path(file));
            }
        }
    }
}
