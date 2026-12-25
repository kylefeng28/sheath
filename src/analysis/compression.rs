//! Archive member names are data. Only the archive and destination directory
//! can be inferred without opening the archive.
use super::{Analysis, Call, Cap, Op, Reason, Target};

impl<'a> Analysis<'a> {
    pub(super) fn compression(&mut self, call: Call<'a>) {
        let zip = call.tool == "zip";
        let unzip = call.tool == "unzip";
        let mut decompress = matches!(call.tool, "gunzip" | "bunzip2" | "zcat" | "unzip");
        let mut stdout = call.tool == "zcat";
        let mut keep = zip || unzip;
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
                    'c' => stdout = true,
                    'k' => keep = true,
                    'l' | 't' => inspect = true,
                    'f' | 'v' | 'n' | 'N' => {}
                    _ => self.unsure(Reason::Unsupported),
                }
            }
        }
        self.op = Op::Compression(if inspect {
            "inspect archive"
        } else if unzip && !stdout {
            "extract archive"
        } else if decompress {
            "decompress"
        } else {
            "compress"
        });
        if zip || unzip {
            let Some((&archive, inputs)) = files.split_first() else {
                self.unsure(Reason::Ambiguous);
                return;
            };
            if unzip {
                self.effects.push((Cap::ReadFile, Target::Path(archive)));
                if !inspect && !stdout {
                    self.effects
                        .push((Cap::WriteFile, Target::Path(destination)));
                }
            } else {
                if archive != "-" {
                    let output = if std::path::Path::new(archive).extension().is_none() {
                        Target::Suffixed(archive, ".zip")
                    } else {
                        Target::Path(archive)
                    };
                    self.effects.push((Cap::WriteFile, output));
                }
                for &file in inputs {
                    if file == "-" {
                        self.effects.push((Cap::ReadFile, Target::Stdin));
                        continue;
                    }
                    if recursive {
                        self.effects.push((Cap::ReadDir, Target::Path(file)));
                    }
                    self.effects.push((Cap::ReadFile, Target::Path(file)));
                    if !keep {
                        self.effects.push((Cap::DeleteFile, Target::Path(file)));
                    }
                }
            }
            return;
        }
        if files.is_empty() {
            self.effects.push((Cap::ReadFile, Target::Stdin));
        }
        let bzip = matches!(call.tool, "bzip2" | "bunzip2");
        for file in files {
            if file == "-" {
                self.effects.push((Cap::ReadFile, Target::Stdin));
                continue;
            }
            self.effects.push((Cap::ReadFile, Target::Path(file)));
            if inspect || stdout {
                continue;
            }
            let suffix = if bzip { ".bz2" } else { ".gz" };
            let output = if !decompress {
                Target::Suffixed(file, suffix)
            } else if let Some(base) = file.strip_suffix(suffix) {
                Target::Path(base)
            } else if let Some(base) = file.strip_suffix(if bzip { ".tbz2" } else { ".tgz" }) {
                Target::Suffixed(base, ".tar")
            } else {
                self.unsure(Reason::Unsupported);
                Target::None
            };
            self.effects.push((Cap::WriteFile, output));
            if !keep {
                self.effects.push((Cap::DeleteFile, Target::Path(file)));
            }
        }
    }
}
