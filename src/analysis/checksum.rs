//! Bind checksum inputs. Checking a list may read more files named by that list.
//! Neither computing nor comparing a digest authenticates a downloaded artifact.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
    Blake2b,
    Unknown,
}

impl Algorithm {
    pub fn compute(self) -> &'static str {
        match self {
            Self::Sha1 => "compute SHA-1 digest",
            Self::Sha224 => "compute SHA-224 digest",
            Self::Sha256 => "compute SHA-256 digest",
            Self::Sha384 => "compute SHA-384 digest",
            Self::Sha512 => "compute SHA-512 digest",
            Self::Sha3_256 => "compute SHA3-256 digest",
            Self::Sha3_512 => "compute SHA3-512 digest",
            Self::Blake2b => "compute BLAKE2b digest",
            Self::Unknown => "digest algorithm requires review",
        }
    }

    pub fn compare(self) -> (&'static str, &'static str) {
        match self {
            Self::Sha1 => ("compare SHA-1", "sha1"),
            Self::Sha224 => ("compare SHA-224", "sha224"),
            Self::Sha256 => ("compare SHA-256", "sha256"),
            Self::Sha384 => ("compare SHA-384", "sha384"),
            Self::Sha512 => ("compare SHA-512", "sha512"),
            Self::Sha3_256 => ("compare SHA3-256", "sha3-256"),
            Self::Sha3_512 => ("compare SHA3-512", "sha3-512"),
            Self::Blake2b => ("compare BLAKE2b", "blake2b"),
            Self::Unknown => ("compare digest", "digest"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checksum {
    pub algorithm: Algorithm,
    pub check: bool,
}

impl Checksum {
    pub fn label(self) -> &'static str {
        if self.check {
            "check listed digests (may read files named in list)"
        } else {
            self.algorithm.compute()
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn checksum(&mut self, call: Call<'a, '_>) {
        let mut algorithm = match call.tool {
            "sha1sum" | "shasum" => Algorithm::Sha1,
            "sha256sum" => Algorithm::Sha256,
            "sha512sum" => Algorithm::Sha512,
            "b2sum" => Algorithm::Blake2b,
            _ => Algorithm::Unknown,
        };
        let mut check = false;
        let mut check_options = false;
        let mut binary = None;
        let mut files = 0;
        let mut options = true;
        let mut words = call.args.iter().copied().enumerate();
        while let Some((index, word)) = words.next() {
            if options && call.known(index) && word.starts_with('-') && word != "-" {
                match word {
                    "--" => options = false,
                    "-c" | "--check" => check = true,
                    "-b" | "--binary" | "-t" | "--text" => {
                        let mode = matches!(word, "-b" | "--binary");
                        if binary.replace(mode).is_some_and(|prev| prev != mode) {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    "--quiet" | "--status" | "--strict" | "--warn" | "-w" => check_options = true,
                    "-a" | "--algorithm" if call.tool == "shasum" => {
                        algorithm =
                            match words.next().filter(|(i, _)| call.known(*i)).map(|(_, s)| s) {
                                Some("1") => Algorithm::Sha1,
                                Some("224") => Algorithm::Sha224,
                                Some("256") => Algorithm::Sha256,
                                Some("384") => Algorithm::Sha384,
                                Some("512") => Algorithm::Sha512,
                                _ => {
                                    self.unsure(Reason::Unsupported);
                                    Algorithm::Unknown
                                }
                            };
                    }
                    "-a" | "--algorithm" if call.tool == "b2sum" => {
                        // GNU b2sum is BLAKE2b-only. Some other implementations
                        // accept -a blake2s, so the actual algorithm is uncertain.
                        words.next();
                        algorithm = Algorithm::Unknown;
                        self.unsure(Reason::Platform);
                    }
                    "-l" | "--length" if call.tool == "b2sum" => {
                        if !words.next().is_some_and(|(i, n)| {
                            call.known(i) && n.parse::<u16>().is_ok_and(|n| n <= 512 && n % 8 == 0)
                        }) {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    _ => self.unsure(Reason::Unsupported),
                }
            } else {
                files += 1;
                self.effect(
                    Cap::ReadFile,
                    if word == "-" {
                        Target::Stdin
                    } else {
                        Target::Path(word)
                    },
                );
            }
        }
        if files == 0 {
            self.effect(Cap::ReadFile, Target::Stdin);
        }
        if check_options && !check || check && binary.is_some() {
            self.unsure(Reason::Ambiguous);
        }
        if check {
            self.effects
                .push(Effect::possible(Cap::ReadFile, Target::None));
        }
        self.op = Op::Digest(Checksum { algorithm, check });
    }
}
