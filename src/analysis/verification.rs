//! Describe requests to check signatures or compute digests. An invocation
//! provides no evidence that the data was authentic or the check succeeded.
use super::{Analysis, Call, Cap, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    Verify,
    Digest,
    Sign,
    Encode,
    Decode,
    Import,
    Unknown,
}

impl Verification {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Verify => "attempt signature verification",
            Self::Digest => "compute digest",
            Self::Sign => "sign data",
            Self::Encode => "encode or encrypt data",
            Self::Decode => "decode or decrypt data",
            Self::Import => "import keys",
            Self::Unknown => "cryptographic operation",
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn verification(&mut self, call: Call<'a, '_>) {
        use Verification::*;
        let mut args = call.args.iter().copied();
        let openssl = call.tool == "openssl";
        let mut op = if openssl {
            match args.next() {
                Some("dgst" | "sha1" | "sha256" | "sha384" | "sha512" | "md5") => Digest,
                Some("enc" | "base64") => Encode,
                Some("verify") => Verify,
                _ => {
                    self.unsure(Reason::Unsupported);
                    Unknown
                }
            }
        } else if call.tool == "gpgv" {
            Verify
        } else {
            Unknown
        };
        let mut payload = false;
        let mut output = false;
        let mut options = true;
        while let Some(arg) = args.next() {
            if arg == "--" && options {
                options = false;
                continue;
            }
            if !options || !arg.starts_with('-') || arg == "-" {
                self.effect(
                    Cap::ReadFile,
                    if arg == "-" {
                        Target::Stdin
                    } else {
                        Target::Path(arg)
                    },
                );
                payload = true;
                continue;
            }
            let (cap, is_payload) = match (openssl, arg) {
                (true, "-verify" | "-prverify") => {
                    op = Verify;
                    (Cap::ReadFile, false)
                }
                (true, "-sign") => {
                    op = Sign;
                    (Cap::ReadFile, false)
                }
                (true, "-signature" | "-CAfile" | "-untrusted" | "-trusted" | "-kfile")
                | (false, "--keyring") => (Cap::ReadFile, false),
                (true, "-in") => (Cap::ReadFile, true),
                (true, "-out") | (false, "-o" | "--output") => (Cap::WriteFile, false),
                (false, "--verify") => {
                    op = Verify;
                    continue;
                }
                (false, "--decrypt" | "-d") | (true, "-d") => {
                    op = Decode;
                    continue;
                }
                (false, "--encrypt" | "-e") | (true, "-e") => {
                    op = Encode;
                    continue;
                }
                (false, "--sign" | "--detach-sign" | "--clearsign" | "-s" | "-b") => {
                    op = Sign;
                    continue;
                }
                (false, "--import") => {
                    op = Import;
                    self.effect(Cap::WriteFile, Target::Default("~/.gnupg"));
                    continue;
                }
                (false, "--recv-keys" | "--recv-key") => {
                    op = Import;
                    self.effect(Cap::Network, Target::None);
                    self.effect(Cap::WriteFile, Target::Default("~/.gnupg"));
                    self.unsure(Reason::Unsupported);
                    break;
                }
                (true, "-K" | "-iv" | "-k" | "-md" | "-iter" | "-S")
                | (false, "--recipient" | "-r" | "--keyserver" | "--local-user") => {
                    if args.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                    continue;
                }
                (
                    true,
                    "-sha1" | "-sha256" | "-sha384" | "-sha512" | "-sha3-256" | "-sha3-512"
                    | "-md5" | "-binary" | "-hex" | "-r" | "-base64" | "-a" | "-A" | "-salt"
                    | "-nosalt" | "-pbkdf2" | "-nopad",
                )
                | (false, "--yes" | "--batch" | "--quiet" | "-q" | "--armor" | "-a" | "--no-tty") =>
                {
                    continue;
                }
                (true, s) if s.starts_with("-aes-") => continue,
                _ => {
                    self.unsure(Reason::Unsupported);
                    continue;
                }
            };
            let Some(path) = args.next() else {
                self.unsure(Reason::Ambiguous);
                break;
            };
            output |= cap == Cap::WriteFile;
            payload |= is_payload;
            if path != "-" {
                self.effect(cap, Target::Path(path));
            } else if cap == Cap::ReadFile {
                self.effect(cap, Target::Stdin);
            }
        }
        if !payload && op != Unknown {
            self.effect(Cap::ReadFile, Target::Stdin);
        }
        if op == Unknown {
            self.unsure(Reason::Unsupported);
        }
        if !openssl && !output && payload && matches!(op, Sign | Encode) {
            // Output name depends on mode, armor and the input name.
            self.effect(Cap::WriteFile, Target::None);
            self.unsure(Reason::Ambiguous);
        }
        // Only the simple OpenSSL digest layout has the checksum as the
        // last field. Keep other formats, signing and key options separate.
        if openssl
            && op == Digest
            && let ["dgst", algo @ ("-sha3-256" | "-sha3-512"), files @ ..] = call.args
            && files.iter().all(|s| !s.starts_with('-'))
        {
            self.op = Op::Digest(super::Checksum {
                algorithm: if *algo == "-sha3-256" {
                    super::Algorithm::Sha3_256
                } else {
                    super::Algorithm::Sha3_512
                },
                check: false,
            });
        } else {
            self.op = Op::Verification(op);
        }
    }
}
