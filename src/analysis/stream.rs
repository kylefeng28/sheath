//! Byte-stream intent is decided while decoding arguments. Only the four
//! supported literal decoders can be passed to the recovery engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoder {
    Base64,
    Hex,
    Gzip,
    Zstd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Decode(Decoder),
    Compress,
    Xz,
    Bzip2,
    Zip,
    OpenSsl,
    Tar,
}

impl Stream {
    pub fn provenance(self) -> &'static str {
        match self {
            Self::Decode(Decoder::Base64) => "base64_decode",
            Self::Decode(Decoder::Hex) => "hex_decode",
            Self::Decode(Decoder::Gzip) => "gzip_decompress",
            Self::Decode(Decoder::Zstd) => "zstd_decompress",
            Self::Compress => "compress",
            Self::Xz => "xz_decompress",
            Self::Bzip2 => "bzip2_decompress",
            Self::Zip => "decompress",
            Self::OpenSsl => "openssl_decode",
            Self::Tar => "tar_extract",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    Inspect,
    Extract,
    Transform(Stream),
}

impl Compression {
    pub fn label(self) -> &'static str {
        match self {
            Self::Inspect => "inspect archive",
            Self::Extract => "extract archive",
            Self::Transform(Stream::Compress) => "compress",
            Self::Transform(Stream::Decode(Decoder::Zstd)) => "decompress (zstd)",
            Self::Transform(Stream::Xz) => "decompress (xz)",
            Self::Transform(_) => "decompress",
        }
    }
}
