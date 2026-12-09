use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("input too short for a FLAC header: {0} bytes")]
    TooShort(usize),
    #[error("missing fLaC magic")]
    MissingMagic,
    #[error("first metadata block has type {0}, expected STREAMINFO")]
    WrongFirstBlock(u8),
    #[error(
        "metadata block type {0} is not accepted: only PADDING, SEEKTABLE and VORBIS_COMMENT \
         may follow STREAMINFO"
    )]
    MetadataBlock(u8),
    #[error("metadata after STREAMINFO exceeds 65536 bytes")]
    MetadataTooLong,
    #[error("SEEKTABLE length is {0}, not a multiple of 18")]
    SeekTableLength(u32),
    #[error("VORBIS_COMMENT block is malformed")]
    VorbisComment,
    #[error("WAVEFORMATEXTENSIBLE_CHANNEL_MASK appears more than once")]
    ChannelMaskRepeated,
    #[error("WAVEFORMATEXTENSIBLE_CHANNEL_MASK value {0:?} is not 0x and at most 8 hex digits")]
    ChannelMaskValue(String),
    #[error("channel mask {0:#x} has bits above 17, the last speaker position")]
    ChannelMaskBits(u32),
    #[error("channel mask {mask:#x} assigns more speakers than the {channels} channels")]
    ChannelMaskChannels { mask: u32, channels: u8 },
    #[error("STREAMINFO length is {0}, expected 34")]
    StreamInfoLength(u32),
    #[error("STREAMINFO MD5 is zero")]
    ZeroMd5,
    #[error("STREAMINFO total samples is zero")]
    ZeroTotalSamples,
    #[error("unsupported bit depth {0}")]
    UnsupportedBitDepth(u8),
    #[error("unsupported sample rate {0} Hz")]
    UnsupportedSampleRate(u32),
    #[error("STREAMINFO block sizes {min} to {max} are not within 16 to 65535 in order")]
    BlockSizeBounds { min: u16, max: u16 },
    #[error("decoded PCM exceeds the 4 GiB service limit")]
    DecodedTooLarge,
    #[error("reading the input failed: {0}")]
    Read(String),
    #[error("FLAC decode failed: {0}")]
    Decode(String),
    #[error("decoder STREAMINFO disagrees with the parsed STREAMINFO")]
    StreamInfoMismatch,
    #[error("frame {frame} has {found} channels, STREAMINFO says {expected}")]
    FrameChannels {
        frame: u64,
        expected: u8,
        found: u32,
    },
    #[error("frame {frame} has sample rate {found} Hz, STREAMINFO says {expected} Hz")]
    FrameSampleRate {
        frame: u64,
        expected: u32,
        found: u32,
    },
    #[error("frame {frame} has {found} bits per sample, STREAMINFO says {expected}")]
    FrameBitDepth {
        frame: u64,
        expected: u8,
        found: u32,
    },
    #[error("frame {frame} has {found} samples, STREAMINFO minimum block size is {expected}")]
    FrameBlockSizeBelowMin {
        frame: u64,
        expected: u16,
        found: u32,
    },
    #[error("frame {frame} has {found} samples, STREAMINFO maximum block size is {expected}")]
    FrameBlockSizeAboveMax {
        frame: u64,
        expected: u16,
        found: u32,
    },
    #[error("smallest block before the last has {found} samples, STREAMINFO says {expected}")]
    MinBlockSize { expected: u16, found: u32 },
    #[error("largest block has {found} samples, STREAMINFO says {expected}")]
    MaxBlockSize { expected: u16, found: u32 },
    #[error("smallest frame has {found} bytes, STREAMINFO says {expected}")]
    MinFrameSize { expected: u32, found: u64 },
    #[error("largest frame has {found} bytes, STREAMINFO says {expected}")]
    MaxFrameSize { expected: u32, found: u64 },
    #[error("decoded {decoded} frames, STREAMINFO says {expected}")]
    SampleCount { expected: u64, decoded: u64 },
    #[error("PCM MD5 mismatch: STREAMINFO {expected}, decoded {decoded}")]
    Md5Mismatch { expected: String, decoded: String },
    #[error("self-test failed: {0}")]
    SelfTest(&'static str),
}
