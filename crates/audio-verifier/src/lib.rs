mod decode;
mod error;
mod frame_header;
mod layout;
mod self_test;
mod stream;
mod streaminfo;

use std::io::{Cursor, Read};

use serde::{Deserialize, Serialize};

pub use error::Error;
pub use layout::{
    CHANNEL_MASK_FIELD, MAX_SPEAKER, UNASSIGNED, channel_layout, default_layout, masked_layout,
};
pub use self_test::self_test;

use streaminfo::StreamInfo;

pub const SUPPORTED_BIT_DEPTHS: [u8; 3] = [8, 16, 24];

pub const SUPPORTED_SAMPLE_RATES: [u32; 8] = [
    44_100, 48_000, 88_200, 96_000, 176_400, 192_000, 352_800, 384_000,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFacts {
    pub channels: u8,
    pub bit_depth: u8,
    pub sample_rate_hz: u32,
    pub samples_per_channel: u64,
    pub pcm_digest: Vec<u8>,
    pub channel_layout: Vec<u8>,
}

pub trait PcmSink {
    fn start(&mut self, format: &AudioFacts);
    fn write(&mut self, pcm: &[u8]);
}

struct Discard;

impl PcmSink for Discard {
    fn start(&mut self, _: &AudioFacts) {}
    fn write(&mut self, _: &[u8]) {}
}

pub const MAX_EXTRA_METADATA_BYTES: u32 = 64 * 1024;

pub const MAX_DECODED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStats {
    pub len: u64,
    pub blake3: [u8; 32],
    pub peak_held: usize,
}

pub fn measure_reader<R: Read>(reader: R) -> Result<(AudioFacts, FileStats), Error> {
    measure_reader_with(reader, &mut Discard)
}

pub fn measure_reader_with<R: Read>(
    reader: R,
    sink: &mut (dyn PcmSink + Send),
) -> Result<(AudioFacts, FileStats), Error> {
    let mut reader = stream::Hashing::new(reader);
    let stream::Head {
        info,
        bytes: head,
        channel_mask,
    } = stream::read_head(&mut reader)?;
    info.validate()?;
    let channel_layout = channel_layout(info.channels, channel_mask)?;
    sink.start(&AudioFacts {
        channels: info.channels,
        bit_depth: info.bit_depth,
        sample_rate_hz: info.sample_rate_hz,
        samples_per_channel: info.total_samples,
        pcm_digest: Vec::new(),
        channel_layout: channel_layout.clone(),
    });
    let input = Cursor::new(head).chain(&mut reader);
    let (pcm_digest, summary) = decode::verify_and_digest(input, &info, sink)?;
    let (len, blake3) = reader.finish();
    debug_assert_eq!(len, summary.len);
    let audio = AudioFacts {
        channels: info.channels,
        bit_depth: info.bit_depth,
        sample_rate_hz: info.sample_rate_hz,
        samples_per_channel: info.total_samples,
        pcm_digest: pcm_digest.to_vec(),
        channel_layout,
    };
    let stats = FileStats {
        len,
        blake3,
        peak_held: summary.peak_held,
    };
    Ok((audio, stats))
}

pub fn measure(bytes: &[u8]) -> Result<AudioFacts, Error> {
    measure_reader(bytes).map(|(audio, _)| audio)
}
