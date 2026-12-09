pub mod master;
mod measure;
pub mod tink;
pub mod upload;

use std::{sync::Arc, time::Duration};

use audio_verifier::{AudioFacts, FileStats};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::StreamExt as _;
use nautilus::{
    AttestationError, ErrorCode, HealthCheckBody, Intent, NautilusContext, NautilusError,
    SignedResponse, Timestamp, decode_hex, encode_hex,
};
use serde::{Deserialize, Serialize};
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};
use walrus_core::BlobId;

pub use master::{Pins, identity, u256_le_decimal};
pub use measure::MEASURED_MASTER_TYPE;
pub use upload::{UPLOAD_KEY_INTENT, UploadKey};

pub const AUDIO_INTENT: Intent = Intent(0);

pub const MASTER_FILE_INTENT: Intent = Intent(2);

pub const MAX_FILE_BYTES: u64 = 256 << 20;

pub const DECODE_JOB_BYTES: u64 = 48 << 20;

pub const MEASURE_JOB_BYTES: u64 = 512 << 20;

const PROCESS_RESERVE_BYTES: u64 = 128 << 20;

pub const ATTEST_BODY_BYTES: usize = 4 << 10;

const ATTEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub jobs: usize,
    pub chunk_timeout: Duration,
    pub request_timeout: Duration,
    pub response_timeout: Duration,
}

impl Limits {
    pub fn new(jobs: usize) -> Self {
        Self {
            jobs,
            chunk_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(600),
            response_timeout: Duration::from_secs(600),
        }
    }
}

pub fn self_test() -> Result<(), String> {
    audio_verifier::self_test().map_err(|error| error.to_string())?;
    tink::self_test()?;
    upload::self_test()?;
    let pins = Pins::pinned();
    let (name, bytes, expected) = master::KNOWN_BLOB_IDS[0];
    if pins.blob_id(bytes)?.to_string() != expected {
        return Err(format!("self-test failed: blob ID of {name}"));
    }
    Ok(())
}

pub fn measure_jobs(cpus: usize, mem_total: Option<u64>) -> usize {
    let by_memory = mem_total.map_or(1, |memory| {
        memory.saturating_sub(PROCESS_RESERVE_BYTES) / MEASURE_JOB_BYTES
    });
    cpus.min(usize::try_from(by_memory).unwrap_or(usize::MAX))
        .max(1)
}

pub fn mem_total(meminfo: &str) -> Option<u64> {
    let value = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib = value.trim().strip_suffix("kB")?.trim_end().parse::<u64>();
    kib.ok()?.checked_mul(1024)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioPayload {
    pub recording_id: [u8; 32],
    pub channels: u8,
    pub bit_depth: u8,
    pub sample_rate_hz: u32,
    pub samples_per_channel: u64,
    pub pcm_digest: Vec<u8>,
    pub channel_layout: Vec<u8>,
    pub blob_id: [u8; 32],
    pub sealed_dek: Vec<u8>,
}

impl AudioPayload {
    pub fn new(
        recording_id: [u8; 32],
        facts: AudioFacts,
        blob_id: [u8; 32],
        sealed_dek: Vec<u8>,
    ) -> Self {
        Self {
            recording_id,
            channels: facts.channels,
            bit_depth: facts.bit_depth,
            sample_rate_hz: facts.sample_rate_hz,
            samples_per_channel: facts.samples_per_channel,
            pcm_digest: facts.pcm_digest,
            channel_layout: facts.channel_layout,
            blob_id,
            sealed_dek,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioJson {
    pub recording_id: String,
    pub channels: u8,
    pub bit_depth: u8,
    pub sample_rate_hz: u32,
    pub samples_per_channel: String,
    pub pcm_digest: String,
    pub channel_layout: Vec<u8>,
    pub blob_id: String,
    pub blob_id_u256: String,
    pub sealed_dek: String,
}

impl From<&AudioPayload> for AudioJson {
    fn from(audio: &AudioPayload) -> Self {
        Self {
            recording_id: format!("0x{}", hex::encode(audio.recording_id)),
            channels: audio.channels,
            bit_depth: audio.bit_depth,
            sample_rate_hz: audio.sample_rate_hz,
            samples_per_channel: audio.samples_per_channel.to_string(),
            pcm_digest: hex::encode(&audio.pcm_digest),
            channel_layout: audio.channel_layout.clone(),
            blob_id: BlobId(audio.blob_id).to_string(),
            blob_id_u256: u256_le_decimal(&audio.blob_id),
            sealed_dek: hex::encode(&audio.sealed_dek),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedJson<T> {
    pub intent: u8,
    pub timestamp_ms: u64,
    #[serde(flatten)]
    pub data: T,
    pub signature: String,
}

impl<T> SignedJson<T> {
    fn new<P>(signed: SignedResponse<P>, data: T) -> Self {
        Self {
            intent: signed.response.intent.0,
            timestamp_ms: signed.response.timestamp_ms,
            data,
            signature: signed.signature,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterFilePayload {
    pub audio: AudioPayload,
    pub file_size: u64,
    pub file_blake3: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileJson {
    pub file_size: String,
    pub file_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasureResponse {
    pub audio: SignedJson<AudioJson>,
    pub master_file: SignedJson<FileJson>,
    pub ciphertext_size: String,
    pub public_key: String,
}

pub fn sign_measurement(
    ctx: &NautilusContext,
    timestamp: Timestamp,
    audio: AudioPayload,
    file: &FileStats,
    ciphertext_size: u64,
) -> Result<MeasureResponse, NautilusError> {
    let audio_json = AudioJson::from(&audio);
    let binding = MasterFilePayload {
        audio: audio.clone(),
        file_size: file.len,
        file_blake3: file.blake3.to_vec(),
    };
    let audio = ctx.sign_intent_stamped(AUDIO_INTENT, timestamp, audio)?;
    let binding = ctx.sign_intent_stamped(MASTER_FILE_INTENT, timestamp, binding)?;
    let file = FileJson {
        file_size: file.len.to_string(),
        file_blake3: hex::encode(file.blake3),
    };
    Ok(MeasureResponse {
        audio: SignedJson::new(audio, audio_json),
        master_file: SignedJson::new(binding, file),
        ciphertext_size: ciphertext_size.to_string(),
        public_key: ctx.public_key_hex(),
    })
}

struct Service {
    ctx: NautilusContext,
    pins: Arc<Pins>,
    upload_key: UploadKey,
    limits: Limits,
    measure_permits: Arc<Semaphore>,
    attest_permit: Arc<Semaphore>,
}

pub fn app(ctx: NautilusContext, limits: Limits) -> Router {
    app_with(ctx, limits, Pins::pinned(), UploadKey::generate())
}

pub fn app_with_pins(ctx: NautilusContext, limits: Limits, pins: Pins) -> Router {
    app_with(ctx, limits, pins, UploadKey::generate())
}

pub fn app_with(ctx: NautilusContext, limits: Limits, pins: Pins, upload_key: UploadKey) -> Router {
    let service = Service {
        ctx,
        pins: Arc::new(pins),
        upload_key,
        limits,
        measure_permits: Arc::new(Semaphore::new(limits.jobs)),
        attest_permit: Arc::new(Semaphore::new(1)),
    };
    Router::new()
        .route("/health", get(health))
        .route("/attest", post(attest))
        .route("/measure", post(measure::measure))
        .route("/upload-key", get(upload::upload_key))
        .route("/upload", post(upload::upload))
        .with_state(Arc::new(service))
        .method_not_allowed_fallback(|| async {
            refuse(ErrorCode::MethodNotAllowed, "method not allowed")
        })
        .fallback(|| async { refuse(ErrorCode::NotFound, "no such route") })
}

fn refuse_status(status: StatusCode, error: &str, message: impl Into<String>) -> Response {
    let body = serde_json::json!({ "error": error, "message": message.into() });
    (status, Json(body)).into_response()
}

fn refuse(code: ErrorCode, message: impl Into<String>) -> Response {
    refuse_status(code.status(), code.as_str(), message)
}

fn content_length(request: &Request) -> Option<u64> {
    let value = request.headers().get(header::CONTENT_LENGTH)?;
    value.to_str().ok()?.parse().ok()
}

async fn health(State(service): State<Arc<Service>>) -> Json<HealthCheckBody> {
    Json(HealthCheckBody {
        pk: service.ctx.public_key_hex(),
        address: service.ctx.sui_address(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestBody {
    nonce: String,
}

async fn attest(State(service): State<Arc<Service>>, request: Request) -> Response {
    match timeout(ATTEST_TIMEOUT, attest_within_deadline(&service, request)).await {
        Ok(response) => response.into_response(),
        Err(_) => refuse(
            ErrorCode::RequestTimeout,
            format!("the request took longer than {ATTEST_TIMEOUT:?}"),
        ),
    }
}

#[allow(clippy::result_large_err)]
async fn attest_within_deadline(service: &Service, request: Request) -> Result<Response, Response> {
    let bytes = read_small(request).await?;
    let body: AttestBody = serde_json::from_slice(&bytes).map_err(|error| {
        refuse(
            ErrorCode::InvalidRequest,
            format!("invalid attestation body: {error}"),
        )
    })?;
    let nonce = decode_hex(&body.nonce)
        .map_err(|error| refuse(ErrorCode::InvalidRequest, format!("nonce: {error}")))?;
    if nonce.is_empty() {
        return Err(refuse(ErrorCode::InvalidRequest, "nonce is required"));
    }
    let permit = Arc::clone(&service.attest_permit)
        .try_acquire_owned()
        .map_err(|_| refuse(ErrorCode::Overloaded, "server is at its concurrency limit"))?;
    let ctx = service.ctx.clone();
    let document = spawn_blocking(move || {
        let _permit = permit;
        ctx.attestation(Some(nonce), None)
    })
    .await
    .map_err(|_| refuse(ErrorCode::InternalError, "internal error"))?;
    match document {
        Ok(document) => {
            Ok(Json(serde_json::json!({ "attestation": encode_hex(document) })).into_response())
        }
        Err(error @ NautilusError::Attestation(AttestationError::InvalidRequest(_))) => {
            Err(refuse(ErrorCode::InvalidRequest, error.to_string()))
        }
        Err(error) => {
            eprintln!("[attest] failed: {error}");
            Err(refuse(
                ErrorCode::AttestationUnavailable,
                "attestation is unavailable",
            ))
        }
    }
}

#[allow(clippy::result_large_err)]
async fn read_small(request: Request) -> Result<Vec<u8>, Response> {
    let too_large = || {
        refuse(
            ErrorCode::BodyTooLarge,
            format!("the body is over {ATTEST_BODY_BYTES} bytes"),
        )
    };
    if content_length(&request).is_some_and(|declared| declared > ATTEST_BODY_BYTES as u64) {
        return Err(too_large());
    }
    let mut stream = request.into_body().into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            refuse(
                ErrorCode::BodyReadFailed,
                format!("reading the body failed: {error}"),
            )
        })?;
        if bytes.len() + chunk.len() > ATTEST_BODY_BYTES {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn the_boot_self_test_passes() {
        assert_eq!(self_test(), Ok(()));
    }

    #[test]
    fn jobs_follow_the_vcpus_unless_memory_is_short() {
        assert_eq!(measure_jobs(2, Some(1900 * MIB)), 2);
        assert_eq!(measure_jobs(4, Some(6144 * MIB)), 4);
        assert_eq!(measure_jobs(32, Some(6144 * MIB)), 11);
        assert_eq!(measure_jobs(64, Some((128 + 512 * 10 - 1) * MIB)), 9);
        assert_eq!(measure_jobs(64, Some((128 + 512 * 10) * MIB)), 10);
        assert_eq!(measure_jobs(8, Some(100 * MIB)), 1);
        assert_eq!(measure_jobs(32, None), 1);
    }

    #[test]
    fn mem_total_is_read_from_meminfo() {
        let meminfo = "MemFree:         1803040 kB\nMemTotal:\t1967392 kB\n";
        assert_eq!(mem_total(meminfo), Some(1_967_392 * 1024));
        assert_eq!(mem_total("MemFree: 10 kB\n"), None);
        assert_eq!(mem_total("MemTotal: 10 MB\n"), None);
    }
}
