use serde::{Deserialize, Serialize};

pub use crate::mifare::{AccessConditions, TrailerInfo, ValueBlock};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
  #[default]
  A,
  B,
}

fn default_key() -> String {
  "FFFFFFFFFFFF".into()
}

// ---------------------------------------------------------------------------
// Status / scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NfcStatus {
  pub platform: String,
  pub nfc_available: bool,
  pub nfc_enabled: bool,
  /// Android: the device has an NXP controller (`com.nxp.mifare` feature).
  /// iOS: always false — CoreNFC has no Crypto-1.
  pub mifare_classic_supported: bool,
  pub ndef_supported: bool,
  /// Raw sector/block commands are available on this platform.
  pub raw_block_access: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScanRequest {
  /// Android: how long to wait for a tap (ms). iOS: the system sheet times out on its own.
  pub timeout_ms: Option<u64>,
  /// iOS: text shown in the system NFC sheet.
  pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MifareInfo {
  /// CLASSIC, PLUS, PRO or UNKNOWN (Android `MifareClassic.getType()`), or the iOS family.
  pub kind: String,
  pub size: u32,
  pub sector_count: u32,
  pub block_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NdefInfo {
  pub kind: String,
  pub max_size: u32,
  pub writable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TagInfo {
  pub uid: String,
  pub tech_list: Vec<String>,
  pub sak: Option<u16>,
  pub atqa: Option<String>,
  pub mifare: Option<MifareInfo>,
  pub ndef: Option<NdefInfo>,
}

// ---------------------------------------------------------------------------
// Block / sector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadBlockRequest {
  pub block: u32,
  #[serde(default = "default_key")]
  pub key: String,
  #[serde(default)]
  pub key_type: KeyType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteBlockRequest {
  pub block: u32,
  /// 32 hex chars.
  pub data: String,
  #[serde(default = "default_key")]
  pub key: String,
  #[serde(default)]
  pub key_type: KeyType,
  /// Required to write a sector trailer (keys + access bits).
  #[serde(default)]
  pub allow_trailer: bool,
  /// Required for trailers whose access bits can never be changed again.
  #[serde(default)]
  pub allow_permanent_lock: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlockData {
  pub block: u32,
  pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadSectorRequest {
  pub sector: u32,
  #[serde(default = "default_key")]
  pub key: String,
  #[serde(default)]
  pub key_type: KeyType,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SectorData {
  pub sector: u32,
  pub first_block: u32,
  /// One entry per block; `None` when the block could not be read with the key.
  pub blocks: Vec<Option<String>>,
  /// Key that authenticated as A / B (filled by `dump`).
  pub key_a: Option<String>,
  pub key_b: Option<String>,
  pub error: Option<String>,
  /// Decoded trailer (added on the Rust side).
  pub trailer: Option<TrailerInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DumpRequest {
  /// Candidate keys, each tried as key A and key B. Empty = built-in default list.
  pub keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Dump {
  pub uid: String,
  pub sector_count: u32,
  pub block_count: u32,
  pub sectors: Vec<SectorData>,
}

// ---------------------------------------------------------------------------
// Value blocks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteValueRequest {
  pub block: u32,
  pub value: i32,
  /// Address byte stored in the value block (default: the block number).
  #[serde(default)]
  pub addr: Option<u8>,
  #[serde(default = "default_key")]
  pub key: String,
  #[serde(default)]
  pub key_type: KeyType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ValueOperation {
  Increment,
  Decrement,
  Restore,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueOpRequest {
  pub block: u32,
  pub op: ValueOperation,
  #[serde(default)]
  pub amount: u32,
  /// Block to transfer the result into (default: same block).
  #[serde(default)]
  pub transfer_block: Option<u32>,
  #[serde(default = "default_key")]
  pub key: String,
  #[serde(default)]
  pub key_type: KeyType,
}

// ---------------------------------------------------------------------------
// NDEF
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NdefRecord {
  pub tnf: u8,
  pub type_hex: String,
  pub id_hex: String,
  pub payload_hex: String,
  /// Decoded well-known text record.
  pub text: Option<String>,
  pub lang: Option<String>,
  /// Decoded well-known URI record.
  pub uri: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NdefMessage {
  pub records: Vec<NdefRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NdefRecordKind {
  Text,
  Uri,
  Mime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NdefRecordInput {
  pub kind: NdefRecordKind,
  pub value: String,
  #[serde(default)]
  pub lang: Option<String>,
  #[serde(default)]
  pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NdefWriteRequest {
  pub records: Vec<NdefRecordInput>,
  /// Android: format a blank (NdefFormatable) MIFARE Classic as NDEF first.
  pub format_if_needed: bool,
  /// iOS: text shown in the system NFC sheet.
  pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NdefReadRequest {
  pub message: Option<String>,
}

// ---------------------------------------------------------------------------
// Pure helpers (no NFC hardware needed)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildTrailerRequest {
  pub key_a: String,
  /// C1C2C3 (0..=7) for data groups 0..=2 and the trailer.
  pub conditions: [u8; 4],
  #[serde(default)]
  pub gpb: u8,
  pub key_b: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Empty {}
