//! Typed API shared by every platform. Validation and the sector-trailer guard
//! run here, in Rust, before anything reaches the Kotlin/Swift layer.

use serde::Serialize;
use serde_json::Value;
use tauri::Runtime;

use crate::mifare::{self, WriteFlags};
use crate::models::*;
use crate::{Error, MifareClassic, Result};

#[allow(dead_code)]
/// Commands that need Crypto-1 / raw block access (Android only).
pub(crate) const RAW_COMMANDS: &[&str] =
  &["readBlock", "writeBlock", "readSector", "dump", "valueOp"];

/// Well-known public default keys, tried by `dump` when no keys are given.
pub const DEFAULT_KEYS: &[&str] = &[
  "FFFFFFFFFFFF",
  "A0A1A2A3A4A5",
  "D3F7D3F7D3F7",
  "000000000000",
  "B0B1B2B3B4B5",
  "4D3A99C351DD",
  "1A982C7E459A",
  "AABBCCDDEEFF",
  "714C5C886E97",
  "587EE5F9350F",
  "A0478CC39091",
  "533CB6C723F6",
  "8FD0A4F256E9",
];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeBlock<'a> {
  block: u32,
  key: &'a str,
  key_type: KeyType,
  #[serde(skip_serializing_if = "Option::is_none")]
  data: Option<&'a str>,
}

impl<R: Runtime> MifareClassic<R> {
  pub async fn status(&self) -> Result<NfcStatus> {
    self.call("status", Empty {}).await
  }

  pub async fn open_settings(&self) -> Result<()> {
    self.call::<Value>("openSettings", Empty {}).await.map(|_| ())
  }

  /// Waits for the next tag tap and returns its identity.
  pub async fn scan(&self, req: ScanRequest) -> Result<TagInfo> {
    self.call("scan", req).await
  }

  pub async fn cancel_scan(&self) -> Result<()> {
    self.call::<Value>("cancelScan", Empty {}).await.map(|_| ())
  }

  pub async fn read_block(&self, req: ReadBlockRequest) -> Result<BlockData> {
    let key = mifare::parse_key(&req.key)?;
    self
      .call("readBlock", NativeBlock { block: req.block, key: &key, key_type: req.key_type, data: None })
      .await
  }

  pub async fn write_block(&self, req: WriteBlockRequest) -> Result<()> {
    let key = mifare::parse_key(&req.key)?;
    let data = mifare::parse_block(&req.data)?;
    mifare::guard_write(
      req.block,
      &data,
      WriteFlags { allow_trailer: req.allow_trailer, allow_permanent_lock: req.allow_permanent_lock },
    )?;
    let hex = mifare::bytes_to_hex(&data);
    self
      .call::<Value>(
        "writeBlock",
        NativeBlock { block: req.block, key: &key, key_type: req.key_type, data: Some(&hex) },
      )
      .await
      .map(|_| ())
  }

  pub async fn read_sector(&self, req: ReadSectorRequest) -> Result<SectorData> {
    let key = mifare::parse_key(&req.key)?;
    let mut sector: SectorData = self
      .call(
        "readSector",
        ReadSectorRequest { sector: req.sector, key: key.clone(), key_type: req.key_type },
      )
      .await?;
    match req.key_type {
      KeyType::A => sector.key_a = Some(key),
      KeyType::B => sector.key_b = Some(key),
    }
    enrich_sector(&mut sector);
    Ok(sector)
  }

  /// Reads every sector, trying each candidate key as A and B.
  pub async fn dump(&self, req: DumpRequest) -> Result<Dump> {
    let mut keys = req
      .keys
      .iter()
      .map(|k| mifare::parse_key(k))
      .collect::<Result<Vec<_>>>()?;
    if keys.is_empty() {
      keys = DEFAULT_KEYS.iter().map(|k| k.to_string()).collect();
    }
    keys.dedup();
    let mut dump: Dump = self.call("dump", DumpRequest { keys }).await?;
    dump.sectors.iter_mut().for_each(enrich_sector);
    Ok(dump)
  }

  pub async fn read_value(&self, req: ReadBlockRequest) -> Result<ValueBlock> {
    if mifare::is_trailer(req.block) || req.block == 0 {
      return Err(Error::Invalid(format!("block {} cannot be a value block", req.block)));
    }
    let block = req.block;
    let data = self.read_block(req).await?;
    Ok(mifare::decode_value_block(block, &mifare::parse_block(&data.data)?))
  }

  /// Formats a block as a value block holding `value`.
  pub async fn write_value(&self, req: WriteValueRequest) -> Result<ValueBlock> {
    let addr = req.addr.unwrap_or(req.block as u8);
    let data = mifare::encode_value_block(req.value, addr);
    self
      .write_block(WriteBlockRequest {
        block: req.block,
        data: mifare::bytes_to_hex(&data),
        key: req.key,
        key_type: req.key_type,
        allow_trailer: false,
        allow_permanent_lock: false,
      })
      .await?;
    Ok(mifare::decode_value_block(req.block, &data))
  }

  /// increment / decrement / restore followed by transfer.
  pub async fn value_op(&self, req: ValueOpRequest) -> Result<()> {
    let key = mifare::parse_key(&req.key)?;
    let target = req.transfer_block.unwrap_or(req.block);
    for b in [req.block, target] {
      if b == 0 || mifare::is_trailer(b) {
        return Err(Error::Invalid(format!("block {b} cannot be a value block")));
      }
    }
    if mifare::sector_of_block(req.block) != mifare::sector_of_block(target) {
      return Err(Error::Invalid("transfer block must be in the same sector".into()));
    }
    if req.amount > i32::MAX as u32 {
      return Err(Error::Invalid("amount too large".into()));
    }
    self
      .call::<Value>("valueOp", ValueOpRequest { key, transfer_block: Some(target), ..req })
      .await
      .map(|_| ())
  }

  pub async fn ndef_read(&self, req: NdefReadRequest) -> Result<NdefMessage> {
    self.call("ndefRead", req).await
  }

  pub async fn ndef_write(&self, req: NdefWriteRequest) -> Result<()> {
    if req.records.is_empty() {
      return Err(Error::Invalid("at least one record is required".into()));
    }
    self.call::<Value>("ndefWrite", req).await.map(|_| ())
  }
}

/// Fills in the known keys (cards return zeros for key A) and decodes the trailer.
fn enrich_sector(sector: &mut SectorData) {
  let Some(Some(hex)) = sector.blocks.last().cloned() else { return };
  let Ok(mut trailer) = mifare::parse_block(&hex) else { return };
  if let Some(Ok(ka)) = sector.key_a.as_deref().map(mifare::hex_to_bytes) {
    trailer[0..6].copy_from_slice(&ka);
  }
  if let Some(Ok(kb)) = sector.key_b.as_deref().map(mifare::hex_to_bytes) {
    if trailer[10..16].iter().all(|b| *b == 0) {
      trailer[10..16].copy_from_slice(&kb);
    }
  }
  sector.trailer = mifare::decode_trailer(&trailer).ok();
}
