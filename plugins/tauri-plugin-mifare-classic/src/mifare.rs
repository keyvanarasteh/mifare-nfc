//! Platform-independent MIFARE Classic logic: hex handling, block/sector
//! geometry, sector-trailer access bits and value-block encoding.
//!
//! Everything here is pure and unit-tested, so the safety checks that guard
//! writes (see [`guard_write`]) behave identically on Android and iOS.

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub const BLOCK_SIZE: usize = 16;
pub const KEY_SIZE: usize = 6;

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

/// Normalises user input ("ff ff:FF-ff…") into upper-case hex without separators.
pub fn normalize_hex(input: &str) -> String {
  input
    .chars()
    .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
    .collect::<String>()
    .to_ascii_uppercase()
}

pub fn hex_to_bytes(input: &str) -> Result<Vec<u8>> {
  let hex = normalize_hex(input);
  if hex.len() % 2 != 0 {
    return Err(Error::Invalid(format!("hex string has odd length ({})", hex.len())));
  }
  (0..hex.len())
    .step_by(2)
    .map(|i| {
      u8::from_str_radix(&hex[i..i + 2], 16)
        .map_err(|_| Error::Invalid(format!("invalid hex byte '{}'", &hex[i..i + 2])))
    })
    .collect()
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Parses and validates a 6-byte Crypto-1 key, returning normalised hex.
pub fn parse_key(input: &str) -> Result<String> {
  let bytes = hex_to_bytes(input)?;
  if bytes.len() != KEY_SIZE {
    return Err(Error::Invalid(format!(
      "keys must be 6 bytes (12 hex chars), got {} bytes",
      bytes.len()
    )));
  }
  Ok(bytes_to_hex(&bytes))
}

/// Parses and validates a 16-byte block payload.
pub fn parse_block(input: &str) -> Result<[u8; BLOCK_SIZE]> {
  let bytes = hex_to_bytes(input)?;
  bytes.try_into().map_err(|b: Vec<u8>| {
    Error::Invalid(format!(
      "MIFARE Classic blocks are exactly 16 bytes (32 hex chars), got {} bytes",
      b.len()
    ))
  })
}

// ---------------------------------------------------------------------------
// Geometry (works for Mini, 1K and 4K)
// ---------------------------------------------------------------------------

/// Sectors 0..32 have 4 blocks; sectors 32..40 (4K only) have 16 blocks.
pub fn sector_of_block(block: u32) -> u32 {
  if block < 128 { block / 4 } else { 32 + (block - 128) / 16 }
}

pub fn first_block_of_sector(sector: u32) -> u32 {
  if sector < 32 { sector * 4 } else { 128 + (sector - 32) * 16 }
}

pub fn blocks_in_sector(sector: u32) -> u32 {
  if sector < 32 { 4 } else { 16 }
}

pub fn is_trailer(block: u32) -> bool {
  let sector = sector_of_block(block);
  block == first_block_of_sector(sector) + blocks_in_sector(sector) - 1
}

/// Index (0..=3) of the access-condition group a block belongs to.
/// In 16-block sectors, data blocks are grouped in fives.
pub fn access_group(block: u32) -> usize {
  let sector = sector_of_block(block);
  let offset = block - first_block_of_sector(sector);
  if sector < 32 { offset as usize } else if offset == 15 { 3 } else { (offset / 5) as usize }
}

// ---------------------------------------------------------------------------
// Access bits
// ---------------------------------------------------------------------------

/// Decoded access conditions for one sector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessConditions {
  /// The three access bytes (bytes 6..9 of the trailer) as hex.
  pub access_bits: String,
  /// `true` when the inverted copies match. Writing an inconsistent value
  /// permanently locks the sector on real cards.
  pub valid: bool,
  /// C1C2C3 as a number 0..=7 for groups 0, 1, 2 (data) and 3 (trailer).
  pub conditions: [u8; 4],
  /// Human-readable description for each group.
  pub descriptions: [String; 4],
  /// `true` if the access bits can still be changed afterwards with a known key.
  pub access_bits_writable: bool,
}

fn bit(byte: u8, n: usize) -> u8 {
  (byte >> n) & 1
}

/// Decodes the 3 access bytes. `bytes` may be 3 or 4 long (4th = GPB, ignored).
pub fn decode_access_bits(bytes: &[u8]) -> Result<AccessConditions> {
  if bytes.len() < 3 {
    return Err(Error::Invalid("access bits need at least 3 bytes".into()));
  }
  let (b6, b7, b8) = (bytes[0], bytes[1], bytes[2]);

  let mut conditions = [0u8; 4];
  let mut valid = true;
  for (g, cond) in conditions.iter_mut().enumerate() {
    let c1 = bit(b7, 4 + g);
    let c2 = bit(b8, g);
    let c3 = bit(b8, 4 + g);
    let nc1 = bit(b6, g);
    let nc2 = bit(b6, 4 + g);
    let nc3 = bit(b7, g);
    if c1 == nc1 || c2 == nc2 || c3 == nc3 {
      valid = false;
    }
    *cond = (c1 << 2) | (c2 << 1) | c3;
  }

  let descriptions = [
    describe_data(conditions[0]).to_string(),
    describe_data(conditions[1]).to_string(),
    describe_data(conditions[2]).to_string(),
    describe_trailer(conditions[3]).to_string(),
  ];

  Ok(AccessConditions {
    access_bits: bytes_to_hex(&bytes[..3]),
    valid,
    conditions,
    descriptions,
    access_bits_writable: valid && trailer_access_bits_writable(conditions[3]),
  })
}

/// Encodes C1C2C3 values (0..=7) for groups 0..=3 into the 3 access bytes.
pub fn encode_access_bits(conditions: [u8; 4]) -> Result<[u8; 3]> {
  let (mut b6, mut b7, mut b8) = (0u8, 0u8, 0u8);
  for (g, &cond) in conditions.iter().enumerate() {
    if cond > 7 {
      return Err(Error::Invalid(format!("access condition {cond} out of range 0..=7")));
    }
    let c1 = (cond >> 2) & 1;
    let c2 = (cond >> 1) & 1;
    let c3 = cond & 1;
    b6 |= ((c1 ^ 1) << g) | ((c2 ^ 1) << (4 + g));
    b7 |= ((c3 ^ 1) << g) | (c1 << (4 + g));
    b8 |= (c2 << g) | (c3 << (4 + g));
  }
  Ok([b6, b7, b8])
}

/// Can the access bits be rewritten later (with key A or B) under this trailer condition?
pub fn trailer_access_bits_writable(cond: u8) -> bool {
  matches!(cond, 0b001 | 0b011 | 0b101)
}

pub fn describe_data(cond: u8) -> &'static str {
  match cond {
    0b000 => "read A|B, write A|B, inc A|B, dec A|B (transport configuration)",
    0b010 => "read A|B, write never (read-only)",
    0b100 => "read A|B, write B",
    0b110 => "read A|B, write B, inc B, dec A|B (value block)",
    0b001 => "read A|B, dec A|B, write/inc never (value block, debit only)",
    0b011 => "read B, write B",
    0b101 => "read B, write never",
    _ => "no access (never)",
  }
}

pub fn describe_trailer(cond: u8) -> &'static str {
  match cond {
    0b000 => "key A: write A | access bits: read A, write never | key B: read A, write A",
    0b010 => "key A: never | access bits: read A, write never | key B: read A, write never",
    0b100 => "key A: write B | access bits: read A|B, write never | key B: write B",
    0b110 => "key A: never | access bits: read A|B, write never | key B: never",
    0b001 => "key A: write A | access bits: read A, write A | key B: read A, write A (transport)",
    0b011 => "key A: write B | access bits: read A|B, write B | key B: write B",
    0b101 => "key A: never | access bits: read A|B, write B | key B: never",
    _ => "key A: never | access bits: read A|B, write never | key B: never",
  }
}

/// A fully decoded sector trailer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrailerInfo {
  /// Key A as stored in the trailer. Cards always return zeros for key A on read,
  /// so this is only meaningful when it was filled in from a known key.
  pub key_a: String,
  pub access: AccessConditions,
  /// General purpose byte (byte 9).
  pub gpb: String,
  pub key_b: String,
}

pub fn decode_trailer(block: &[u8; BLOCK_SIZE]) -> Result<TrailerInfo> {
  Ok(TrailerInfo {
    key_a: bytes_to_hex(&block[0..6]),
    access: decode_access_bits(&block[6..9])?,
    gpb: bytes_to_hex(&block[9..10]),
    key_b: bytes_to_hex(&block[10..16]),
  })
}

/// Builds a 16-byte trailer from its parts.
pub fn build_trailer(key_a: &str, conditions: [u8; 4], gpb: u8, key_b: &str) -> Result<String> {
  let ka = hex_to_bytes(&parse_key(key_a)?)?;
  let kb = hex_to_bytes(&parse_key(key_b)?)?;
  let ac = encode_access_bits(conditions)?;
  let mut out = Vec::with_capacity(BLOCK_SIZE);
  out.extend_from_slice(&ka);
  out.extend_from_slice(&ac);
  out.push(gpb);
  out.extend_from_slice(&kb);
  Ok(bytes_to_hex(&out))
}

// ---------------------------------------------------------------------------
// Write guard
// ---------------------------------------------------------------------------

/// Flags the caller must set to perform risky writes.
#[derive(Debug, Default, Clone, Copy)]
pub struct WriteFlags {
  pub allow_trailer: bool,
  pub allow_permanent_lock: bool,
}

/// Refuses writes that would brick a sector or hit the manufacturer block.
pub fn guard_write(block: u32, data: &[u8; BLOCK_SIZE], flags: WriteFlags) -> Result<()> {
  if block == 0 {
    return Err(Error::Guard(
      "block 0 holds the UID and manufacturer data and is read-only on genuine cards".into(),
    ));
  }
  if !is_trailer(block) {
    return Ok(());
  }
  if !flags.allow_trailer {
    return Err(Error::Guard(format!(
      "block {block} is the sector trailer of sector {}; set allowTrailer to write keys/access bits",
      sector_of_block(block)
    )));
  }
  let access = decode_access_bits(&data[6..9])?;
  if !access.valid {
    return Err(Error::Guard(format!(
      "access bits {} are inconsistent (inverted copies do not match); writing them would permanently lock sector {}",
      access.access_bits,
      sector_of_block(block)
    )));
  }
  if !access.access_bits_writable && !flags.allow_permanent_lock {
    return Err(Error::Guard(format!(
      "trailer condition {:03b} makes the access bits read-only forever ({}); set allowPermanentLock if this is intended",
      access.conditions[3], access.descriptions[3]
    )));
  }
  Ok(())
}

// ---------------------------------------------------------------------------
// Value blocks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueBlock {
  pub block: u32,
  pub value: i32,
  pub addr: u8,
  /// `false` when the block is not in value-block format.
  pub valid: bool,
  pub raw: String,
}

pub fn encode_value_block(value: i32, addr: u8) -> [u8; BLOCK_SIZE] {
  let v = value.to_le_bytes();
  let nv = (!value).to_le_bytes();
  let mut out = [0u8; BLOCK_SIZE];
  out[0..4].copy_from_slice(&v);
  out[4..8].copy_from_slice(&nv);
  out[8..12].copy_from_slice(&v);
  out[12] = addr;
  out[13] = !addr;
  out[14] = addr;
  out[15] = !addr;
  out
}

pub fn decode_value_block(block: u32, data: &[u8; BLOCK_SIZE]) -> ValueBlock {
  let v = i32::from_le_bytes(data[0..4].try_into().unwrap());
  let nv = i32::from_le_bytes(data[4..8].try_into().unwrap());
  let v2 = i32::from_le_bytes(data[8..12].try_into().unwrap());
  let valid = v == v2
    && v == !nv
    && data[12] == data[14]
    && data[13] == data[15]
    && data[12] == !data[13];
  ValueBlock { block, value: v, addr: data[12], valid, raw: bytes_to_hex(data) }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn hex_roundtrip_and_separators() {
    assert_eq!(hex_to_bytes("de:ad be-ef").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(bytes_to_hex(&[0x00, 0xff]), "00FF");
    assert!(hex_to_bytes("abc").is_err());
    assert!(hex_to_bytes("zz").is_err());
    assert_eq!(parse_key("ffffffffffff").unwrap(), "FFFFFFFFFFFF");
    assert!(parse_key("FFFF").is_err());
    assert!(parse_block("00").is_err());
  }

  #[test]
  fn geometry_1k_and_4k() {
    assert!(is_trailer(3) && is_trailer(7) && is_trailer(63) && is_trailer(127));
    assert!(!is_trailer(4) && !is_trailer(128));
    assert!(is_trailer(143) && is_trailer(255));
    assert_eq!(sector_of_block(143), 32);
    assert_eq!(first_block_of_sector(39), 240);
    assert_eq!(access_group(130), 0);
    assert_eq!(access_group(137), 1);
    assert_eq!(access_group(142), 2);
    assert_eq!(access_group(143), 3);
  }

  #[test]
  fn transport_access_bits() {
    let ac = decode_access_bits(&[0xFF, 0x07, 0x80, 0x69]).unwrap();
    assert!(ac.valid);
    assert_eq!(ac.conditions, [0, 0, 0, 0b001]);
    assert!(ac.access_bits_writable);
    assert_eq!(encode_access_bits([0, 0, 0, 1]).unwrap(), [0xFF, 0x07, 0x80]);
  }

  #[test]
  fn access_bits_roundtrip_all() {
    for a in 0..8u8 {
      for t in 0..8u8 {
        let conds = [a, (a + 3) % 8, (a + 5) % 8, t];
        let enc = encode_access_bits(conds).unwrap();
        let dec = decode_access_bits(&enc).unwrap();
        assert!(dec.valid);
        assert_eq!(dec.conditions, conds);
      }
    }
  }

  #[test]
  fn known_value_block_access_bits() {
    // Common "value block" config: data groups 110, trailer 011 -> 08 77 8F
    let ac = decode_access_bits(&[0x08, 0x77, 0x8F]).unwrap();
    assert!(ac.valid);
    assert_eq!(ac.conditions, [0b110, 0b110, 0b110, 0b011]);
  }

  #[test]
  fn guard_blocks_unsafe_writes() {
    let data = [0u8; 16];
    assert!(guard_write(0, &data, WriteFlags::default()).is_err());
    assert!(guard_write(4, &data, WriteFlags::default()).is_ok());

    let good = parse_block(&build_trailer("FFFFFFFFFFFF", [0, 0, 0, 1], 0x69, "FFFFFFFFFFFF").unwrap()).unwrap();
    assert!(guard_write(7, &good, WriteFlags::default()).is_err());
    let ok = WriteFlags { allow_trailer: true, allow_permanent_lock: false };
    assert!(guard_write(7, &good, ok).is_ok());

    // inconsistent access bits are refused even with every flag set
    let mut bad = good;
    bad[6] = 0x00;
    let all = WriteFlags { allow_trailer: true, allow_permanent_lock: true };
    assert!(guard_write(7, &bad, all).is_err());

    // read-only trailer condition requires the extra flag
    let lock = parse_block(&build_trailer("FFFFFFFFFFFF", [0, 0, 0, 0b110], 0, "FFFFFFFFFFFF").unwrap()).unwrap();
    assert!(guard_write(7, &lock, ok).is_err());
    assert!(guard_write(7, &lock, all).is_ok());
  }

  #[test]
  fn value_block_roundtrip() {
    for v in [0, 1, -1, 1000, i32::MAX, i32::MIN] {
      let enc = encode_value_block(v, 5);
      let dec = decode_value_block(5, &enc);
      assert!(dec.valid);
      assert_eq!(dec.value, v);
      assert_eq!(dec.addr, 5);
    }
    let dec = decode_value_block(4, &[0u8; 16]);
    assert!(!dec.valid);
  }
}
