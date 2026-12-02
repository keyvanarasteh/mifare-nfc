use tauri::{command, AppHandle, Runtime};

use crate::mifare;
use crate::models::*;
use crate::{MifareClassicExt, Result};

macro_rules! forward {
  ($name:ident, $method:ident, $req:ty => $res:ty) => {
    #[command]
    pub(crate) async fn $name<R: Runtime>(app: AppHandle<R>, payload: $req) -> Result<$res> {
      app.mifare_classic().$method(payload).await
    }
  };
  ($name:ident, $method:ident => $res:ty) => {
    #[command]
    pub(crate) async fn $name<R: Runtime>(app: AppHandle<R>) -> Result<$res> {
      app.mifare_classic().$method().await
    }
  };
}

forward!(status, status => NfcStatus);
forward!(open_settings, open_settings => ());
forward!(scan, scan, ScanRequest => TagInfo);
forward!(cancel_scan, cancel_scan => ());
forward!(read_block, read_block, ReadBlockRequest => BlockData);
forward!(write_block, write_block, WriteBlockRequest => ());
forward!(read_sector, read_sector, ReadSectorRequest => SectorData);
forward!(dump, dump, DumpRequest => Dump);
forward!(read_value, read_value, ReadBlockRequest => ValueBlock);
forward!(write_value, write_value, WriteValueRequest => ValueBlock);
forward!(value_op, value_op, ValueOpRequest => ());
forward!(ndef_read, ndef_read, NdefReadRequest => NdefMessage);
forward!(ndef_write, ndef_write, NdefWriteRequest => ());

// Pure helpers: no hardware, work on every platform.

#[command]
pub(crate) fn decode_access_bits(access_bits: String) -> Result<AccessConditions> {
  mifare::decode_access_bits(&mifare::hex_to_bytes(&access_bits)?)
}

#[command]
pub(crate) fn decode_trailer(data: String) -> Result<TrailerInfo> {
  mifare::decode_trailer(&mifare::parse_block(&data)?)
}

#[command]
pub(crate) fn build_trailer(payload: BuildTrailerRequest) -> Result<String> {
  mifare::build_trailer(&payload.key_a, payload.conditions, payload.gpb, &payload.key_b)
}

#[command]
pub(crate) fn default_keys() -> Vec<&'static str> {
  crate::api::DEFAULT_KEYS.to_vec()
}
