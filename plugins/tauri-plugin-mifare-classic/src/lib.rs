//! Tauri v2 plugin for MIFARE Classic (Mini / 1K / 4K) over NFC.
//!
//! * Android: UID, Crypto-1 sector auth (key A/B), raw block read/write,
//!   sector read, full dump, value blocks, NDEF.
//! * iOS: UID and NDEF only — CoreNFC does not expose Crypto-1.
//! * Desktop: stub (pure helpers only), so the UI can be developed with `tauri dev`.

use tauri::{
  plugin::{Builder, TauriPlugin},
  Manager, Runtime,
};

pub use models::*;

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;

mod api;
mod commands;
mod error;
pub mod mifare;
mod models;

pub use api::DEFAULT_KEYS;
pub use error::{Error, Result};

#[cfg(desktop)]
pub use desktop::MifareClassic;
#[cfg(mobile)]
pub use mobile::MifareClassic;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the mifare-classic APIs.
pub trait MifareClassicExt<R: Runtime> {
  fn mifare_classic(&self) -> &MifareClassic<R>;
}

impl<R: Runtime, T: Manager<R>> crate::MifareClassicExt<R> for T {
  fn mifare_classic(&self) -> &MifareClassic<R> {
    self.state::<MifareClassic<R>>().inner()
  }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
  Builder::new("mifare-classic")
    .invoke_handler(tauri::generate_handler![
      commands::status,
      commands::open_settings,
      commands::scan,
      commands::cancel_scan,
      commands::read_block,
      commands::write_block,
      commands::read_sector,
      commands::dump,
      commands::read_value,
      commands::write_value,
      commands::value_op,
      commands::ndef_read,
      commands::ndef_write,
      commands::decode_access_bits,
      commands::decode_trailer,
      commands::build_trailer,
      commands::default_keys,
    ])
    .setup(|app, api| {
      #[cfg(mobile)]
      let mifare_classic = mobile::init(app, api)?;
      #[cfg(desktop)]
      let mifare_classic = desktop::init(app, api)?;
      app.manage(mifare_classic);
      Ok(())
    })
    .build()
}
