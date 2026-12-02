use serde::{de::DeserializeOwned, Serialize};
use tauri::{plugin::PluginApi, AppHandle, Runtime};

pub fn init<R: Runtime, C: DeserializeOwned>(
  app: &AppHandle<R>,
  _api: PluginApi<R, C>,
) -> crate::Result<MifareClassic<R>> {
  Ok(MifareClassic(app.clone()))
}

/// Desktop stub: lets the UI and the pure helpers (access bits, value blocks)
/// run with `tauri dev`; every NFC command reports `unsupported`.
pub struct MifareClassic<R: Runtime>(#[allow(dead_code)] AppHandle<R>);

impl<R: Runtime> MifareClassic<R> {
  pub(crate) async fn call<T: DeserializeOwned>(
    &self,
    command: &str,
    _payload: impl Serialize,
  ) -> crate::Result<T> {
    if command == "status" {
      let status = crate::NfcStatus { platform: "desktop".into(), ..Default::default() };
      return serde_json::to_value(status)
        .and_then(serde_json::from_value)
        .map_err(|e| crate::Error::Invalid(e.to_string()));
    }
    Err(crate::Error::Unsupported(format!(
      "'{command}' needs NFC hardware; run on Android (`tauri android dev`) or iOS (`tauri ios dev`)"
    )))
  }
}
