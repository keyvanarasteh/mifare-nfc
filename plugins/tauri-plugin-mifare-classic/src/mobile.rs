use serde::{de::DeserializeOwned, Serialize};
use tauri::{
  plugin::{PluginApi, PluginHandle},
  AppHandle, Runtime,
};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_mifare_classic);

/// Registers the Kotlin (Android) or Swift (iOS) side of the plugin.
pub fn init<R: Runtime, C: DeserializeOwned>(
  _app: &AppHandle<R>,
  api: PluginApi<R, C>,
) -> crate::Result<MifareClassic<R>> {
  #[cfg(target_os = "android")]
  let handle = api.register_android_plugin("com.plugin.mifare_classic", "MifareClassicPlugin")?;
  #[cfg(target_os = "ios")]
  let handle = api.register_ios_plugin(init_plugin_mifare_classic)?;
  Ok(MifareClassic(handle))
}

/// Access to the mifare-classic APIs.
pub struct MifareClassic<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> MifareClassic<R> {
  /// Forwards a command to the native plugin.
  pub(crate) async fn call<T: DeserializeOwned>(
    &self,
    command: &str,
    payload: impl Serialize,
  ) -> crate::Result<T> {
    #[cfg(target_os = "ios")]
    if crate::api::RAW_COMMANDS.contains(&command) {
      return Err(crate::Error::Unsupported(
        "iOS CoreNFC does not expose MIFARE Classic Crypto-1 authentication or raw block access; only UID and NDEF are available".into(),
      ));
    }
    self
      .0
      .run_mobile_plugin_async(command, payload)
      .await
      .map_err(Into::into)
  }
}
