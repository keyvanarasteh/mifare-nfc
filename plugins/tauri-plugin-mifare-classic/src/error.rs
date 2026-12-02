use serde::{ser::Serializer, Serialize};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
  #[error(transparent)]
  Io(#[from] std::io::Error),
  /// Malformed input (bad hex, wrong length, …).
  #[error("invalid input: {0}")]
  Invalid(String),
  /// A write refused by the safety guard (trailer / block 0 / bad access bits).
  #[error("refused: {0}")]
  Guard(String),
  /// The operation is not possible on this platform (e.g. raw blocks on iOS).
  #[error("unsupported: {0}")]
  Unsupported(String),
  #[cfg(mobile)]
  #[error(transparent)]
  PluginInvoke(#[from] tauri::plugin::mobile::PluginInvokeError),
}

impl Serialize for Error {
  fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    serializer.serialize_str(self.to_string().as_ref())
  }
}
