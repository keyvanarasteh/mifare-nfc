const COMMANDS: &[&str] = &[
  "status",
  "open_settings",
  "scan",
  "cancel_scan",
  "read_block",
  "write_block",
  "read_sector",
  "dump",
  "read_value",
  "write_value",
  "value_op",
  "ndef_read",
  "ndef_write",
  "decode_access_bits",
  "decode_trailer",
  "build_trailer",
  "default_keys",
  "register_listener",
  "remove_listener",
];

fn main() {
  tauri_plugin::Builder::new(COMMANDS)
    .android_path("android")
    .ios_path("ios")
    .build();
}
