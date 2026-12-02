# MIFARE NFC — Tauri v2 (Android + iOS)

A Tauri v2 mobile app and a local plugin, `tauri-plugin-mifare-classic`, for **MIFARE Classic Mini/1K/4K** cards (13.56 MHz):

- **Android:** read the UID, authenticate sectors with Crypto-1 (key A or B), read and write raw blocks, read whole sectors, dump the card with a key dictionary, use value blocks, and read/write NDEF.
- **iOS:** read the UID and read/write NDEF only. CoreNFC has no Crypto-1 and no raw block access.

The official `@tauri-apps/plugin-nfc` covers the UID and NDEF, but it does not expose `MifareClassic` sector authentication or block I/O. That is why this repo ships its own Kotlin/Swift bridge.

## What works where

| Feature | Android (Kotlin) | iOS (Swift / CoreNFC) |
|---|---|---|
| Read the UID / tag info | ✅ (SAK, ATQA, size, tech list) | ✅ when iOS detects the tag |
| Sector auth (key A/B), read/write blocks | ✅ on phones with an **NXP** NFC controller | ❌ Apple doesn't expose Crypto-1 |
| Full dump with a key dictionary | ✅ | ❌ |
| Value blocks (inc/dec/restore/transfer) | ✅ | ❌ |
| NDEF read/write | ✅ (+ format a blank card) | ✅ on cards already NDEF-formatted |
| Card emulation | ❌ HCE is ISO-DEP only; a MIFARE Classic UID or sectors needs root | ❌ |
| EM4100 / 125 kHz | ❌ no phone has a 125 kHz antenna | ❌ |

> Many Android phones with **Broadcom or ST** NFC chips read the UID but cannot do Crypto-1. `status()` reports `mifareClassicSupported` from the `com.nxp.mifare` system feature.

## Safety: sector trailers

Every write goes through a guard in Rust (`plugins/tauri-plugin-mifare-classic/src/mifare.rs`) before it reaches native code. The guard:

- refuses **block 0** (the manufacturer/UID block);
- refuses **sector trailers** (blocks 3, 7, 11 … 127, then every 16th block on 4K cards) unless `allowTrailer: true` is set;
- always refuses access bits whose inverted copies don't match, because writing those locks the sector permanently;
- also requires `allowPermanentLock: true` for trailer conditions that leave the access bits unchangeable.

The geometry, access-bit encoding/decoding and value-block format have unit tests: `npm run test:rust`.

## Layout

```
├── src/                         # UI (vanilla TS + Vite)
├── src-tauri/                   # Tauri app shell
│   ├── capabilities/default.json   # mifare-classic:default + mifare-classic:writer
│   └── Info.ios.plist              # NFC usage string + AIDs (merged into the iOS Info.plist)
└── plugins/tauri-plugin-mifare-classic/
    ├── src/                     # Rust: commands, validation, trailer guard, value blocks
    ├── android/…/MifareClassicPlugin.kt   # Reader mode + android.nfc.tech.MifareClassic
    ├── ios/Sources/MifareClassicPlugin.swift  # NFCTagReaderSession + NFCNDEFReaderSession
    ├── guest-js/index.ts        # TypeScript API (imported from source via a Vite alias)
    └── permissions/             # default (read-only) and `writer` sets
```

## JS API (excerpt)

```ts
import * as nfc from "tauri-plugin-mifare-classic-api";

await nfc.status();                                    // platform, nfcEnabled, mifareClassicSupported…
const tag = await nfc.scan({ timeoutMs: 30000 });      // waits for a tap
nfc.onTagDetected((t) => console.log(t.uid));          // Android: every tap in the foreground

await nfc.readBlock(4, { key: "FFFFFFFFFFFF", keyType: "A" });
await nfc.writeBlock(4, "00112233445566778899AABBCCDDEEFF", { key: "FFFFFFFFFFFF" });
await nfc.readSector(1, { key: "FFFFFFFFFFFF", keyType: "B" });   // includes the decoded trailer
await nfc.dump();                                      // tries the default keys as A and B

await nfc.writeValue(5, 100);                          // format as a value block
await nfc.valueOp(5, "decrement", 10);                 // decrement + transfer

await nfc.ndefWrite([{ kind: "uri", value: "https://tauri.app" }], { formatIfNeeded: true });
await nfc.ndefRead();

// Pure helpers (also work on desktop)
await nfc.decodeAccessBits("FF0780");
await nfc.buildTrailer({ keyA: "FFFFFFFFFFFF", conditions: [0, 0, 0, 1], gpb: 0x69, keyB: "FFFFFFFFFFFF" });
```

On Android the plugin uses **NFC reader mode** while the app is in the foreground. Taps go straight to the app, without the system chooser, intent filters or `MainActivity` changes. Commands act on the most recently tapped card.

## Development

Requirements: Rust, Node 20+, and the [Tauri mobile prerequisites](https://v2.tauri.app/start/prerequisites/): Android SDK + NDK, or Xcode on macOS.

```bash
npm install
npm run test:rust          # plugin unit tests
npm run tauri dev          # desktop preview (NFC stubbed, Tools tab works)
```

### Android

```bash
npm run tauri android init     # generates src-tauri/gen/android (already committed)
adb devices                    # physical phone with an NXP controller, USB debugging on
npm run android:dev            # live reload on the device
```

- Inspect the WebView in `chrome://inspect`. Rejected promises (a wrong key, or access conditions that deny the operation) appear there.
- For native breakpoints, open `src-tauri/gen/android` in Android Studio while dev mode is running and set breakpoints in `MifareClassicPlugin.kt`.

### iOS (macOS only)

```bash
npm run tauri ios init
```

Then in Xcode, add **Near Field Communication Tag Reading** under *Signing & Capabilities* for the app target. This adds `com.apple.developer.nfc.readersession.formats` with `TAG` and `NDEF`. The NFC usage text and ISO 7816 AIDs come from `src-tauri/Info.ios.plist`.

```bash
npm run ios:dev
```

NFC needs a physical iPhone (XS or later for tag reading). The simulator has no NFC.

## License

[Apache-2.0](LICENSE)
