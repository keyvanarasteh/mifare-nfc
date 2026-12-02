import CoreNFC
import SwiftRs
import Tauri
import UIKit
import WebKit

// iOS side of the plugin.
//
// CoreNFC does NOT expose MIFARE Classic Crypto-1 authentication or raw
// sector/block commands, so this file only implements:
//   * status / openSettings
//   * scan        – UID + tag family via NFCTagReaderSession
//   * ndefRead / ndefWrite – via NFCNDEFReaderSession (works on NDEF-formatted cards)
// Raw block commands are rejected on the Rust side before they reach Swift.

// MARK: - Args / responses

struct ScanArgs: Decodable {
  let message: String?
}

struct NdefReadArgs: Decodable {
  let message: String?
}

struct NdefRecordArg: Decodable {
  let kind: String
  let value: String
  let lang: String?
  let mimeType: String?
}

struct NdefWriteArgs: Decodable {
  let records: [NdefRecordArg]
  let message: String?
}

struct StatusResponse: Encodable {
  let platform = "ios"
  let nfcAvailable: Bool
  let nfcEnabled: Bool
  let mifareClassicSupported = false
  let ndefSupported: Bool
  let rawBlockAccess = false
}

struct MifareInfo: Encodable {
  let kind: String
  let size: Int = 0
  let sectorCount: Int = 0
  let blockCount: Int = 0
}

struct NdefInfo: Encodable {
  let kind: String
  let maxSize: Int
  let writable: Bool
}

struct TagInfo: Encodable {
  let uid: String
  let techList: [String]
  let sak: Int? = nil
  let atqa: String? = nil
  let mifare: MifareInfo?
  var ndef: NdefInfo?
}

struct NdefRecordOut: Encodable {
  let tnf: Int
  let typeHex: String
  let idHex: String
  let payloadHex: String
  let text: String?
  let lang: String?
  let uri: String?
}

struct NdefMessageOut: Encodable {
  let records: [NdefRecordOut]
}

extension Data {
  var hex: String { map { String(format: "%02X", $0) }.joined() }
}

// MARK: - Plugin

class MifareClassicPlugin: Plugin {
  private var tagSession: TagScanSession?
  private var ndefSession: NdefSession?

  @objc public func status(_ invoke: Invoke) {
    invoke.resolve(
      StatusResponse(
        nfcAvailable: NFCTagReaderSession.readingAvailable,
        nfcEnabled: NFCTagReaderSession.readingAvailable,
        ndefSupported: NFCNDEFReaderSession.readingAvailable
      ))
  }

  @objc public func openSettings(_ invoke: Invoke) {
    DispatchQueue.main.async {
      if let url = URL(string: UIApplication.openSettingsURLString) {
        UIApplication.shared.open(url)
      }
      invoke.resolve()
    }
  }

  @objc public func scan(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(ScanArgs.self)
    guard NFCTagReaderSession.readingAvailable else {
      invoke.reject("NFC tag reading is not available on this device")
      return
    }
    tagSession?.cancel(reason: "Superseded by a new scan")
    tagSession = TagScanSession(
      invoke: invoke,
      message: args.message ?? "Hold the card near the top of your iPhone"
    ) { [weak self] info in
      try? self?.trigger("tagDetected", data: info)
    }
    tagSession?.begin()
  }

  @objc public func cancelScan(_ invoke: Invoke) {
    tagSession?.cancel(reason: "Scan cancelled")
    tagSession = nil
    ndefSession?.cancel(reason: "Scan cancelled")
    ndefSession = nil
    invoke.resolve()
  }

  @objc public func ndefRead(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(NdefReadArgs.self)
    try startNdef(invoke, mode: .read, message: args.message ?? "Hold the card to read NDEF")
  }

  @objc public func ndefWrite(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(NdefWriteArgs.self)
    var payloads: [NFCNDEFPayload] = []
    for r in args.records {
      switch r.kind {
      case "text":
        guard let p = NFCNDEFPayload.wellKnownTypeTextPayload(
          string: r.value, locale: Locale(identifier: r.lang ?? "en"))
        else { invoke.reject("Could not encode text record"); return }
        payloads.append(p)
      case "uri":
        guard let url = URL(string: r.value),
          let p = NFCNDEFPayload.wellKnownTypeURIPayload(url: url)
        else { invoke.reject("Invalid URI: \(r.value)"); return }
        payloads.append(p)
      case "mime":
        guard let mime = r.mimeType else { invoke.reject("mimeType is required"); return }
        payloads.append(
          NFCNDEFPayload(
            format: .media, type: Data(mime.utf8), identifier: Data(),
            payload: Data(r.value.utf8)))
      default:
        invoke.reject("Unknown record kind \(r.kind)")
        return
      }
    }
    try startNdef(
      invoke, mode: .write(NFCNDEFMessage(records: payloads)),
      message: args.message ?? "Hold the card to write NDEF")
  }

  private func startNdef(_ invoke: Invoke, mode: NdefSession.Mode, message: String) throws {
    guard NFCNDEFReaderSession.readingAvailable else {
      invoke.reject("NDEF reading is not available on this device")
      return
    }
    ndefSession?.cancel(reason: "Superseded")
    ndefSession = NdefSession(invoke: invoke, mode: mode, message: message)
    ndefSession?.begin()
  }
}

// MARK: - UID scan

final class TagScanSession: NSObject, NFCTagReaderSessionDelegate {
  private var invoke: Invoke?
  private let message: String
  private let onTag: (TagInfo) -> Void
  private var session: NFCTagReaderSession?

  init(invoke: Invoke, message: String, onTag: @escaping (TagInfo) -> Void) {
    self.invoke = invoke
    self.message = message
    self.onTag = onTag
  }

  func begin() {
    session = NFCTagReaderSession(pollingOption: [.iso14443, .iso15693], delegate: self, queue: nil)
    session?.alertMessage = message
    session?.begin()
  }

  func cancel(reason: String) {
    finish(error: reason)
    session?.invalidate()
  }

  private func finish(info: TagInfo? = nil, error: String? = nil) {
    guard let invoke = invoke else { return }
    self.invoke = nil
    if let info = info { invoke.resolve(info) } else { invoke.reject(error ?? "Scan failed") }
  }

  func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

  func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
    finish(error: error.localizedDescription)
  }

  func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
    guard let tag = tags.first else { return }
    session.connect(to: tag) { [weak self] error in
      guard let self = self else { return }
      if let error = error {
        session.invalidate(errorMessage: error.localizedDescription)
        return
      }
      var info: TagInfo
      var ndefTag: NFCNDEFTag?
      switch tag {
      case .miFare(let t):
        let family: String
        switch t.mifareFamily {
        case .ultralight: family = "ULTRALIGHT"
        case .plus: family = "PLUS"
        case .desfire: family = "DESFIRE"
        default: family = "UNKNOWN"
        }
        info = TagInfo(
          uid: t.identifier.hex, techList: ["MiFare"],
          mifare: MifareInfo(kind: family), ndef: nil)
        ndefTag = t
      case .iso7816(let t):
        info = TagInfo(uid: t.identifier.hex, techList: ["ISO7816"], mifare: nil, ndef: nil)
        ndefTag = t
      case .iso15693(let t):
        info = TagInfo(uid: t.identifier.hex, techList: ["ISO15693"], mifare: nil, ndef: nil)
        ndefTag = t
      case .feliCa(let t):
        info = TagInfo(uid: t.currentIDm.hex, techList: ["FeliCa"], mifare: nil, ndef: nil)
        ndefTag = t
      @unknown default:
        session.invalidate(errorMessage: "Unsupported tag")
        return
      }

      let done: (TagInfo) -> Void = { info in
        session.alertMessage = "Card read"
        session.invalidate()
        self.onTag(info)
        self.finish(info: info)
      }
      guard let ndef = ndefTag else { return done(info) }
      ndef.queryNDEFStatus { status, capacity, _ in
        if status != .notSupported {
          info.ndef = NdefInfo(
            kind: "NDEF", maxSize: capacity, writable: status == .readWrite)
        }
        done(info)
      }
    }
  }
}

// MARK: - NDEF read / write

final class NdefSession: NSObject, NFCNDEFReaderSessionDelegate {
  enum Mode {
    case read
    case write(NFCNDEFMessage)
  }

  private var invoke: Invoke?
  private let mode: Mode
  private let message: String
  private var session: NFCNDEFReaderSession?

  init(invoke: Invoke, mode: Mode, message: String) {
    self.invoke = invoke
    self.mode = mode
    self.message = message
  }

  func begin() {
    session = NFCNDEFReaderSession(delegate: self, queue: nil, invalidateAfterFirstRead: false)
    session?.alertMessage = message
    session?.begin()
  }

  func cancel(reason: String) {
    reject(reason)
    session?.invalidate()
  }

  private func reject(_ msg: String) {
    invoke?.reject(msg)
    invoke = nil
  }

  func readerSessionDidBecomeActive(_ session: NFCNDEFReaderSession) {}

  func readerSession(_ session: NFCNDEFReaderSession, didInvalidateWithError error: Error) {
    reject(error.localizedDescription)
  }

  // Required by the protocol; unused because we implement didDetect tags.
  func readerSession(_ session: NFCNDEFReaderSession, didDetectNDEFs messages: [NFCNDEFMessage]) {}

  func readerSession(_ session: NFCNDEFReaderSession, didDetect tags: [NFCNDEFTag]) {
    guard let tag = tags.first else { return }
    session.connect(to: tag) { error in
      if let error = error {
        session.invalidate(errorMessage: error.localizedDescription)
        return
      }
      tag.queryNDEFStatus { status, capacity, error in
        if let error = error {
          session.invalidate(errorMessage: error.localizedDescription)
          return
        }
        switch (self.mode, status) {
        case (_, .notSupported):
          session.invalidate(errorMessage: "Tag is not NDEF compatible")
        case (.read, _):
          tag.readNDEF { msg, error in
            if let error = error as NSError?,
              error.code != NFCReaderError.ndefReaderSessionErrorZeroLengthMessage.rawValue
            {
              session.invalidate(errorMessage: error.localizedDescription)
              return
            }
            let records = (msg?.records ?? []).map(Self.recordOut)
            session.alertMessage = "Read \(records.count) record(s)"
            session.invalidate()
            self.invoke?.resolve(NdefMessageOut(records: records))
            self.invoke = nil
          }
        case (.write, .readOnly):
          session.invalidate(errorMessage: "Tag is read-only")
        case (.write(let message), _):
          if message.length > capacity {
            session.invalidate(errorMessage: "Message exceeds tag capacity (\(capacity) bytes)")
            return
          }
          tag.writeNDEF(message) { error in
            if let error = error {
              session.invalidate(errorMessage: error.localizedDescription)
              return
            }
            session.alertMessage = "Written"
            session.invalidate()
            self.invoke?.resolve()
            self.invoke = nil
          }
        }
      }
    }
  }

  static func recordOut(_ p: NFCNDEFPayload) -> NdefRecordOut {
    let (text, locale) = p.wellKnownTypeTextPayload()
    return NdefRecordOut(
      tnf: Int(p.typeNameFormat.rawValue),
      typeHex: p.type.hex,
      idHex: p.identifier.hex,
      payloadHex: p.payload.hex,
      text: text,
      lang: text != nil ? locale?.identifier : nil,
      uri: p.wellKnownTypeURIPayload()?.absoluteString
    )
  }
}

@_cdecl("init_plugin_mifare_classic")
public func initPlugin() -> Plugin {
  return MifareClassicPlugin()
}
