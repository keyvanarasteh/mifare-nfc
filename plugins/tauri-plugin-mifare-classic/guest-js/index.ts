import { addPluginListener, invoke, type PluginListener } from '@tauri-apps/api/core'

const P = 'plugin:mifare-classic|'

export type KeyType = 'A' | 'B'

export interface NfcStatus {
  platform: 'android' | 'ios' | 'desktop' | string
  nfcAvailable: boolean
  nfcEnabled: boolean
  /** Android: NXP controller present. iOS: always false. */
  mifareClassicSupported: boolean
  ndefSupported: boolean
  /** Raw sector/block commands available (Android only). */
  rawBlockAccess: boolean
}

export interface TagInfo {
  uid: string
  techList: string[]
  sak?: number
  atqa?: string
  mifare?: { kind: string; size: number; sectorCount: number; blockCount: number }
  ndef?: { kind: string; maxSize: number; writable: boolean }
}

export interface KeyRef {
  /** 12 hex chars. Default `FFFFFFFFFFFF`. */
  key?: string
  keyType?: KeyType
}

export interface BlockData {
  block: number
  data: string
}

export interface AccessConditions {
  accessBits: string
  valid: boolean
  /** C1C2C3 (0..7) for data groups 0..2 and the trailer (index 3). */
  conditions: [number, number, number, number]
  descriptions: [string, string, string, string]
  accessBitsWritable: boolean
}

export interface TrailerInfo {
  keyA: string
  access: AccessConditions
  gpb: string
  keyB: string
}

export interface SectorData {
  sector: number
  firstBlock: number
  blocks: (string | null)[]
  keyA?: string
  keyB?: string
  error?: string
  trailer?: TrailerInfo
}

export interface Dump {
  uid: string
  sectorCount: number
  blockCount: number
  sectors: SectorData[]
}

export interface ValueBlock {
  block: number
  value: number
  addr: number
  valid: boolean
  raw: string
}

export interface NdefRecord {
  tnf: number
  typeHex: string
  idHex: string
  payloadHex: string
  text?: string
  lang?: string
  uri?: string
}

export type NdefRecordInput =
  | { kind: 'text'; value: string; lang?: string }
  | { kind: 'uri'; value: string }
  | { kind: 'mime'; value: string; mimeType: string }

const call = <T>(cmd: string, payload?: unknown) =>
  invoke<T>(P + cmd, payload === undefined ? {} : { payload })

// --- device ---------------------------------------------------------------

export const status = () => call<NfcStatus>('status')
export const openSettings = () => call<void>('open_settings')

// --- scanning -------------------------------------------------------------

/** Waits for the next tap. Android: `timeoutMs` (default 30 s). iOS: shows the system sheet. */
export const scan = (opts: { timeoutMs?: number; message?: string } = {}) =>
  call<TagInfo>('scan', opts)
export const cancelScan = () => call<void>('cancel_scan')

/** Fires on every tag tap (Android: whenever the app is in the foreground). */
export const onTagDetected = (cb: (tag: TagInfo) => void): Promise<PluginListener> =>
  addPluginListener('mifare-classic', 'tagDetected', cb)

// --- raw blocks (Android) -------------------------------------------------

export const readBlock = (block: number, auth: KeyRef = {}) =>
  call<BlockData>('read_block', { block, ...auth })

export interface WriteOptions extends KeyRef {
  /** Needed to write a sector trailer (blocks 3, 7, 11, …). */
  allowTrailer?: boolean
  /** Needed for trailers whose access bits become read-only forever. */
  allowPermanentLock?: boolean
}

export const writeBlock = (block: number, data: string, opts: WriteOptions = {}) =>
  call<void>('write_block', { block, data, ...opts })

export const readSector = (sector: number, auth: KeyRef = {}) =>
  call<SectorData>('read_sector', { sector, ...auth })

/** Reads every sector, trying each key as A and B (defaults to well-known keys). */
export const dump = (keys: string[] = []) => call<Dump>('dump', { keys })

// --- value blocks (Android) -----------------------------------------------

export const readValue = (block: number, auth: KeyRef = {}) =>
  call<ValueBlock>('read_value', { block, ...auth })

export const writeValue = (block: number, value: number, auth: KeyRef & { addr?: number } = {}) =>
  call<ValueBlock>('write_value', { block, value, ...auth })

export const valueOp = (
  block: number,
  op: 'increment' | 'decrement' | 'restore',
  amount = 0,
  auth: KeyRef & { transferBlock?: number } = {}
) => call<void>('value_op', { block, op, amount, ...auth })

// --- NDEF (Android + iOS) -------------------------------------------------

export const ndefRead = (opts: { message?: string } = {}) =>
  call<{ records: NdefRecord[] }>('ndef_read', opts)

export const ndefWrite = (
  records: NdefRecordInput[],
  opts: { formatIfNeeded?: boolean; message?: string } = {}
) => call<void>('ndef_write', { records, ...opts })

// --- pure helpers (any platform, no hardware) -----------------------------

export const decodeAccessBits = (accessBits: string) =>
  invoke<AccessConditions>(P + 'decode_access_bits', { accessBits })

export const decodeTrailer = (data: string) => invoke<TrailerInfo>(P + 'decode_trailer', { data })

export const buildTrailer = (t: {
  keyA: string
  conditions: [number, number, number, number]
  gpb?: number
  keyB: string
}) => call<string>('build_trailer', t)

export const defaultKeys = () => invoke<string[]>(P + 'default_keys')

/** True for sector trailer blocks (3, 7, …, 127, then every 16th from 143 on 4K). */
export const isTrailer = (block: number) =>
  block < 128 ? block % 4 === 3 : (block - 128) % 16 === 15
