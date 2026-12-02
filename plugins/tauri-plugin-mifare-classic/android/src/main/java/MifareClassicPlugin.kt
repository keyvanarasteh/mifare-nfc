package com.plugin.mifare_classic

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.MifareClassic
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.nfc.tech.NfcA
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.webkit.WebView
import androidx.appcompat.app.AppCompatActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.Executors

private const val TAG = "MifareClassicPlugin"

@InvokeArg
class ScanArgs {
    var timeoutMs: Long? = null
}

@InvokeArg
class BlockArgs {
    var block: Int = 0
    var key: String = "FFFFFFFFFFFF"
    var keyType: String = "A"
    var data: String? = null
}

@InvokeArg
class SectorArgs {
    var sector: Int = 0
    var key: String = "FFFFFFFFFFFF"
    var keyType: String = "A"
}

@InvokeArg
class DumpArgs {
    var keys: Array<String> = arrayOf()
}

@InvokeArg
class ValueOpArgs {
    var block: Int = 0
    var op: String = "increment"
    var amount: Int = 0
    var transferBlock: Int? = null
    var key: String = "FFFFFFFFFFFF"
    var keyType: String = "A"
}

@InvokeArg
class NdefRecordArg {
    var kind: String = "text"
    var value: String = ""
    var lang: String? = null
    var mimeType: String? = null
}

@InvokeArg
class NdefWriteArgs {
    var records: Array<NdefRecordArg> = arrayOf()
    var formatIfNeeded: Boolean = false
}

/**
 * MIFARE Classic bridge.
 *
 * Uses NFC *reader mode* while the app is in the foreground: every tag tap is
 * delivered straight to this plugin (no system chooser, no intent filters,
 * no MainActivity changes). The last tag is kept in [currentTag] and every
 * command operates on it; a `tagDetected` event is emitted to JS on each tap.
 */
@TauriPlugin
class MifareClassicPlugin(private val activity: Activity) : Plugin(activity) {
    private val adapter: NfcAdapter? by lazy { NfcAdapter.getDefaultAdapter(activity) }
    private val io = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    @Volatile private var currentTag: Tag? = null
    private var pendingScan: Invoke? = null
    private var scanTimeout: Runnable? = null

    // ------------------------------------------------------------------ lifecycle

    override fun load(webView: WebView) {
        super.load(webView)
        enableReaderMode()
    }

    override fun onResume(activity: AppCompatActivity) {
        enableReaderMode()
    }

    override fun onPause(activity: AppCompatActivity) {
        try { adapter?.disableReaderMode(activity) } catch (_: Exception) {}
    }

    private fun enableReaderMode() {
        val nfc = adapter ?: return
        if (!nfc.isEnabled) return
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NFC_F or
            NfcAdapter.FLAG_READER_NFC_V
        try {
            nfc.enableReaderMode(activity, { tag -> onTag(tag) }, flags, null)
        } catch (e: Exception) {
            Log.w(TAG, "enableReaderMode failed", e)
        }
    }

    private fun onTag(tag: Tag) {
        currentTag = tag
        val info = tagInfo(tag)
        main.post {
            trigger("tagDetected", info)
            pendingScan?.let {
                scanTimeout?.let(main::removeCallbacks)
                pendingScan = null
                it.resolve(info)
            }
        }
    }

    // ------------------------------------------------------------------ status

    @Command
    fun status(invoke: Invoke) {
        val nfc = adapter
        val res = JSObject()
        res.put("platform", "android")
        res.put("nfcAvailable", nfc != null)
        res.put("nfcEnabled", nfc?.isEnabled == true)
        res.put(
            "mifareClassicSupported",
            activity.packageManager.hasSystemFeature("com.nxp.mifare")
        )
        res.put("ndefSupported", nfc != null)
        res.put("rawBlockAccess", nfc != null)
        invoke.resolve(res)
    }

    @Command
    fun openSettings(invoke: Invoke) {
        activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
        invoke.resolve()
    }

    // ------------------------------------------------------------------ scanning

    @Command
    fun scan(invoke: Invoke) {
        val args = invoke.parseArgs(ScanArgs::class.java)
        val nfc = adapter ?: return invoke.reject("This device has no NFC hardware")
        if (!nfc.isEnabled) return invoke.reject("NFC is turned off")
        enableReaderMode()
        main.post {
            pendingScan?.reject("Superseded by a new scan")
            scanTimeout?.let(main::removeCallbacks)
            pendingScan = invoke
            val timeout = Runnable {
                if (pendingScan === invoke) {
                    pendingScan = null
                    invoke.reject("Scan timed out — no tag detected")
                }
            }
            scanTimeout = timeout
            main.postDelayed(timeout, args.timeoutMs ?: 30_000L)
        }
    }

    @Command
    fun cancelScan(invoke: Invoke) {
        main.post {
            scanTimeout?.let(main::removeCallbacks)
            pendingScan?.reject("Scan cancelled")
            pendingScan = null
            invoke.resolve()
        }
    }

    // ------------------------------------------------------------------ raw blocks

    @Command
    fun readBlock(invoke: Invoke) {
        val args = invoke.parseArgs(BlockArgs::class.java)
        withMifare(invoke) { mfc ->
            checkBlock(mfc, args.block)
            authenticate(mfc, mfc.blockToSector(args.block), args.key, args.keyType)
            val res = JSObject()
            res.put("block", args.block)
            res.put("data", Hex.encode(mfc.readBlock(args.block)))
            res
        }
    }

    @Command
    fun writeBlock(invoke: Invoke) {
        val args = invoke.parseArgs(BlockArgs::class.java)
        // The sector-trailer / block-0 guard already ran in Rust.
        val payload = Hex.decode(args.data ?: return invoke.reject("data is required"))
        if (payload.size != MifareClassic.BLOCK_SIZE) {
            return invoke.reject("MIFARE Classic blocks must be exactly 16 bytes")
        }
        withMifare(invoke) { mfc ->
            checkBlock(mfc, args.block)
            authenticate(mfc, mfc.blockToSector(args.block), args.key, args.keyType)
            mfc.writeBlock(args.block, payload)
            JSObject()
        }
    }

    @Command
    fun readSector(invoke: Invoke) {
        val args = invoke.parseArgs(SectorArgs::class.java)
        withMifare(invoke) { mfc ->
            if (args.sector < 0 || args.sector >= mfc.sectorCount) {
                throw IllegalArgumentException("Sector ${args.sector} out of range (0..${mfc.sectorCount - 1})")
            }
            authenticate(mfc, args.sector, args.key, args.keyType)
            readSectorBlocks(mfc, args.sector)
        }
    }

    @Command
    fun dump(invoke: Invoke) {
        val args = invoke.parseArgs(DumpArgs::class.java)
        val keys = args.keys.map { Hex.decode(it) }.filter { it.size == 6 }
        withMifare(invoke) { mfc ->
            val sectors = JSArray()
            for (s in 0 until mfc.sectorCount) {
                var keyA: ByteArray? = null
                var keyB: ByteArray? = null
                for (k in keys) if (mfc.authenticateSectorWithKeyA(s, k)) { keyA = k; break }
                for (k in keys) if (mfc.authenticateSectorWithKeyB(s, k)) { keyB = k; break }

                val sector = when {
                    keyA != null -> {
                        mfc.authenticateSectorWithKeyA(s, keyA)
                        readSectorBlocks(mfc, s)
                    }
                    keyB != null -> {
                        mfc.authenticateSectorWithKeyB(s, keyB)
                        readSectorBlocks(mfc, s)
                    }
                    else -> emptySector(mfc, s).apply { put("error", "No known key") }
                }
                keyA?.let { sector.put("keyA", Hex.encode(it)) }
                keyB?.let { sector.put("keyB", Hex.encode(it)) }
                // If key A could not read some blocks (access conditions), retry them with key B.
                if (keyA != null && keyB != null) fillWithKeyB(mfc, s, keyB, sector)
                sectors.put(sector)
            }
            val res = JSObject()
            res.put("uid", Hex.encode(mfc.tag.id))
            res.put("sectorCount", mfc.sectorCount)
            res.put("blockCount", mfc.blockCount)
            res.put("sectors", sectors)
            res
        }
    }

    @Command
    fun valueOp(invoke: Invoke) {
        val args = invoke.parseArgs(ValueOpArgs::class.java)
        withMifare(invoke) { mfc ->
            checkBlock(mfc, args.block)
            authenticate(mfc, mfc.blockToSector(args.block), args.key, args.keyType)
            when (args.op) {
                "increment" -> mfc.increment(args.block, args.amount)
                "decrement" -> mfc.decrement(args.block, args.amount)
                "restore" -> mfc.restore(args.block)
                else -> throw IllegalArgumentException("Unknown value op ${args.op}")
            }
            mfc.transfer(args.transferBlock ?: args.block)
            JSObject()
        }
    }

    // ------------------------------------------------------------------ NDEF

    @Command
    fun ndefRead(invoke: Invoke) {
        val tag = currentTag ?: return invoke.reject("No NFC tag detected — tap a card first")
        io.execute {
            val ndef = Ndef.get(tag)
            if (ndef == null) {
                invoke.reject(
                    if (NdefFormatable.get(tag) != null) "Tag is blank (not NDEF formatted yet)"
                    else "Tag does not support NDEF on this device"
                )
                return@execute
            }
            try {
                ndef.connect()
                val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                val records = JSArray()
                msg?.records?.forEach { records.put(recordToJs(it)) }
                val res = JSObject()
                res.put("records", records)
                invoke.resolve(res)
            } catch (e: Exception) {
                invoke.reject(friendly(e), e)
            } finally {
                try { ndef.close() } catch (_: Exception) {}
            }
        }
    }

    @Command
    fun ndefWrite(invoke: Invoke) {
        val args = invoke.parseArgs(NdefWriteArgs::class.java)
        val tag = currentTag ?: return invoke.reject("No NFC tag detected — tap a card first")
        val message = try {
            NdefMessage(args.records.map { buildRecord(it) }.toTypedArray())
        } catch (e: Exception) {
            return invoke.reject("Invalid record: ${e.message}")
        }
        io.execute {
            try {
                val ndef = Ndef.get(tag)
                if (ndef != null) {
                    ndef.connect()
                    try {
                        if (!ndef.isWritable) throw IOException("Tag is read-only")
                        if (message.byteArrayLength > ndef.maxSize) {
                            throw IOException("Message (${message.byteArrayLength} B) exceeds tag capacity (${ndef.maxSize} B)")
                        }
                        ndef.writeNdefMessage(message)
                    } finally {
                        try { ndef.close() } catch (_: Exception) {}
                    }
                } else {
                    val fmt = NdefFormatable.get(tag)
                        ?: throw IOException("Tag does not support NDEF on this device")
                    if (!args.formatIfNeeded) {
                        throw IOException("Tag is not NDEF formatted; set formatIfNeeded to format it (rewrites sector trailers with NDEF keys)")
                    }
                    fmt.connect()
                    try { fmt.format(message) } finally { try { fmt.close() } catch (_: Exception) {} }
                }
                invoke.resolve()
            } catch (e: Exception) {
                invoke.reject(friendly(e), e)
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Runs [block] on the IO thread with a connected MifareClassic, then closes it. */
    private fun withMifare(invoke: Invoke, block: (MifareClassic) -> JSObject) {
        val tag = currentTag ?: return invoke.reject("No NFC tag detected — tap a card first")
        val mfc = MifareClassic.get(tag) ?: return invoke.reject(
            if (tag.techList.any { it.endsWith("NfcA") }) "Tag is not MIFARE Classic, or this phone's NFC controller is not NXP (no Crypto-1 support)"
            else "Tag is not MIFARE Classic"
        )
        io.execute {
            try {
                mfc.connect()
                mfc.timeout = 2000
                invoke.resolve(block(mfc))
            } catch (e: Exception) {
                Log.w(TAG, "MIFARE op failed", e)
                invoke.reject(friendly(e), e)
            } finally {
                try { mfc.close() } catch (_: Exception) {}
            }
        }
    }

    private fun checkBlock(mfc: MifareClassic, block: Int) {
        if (block < 0 || block >= mfc.blockCount) {
            throw IllegalArgumentException("Block $block out of range (0..${mfc.blockCount - 1})")
        }
    }

    private fun authenticate(mfc: MifareClassic, sector: Int, keyHex: String, keyType: String) {
        val key = Hex.decode(keyHex)
        val ok = if (keyType.equals("B", true)) mfc.authenticateSectorWithKeyB(sector, key)
        else mfc.authenticateSectorWithKeyA(sector, key)
        if (!ok) throw SecurityException("Authentication failed for sector $sector with key ${keyType.uppercase()}")
    }

    private fun emptySector(mfc: MifareClassic, s: Int): JSObject {
        val res = JSObject()
        val blocks = JSArray()
        repeat(mfc.getBlockCountInSector(s)) { blocks.put(JSONObject.NULL) }
        res.put("sector", s)
        res.put("firstBlock", mfc.sectorToBlock(s))
        res.put("blocks", blocks)
        return res
    }

    /** Reads every block of an already-authenticated sector; unreadable blocks become null. */
    private fun readSectorBlocks(mfc: MifareClassic, s: Int): JSObject {
        val first = mfc.sectorToBlock(s)
        val blocks = JSArray()
        for (i in 0 until mfc.getBlockCountInSector(s)) {
            try {
                blocks.put(Hex.encode(mfc.readBlock(first + i)))
            } catch (e: IOException) {
                // A failed read de-authenticates the sector on the card; we cannot
                // re-auth here without the key, so the rest stay null.
                blocks.put(JSONObject.NULL)
            }
        }
        val res = JSObject()
        res.put("sector", s)
        res.put("firstBlock", first)
        res.put("blocks", blocks)
        return res
    }

    private fun fillWithKeyB(mfc: MifareClassic, s: Int, keyB: ByteArray, sector: JSObject) {
        val blocks = sector.getJSONArray("blocks")
        val first = mfc.sectorToBlock(s)
        for (i in 0 until blocks.length()) {
            if (!blocks.isNull(i)) continue
            try {
                if (mfc.authenticateSectorWithKeyB(s, keyB)) {
                    blocks.put(i, Hex.encode(mfc.readBlock(first + i)))
                }
            } catch (_: IOException) {}
        }
    }

    private fun tagInfo(tag: Tag): JSObject {
        val info = JSObject()
        info.put("uid", Hex.encode(tag.id))
        info.put("techList", JSArray(tag.techList.map { it.substringAfterLast('.') }))
        NfcA.get(tag)?.let {
            info.put("sak", it.sak.toInt())
            info.put("atqa", Hex.encode(it.atqa))
        }
        MifareClassic.get(tag)?.let {
            val m = JSObject()
            m.put("kind", when (it.type) {
                MifareClassic.TYPE_CLASSIC -> "CLASSIC"
                MifareClassic.TYPE_PLUS -> "PLUS"
                MifareClassic.TYPE_PRO -> "PRO"
                else -> "UNKNOWN"
            })
            m.put("size", it.size)
            m.put("sectorCount", it.sectorCount)
            m.put("blockCount", it.blockCount)
            info.put("mifare", m)
        }
        Ndef.get(tag)?.let {
            val n = JSObject()
            n.put("kind", it.type ?: "")
            n.put("maxSize", it.maxSize)
            n.put("writable", it.isWritable)
            info.put("ndef", n)
        }
        return info
    }

    private fun recordToJs(r: NdefRecord): JSObject {
        val o = JSObject()
        o.put("tnf", r.tnf.toInt())
        o.put("typeHex", Hex.encode(r.type))
        o.put("idHex", Hex.encode(r.id))
        o.put("payloadHex", Hex.encode(r.payload))
        if (r.tnf == NdefRecord.TNF_WELL_KNOWN && r.type.contentEquals(NdefRecord.RTD_TEXT) && r.payload.isNotEmpty()) {
            val status = r.payload[0].toInt()
            val langLen = status and 0x3F
            val charset = if (status and 0x80 != 0) Charsets.UTF_16 else Charsets.UTF_8
            o.put("lang", String(r.payload, 1, langLen, Charsets.US_ASCII))
            o.put("text", String(r.payload, 1 + langLen, r.payload.size - 1 - langLen, charset))
        }
        r.toUri()?.let { o.put("uri", it.toString()) }
        return o
    }

    private fun buildRecord(a: NdefRecordArg): NdefRecord = when (a.kind) {
        "text" -> NdefRecord.createTextRecord(a.lang ?: "en", a.value)
        "uri" -> NdefRecord.createUri(a.value)
        "mime" -> NdefRecord.createMime(
            a.mimeType ?: throw IllegalArgumentException("mimeType is required for mime records"),
            a.value.toByteArray(Charsets.UTF_8)
        )
        else -> throw IllegalArgumentException("Unknown record kind ${a.kind}")
    }

    private fun friendly(e: Exception): String = when {
        e is android.nfc.TagLostException -> "Tag lost — hold the card still against the phone and try again"
        e is SecurityException && e.message?.contains("out of date") == true ->
            "Tag is out of date — tap the card again"
        e is IOException && e.message.isNullOrBlank() ->
            "I/O error (wrong key, access conditions deny this operation, or the card moved)"
        else -> e.message ?: e.javaClass.simpleName
    }
}

internal object Hex {
    fun encode(bytes: ByteArray?): String =
        bytes?.joinToString("") { "%02X".format(it) } ?: ""

    fun decode(hex: String): ByteArray {
        val clean = hex.filter { !it.isWhitespace() && it != ':' && it != '-' }
        require(clean.length % 2 == 0) { "hex string has odd length" }
        return ByteArray(clean.length / 2) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
