import * as nfc from "tauri-plugin-mifare-classic-api";
import type { KeyType, NfcStatus, SectorData, TagInfo, Dump } from "tauri-plugin-mifare-classic-api";

// ---------------------------------------------------------------- helpers

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const val = (id: string) => $<HTMLInputElement>(id).value.trim();
const num = (id: string) => Number(val(id));
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const cleanHex = (s: string) => s.replace(/[\s:-]/g, "").toUpperCase();

let toastTimer: number | undefined;
function toast(msg: string, kind: "info" | "error" | "success" = "info") {
  const t = $("toast");
  t.textContent = msg;
  t.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => t.classList.add("hidden"), kind === "error" ? 6000 : 3000);
}

/** Runs an async action with the button disabled and errors shown as a toast. */
async function run<T>(btn: HTMLElement, fn: () => Promise<T>): Promise<T | undefined> {
  const b = btn as HTMLButtonElement;
  b.disabled = true;
  try {
    return await fn();
  } catch (e) {
    toast(String(e), "error");
  } finally {
    b.disabled = false;
  }
}

function ascii(hex: string) {
  let out = "";
  for (let i = 0; i < hex.length; i += 2) {
    const c = parseInt(hex.slice(i, i + 2), 16);
    out += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : "·";
  }
  return out;
}

const auth = (prefix: string) => ({ key: cleanHex(val(`${prefix}-key`)), keyType: val(`${prefix}-keytype`) as KeyType });

// ---------------------------------------------------------------- tabs

document.querySelectorAll<HTMLButtonElement>(".tabbar button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".tabbar button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${b.dataset.tab}`));
  }),
);

// ---------------------------------------------------------------- status

let status: NfcStatus | undefined;

async function refreshStatus() {
  try {
    status = await nfc.status();
  } catch (e) {
    $("status-card").innerHTML = `<p class="bad">${esc(String(e))}</p>`;
    return;
  }
  const s = status;
  $("platform-badge").textContent = s.platform;
  const yes = (b: boolean) => (b ? `<span class="ok">yes</span>` : `<span class="bad">no</span>`);
  $("status-card").innerHTML = `
    <h2>Device</h2>
    <dl class="kv">
      <dt>NFC hardware</dt><dd>${yes(s.nfcAvailable)}</dd>
      <dt>NFC enabled</dt><dd>${yes(s.nfcEnabled)}</dd>
      <dt>MIFARE Classic (NXP)</dt><dd>${yes(s.mifareClassicSupported)}</dd>
      <dt>Raw sector access</dt><dd>${yes(s.rawBlockAccess)}</dd>
      <dt>NDEF</dt><dd>${yes(s.ndefSupported)}</dd>
    </dl>
    ${s.nfcAvailable && !s.nfcEnabled ? `<button id="open-settings">Open NFC settings</button>` : ""}
    ${s.platform === "android" && s.nfcAvailable && !s.mifareClassicSupported
      ? `<p class="warn">This phone does not report an NXP controller (<code>com.nxp.mifare</code>). You can read UIDs and NDEF, but MIFARE Classic sector authentication will probably fail.</p>` : ""}
    ${s.platform === "desktop" ? `<p class="hint">Desktop preview: NFC commands are unavailable, but the Tools tab works. Run <code>npm run android:dev</code> or <code>npm run ios:dev</code> on a device.</p>` : ""}`;
  document.getElementById("open-settings")?.addEventListener("click", () => nfc.openSettings().catch((e) => toast(String(e), "error")));

  // iOS: raw MIFARE features are impossible, so explain instead of failing.
  const noRaw = !s.rawBlockAccess && s.platform !== "desktop";
  document.querySelectorAll(".raw-only").forEach((el) => el.classList.toggle("hidden", noRaw));
  document.querySelectorAll(".android-only").forEach((el) => el.classList.toggle("hidden", s.platform !== "android"));
  document.querySelectorAll(".ios-note").forEach((el) => {
    el.classList.toggle("hidden", !noRaw);
    el.innerHTML = `<h2>Not available on ${esc(s.platform)}</h2><p class="hint">Apple's CoreNFC has no MIFARE Classic Crypto-1 authentication and no raw sector/block commands. Use the NDEF tab for cards that are already NDEF-formatted.</p>`;
  });
}

// ---------------------------------------------------------------- scan

function showTag(t: TagInfo) {
  const rows: [string, string][] = [
    ["UID", t.uid],
    ["Tech", t.techList.join(", ")],
  ];
  if (t.sak !== undefined && t.sak !== null) rows.push(["SAK", `0x${t.sak.toString(16).padStart(2, "0").toUpperCase()}`]);
  if (t.atqa) rows.push(["ATQA", t.atqa]);
  if (t.mifare) {
    rows.push(["MIFARE", t.mifare.kind]);
    if (t.mifare.size) rows.push(["Size", `${t.mifare.size} B · ${t.mifare.sectorCount} sectors · ${t.mifare.blockCount} blocks`]);
    $<HTMLInputElement>("sec-num").max = String(Math.max(0, t.mifare.sectorCount - 1) || 39);
  }
  if (t.ndef) rows.push(["NDEF", `${t.ndef.kind} · ${t.ndef.maxSize} B · ${t.ndef.writable ? "writable" : "read-only"}`]);
  $("tag-info").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd class="mono">${esc(v)}</dd>`).join("");
}

$("scan-btn").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    $("scan-hint").textContent = "Waiting for a card…";
    try {
      showTag(await nfc.scan({ timeoutMs: 30000, message: "Hold your MIFARE card near the iPhone" }));
      toast("Card detected", "success");
    } finally {
      $("scan-hint").textContent = "Tap a card on the back of the phone.";
    }
  }),
);
$("cancel-btn").addEventListener("click", () => nfc.cancelScan().catch(() => {}));

nfc.onTagDetected((t) => {
  showTag(t);
  toast(`Card ${t.uid}`, "success");
}).catch(() => {
  /* desktop: no listener */
});

// ---------------------------------------------------------------- sector

function renderSector(s: SectorData) {
  const trailerIdx = s.blocks.length - 1;
  const rows = s.blocks
    .map((b, i) => {
      const n = s.firstBlock + i;
      const cls = i === trailerIdx ? "trailer" : "";
      const body = b
        ? `<div class="hex">${b.replace(/(.{8})/g, "$1 ")}</div><div class="ascii mono">${esc(ascii(b))}</div>`
        : `<span class="null">unreadable with this key</span>`;
      return `<tr class="${cls}" data-block="${n}" data-hex="${b ?? ""}"><td>${n}</td><td>${body}</td></tr>`;
    })
    .join("");
  let trailer = "";
  if (s.trailer) {
    const a = s.trailer.access;
    trailer = `<div class="hint" style="margin-top:8px">
      Access <code>${a.accessBits}</code> ${a.valid ? '<span class="ok">valid</span>' : '<span class="bad">INVALID</span>'}
      · GPB <code>${s.trailer.gpb}</code><br/>
      ${a.descriptions.map((d, i) => `${i < 3 ? "Group " + i : "Trailer"}: ${esc(d)}`).join("<br/>")}
    </div>`;
  }
  const head = `<div class="sector-head"><span>Sector ${s.sector}</span><span class="hint">${[
    s.keyA ? `A=${s.keyA}` : "",
    s.keyB ? `B=${s.keyB}` : "",
  ].filter(Boolean).join(" ")}${s.error ? ` <span class="bad">${esc(s.error)}</span>` : ""}</span></div>`;
  return `${head}<table class="blocks mono">${rows}</table>${trailer}`;
}

function wireBlockClicks(container: HTMLElement) {
  container.querySelectorAll<HTMLTableRowElement>("tr[data-block]").forEach((tr) =>
    tr.addEventListener("click", () => {
      $<HTMLInputElement>("wb-num").value = tr.dataset.block!;
      if (tr.dataset.hex) $<HTMLInputElement>("wb-data").value = tr.dataset.hex;
      updateWriteForm();
      document.querySelector<HTMLButtonElement>('.tabbar [data-tab="sector"]')!.click();
      $("wb-data").scrollIntoView({ behavior: "smooth", block: "center" });
    }),
  );
}

$("sec-read").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const s = await nfc.readSector(num("sec-num"), auth("sec"));
    $("sec-out").innerHTML = renderSector(s);
    wireBlockClicks($("sec-out"));
  }),
);

// ---------------------------------------------------------------- write block

async function updateWriteForm() {
  const block = num("wb-num");
  const hex = cleanHex(val("wb-data"));
  $("wb-len").textContent = `${hex.length / 2} / 16 bytes`;
  const isTrailer = nfc.isTrailer(block);
  $("wb-trailer").classList.toggle("hidden", !isTrailer);
  if (isTrailer && hex.length === 32) {
    try {
      const t = await nfc.decodeTrailer(hex);
      const a = t.access;
      $("wb-trailer-decode").innerHTML = `<p>Key A <code>${t.keyA}</code> · Key B <code>${t.keyB}</code><br/>
        Access <code>${a.accessBits}</code> ${a.valid ? '<span class="ok">consistent</span>' : '<span class="bad">INCONSISTENT: this write would brick the sector and will be refused</span>'}
        ${a.valid && !a.accessBitsWritable ? '<br/><span class="bad">The access bits can never be changed again after this write.</span>' : ""}</p>`;
    } catch (e) {
      $("wb-trailer-decode").textContent = String(e);
    }
  } else {
    $("wb-trailer-decode").textContent = "";
  }
}
["wb-num", "wb-data"].forEach((id) => $(id).addEventListener("input", updateWriteForm));

$("wb-zero").addEventListener("click", () => {
  $<HTMLInputElement>("wb-data").value = "0".repeat(32);
  updateWriteForm();
});
$("wb-text").addEventListener("click", () => {
  const text = window.prompt("Text (max 16 bytes, padded with 00):") ?? "";
  const bytes = new TextEncoder().encode(text).slice(0, 16);
  const padded = new Uint8Array(16);
  padded.set(bytes);
  $<HTMLInputElement>("wb-data").value = [...padded].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  updateWriteForm();
});

$("wb-read").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const b = await nfc.readBlock(num("wb-num"), auth("wb"));
    $<HTMLInputElement>("wb-data").value = b.data;
    updateWriteForm();
    toast(`Block ${b.block} read`, "success");
  }),
);

$("wb-write").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const block = num("wb-num");
    if (!window.confirm(`Write block ${block}?`)) return;
    await nfc.writeBlock(block, cleanHex(val("wb-data")), {
      ...auth("wb"),
      allowTrailer: $<HTMLInputElement>("wb-allow-trailer").checked,
      allowPermanentLock: $<HTMLInputElement>("wb-allow-lock").checked,
    });
    toast(`Block ${block} written`, "success");
  }),
);

// ---------------------------------------------------------------- dump

let lastDump: Dump | undefined;

$("dump-btn").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const keys = val("dump-keys").split(/\n+/).map(cleanHex).filter(Boolean);
    localStorage.setItem("dumpKeys", val("dump-keys"));
    $("dump-out").innerHTML = `<p class="hint">Reading… keep the card still.</p>`;
    const d = await nfc.dump(keys);
    lastDump = d;
    const found = d.sectors.filter((s) => s.keyA || s.keyB).length;
    $("dump-out").innerHTML =
      `<p>UID <code>${d.uid}</code> · ${found}/${d.sectorCount} sectors unlocked</p>` + d.sectors.map(renderSector).join("");
    wireBlockClicks($("dump-out"));
  }),
);

async function copy(text: string) {
  await navigator.clipboard.writeText(text);
  toast("Copied", "success");
}
$("dump-copy").addEventListener("click", () =>
  lastDump ? copy(JSON.stringify(lastDump, null, 2)).catch((e) => toast(String(e), "error")) : toast("Dump a card first"),
);
$("dump-mfd").addEventListener("click", () => {
  if (!lastDump) return toast("Dump a card first");
  // One line per block, "--" for unreadable bytes (MIFARE Classic Tool style).
  const lines = lastDump.sectors.flatMap((s) => [
    `+Sector: ${s.sector}`,
    ...s.blocks.map((b, i) => (i === s.blocks.length - 1 && s.trailer ? s.trailer.keyA + s.trailer.access.accessBits + s.trailer.gpb + s.trailer.keyB : b ?? "-".repeat(32))),
  ]);
  copy(lines.join("\n")).catch((e) => toast(String(e), "error"));
});

// ---------------------------------------------------------------- value blocks

const vbAuth = () => auth("vb");
const transfer = () => (val("vb-transfer") ? { transferBlock: num("vb-transfer") } : {});

async function readValue() {
  const v = await nfc.readValue(num("vb-num"), vbAuth());
  $("vb-out").innerHTML = v.valid
    ? `${v.value} <span class="hint">addr ${v.addr}</span>`
    : `<span class="bad">not a value block</span> <span class="hint mono">${v.raw}</span>`;
}
$("vb-read").addEventListener("click", (e) => run(e.currentTarget as HTMLElement, readValue));
for (const [id, op] of [["vb-inc", "increment"], ["vb-dec", "decrement"], ["vb-restore", "restore"]] as const) {
  $(id).addEventListener("click", (e) =>
    run(e.currentTarget as HTMLElement, async () => {
      await nfc.valueOp(num("vb-num"), op, Math.abs(num("vb-amount")), { ...vbAuth(), ...transfer() });
      toast(`${op} done`, "success");
      if (!val("vb-transfer")) await readValue();
    }),
  );
}
$("vb-write").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const block = num("vb-num");
    if (!window.confirm(`Overwrite block ${block} with value ${num("vb-amount")}?`)) return;
    const v = await nfc.writeValue(block, num("vb-amount"), vbAuth());
    $("vb-out").textContent = String(v.value);
    toast("Value block written", "success");
  }),
);

// ---------------------------------------------------------------- NDEF

$("ndef-read").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const m = await nfc.ndefRead({ message: "Hold the card to read NDEF" });
    $("ndef-out").innerHTML = m.records.length
      ? m.records
          .map(
            (r, i) => `<dl class="kv"><dt>#${i}</dt><dd>TNF ${r.tnf} · type <code>${r.typeHex}</code></dd>
            ${r.text !== undefined && r.text !== null ? `<dt>Text</dt><dd>${esc(r.text)} <span class="hint">(${esc(r.lang ?? "")})</span></dd>` : ""}
            ${r.uri ? `<dt>URI</dt><dd>${esc(r.uri)}</dd>` : ""}
            <dt>Payload</dt><dd class="mono">${r.payloadHex}</dd></dl>`,
          )
          .join("")
      : `<p class="hint">Empty NDEF message.</p>`;
  }),
);

$("ndef-write").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const kind = val("ndef-kind") as "text" | "uri";
    const value = val("ndef-value");
    if (!value) return toast("Enter a value", "error");
    const rec = kind === "text" ? { kind, value, lang: val("ndef-lang") || "en" } : { kind, value };
    await nfc.ndefWrite([rec], {
      formatIfNeeded: $<HTMLInputElement>("ndef-format").checked,
      message: "Hold the card to write",
    });
    toast("NDEF written", "success");
  }),
);

// ---------------------------------------------------------------- tools

async function decodeAc() {
  try {
    const a = await nfc.decodeAccessBits(cleanHex(val("ac-in")));
    $("ac-out").innerHTML = `<p>${a.valid ? '<span class="ok">Consistent</span>' : '<span class="bad">Inconsistent: would lock the sector</span>'}
      · access bits ${a.accessBitsWritable ? "can still be changed" : '<span class="bad">are permanent</span>'}</p>
      <dl class="kv">${a.descriptions
        .map((d, i) => `<dt>${i < 3 ? "Group " + i : "Trailer"} (${a.conditions[i].toString(2).padStart(3, "0")})</dt><dd>${esc(d)}</dd>`)
        .join("")}</dl>`;
  } catch (e) {
    $("ac-out").innerHTML = `<p class="bad">${esc(String(e))}</p>`;
  }
}
$("ac-in").addEventListener("input", decodeAc);

const DATA_CONDS = [
  "000 · r/w A|B (transport)", "010 · read-only A|B", "100 · read A|B, write B", "110 · value: r A|B, w/inc B, dec A|B",
  "001 · value: r/dec A|B only", "011 · r/w B", "101 · read B", "111 · never",
];
const TRAILER_CONDS = [
  "000 · keyA w:A, AC frozen", "010 · all frozen, keyB readable", "100 · keys w:B, AC frozen", "110 · all frozen",
  "001 · transport (keyA w:A, AC w:A)", "011 · keys + AC writable with B", "101 · AC writable with B only", "111 · all frozen",
];
const ORDER = [0b000, 0b010, 0b100, 0b110, 0b001, 0b011, 0b101, 0b111];
document.querySelectorAll<HTMLSelectElement>("select.cond, select.cond-t").forEach((sel) => {
  const labels = sel.classList.contains("cond-t") ? TRAILER_CONDS : DATA_CONDS;
  sel.innerHTML = ORDER.map((v, i) => `<option value="${v}">${labels[i]}</option>`).join("");
  sel.value = sel.classList.contains("cond-t") ? "1" : "0";
});

$("tb-build").addEventListener("click", (e) =>
  run(e.currentTarget as HTMLElement, async () => {
    const conditions = [0, 1, 2, 3].map((i) => Number(val(`tb-c${i}`))) as [number, number, number, number];
    const hex = await nfc.buildTrailer({
      keyA: cleanHex(val("tb-ka")),
      keyB: cleanHex(val("tb-kb")),
      gpb: parseInt(val("tb-gpb") || "0", 16),
      conditions,
    });
    const a = await nfc.decodeAccessBits(hex.slice(12, 18));
    $("tb-out").innerHTML = `<p class="mono" style="word-break:break-all">${hex}</p>
      ${a.accessBitsWritable ? "" : '<p class="warn">After this trailer is written, its access bits can never be changed.</p>'}
      <button id="tb-use">Use in write form</button>`;
    $("tb-use").addEventListener("click", () => {
      $<HTMLInputElement>("wb-data").value = hex;
      const blk = num("wb-num");
      if (!nfc.isTrailer(blk)) $<HTMLInputElement>("wb-num").value = String(blk < 128 ? blk - (blk % 4) + 3 : 3);
      updateWriteForm();
      document.querySelector<HTMLButtonElement>('.tabbar [data-tab="sector"]')!.click();
    });
  }),
);

// ---------------------------------------------------------------- init

(async () => {
  await refreshStatus();
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && refreshStatus());
  const saved = localStorage.getItem("dumpKeys");
  $<HTMLTextAreaElement>("dump-keys").value = saved ?? (await nfc.defaultKeys().catch(() => [])).join("\n");
  updateWriteForm();
  decodeAc();
})();
