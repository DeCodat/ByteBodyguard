const $ = s => document.querySelector(s);
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const VERDICT = { clean: "Curat / risc scăzut", suspicious: "Suspect", malicious: "Malițios" };
const MAX_FILE = 25 * 1048576;

async function api(url, opts = {}) {
  const isFormData = opts.body instanceof FormData;
  const headers = isFormData ? { ...(opts.headers || {}) } : { "Content-Type": "application/json", ...(opts.headers || {}) };
  const res = await fetch(url, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || "Eroare de comunicare cu serverul.");
  return data;
}

let user = null;
let cachedHistory = [];

const msg = t => { $("#msg").textContent = t || ""; };
const fmtSize = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB";
const badge = v => el("span", "badge v-" + v, VERDICT[v]);

function safeSlug(name) {
  return (name || "raport").replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "") || "raport";
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatReportTxt(r) {
  const lines = [
    "BYTEBODYGUARD — RAPORT ANALIZĂ STATICĂ",
    "=========================================",
    `Nume:        ${r.name}`,
    `Verdict:     ${VERDICT[r.verdict] || r.verdict} (${r.score}/100)`,
    `Sursă:       ${r.source === "file" ? "Fișier încărcat" : "Text introdus"}`,
    `Dimensiune:  ${fmtSize(r.size)}${r.truncated ? " (analizat doar începutul)" : ""}`,
    `Tip detectat:${r.file_type}`,
    `Entropie:    ${r.entropy} / 8`,
    `SHA-1:       ${r.sha1}`,
    `SHA-256:     ${r.sha256}`,
    `Data:        ${new Date(r.created_at).toLocaleString("ro-RO")}`,
    "",
    `DETECȚII (${r.findings.length})`,
    "-----------------------------------------",
  ];
  if (!r.findings.length) {
    lines.push("Nicio regulă nu s-a potrivit.");
  } else {
    r.findings.forEach((f, idx) => {
      lines.push(`${idx + 1}. [${f.severity.toUpperCase()}] ${f.title} (+${f.weight} puncte)`);
      lines.push(`   Categorie: ${f.category} | MITRE: ${f.mitre} | Origine: ${f.origin} | Potriviri: ${f.hits || 1}`);
      lines.push(`   Evidență:  ${f.evidence}`);
    });
  }
  if (r.archive) {
    lines.push("", `CONȚINUT ARHIVĂ (${r.archive.entries} intrări)`, "-----------------------------------------");
    r.archive.names.forEach(n => lines.push(`- ${n}`));
  }
  const urls = r.iocs?.urls || [];
  const ips = r.iocs?.ips || [];
  const emails = r.iocs?.emails || [];
  if (urls.length || ips.length || emails.length) {
    lines.push("", "IOC-URI EXTRASE", "-----------------------------------------");
    if (urls.length) { lines.push("URL-uri:"); urls.forEach(u => lines.push(`  - ${u}`)); }
    if (ips.length) { lines.push("Adrese IP:"); ips.forEach(ip => lines.push(`  - ${ip}`)); }
    if (emails.length) { lines.push("E-mailuri:"); emails.forEach(em => lines.push(`  - ${em}`)); }
  }
  if (r.ai_triage) {
    lines.push("", "ANALIZĂ AI (SOC ASSISTANT)", "-----------------------------------------");
    const mName = r.ai_triage.requested_model && r.ai_triage.requested_model !== r.ai_triage.model
      ? `${r.ai_triage.model} (fallback de la ${r.ai_triage.requested_model})`
      : (r.ai_triage.model || "Gemini");
    lines.push(`Model: ${mName}`);
    lines.push(`Rezumat: ${r.ai_triage.summary || ""}`);
    lines.push(`Evaluare FP / Risc: ${r.ai_triage.false_positive_assessment || ""}`);
    if (Array.isArray(r.ai_triage.recommended_actions) && r.ai_triage.recommended_actions.length) {
      lines.push("Pași recomandați:");
      r.ai_triage.recommended_actions.forEach(act => lines.push(`  - ${act}`));
    }
  }
  lines.push("", "Notă: Detecția este euristică, nu un antivirus.");
  return lines.join("\n");
}

function downloadReport(r, format) {
  const base = `bytebodyguard_${safeSlug(r.name)}`;
  if (format === "json") {
    triggerDownload(JSON.stringify(r, null, 2), `${base}.json`, "application/json;charset=utf-8");
  } else {
    triggerDownload(formatReportTxt(r), `${base}.txt`, "text/plain;charset=utf-8");
  }
}

document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
  document.querySelectorAll(".tabs button").forEach(x => x.setAttribute("aria-selected", x === b));
  ["file", "text", "history"].forEach(t => $("#tab-" + t).hidden = t !== b.dataset.tab);
  msg(""); if (b.dataset.tab === "history") renderHistory();
});
$("#file").onchange = () => { $("#fl").textContent = $("#file").files[0]?.name || "Alege un fișier"; };
const drop = $("#drop");
["dragover", "dragenter"].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach(e => drop.addEventListener(e, () => drop.classList.remove("over")));
drop.addEventListener("drop", ev => { ev.preventDefault(); if (ev.dataTransfer.files.length) { $("#file").files = ev.dataTransfer.files; $("#file").onchange(); } });

async function run(btn, fn) {
  btn.disabled = true; msg("");
  try {
    const savedReport = await fn();
    renderReport(savedReport);
  } catch (e) {
    msg(e.message || "Scanarea a eșuat.");
  } finally {
    btn.disabled = false;
  }
}

$("#go-file").onclick = e => run(e.target, async () => {
  const f = $("#file").files[0]; if (!f) throw new Error("Alege mai întâi un fișier.");
  if (f.size > MAX_FILE) throw new Error("Fișierul depășește limita de 25 MB.");
  if (!f.size) throw new Error("Fișierul este gol.");
  const fd = new FormData();
  fd.append("file", f);
  return api("/api/scan/file", { method: "POST", body: fd });
});

$("#go-text").onclick = e => run(e.target, async () => {
  const t = $("#content").value; if (!t.trim()) throw new Error("Lipește un text de analizat.");
  return api("/api/scan/text", {
    method: "POST",
    body: JSON.stringify({ label: $("#label").value.trim(), content: t })
  });
});

function renderReport(r) {
  const box = $("#report"); box.replaceChildren(); box.hidden = false;
  box.append(el("h2", "", r.name));
  const head = el("div", "report-head");
  const statusWrap = el("div", "report-status");
  statusWrap.append(badge(r.verdict), el("span", "", `  scor ${r.score}/100`));
  const dlRow = el("div", "dl-actions");
  const btnTxt = el("button", "btn ghost sm-btn", "Descarcă .TXT");
  btnTxt.type = "button";
  btnTxt.onclick = () => downloadReport(r, "txt");
  const btnJson = el("button", "btn ghost sm-btn", "Descarcă .JSON");
  btnJson.type = "button";
  btnJson.onclick = () => downloadReport(r, "json");
  const btnAi = el("button", "btn ghost sm-btn ai-btn", r.ai_triage ? "Reanalizează cu AI" : "Analizează cu AI");
  btnAi.type = "button";
  dlRow.append(btnAi, btnTxt, btnJson);
  head.append(statusWrap, dlRow);
  box.append(head);
  const g = el("div", "gauge"), m = el("i"); m.style.left = r.score + "%"; g.append(m); box.append(g);
  const gl = el("div", "gl"); ["0", "30 suspect", "70 malițios", "100"].forEach(t => gl.append(el("span", "", t))); box.append(gl);
  const dl = el("dl");
  [["Sursă", r.source === "file" ? "Fișier încărcat" : "Text introdus"], ["Dimensiune", fmtSize(r.size) + (r.truncated ? " (analizat doar începutul)" : "")], ["Tip detectat", r.file_type],
   ["Entropie", r.entropy + " / 8"], ["SHA-1", r.sha1], ["SHA-256", r.sha256], ["Data", new Date(r.created_at).toLocaleString("ro-RO")]]
    .forEach(([k, v]) => { dl.append(el("dt", "", k), el("dd", k.startsWith("SHA") ? "hash" : "", v)); });
  box.append(dl, el("h3", "", `Detecții (${r.findings.length})`));
  if (!r.findings.length) box.append(el("p", "", "Nicio regulă nu s-a potrivit. Asta nu garantează că fișierul este sigur."));
  r.findings.forEach(f => {
    const d = el("div", "find " + f.severity);
    d.append(el("b", "", f.title), el("small", "", `${f.category} · MITRE ${f.mitre} · +${f.weight} puncte · ${f.origin}` + (f.hits > 1 ? ` · ${f.hits} potriviri` : "")), el("code", "", f.evidence));
    box.append(d);
  });
  if (r.archive) { box.append(el("h3", "", `Conținut arhivă (${r.archive.entries} intrări, doar listate)`)); const ul = el("ul", "ioc"); r.archive.names.forEach(n => ul.append(el("li", "", n))); box.append(ul); }
  [["URL-uri", r.iocs.urls], ["Adrese IP", r.iocs.ips], ["E-mailuri", r.iocs.emails]].forEach(([t, a]) => {
    if (!a.length) return; box.append(el("h3", "", t)); const ul = el("ul", "ioc"); a.forEach(x => ul.append(el("li", "", x))); box.append(ul);
  });
  const aiBox = el("div", "ai-box");
  function paintAi(ai) {
    aiBox.replaceChildren();
    if (!ai) return;
    const modelLabel = ai.requested_model && ai.requested_model !== ai.model
      ? `${ai.model} (fallback de la ${ai.requested_model})`
      : (ai.model || "Gemini");
    aiBox.append(el("h3", "", `Analiză AI · ${modelLabel}`));
    aiBox.append(el("p", "ai-summary", ai.summary || ""));
    const fp = el("div", "ai-fp");
    fp.append(el("strong", "", "Evaluare alarmă falsă vs. risc real: "), el("span", "", ai.false_positive_assessment || ""));
    aiBox.append(fp);
    if (Array.isArray(ai.recommended_actions) && ai.recommended_actions.length) {
      const ul = el("ul", "ai-actions");
      ai.recommended_actions.forEach(a => ul.append(el("li", "", a)));
      aiBox.append(ul);
    }
  }
  if (r.ai_triage) paintAi(r.ai_triage);
  btnAi.onclick = async () => {
    if (!r.id) return msg("ID-ul scanării lipsește.");
    btnAi.disabled = true;
    msg("Se rulează analiza AI...");
    try {
      const updated = await api(`/api/ai-triage/${r.id}`, { method: "POST" });
      r.ai_triage = updated.ai_triage;
      const idx = cachedHistory.findIndex(x => x.id === r.id);
      if (idx !== -1) cachedHistory[idx] = updated;
      paintAi(r.ai_triage);
      btnAi.textContent = "Reanalizează cu AI";
      msg("");
    } catch (err) {
      msg(err.message || "Analiza AI a eșuat.");
    } finally {
      btnAi.disabled = false;
    }
  };
  box.append(aiBox);
  box.append(el("p", "note", "Detecția este euristică, nu un antivirus. Un scor mic nu dovedește că fișierul este sigur."));
  box.scrollIntoView();
}

async function renderHistory() {
  const tb = $("#hist"); tb.replaceChildren();
  try {
    cachedHistory = await api("/api/scans");
  } catch (e) {
    msg(e.message);
    return;
  }
  const v = $("#filter").value;
  const items = v ? cachedHistory.filter(r => r.verdict === v) : cachedHistory;
  items.forEach(r => {
    const tr = el("tr"); tr.tabIndex = 0; tr.onclick = () => renderReport(r); tr.onkeydown = e => { if (e.key === "Enter") renderReport(r); };
    const tv = el("td"); tv.append(badge(r.verdict));
    const dlBtn = el("button", "btn ghost", ".JSON");
    dlBtn.type = "button";
    dlBtn.onclick = e => {
      e.stopPropagation();
      downloadReport(r, "json");
    };
    const del = el("button", "btn ghost", "Șterge");
    del.type = "button";
    del.onclick = async e => {
      e.stopPropagation();
      await api(`/api/scans/${r.id}`, { method: "DELETE" });
      renderHistory();
    };
    const td = el("td", "row-actions"); td.append(dlBtn, del);
    tr.append(el("td", "", new Date(r.created_at).toLocaleString("ro-RO")), el("td", "", r.name), el("td", "", r.file_type), el("td", "", String(r.score)), tv, td);
    tb.append(tr);
  });
  if (!items.length) {
    const tr = el("tr"), td = el("td", "", "Nicio scanare salvată în baza de date. Scanează un fișier sau un text.");
    td.colSpan = 6; tr.append(td); tb.append(tr);
  }
  $("#count").textContent = `${items.length} scanări`;
}
$("#filter").onchange = renderHistory;
$("#clear").onclick = async () => {
  if (confirm("Ștergi tot istoricul din baza de date?")) {
    await api("/api/scans", { method: "DELETE" });
    renderHistory();
  }
};

let registering = false;
const amsg = t => { $("#auth-msg").textContent = t || ""; };
function setMode(reg) {
  registering = reg; amsg("");
  $("#auth-title").textContent = reg ? "Cont nou" : "Autentificare";
  $("#auth-go").textContent = reg ? "Creează contul" : "Intră în cont";
  $("#auth-switch").textContent = reg ? "Ai deja cont? Autentifică-te" : "Nu ai cont? Creează unul";
  $("#p2box").hidden = !reg; $("#p2").required = reg;
  $("#p").autocomplete = reg ? "new-password" : "current-password";
}
function showApp() {
  $("#auth").hidden = !!user; $("#app").hidden = !user;
  if (user) { $("#who").textContent = user; document.querySelector('.tabs button[data-tab="file"]').click(); $("#report").hidden = true; msg(""); }
}
$("#auth-switch").onclick = () => setMode(!registering);
$("#auth-form").onsubmit = async e => {
  e.preventDefault(); amsg("");
  const username = $("#u").value.trim().toLowerCase(), password = $("#p").value, btn = $("#auth-go");
  btn.disabled = true;
  try {
    if (registering) {
      if (password !== $("#p2").value) return amsg("Parolele nu coincid.");
      const data = await api("/api/register", { method: "POST", body: JSON.stringify({ username, password }) });
      user = data.username;
    } else {
      const data = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password }) });
      user = data.username;
    }
    $("#p").value = ""; $("#p2").value = ""; showApp();
  } catch (err) {
    amsg(err.message || "Autentificarea a eșuat.");
  } finally {
    btn.disabled = false;
  }
};
$("#logout").onclick = async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  user = null; $("#report").replaceChildren(); setMode(false); showApp();
};

(async () => {
  try {
    const data = await api("/api/me");
    user = data.username;
  } catch {}
  setMode(false);
  showApp();
})();
