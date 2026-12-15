// nymize window. All work happens in the app's Rust commands, which call
// the bundled nymize CLI. Text is only ever inserted with textContent.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const input = $("input");
const output = $("output");
const highlight = $("highlight");

// The file the input came from: its directory selects the project
// (.nymize.toml and vault) for redact and restore.
let file = null;

function status(msg, isError = false) {
  const el = $("status");
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

function busy(on) {
  for (const id of ["redact", "restore", "open-file", "save-copy"]) $(id).disabled = on;
}

function setOutput(text) {
  output.value = text;
  $("copy").disabled = $("save").disabled = text === "";
}

function showEditor() {
  highlight.hidden = true;
  input.hidden = false;
  $("edit").hidden = true;
}

function showBigFile(view) {
  input.hidden = highlight.hidden = true;
  $("edit").hidden = true;
  $("big-file").hidden = false;
  $("big-note").textContent = `${view.name} (${formatSize(view.size)}): ${view.note}`;
}

function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1 << 20)).toFixed(1)} MiB`;
}

function cwd() {
  return file ? file.dir : null;
}

// The input with each finding marked; titles show only masked previews.
function renderHighlight(text, findings) {
  highlight.replaceChildren();
  let pos = 0;
  findings
    .map((f, i) => ({ ...f, i }))
    .sort((a, b) => a.start - b.start)
    .forEach((f) => {
      if (f.start < pos) return; // overlaps are resolved by nymize; be safe
      highlight.append(document.createTextNode(text.slice(pos, f.start)));
      const m = document.createElement("mark");
      m.className = f.replacement ? f.severity : "kept";
      m.dataset.index = String(f.i);
      m.title = `${f.rule_id} · ${f.preview}${f.replacement ? " → " + f.replacement : " (kept)"}`;
      m.textContent = text.slice(f.start, f.end);
      highlight.append(m);
      pos = f.end;
    });
  highlight.append(document.createTextNode(text.slice(pos)));
  input.hidden = true;
  highlight.hidden = false;
  $("edit").hidden = false;
}

function renderFindings(findings) {
  const list = $("findings");
  list.replaceChildren();
  $("count").textContent = findings.length ? `(${findings.length})` : "";
  findings.forEach((f, i) => {
    const li = document.createElement("li");
    const cell = (cls, text, tag = "span") => {
      const el = document.createElement(tag);
      if (cls) el.className = cls;
      el.textContent = text;
      li.append(el);
    };
    cell(`sev ${f.severity}`, f.severity);
    cell("", f.category);
    cell("", f.rule_id, "code");
    cell("", `${f.preview} → ${f.replacement ?? "kept (" + f.action + ")"}`, "code");
    cell("muted", f.line ? `line ${f.line}` : "");
    li.addEventListener("click", () => focusFinding(i));
    list.append(li);
  });
}

function focusFinding(i) {
  if (highlight.hidden) return;
  highlight.querySelectorAll("mark.active").forEach((m) => m.classList.remove("active"));
  const m = highlight.querySelector(`mark[data-index="${i}"]`);
  if (m) {
    m.classList.add("active");
    m.scrollIntoView({ block: "center" });
  }
}

async function redact() {
  const text = input.value;
  if (!text) return status("Nothing to redact: paste text or open a file.");
  busy(true);
  status("Redacting…");
  try {
    const r = await invoke("redact_text", { text, cwd: cwd() });
    setOutput(r.output);
    renderFindings(r.findings);
    renderHighlight(text, r.findings);
    const kept = r.findings.length - r.replaced;
    status(
      r.findings.length === 0
        ? "No secrets or personal data found."
        : `${r.replaced} value(s) replaced${kept ? `, ${kept} kept as warnings` : ""}` +
          (r.vault ? ` · vault ${r.vault.slice(0, 12)}` : " · vault off"),
    );
  } catch (e) {
    status(String(e), true);
  } finally {
    busy(false);
  }
}

async function restore() {
  const text = input.value;
  if (!text) return status("Paste text with placeholders (like <EMAIL_1>) to restore.");
  busy(true);
  try {
    const r = await invoke("restore_text", { text, cwd: cwd() });
    showEditor();
    renderFindings([]);
    setOutput(r.output);
    let msg = `Restored ${r.restored} placeholder(s).`;
    if (r.unknown.length) {
      msg += ` Not in this vault: ${r.unknown.slice(0, 5).join(", ")}${r.unknown.length > 5 ? "…" : ""}`;
    }
    status(msg);
  } catch (e) {
    status(String(e), true);
  } finally {
    busy(false);
  }
}

async function openPath(path) {
  try {
    const view = await invoke("open_file", { path });
    file = view;
    $("file").textContent = view.path;
    setOutput("");
    renderFindings([]);
    $("big-file").hidden = true;
    if (view.text === null) {
      showBigFile(view);
      status(view.note);
    } else {
      input.value = view.text;
      showEditor();
      status(`Opened ${view.name}. Its folder's .nymize.toml and vault apply.`);
    }
  } catch (e) {
    status(String(e), true);
  }
}

async function loadSettings() {
  const s = await invoke("get_settings");
  $("version").textContent = s.version;
  const level = $("level");
  for (const l of s.levels) {
    const o = document.createElement("option");
    o.value = l;
    o.textContent = l;
    level.append(o);
  }
  level.value = s.level ?? "";
  showProject(s.project);
  $("shortcuts").checked = s.shortcuts;
}

function showProject(p) {
  $("project").textContent = p ?? "none (global vault)";
  $("project").title = p ?? "";
}

function wire() {
  $("redact").addEventListener("click", redact);
  $("restore").addEventListener("click", restore);
  $("edit").addEventListener("click", showEditor);
  document.addEventListener("keydown", (e) => {
    if (e.metaKey && e.key === "Enter") {
      e.preventDefault();
      redact();
    }
  });
  $("open-file").addEventListener("click", async () => {
    const path = await invoke("pick_file");
    if (path) openPath(path);
  });
  $("save-copy").addEventListener("click", async () => {
    if (!file) return;
    busy(true);
    status("Redacting the file…");
    try {
      const out = await invoke("save_redacted_copy", { input: file.path });
      status(out ? `Saved ${out}` : "Not saved.");
    } catch (e) {
      status(String(e), true);
    } finally {
      busy(false);
    }
  });
  $("copy").addEventListener("click", async () => {
    try {
      await invoke("copy_text", { text: output.value });
      status("Output copied to the clipboard.");
    } catch (e) {
      status(String(e), true);
    }
  });
  $("save").addEventListener("click", async () => {
    const name = file ? file.name.replace(/(\.[^.]*)?$/, ".redacted$1") : "redacted.txt";
    try {
      const out = await invoke("save_text", { text: output.value, name });
      if (out) status(`Saved ${out}`);
    } catch (e) {
      status(String(e), true);
    }
  });
  $("level").addEventListener("change", async (e) => {
    try {
      await invoke("set_level", { level: e.target.value || null });
      status(e.target.value ? `Level: ${e.target.value}` : "Level from your nymize config.");
    } catch (err) {
      status(String(err), true);
    }
  });
  $("choose-project").addEventListener("click", async () => {
    try {
      showProject(await invoke("choose_project", { clear: false }));
    } catch (e) {
      status(String(e), true);
    }
  });
  $("clear-project").addEventListener("click", async () => {
    try {
      showProject(await invoke("choose_project", { clear: true }));
    } catch (e) {
      status(String(e), true);
    }
  });
  $("shortcuts").addEventListener("change", async (e) => {
    try {
      await invoke("set_shortcuts_enabled", { on: e.target.checked });
    } catch (err) {
      e.target.checked = !e.target.checked;
      status(String(err), true);
    }
  });
  listen("tauri://drag-drop", (event) => {
    const paths = event.payload?.paths ?? [];
    if (paths.length) openPath(paths[0]);
  });
}

wire();
loadSettings().catch((e) => status(String(e), true));
