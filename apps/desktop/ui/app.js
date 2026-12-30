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

// Values left as they are in this run ("Ignore → This time"): rule id and
// exact text. Cleared when the input changes.
let skip = [];
// Text hidden in this run only ("Redact selection → This time only"): the
// text and an optional name. Cleared when the input changes.
let once = [];
// The last selection in the highlighted view: using the name field or the
// menu can clear the window's own selection.
let marked = "";
// The text and findings of the last redaction (for the Ignore actions).
let last = null;
// Changes saved to the nymize config in this window, each with an undo.
let changes = [];

function status(msg, isError = false) {
  const el = $("status");
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

function busy(on) {
  for (const id of ["redact", "restore", "open-file", "save-copy", "clear", "hide-selection", "hide-once", "hide-always"]) $(id).disabled = on;
}

function setOutput(text) {
  output.value = text;
  $("copy").disabled = $("save").disabled = text === "";
}

function showEditor() {
  marked = "";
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
  marked = "";
  let pos = 0;
  findings
    .map((f, i) => ({ ...f, i }))
    .sort((a, b) => a.start - b.start)
    .forEach((f) => {
      if (f.start < pos) return; // overlaps are resolved by nymize; be safe
      highlight.append(document.createTextNode(text.slice(pos, f.start)));
      const m = document.createElement("mark");
      m.className = f.skipped ? "skipped" : f.replacement ? f.severity : "kept";
      m.dataset.index = String(f.i);
      m.title = `${f.rule_id} · ${f.preview}${
        f.skipped ? " (ignored this time)" : f.replacement ? " → " + f.replacement : " (kept)"
      }`;
      m.textContent = text.slice(f.start, f.end);
      highlight.append(m);
      pos = f.end;
    });
  highlight.append(document.createTextNode(text.slice(pos)));
  input.hidden = true;
  highlight.hidden = false;
  $("edit").hidden = false;
}

// One row per group (same rule, same value), with the Ignore actions.
function renderFindings(findings, text = "", none = "What nymize finds is listed here.") {
  const list = $("findings");
  list.replaceChildren();
  const groups = [];
  findings.forEach((f, i) => {
    const g = groups[f.group] ?? (groups[f.group] = { first: f, indices: [] });
    g.indices.push(i);
  });
  const shown = groups.filter(Boolean);
  const n = findings.length;
  $("no-findings").hidden = n > 0;
  $("no-findings").textContent = none;
  $("count").textContent = n
    ? `(${n}${shown.length < n ? ` in ${shown.length} group${shown.length === 1 ? "" : "s"}` : ""})`
    : "";
  for (const g of shown) {
    const f = g.first;
    const li = document.createElement("li");
    li.classList.toggle("skipped", f.skipped);
    const cell = (cls, content, tag = "span") => {
      const el = document.createElement(tag);
      if (cls) el.className = cls;
      el.textContent = content;
      li.append(el);
      return el;
    };
    cell(`sev ${f.severity}`, f.severity);
    cell("", f.category);
    cell("", f.rule_id, "code").title = f.rule_id;
    const result = f.skipped
      ? "ignored this time"
      : f.replacement ?? `kept (${f.action})`;
    cell("", `${f.preview} → ${result}`, "code");
    cell("muted", g.indices.length > 1 ? `×${g.indices.length}` : f.line ? `line ${f.line}` : "");
    const actions = cell("actions", "");
    actions.addEventListener("click", (e) => e.stopPropagation());
    const value = text.slice(f.start, f.end);
    if (f.skipped) {
      const undo = document.createElement("button");
      undo.type = "button";
      undo.textContent = "Undo";
      undo.title = "Replace it again";
      undo.addEventListener("click", () => {
        skip = skip.filter((s) => !(s.rule_id === f.rule_id && s.value === value));
        redact();
      });
      actions.append(undo);
    } else {
      actions.append(ignoreMenu(f, value, g.indices.length));
    }
    let next = 0;
    li.addEventListener("click", () => {
      focusFinding(g.indices[next % g.indices.length]);
      next += 1;
    });
    list.append(li);
  }
}

function ignoreMenu(f, value, count) {
  const sel = document.createElement("select");
  sel.title = "Leave this value as it is";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v;
    o.textContent = label;
    sel.append(o);
  };
  opt("", count > 1 ? `Ignore all ${count}…` : "Ignore…");
  if (f.replacement) opt("once", "This time only");
  opt("always", "Always (this value)");
  // "term" is every text the user chose to hide: not one rule to turn off.
  if (f.rule_id !== "term") opt("rule", `Turn off ${f.rule_id} everywhere`);
  sel.addEventListener("change", async () => {
    const choice = sel.value;
    sel.value = "";
    try {
      if (choice === "once") {
        skip.push({ rule_id: f.rule_id, value });
      } else if (choice === "always") {
        const c = await invoke("set_safe", { values: [value], add: true });
        if (c.changed > 0) addChange(`Always ignore a value found by ${f.rule_id} (${f.preview})`, () =>
          invoke("set_safe", { values: [value], add: false }),
        );
      } else if (choice === "rule") {
        const c = await invoke("set_rule_enabled", { id: f.rule_id, enabled: false, cwd: cwd() });
        if (c.changed > 0) addChange(`Rule ${f.rule_id} turned off everywhere`, () =>
          invoke("set_rule_enabled", { id: f.rule_id, enabled: true, cwd: cwd() }),
        );
      } else {
        return;
      }
      await redact();
    } catch (e) {
      status(String(e), true);
    }
  });
  return sel;
}

// Drops the choices that were for the current input only.
function forgetRun() {
  skip = [];
  once = [];
  last = null;
  renderChanges();
}

// Changes saved to the nymize config, listed with Undo until the window
// closes. Labels show rule ids and masked previews only.
function addChange(label, undo) {
  changes.push({ label, undo });
  renderChanges();
}

function renderChanges() {
  const ul = $("changes");
  ul.replaceChildren();
  const thisTime = once.map((t) => ({
    text: `This time only: redact “${maskText(t.value)}”`,
    undo: () => {
      once = once.filter((o) => o !== t);
    },
  }));
  const saved = changes.map((c) => ({
    text: `Saved to your nymize config: ${c.label}`,
    undo: async () => {
      await c.undo();
      changes = changes.filter((o) => o !== c);
    },
  }));
  const rows = [...thisTime, ...saved];
  ul.hidden = rows.length === 0;
  for (const c of rows) {
    const li = document.createElement("li");
    const text = document.createElement("span");
    text.textContent = c.text;
    const undo = document.createElement("button");
    undo.type = "button";
    undo.textContent = "Undo";
    undo.addEventListener("click", async () => {
      try {
        await c.undo();
        renderChanges();
        if (last) await redact();
        else status("Undone.");
      } catch (e) {
        status(String(e), true);
      }
    });
    li.append(text, undo);
    ul.append(li);
  }
}

// The text selected in the input (editor or highlighted view).
function selectedText() {
  if (!input.hidden) return input.value.slice(input.selectionStart, input.selectionEnd);
  return highlight.hidden ? "" : marked;
}

function rememberSelection() {
  const sel = window.getSelection();
  if (sel && !highlight.hidden && highlight.contains(sel.anchorNode) && highlight.contains(sel.focusNode)) {
    marked = sel.toString();
  }
}

function maskText(v) {
  return v.length <= 4 ? "••••" : `${v.slice(0, 2)}…${v.slice(-2)}`;
}

// The selected text the open panel is about.
let toHide = "";

function openHidePanel() {
  const value = selectedText().trim();
  if (!value) return status("Select the text nymize missed first, then click “Redact selection”.");
  if (value.includes("\n")) return status("Select text on one line.", true);
  if (value.length < 2 || value.length > 200) return status("Select 2 to 200 characters.", true);
  toHide = value;
  $("hide-text").textContent = value.length > 40 ? `${value.slice(0, 39)}…` : value;
  $("term-name").value = "";
  $("hide-panel").hidden = false;
  $("hide-selection").setAttribute("aria-expanded", "true");
  $("term-name").focus();
}

function closeHidePanel() {
  $("hide-panel").hidden = true;
  $("hide-selection").setAttribute("aria-expanded", "false");
}

// Stays open on an error, such as a name that cannot be used.
async function redactSelection(always) {
  const value = toHide;
  const term = { value, name: $("term-name").value };
  const before = once;
  try {
    if (always) {
      const c = await invoke("set_term", { term, add: true });
      if (c.changed === 0) {
        // Already a term (maybe added by hand): nothing to undo here.
        closeHidePanel();
        status("That text is already always redacted. To rename it, remove it first (Undo, or [terms] in your nymize config).");
        return;
      }
      addChange(`Always redact “${maskText(value)}” (${value.length} characters)`, () =>
        invoke("set_term", { term, add: false }),
      );
    } else {
      once = [...once.filter((t) => t.value !== value), term];
    }
    if (!(await redact())) {
      once = before;
      return;
    }
    closeHidePanel();
    renderChanges();
    const hidden = last.findings.some(
      (f) => f.replacement && !f.skipped && last.text.slice(f.start, f.end).toLowerCase().includes(value.toLowerCase()),
    );
    if (!hidden) {
      once = before;
      renderChanges();
      status("That text was not replaced. Select whole words, and check that it is not on your ignore list.", true);
    }
  } catch (e) {
    status(String(e), true);
  }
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

// Returns whether it worked.
async function redact() {
  const text = input.value;
  if (!text) {
    status("Nothing to redact: paste text or open a file.");
    return false;
  }
  busy(true);
  status("Redacting…");
  try {
    const r = await invoke("redact_text", { text, cwd: cwd(), skip, once });
    last = { text, findings: r.findings };
    setOutput(r.output);
    renderFindings(r.findings, text, "No secrets or personal data found.");
    renderHighlight(text, r.findings);
    const ignored = r.findings.filter((f) => f.skipped).length;
    const kept = r.findings.filter((f) => !f.replacement).length;
    status(
      r.findings.length === 0
        ? "No secrets or personal data found."
        : `${r.replaced} value(s) replaced` +
          (ignored ? `, ${ignored} ignored this time` : "") +
          (kept ? `, ${kept} kept as warnings` : "") +
          (r.vault ? ` · vault ${r.vault.slice(0, 12)}` : " · vault off"),
    );
    return true;
  } catch (e) {
    status(String(e), true);
    return false;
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
    forgetRun();
    $("file").textContent = view.name;
    $("file").title = view.path;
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

// Start over with an empty input. Changes saved to the config stay listed,
// with their Undo; level and project folder stay as set.
function clearAll() {
  file = null;
  forgetRun();
  closeHidePanel();
  input.value = "";
  $("file").textContent = "";
  $("file").title = "";
  $("big-file").hidden = true;
  highlight.replaceChildren();
  setOutput("");
  renderFindings([]);
  showEditor();
  input.focus();
  status("Cleared. Paste new text.");
}

async function loadSettings() {
  const s = await invoke("get_settings");
  $("version").textContent = s.version.replace(/^nymize /, "v");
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
  // Cut at the start, so the folder itself stays visible (right-to-left in
  // app.css); the mark keeps the slashes in place.
  $("project").textContent = p ? `\u200e${p}` : "none (global vault)";
  $("project").title = p ?? "";
  $("clear-project").hidden = !p;
}

function wire() {
  $("redact").addEventListener("click", redact);
  $("restore").addEventListener("click", restore);
  $("edit").addEventListener("click", showEditor);
  $("hide-selection").addEventListener("click", () => {
    if ($("hide-panel").hidden) openHidePanel();
    else closeHidePanel();
  });
  $("hide-panel").addEventListener("submit", (e) => {
    e.preventDefault();
    redactSelection(false);
  });
  $("hide-always").addEventListener("click", () => redactSelection(true));
  document.addEventListener("mousedown", (e) => {
    if (!$("hide-panel").contains(e.target) && !$("hide-selection").contains(e.target)) closeHidePanel();
  });
  document.addEventListener("selectionchange", rememberSelection);
  $("clear").addEventListener("click", clearAll);
  input.addEventListener("input", () => {
    forgetRun();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeHidePanel();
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
renderFindings([]);
loadSettings().catch((e) => status(String(e), true));
