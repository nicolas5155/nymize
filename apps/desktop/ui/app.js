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
// The user's own texts instead of placeholders, in this run only: rule id,
// exact value and text. Cleared when the input changes.
let custom = [];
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
    const value = text.slice(f.start, f.end);
    const change = cell("result", "");
    const preview = document.createElement("code");
    preview.textContent = `${f.preview} →`;
    change.append(preview);
    if (f.skipped) change.append(result);
    else change.append(replacementButton(f, value, result, change));
    cell("muted", g.indices.length > 1 ? `×${g.indices.length}` : f.line ? `line ${f.line}` : "");
    const actions = cell("actions", "");
    actions.addEventListener("click", (e) => e.stopPropagation());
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

// The replacement of a finding. Click it to type another text.
function replacementButton(f, value, label, cell) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "replacement";
  b.classList.toggle("custom", f.custom);
  b.textContent = label;
  b.title = f.custom
    ? "Your own text (Restore cannot bring the value back). Click to change it"
    : "Click to use your own text instead";
  b.addEventListener("click", (e) => {
    e.stopPropagation();
    editReplacement(f, value, cell);
  });
  return b;
}

function editReplacement(f, value, cell) {
  const before = [...cell.childNodes];
  const form = document.createElement("form");
  form.className = "own-text";
  const field = document.createElement("input");
  field.type = "text";
  field.maxLength = 200;
  field.spellcheck = false;
  field.value = f.custom ? f.replacement : "";
  field.placeholder = f.custom ? "empty: back to default" : "your own text";
  field.setAttribute("aria-label", "Replace with");
  const ok = document.createElement("button");
  ok.type = "submit";
  ok.textContent = "Apply";
  form.append(field, ok);
  form.addEventListener("click", (e) => e.stopPropagation());
  form.addEventListener("keydown", (e) => {
    if (e.key === "Escape") cell.replaceChildren(...before);
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    setCustom(f.rule_id, value, field.value.trim());
  });
  cell.replaceChildren(form);
  field.focus();
  field.select();
}

// Terms are found in any case, so their texts apply to any case too.
function sameValue(c, rule_id, value) {
  if (c.rule_id !== rule_id) return false;
  return c.value === value || (rule_id === "term" && c.value.toLowerCase() === value.toLowerCase());
}

// Uses `text` for a value in this run; empty goes back to the default.
async function setCustom(rule_id, value, text) {
  const before = custom;
  custom = custom.filter((c) => !sameValue(c, rule_id, value));
  if (text) custom.push({ rule_id, value, text });
  if (!(await redact())) custom = before;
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
  custom = [];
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
      custom = custom.filter((c) => !sameValue(c, "term", t.value));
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
  $("term-exact").checked = false;
  showExact();
  $("hide-panel").hidden = false;
  $("hide-selection").setAttribute("aria-expanded", "true");
  $("term-name").focus();
}

function showExact() {
  const exact = $("term-exact").checked;
  $("term-hint").textContent = exact
    ? "Used as it is. Restore cannot bring the original back."
    : "“project x” gives <PROJECT_X_1>, which Restore can bring back.";
}

function closeHidePanel() {
  $("hide-panel").hidden = true;
  $("hide-selection").setAttribute("aria-expanded", "false");
}

// Stays open on an error, such as a name that cannot be used.
async function redactSelection(always) {
  const value = toHide;
  const typed = $("term-name").value.trim();
  const exact = $("term-exact").checked;
  if (exact && !typed) return status("Type the text to use instead.", true);
  const term = { value, name: exact ? null : typed, text: exact && always ? typed : null };
  const before = once;
  const customBefore = custom;
  try {
    if (always) {
      const c = await invoke("set_term", { term, add: true });
      if (c.changed === 0) {
        // Already a term (maybe added by hand): nothing to undo here.
        closeHidePanel();
        status("That text is already always redacted. To change its name or text, remove it first (Undo, or [terms] in your nymize config).");
        return;
      }
      // A choice for this text only must not hide the saved one.
      once = once.filter((t) => t.value !== value);
      custom = custom.filter((o) => !sameValue(o, "term", value));
      const what = exact ? `with “${typed}”` : `(${value.length} characters)`;
      addChange(`Always redact “${maskText(value)}” ${what}`, () =>
        invoke("set_term", { term, add: false }),
      );
    } else {
      once = [...once.filter((t) => t.value !== value), term];
      custom = custom.filter((c) => !sameValue(c, "term", value));
      if (exact) custom.push({ rule_id: "term", value, text: typed });
    }
    if (!(await redact())) {
      once = before;
      custom = customBefore;
      return;
    }
    closeHidePanel();
    renderChanges();
    const hidden = last.findings.some(
      (f) => f.replacement && !f.skipped && last.text.slice(f.start, f.end).toLowerCase().includes(value.toLowerCase()),
    );
    if (hidden && exact && !last.findings.some((f) => f.custom && f.replacement === typed)) {
      status("It was replaced as part of a longer value. Click that replacement under Findings to change it.");
    }
    if (!hidden) {
      once = before;
      custom = customBefore;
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
    const r = await invoke("redact_text", { text, cwd: cwd(), skip, once, custom });
    last = { text, findings: r.findings };
    setOutput(r.output);
    renderFindings(r.findings, text, "No secrets or personal data found.");
    renderHighlight(text, r.findings);
    const ignored = r.findings.filter((f) => f.skipped).length;
    const kept = r.findings.filter((f) => !f.replacement).length;
    const own = r.findings.filter((f) => f.custom && !f.skipped).length;
    status(
      r.findings.length === 0
        ? "No secrets or personal data found."
        : `${r.replaced} value(s) replaced` +
          (ignored ? `, ${ignored} ignored this time` : "") +
          (kept ? `, ${kept} kept as warnings` : "") +
          (own ? `, ${own} with your own text (Restore cannot bring ${own === 1 ? "it" : "them"} back)` : "") +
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
  $("term-exact").addEventListener("change", showExact);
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
