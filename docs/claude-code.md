# Claude Code integration: verified hook behavior

Verified on **Claude Code 2.1.334** (2026-12-02), using a throwaway logging plugin loaded with
`claude -p --plugin-dir` and fake data only. The captured payloads (scrubbed) are in
`testdata/hooks/claude-code/` and serve as test fixtures for `nymize-agent`.

## Results

| # | Question | Result | Evidence |
|---|---|---|---|
| 1 | Can `updatedToolOutput` in PostToolUse replace **Read** output? | **Yes.** Return the same shape (`{type:"text", file:{filePath, content, numLines, startLine, totalLines}}`) with `file.content` changed. The model sees only the new content, with Claude Code's line-number prefix added. | Model quoted a marker string instead of the file content. |
| 2 | … **Bash** output? | **Yes.** Shape `{stdout, stderr, interrupted, isImage, noOutputExpected}`. | Model quoted the marker. |
| 3 | … **Grep** output? | **Yes.** Shape `{mode, numFiles, filenames, content, numLines, totalLines}`. Redact `content`, and `filenames` too (paths can contain names). | Model quoted the marker. |
| 4 | Is a wrong-shape `updatedToolOutput` ignored? | **Yes, silently.** The raw output reaches the model. | `{"bogus":…}` for Bash → PostToolBatch saw the raw stdout. |
| 5 | Does PostToolBatch see output as the model sees it? | **Yes.** `tool_calls[].tool_response` is a plain **string** holding the rewritten text (Read includes the `N\t` line prefixes). | The verifier design works. |
| 6 | Does PostToolBatch `decision:"block"` stop the turn? | **Yes.** No model call followed. **But the raw tool result stays in the session transcript**, so continuing the session would send it. The user has to `/rewind` or `/clear`. | Transcript ends at the tool_result. |
| 7 | After a successful rewrite, what does the transcript store? | **Only the redacted version** (0 raw occurrences). | `grep` on the transcript JSONL. |
| 8 | Can UserPromptSubmit block a prompt with `suppressOriginalPrompt`? | **Yes.** Output: `UserPromptSubmit operation blocked by hook:\n<reason>`, and the original prompt is not echoed. No model call. | Headless run. |
| 9 | Is a blocked prompt still stored locally? | **Yes, once, in the session transcript** (`queue-operation` entry). It was not found in `~/.claude/history.jsonl` in headless mode. | Known gap; documented. |
| 10 | Is a `systemMessage` on a blocked prompt shown? | **Not in `-p` mode.** The interactive UI still needs checking (manual checklist). | Put essential info in `reason`, not only `systemMessage`. |
| 11 | What does PreToolUse `deny` on Read do? | The model gets a tool error: `PreToolUse:Read hook error: <permissionDecisionReason>`. | Headless run. |
| 12 | Does the model find another way when a read is denied? | **Yes.** It ran `cat app.env` through Bash next. | PreToolUse Bash checks and PostToolUse Bash redaction are both required. |
| 13 | Do **`@file` mentions** go through tool hooks? | **No.** The file is attached with no PreToolUse/PostToolUse. UserPromptSubmit sees only the literal text `@app.env` in `prompt`. | **Gap → mitigation below.** |
| 14 | Do **subagent** tool calls fire plugin hooks? | **Yes.** PreToolUse, PostToolUse and PostToolBatch fire inside subagents, with the extra fields `agent_id` and `agent_type`, and the rewrite works there. | Headless run. |

## Design changes from these results

- **`@file` mentions:** the UserPromptSubmit handler parses `@path` tokens in `prompt`, resolves them against `cwd`, and scans those files (size cap). It applies the prompt-level action. A blocked prompt suggests asking without `@`, so the file goes through Read and gets redacted. `nymize setup claude-code` deny rules also cover `@file` mentions of `.env`, `*.pem` and similar files.
- **Block reasons:** everything the user needs (masked findings, where the cleaned copy is) goes in `reason`. `systemMessage` is extra.
- **PostToolBatch verifier:** confirmed necessary (result 4). Its block message tells the user to `/rewind` (result 6).
- **Hook payloads include `agent_id`/`agent_type`** for subagents. Same handling, logged in masked output.

## Install

1. Install the CLI: the prebuilt binary with `install.sh` or `cargo install --git https://github.com/nicolas5155/nymize nymize-cli` (see the README's Install section), or `cargo install --path crates/nymize-cli` from a checkout. The plugin looks for `nymize` on `PATH`, then in `~/.cargo/bin`, `~/.local/bin` and `/usr/local/bin`; the `nymize_path` option overrides this.
2. In Claude Code: `/plugin marketplace add nicolas5155/nymize` (or the path of a checkout), then `/plugin install nymize@nymize`.
3. Optional: `nymize setup claude-code` to deny direct reads of `.env`, keys and similar files.

For development: `claude --plugin-dir ./plugin/nymize`, and `/reload-plugins` after changes. `claude plugin validate --strict plugin/nymize` and `claude plugin validate --strict .` check the plugin and the marketplace.

Plugin options (`/plugin configure nymize@nymize`): `nymize_path` (the CLI binary) and `fail_mode`. With `closed` (the default), a missing or failing nymize blocks prompts and tool calls. With `open`, Claude Code continues without redaction and the session start message says so.

## End-to-end checks

Run on 2026-12-03 with Claude Code 2.1.335, headless (`claude -p --plugin-dir plugin/nymize`), fake data:

- [x] Read and Grep of `app.env`: the model quoted `DB_PASSWORD=<PASSWORD_1>`, and the transcript has no raw value.
- [x] SessionStart context: the model explained the placeholder unprompted.
- [x] Prompt with a secret: blocked; the reason lists the masked finding and the cleaned prompt; the cleaned copy is in `$CLAUDE_PLUGIN_DATA/cleaned-prompt.txt`.
- [x] `nymize:allow ` + the same prompt: sent.
- [x] `cat app.env` through Bash: `ask` (in `-p` mode there is no dialog, so it acts as a deny).

Interactive session (`claude --plugin-dir plugin/nymize`, Claude Code 2.1.335, scratch project with a fake `app.env` and a throwaway ed25519 key), 2026-12-03:

- [x] Blocked prompt: the message renders as written (masked finding, cleaned prompt, saved path, how to allow).
- [x] ↑ and resubmitting with `nymize:allow `: sent, with "prompt sent as written, at your request".
- [x] Reading the private key: denied with the masked reason; the model did not try `cat`.
- [x] Read and Bash `cat` of `app.env`: `DB_PASSWORD=<PASSWORD_1>`, with "replaced 1 value in … output (PASSWORD)".
- [x] **History and transcript:** a prompt blocked with JSON `decision:block` + `suppressOriginalPrompt` is stored neither in `~/.claude/history.jsonl` nor in the transcript. A prompt resubmitted with `nymize:allow ` is stored in both (it was sent).
- [x] **Found and fixed:** "my password is …" was missed (the key/value layer only knew `=`/`:` forms; the entropy layer alone only warns at balanced). Prose forms are detected now.
- [x] **Found and fixed:** when the CLI was missing, the shim blocked the prompt with exit 2, and Claude Code then kept the raw prompt in the transcript ("Original prompt: …"). Prompt-hook failures now block with JSON and `suppressOriginalPrompt`, in the shim and the CLI.
- [x] The `ask` dialog for `cat app.env` appears with the nymize reason; after "yes" the output is redacted.
- [x] Clipboard: in a terminal without `DISPLAY` / `WAYLAND_DISPLAY` (console, SSH) there is no clipboard nymize can reach; the message then says "saved in <file>" and the clipboard is untouched. Copying to a clipboard on a desktop session is still unconfirmed.
- [x] Slash command with a secret argument: blocked, with the masked finding and cleaned arguments. **Found and fixed:** Claude Code also echoed "Original prompt: /review …" (shown and kept in the transcript), because only UserPromptSubmit blocks set `suppressOriginalPrompt`. Claude Code 2.1.335 accepts it for UserPromptExpansion too; nymize now sets it there (normal blocks, CLI failures, shim); re-checked: the original is no longer echoed.
- [x] **Known gap:** a slash command is written to `~/.claude/history.jsonl` before the UserPromptExpansion hook runs, so a blocked slash command with a secret argument stays in local prompt history. Hooks cannot prevent this.
- [ ] Whether the output of `!` shell commands (run by the user) goes through the tool hooks. The model suggested `! cat id_test`; the skill now tells it not to.

## `nymize setup claude-code`

Plugins cannot ship permission rules, so `nymize setup claude-code` adds deny rules for secret files to `permissions.deny` (user settings by default, `--project` for `.claude/settings.json`). It shows the rules, asks before writing, keeps every other setting and is safe to run again. `--dry-run` prints the resulting file.

The list covers `.env`, `.env.local`, `.env.*.local`, `.env.production`, `.env.prod`, keys and certificates (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ecdsa*`, `id_ed25519*`), `*.kdbx`, `.npmrc`, `.pypirc`, `.netrc`, `~/.aws/credentials`, `~/.ssh/**`, `~/.docker/config.json`, `~/.kube/config`, and nymize's own data directory (vault key and vaults).

**Change from the plan:** the plan listed `Read(**/.env.*)` plus `Read(!**/.env.example)`. Permission rules have no negation and deny always wins over allow, so that pair would also block `.env.example`. The common real env-file names are listed instead; other files still go through the PreToolUse scan and PostToolUse redaction.

Deny rules do not cover shell commands (`cat .env`); the plugin redacts their output, and the Claude Code sandbox is the real boundary.

## Hook handlers (`nymize hook claude-code <EVENT>`)

The plugin calls `nymize hook claude-code <EVENT>` with the hook payload on stdin. The logic is in `nymize-agent` (`claude_code` module); the CLI supplies files, the vault, the clipboard and a small state file. Snapshot tests run every event and action on the captured payloads (`crates/nymize-cli/tests/hooks.rs`).

| Event | What nymize does |
|---|---|
| SessionStart | Tells Claude that `<LABEL_N>` tokens are placeholders to copy verbatim. `systemMessage` warns about untrusted weakening settings in `.nymize.toml`, a key file used instead of the keychain, or a broken config. |
| UserPromptSubmit | Scans the prompt and every `@path` it mentions. **Warn** findings: sent, with a note. **Redact/ask/block** findings: blocked with `suppressOriginalPrompt`. The `reason` lists the findings (masked) and the cleaned prompt; the cleaned prompt is also copied to the clipboard and saved to `$CLAUDE_PLUGIN_DATA/cleaned-prompt.txt` (or `~/.local/share/nymize/claude-code/`). To send the original anyway, resubmit it unchanged within 10 minutes with `nymize:allow ` in front (`nymize:allow-always ` also adds the values' SHA-256 to `[safe] hashes` in the user config). Prompts with critical findings (block) cannot be sent as-is. |
| UserPromptExpansion | Scans slash-command arguments; blocks with cleaned arguments to retype. |
| PreToolUse `Read` | Scans the file first (up to 4 MiB, text only). Block findings → `deny` (Claude gets rule ids and lines, no previews; the user gets a masked summary). Ask findings → `ask`. Anything else: no answer, the output is redacted afterwards. |
| PreToolUse `Bash` | Commands that tend to print secrets (`env`, `printenv`, `history`, `cat .env`, `*.pem`, `id_*`, `credentials`, `kubectl get secret`, `gh auth token`, …) → `ask` at balanced, `deny` at strict, nothing at relaxed. A heuristic; the output is redacted either way. |
| PostToolUse | Replaces values in every string of `tool_response` and returns it as `updatedToolOutput` with the same shape (objects, MCP content blocks, error strings). Images are skipped. `systemMessage` says what was replaced, and which values were only flagged. |
| PostToolBatch | Scans each `tool_response` as the model will see it (Read line numbers stripped). Anything at redact level or above → `decision: block` with a `/rewind` instruction. |

**Never `allow`.** PreToolUse never answers `allow`, because that would skip the user's own permission rules.

**Failing closed.** If nymize cannot run (bad config, unreadable payload, wrong event), it exits 2 (blocking the prompt, tool call or turn) with the reason on stderr. PostToolUse cannot block, so it replaces the output with a "withheld" notice instead. SessionStart reports the problem in `systemMessage`. If the vault key is unavailable, placeholders still replace values but last only for that call; the user is told.

**Placeholders persist.** All hooks of a project share its vault, so a value gets the same placeholder in prompts and tool output, and `nymize unredact` can restore it.
