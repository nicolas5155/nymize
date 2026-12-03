# Claude Code integration: verified hook behavior

Verified on **Claude Code 2.1.334** (2026-12-02), using a throwaway logging plugin loaded with
`claude -p --plugin-dir` and fake data only. The captured payloads (scrubbed) are in
`testdata/hooks/claude-code/` and serve as test fixtures for `redact-agent`.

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

- **`@file` mentions:** the UserPromptSubmit handler parses `@path` tokens in `prompt`, resolves them against `cwd`, and scans those files (size cap). It applies the prompt-level action. A blocked prompt suggests asking without `@`, so the file goes through Read and gets redacted. `redact setup claude-code` deny rules also cover `@file` mentions of `.env`, `*.pem` and similar files.
- **Block reasons:** everything the user needs (masked findings, where the cleaned copy is) goes in `reason`. `systemMessage` is extra.
- **PostToolBatch verifier:** confirmed necessary (result 4). Its block message tells the user to `/rewind` (result 6).
- **Hook payloads include `agent_id`/`agent_type`** for subagents. Same handling, logged in masked output.

## Still to check manually (interactive session)

- [ ] How `systemMessage` renders on block, allow and PreToolUse.
- [ ] How the `ask` permission dialog looks with `permissionDecisionReason` and the `[plugin:redact]` label.
- [ ] Recovering a blocked prompt with ↑, and the `redact:allow ` resubmit flow.
- [ ] Clipboard from a hook process (wl-copy / xclip) after the hook exits.
- [ ] Whether interactive mode writes blocked prompts to `~/.claude/history.jsonl`.
- [ ] UserPromptExpansion payload for `/command args`.

## `redact setup claude-code`

Plugins cannot ship permission rules, so `redact setup claude-code` adds deny rules for secret files to `permissions.deny` (user settings by default, `--project` for `.claude/settings.json`). It shows the rules, asks before writing, keeps every other setting and is safe to run again. `--dry-run` prints the resulting file.

The list covers `.env`, `.env.local`, `.env.*.local`, `.env.production`, `.env.prod`, keys and certificates (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ecdsa*`, `id_ed25519*`), `*.kdbx`, `.npmrc`, `.pypirc`, `.netrc`, `~/.aws/credentials`, `~/.ssh/**`, `~/.docker/config.json`, `~/.kube/config`, and redact's own data directory (vault key and vaults).

**Change from the plan:** the plan listed `Read(**/.env.*)` plus `Read(!**/.env.example)`. Permission rules have no negation and deny always wins over allow, so that pair would also block `.env.example`. The common real env-file names are listed instead; other files still go through the PreToolUse scan and PostToolUse redaction.

Deny rules do not cover shell commands (`cat .env`); the plugin redacts their output, and the Claude Code sandbox is the real boundary.
