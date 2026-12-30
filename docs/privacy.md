# Privacy

## Summary

- `nymize` runs entirely on your machine. It makes **no network calls**
  and sends **no telemetry**. The Claude Code plugin declares no network
  hosts.
- It never prints, logs or stores a raw value it found, except in the
  encrypted vault (for `unredact`) and as hashes you choose to safe-list.
  Terms you add (`[terms]`, `nymize terms add`, the Mac app's Redact
  selection → Always) are the exception: they are values you choose to
  hide, saved as written in your config so they can be found literally.
  Messages show masked previews such as `sk-pr…4bc` or `••••(8)`.
- Reversible redaction is **pseudonymization, not anonymization**.

## Pseudonymization, not anonymization

GDPR Art. 4(5) defines pseudonymization as processing personal data so it
"can no longer be attributed to a specific data subject without the use
of additional information, provided that such additional information is
kept separately and is subject to technical and organisational measures".
That is what `nymize` does when the vault is on: `<EMAIL_1>` cannot be
traced back without the vault and its key, which stay on your machine.

Pseudonymized data **is still personal data** under the GDPR
(Recital 26). Redacted text sent to an AI provider may still be personal
data, for example because of context (a role, a rare event, a
combination of details) or because a value was not detected. `nymize`
lowers the risk of sending personal data; it does not make text
anonymous, and it does not replace a legal basis or a data processing
agreement with the provider.

For text that should not be reversible, use `--no-vault` (or
`[vault] enabled = false`): placeholders then exist only for that run.
The same value still gets the same placeholder within one run, which can
itself reveal that two places refer to the same thing.

## What is stored, and where

| What | Where | Protection |
|---|---|---|
| Vault: placeholder → original value, created and last-used time | `~/.local/share/nymize/vaults/<id>.vault`; `<id>` is the first 32 hex characters of SHA-256 of the project's canonical path, or `global` | XChaCha20-Poly1305 with a random 256-bit key; header authenticated; file mode 0600; written atomically under an exclusive lock |
| Vault key | OS keychain, service `nymize`, account `vault-key-v1`: the login keychain on macOS (`/usr/bin/security`), the Secret Service on Linux (`secret-tool`); if none is available, `~/.local/share/nymize/vault.key` | Key file mode 0600; `nymize` warns when the file is used |
| Expiry | Entries unused for longer than the TTL (default 7 days) are removed when the vault is opened; an empty vault file is deleted | `nymize vault clear` deletes a vault at once |
| Trust store | `~/.local/share/nymize/trust.toml` | Paths and SHA-256 of trusted `.nymize.toml` files; no values |
| Terms | `[terms] values` in your config | Saved as written, like the rest of the file; the file is not encrypted |
| Safe list | `[safe] hashes` in your config | `sha256:<hex>` of a value: not reversible in general, but a short or guessable value can be found by trying candidates |
| Claude Code: blocked prompts | `~/.local/share/nymize/claude-code/pending.json` | SHA-256 of the prompt, time and action; at most 20 entries, 10 minutes; mode 0600 |
| macOS app preferences | `~/Library/Application Support/dev.nymize.app/settings.json` | Level, project folder, shortcuts on/off; no text. The app makes no network connections and reads the clipboard only when you choose Redact or Restore clipboard |
| Claude Code: cleaned prompt | `$CLAUDE_PLUGIN_DATA/cleaned-prompt.txt` | Only the cleaned text (placeholders); overwritten by the next block; mode 0600 |

Raw values exist unencrypted only in the memory of a running `nymize`
process. The key and the buffers used to encrypt and decrypt the vault
are zeroed after use; other copies in memory are not guaranteed to be.

`NYMIZE_DATA_DIR` and `NYMIZE_CONFIG_DIR` move all of this.

## What `nymize` does not control

- **Text you send without nymize.** Only what passes through `nymize` (the
  CLI, or the Claude Code hooks) is cleaned.
- **Claude Code's own records.** Claude Code keeps its own transcripts
  and prompt history (`~/.claude/`). A prompt that nymize blocks is kept
  out of both, but a slash command with a secret argument is written to
  history before the hook runs, and a prompt you resend with
  `nymize:allow ` is stored as sent. See [claude-code.md](claude-code.md).
- **Missed values.** Detection is pattern-based; see
  [threat-model.md](threat-model.md).
- **Your clipboard.** The Claude Code plugin copies cleaned prompts (with
  placeholders, never raw values) to the clipboard when one is available.
