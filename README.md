# nymize

Local-first redaction for AI tools. `nymize` finds secrets, personal data
and internal terms in text and logs, and replaces them with placeholders
such as `<PASSWORD_1>` **before** the text reaches an AI tool. Everything
runs on your machine: no telemetry, no network calls.

```console
$ nymize app.log
2026-12-02 ERROR db: connect failed password=<PASSWORD_1> host=10.0.1.23
2026-12-02 DEBUG auth: Authorization: Bearer <AUTH_1>
nymize: 3 finding(s): 2 redact, 1 warn; 2 replaced
nymize:   1:68: warn   low/medium ip.v4 ••••(9) (kept)
```

Placeholders are stored in an encrypted local vault, so `nymize unredact`
can restore the original values in a reply. That makes reversible
redaction **pseudonymization, not anonymization** (GDPR Art. 4(5)): see
[docs/privacy.md](docs/privacy.md).

> **Status:** Milestone 1 (pre-release). Linux is the tested platform.

## What it finds

- **Secrets:** API tokens with known formats (OpenAI, Anthropic, GitHub,
  GitLab, Slack, Stripe, npm, …), plus 400+ rules imported from
  [gitleaks](THIRD_PARTY.md); private keys (PEM, OpenSSH, PGP); cloud
  credentials (AWS, GCP, Azure); JWTs; credentials in URLs and
  `Authorization` headers; values of secret-looking keys
  (`DB_PASSWORD=…`, `"api_key": "…"`, `my password is …`); cookies.
- **Personal data:** email addresses, phone numbers, credit cards (Luhn),
  IBANs (mod-97), IP addresses, user names in home-directory paths.
- **National IDs** (opt-in packs, checksum-validated): US SSN and ITIN
  (`pii-us`), German tax ID and ID card number (`pii-de`). Enable them
  with `packs = ["secrets", "cloud", "gitleaks", "pii-common", "pii-us"]`.
- **Your own terms:** project names, internal host names, customer names
  (`[terms]` in the config).
- **Encoded values:** base64, URL-encoded and hex, decoded and scanned
  again.
- **High-entropy strings** that match nothing else (low confidence: only
  flagged, not replaced, at the default level).

How strongly each finding is handled depends on its severity, confidence
and the inspection level (`strict`, `balanced` (default) or `relaxed`):
see [docs/config.md](docs/config.md#levels-and-actions).

## Install

**Prebuilt** (from v0.2.0; Linux x86_64 and aarch64, macOS on Apple
silicon; Intel macOS from v0.2.1). The Linux binaries are static,
so they run on any distribution, Alpine included:

```sh
curl -fsSL https://raw.githubusercontent.com/nicolas5155/nymize/main/install.sh | sh
nymize --version
```

The script puts `nymize` in `~/.local/bin` (`NYMIZE_INSTALL_DIR` to change,
`NYMIZE_VERSION` for a specific version). It checks the archive against the
release's `SHA256SUMS` and, if the GitHub CLI (2.49 or later) is installed and logged in,
verifies the build attestation (proof that GitHub Actions built it from this
repository). To check by hand: `gh attestation verify nymize-<target>.tar.gz
--repo nicolas5155/nymize`. You can read the script before running it.

From v0.4.0 the macOS files are built on the maintainer's Mac, not by GitHub
Actions, so they have no attestation: the script checks only their checksum.
If you need more, build from source.

**From source** (Rust 1.88 or newer, `rustup` from <https://rustup.rs>):

```sh
cargo install --git https://github.com/nicolas5155/nymize nymize-cli
```

This puts `nymize` in `~/.cargo/bin`.

The vault key is kept in the OS keychain: the login keychain on macOS
(from v0.3.0), the Secret Service on Linux. On macOS, a key file left by an
earlier version is moved into the keychain the first time nymize needs the
key.

Optional:
- Linux: `secret-tool` (package `libsecret-tools`) to keep the vault key in
  the OS keychain. Without it, the key is a 0600 file and `nymize` says so.
- `wl-clipboard` (Wayland) or `xclip` / `xsel` (X11) for `--clipboard`.

**Mac app** (from v0.4.0): Nymize.app sits in the menu bar. ⌃⌥⌘R cleans the
clipboard before you paste it into an AI tool, and ⌃⌥⌘U puts the original
values back in the answer you copy. Its window shows the findings
highlighted in the text, and it can redact files. It bundles the `nymize`
command-line tool and can link it into `~/.local/bin`. Download
`nymize-macos-universal.dmg` from the releases. It is not notarized yet,
so the first open needs **Open Anyway** in System Settings → Privacy &
Security. See [docs/desktop.md](docs/desktop.md).

## Quick start

```sh
nymize app.log > app.clean.log       # cleaned copy; masked summary on stderr
kubectl logs pod/api | nymize        # stdin, streamed line by line
nymize --diff config.yaml            # what would change (masked preview → placeholder)
nymize scan *.log                    # findings only; exit 1 if any would be replaced
nymize --clipboard                   # clean the clipboard in place
nymize unredact reply.txt            # put the original values back
nymize explain --file app.log        # why each value was (or was not) reported
nymize serve --stdio                 # detector for other programs (JSON lines)
```

`nymize` never prints a raw value it found: summaries, `--diff`,
`explain`, `--json` and errors show masked previews such as `sk-pr…4bc`.

Exit codes: 0 ok, 1 findings at or above `--fail-on`, 2 usage error,
3 config or rule error, 4 I/O error, 5 vault or key unavailable.

### Configuration

```sh
nymize config show                   # effective settings and where each comes from
nymize rules add                     # create a rule for your own token format
nymize rules test                    # run the inline tests of every rule
nymize rules disable pii.phone       # turn a rule off (enable turns it back on)
nymize safe add < values.txt         # never report these values (stores hashes)
nymize terms add                     # always hide a value nymize misses (typed hidden)
```

Settings live in `~/.config/nymize/config.toml` (yours) and
`.nymize.toml` (per project, can be committed). A project file can add
rules and make things stricter. Anything that weakens protection (safe
lists, disabled rules, lower levels) only applies after you run
`nymize trust`, and again after every change to the file.
Reference: [docs/config.md](docs/config.md).

## Claude Code plugin

The plugin runs `nymize` from Claude Code hooks:

- **Prompts** with sensitive values are blocked. You get the cleaned
  prompt to paste, or resubmit the original with `nymize:allow ` in front.
  Files mentioned with `@` are checked too.
- **Reads** of files that must never reach the model (private keys) are
  denied; risky shell commands (`env`, `cat .env`) ask first.
- **Tool output** (Bash, Read, Grep, MCP tools, …) is cleaned before
  Claude sees it; a final check stops the turn if a value got through.
- If `nymize` is missing or fails, prompts and tool calls are blocked
  (`fail_mode = closed`, the default).

Install the CLI first (above), then in Claude Code:

```
/plugin marketplace add nicolas5155/nymize
/plugin install nymize@nymize
```

Plugins cannot ship permission rules, so also run
`nymize setup claude-code` to add deny rules for secret files
(`.env`, keys, `~/.aws/credentials`, …) to your Claude Code settings.

Details, verified behavior and known gaps: [docs/claude-code.md](docs/claude-code.md).

## What nymize does not protect against

Read [docs/threat-model.md](docs/threat-model.md). In short: detection is
pattern-based and will miss some values; a blocked prompt may still be in
Claude Code's local history; commands can send data over the network
without printing it; images and PDFs are not scanned.

## Documentation

- [docs/config.md](docs/config.md): configuration reference
- [docs/privacy.md](docs/privacy.md): what is stored where, GDPR notes
- [docs/threat-model.md](docs/threat-model.md): what is and is not covered
- [docs/claude-code.md](docs/claude-code.md): the Claude Code plugin
- [docs/desktop.md](docs/desktop.md): the macOS menu bar app
- [docs/serve.md](docs/serve.md): `nymize serve`, for other programs
- [docs/performance.md](docs/performance.md): measured speed and memory
- [docs/release.md](docs/release.md): release checklist

## Development

```sh
cargo test --workspace
cargo xtask eval            # detection precision/recall on the generated corpus
cargo xtask bench-stream    # throughput (run with --release)
```

The core crates (`nymize-core`, `nymize-rules`, `nymize-vault`) build for
`wasm32-unknown-unknown` and must not touch the file system or OS. Test
data contains no real or secret-shaped values: the corpus is generated
from templates (`testdata/templates`).

## License

MIT. Includes rules derived from gitleaks (MIT); see
[THIRD_PARTY.md](THIRD_PARTY.md).
