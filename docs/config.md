# Configuration

## Files and layers

| Layer | File | Notes |
|---|---|---|
| Built-in | rule packs compiled into `nymize` | `secrets`, `cloud`, `gitleaks`, `pii-common` (on by default); `pii-us`, `pii-de` (opt-in) |
| User | `~/.config/nymize/config.toml` (`$XDG_CONFIG_HOME`, or `NYMIZE_CONFIG_DIR`) | Ignored with `--no-user-config` |
| Extra | `--config FILE` | Applied after the user file |
| Project | `.nymize.toml` at the project root | See [trust](#project-files-and-trust) |

Later layers override earlier ones. The project root is the nearest
ancestor directory that contains `.nymize.toml` or `.git`.

`nymize config show` prints the effective settings and the file each one
comes from. `nymize config schema` prints the JSON schema. With the
schema saved somewhere, a first-line comment such as
`#:schema ./nymize-config.v1.json` gives completion and checking in
editors that use Taplo (Even Better TOML).

Every file must start with `version = 1`. Unknown keys are errors.
Errors point at the place: `.nymize.toml:23:11: rule "acme-api-token":
invalid pattern: unclosed group`.

## Example

```toml
version = 1

level = "balanced"                     # strict | balanced | relaxed
packs = ["secrets", "cloud", "gitleaks", "pii-common"]
disable = ["gitleaks.generic-api-key"]

[levels]
cli = "balanced"                       # `nymize` on the command line
agent = "strict"                       # AI tool hooks (Claude Code)
[[levels.paths]]
glob = "**/*.log"
level = "strict"

[vault]
enabled = true
ttl = "7d"                             # since last use; "0" = forever

[terms]                                # literal values, always hidden
values = ["Project Nightingale", "acme-billing-internal"]
files = ["~/.config/nymize/terms.txt"] # one value per line
case_sensitive = false
label = "TERM"                         # → <TERM_1>
# From v0.5.0 a value can have its own name (→ <PROJECT_X_1>):
# values = [{ value = "Larkspur", label = "PROJECT_X" }, "acme-billing-internal"]
# or a fixed text instead of a placeholder (`nymize unredact` cannot undo it):
# values = [{ value = "Larkspur", replace = "the garden project" }]
severity = "high"

[keys]                                 # extra key names whose values are secret
names = ["x-internal-auth", "session_secret"]

[[rules]]
id = "acme-api-token"
description = "ACME internal API token"
category = "secret"
severity = "high"
pattern = '''\b(acme_(?:live|test)_)([A-Za-z0-9]{32})\b'''
secret_group = 2                       # only this group is replaced: acme_live_<ACME_TOKEN_1>
keywords = ["acme_live_", "acme_test_"]
min_entropy = 3.2
placeholder = "ACME_TOKEN"
paths = ["**", "!**/fixtures/**"]
[rules.tests]
match = ["token=acme_live_{{gen:alnum32}}"]
no_match = ["acme_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"]

[safe]
hashes = ["sha256:…"]                  # written by `nymize:allow-always`
regexes = ['''@example\.(com|org)$''']
paths = ["tests/fixtures/**"]
[[safe.rules]]
rule = "ip.v4"
regexes = ['''^10\.0\.0\.1$''']
```

## Top-level keys

| Key | Type | Meaning |
|---|---|---|
| `version` | `1` | Required. |
| `level` | level | Default inspection level. Default `balanced`. |
| `packs` | list | Built-in packs to enable. The last file that sets it wins. Default: `secrets`, `cloud`, `gitleaks`, `pii-common`. Opt-in: `pii-us` (SSN, ITIN), `pii-de` (tax ID, ID card number). |
| `disable` | list | Rule ids to turn off (`nymize rules list` shows ids). |
| `[levels]` | table | `cli`, `agent`: level per client. `[[levels.paths]]`: `glob` + `level`. |
| `[vault]` | table | `enabled` (default `true`), `ttl` (default `"7d"`; `"12h"`, `"30m"`, `"0"`). |
| `[terms]` | table | `values`, `files`, `case_sensitive` (default `false`), `label` (default `TERM`), `severity` (default `high`). |
| `[keys]` | table | `names`: extra key names, matched as whole names (`x-internal-auth: …`). |
| `[[rules]]` | list | New rules, or overrides of existing rules by `id`. |
| `[safe]` | table | Values that are never reported. |

## Levels and actions

The level is taken from, in order: `--level` > the last matching
`[[levels.paths]]` glob (for files, or `--path-hint` on stdin) > the
client level (`[levels] cli` / `agent`) > `level` > `balanced`.

Each finding has a **severity** and a **confidence**. The level turns
them into an action:

| Level | Critical (high / medium / low conf.) | High | Medium | Low |
|---|---|---|---|---|
| strict | block / block / block | block / redact / ask | redact / redact / ask | redact / redact / warn |
| balanced | block / block / ask | redact / redact / warn | redact / warn / warn | warn / warn / allow |
| relaxed | block / block / ask | redact / warn / allow | warn / allow / allow | allow / allow / allow |

Critical findings (private keys, cloud credentials) never drop below the
balanced row, whatever the level. Only a safe-list entry skips them.

What the actions mean:

| Action | `nymize` | `nymize scan` | Claude Code prompt | Claude Code tool output |
|---|---|---|---|---|
| block | replaced | reported, exit 1 | blocked; only the cleaned copy can be sent | replaced (reads denied up front) |
| ask | replaced | reported, exit 1 | blocked; resend with `nymize:allow ` | replaced (reads ask up front) |
| redact | replaced | reported, exit 1 | blocked; resend with `nymize:allow ` | replaced |
| warn | kept, noted on stderr | reported, exit 0 | sent, with a note | kept, with a note |
| allow | kept | not reported | sent | kept |

`nymize scan --fail-on warn` makes warnings fail too.

Default severities: critical for private keys and cloud credentials;
high for API tokens, credit cards, IBANs, national IDs and terms; medium for emails,
phone numbers, public IPs and generic `key=value` secrets; low for
private IPs, certificates and home-directory paths.

## Rules

A new rule needs `id`, `category`, `severity` and `pattern`.

| Field | Meaning |
|---|---|
| `id` | Unique id. Reusing a built-in id overrides fields of that rule. |
| `description` | Shown by `nymize rules list` and `explain`. |
| `category` | `secret`, `cloud`, `private_key`, `certificate`, `email`, `phone`, `credit_card`, `iban`, `ip`, `national_id`, `term`, `path`, `generic`. |
| `severity` | `low`, `medium`, `high`, `critical`. |
| `confidence` | `low`, `medium`, `high` (default `high`). |
| `pattern` | Rust [`regex`](https://docs.rs/regex) syntax, matched on bytes. Linear time: no look-around or back-references. Use `(?i)` for case-insensitive. |
| `secret_group` | Capture group that holds the secret (default 0: the whole match). Only that part is replaced. |
| `keywords` | Case-insensitive strings; the regex only runs on input that contains one. Strongly recommended for speed. |
| `min_entropy` | Minimum Shannon entropy (bits per byte) of the secret. |
| `validator` | `luhn`, `card` (Luhn plus card shape), `iban`, `jwt`, `ssn`, `itin`, `de-tax-id`, `de-id-card` or `none`. A failing value is dropped. |
| `placeholder` | Label: `OPENAI_KEY` → `<OPENAI_KEY_1>`. `[A-Z][A-Z0-9_]*`, at most 32 characters. |
| `formatter` | `plain` (default), `email`, `ipv4`, `ipv6`, `url-cred`: keep part of the shape (`<EMAIL_1>@gmail.com`, `10.0.1.<IP_1>`). |
| `paths` | Globs where the rule applies; `!glob` excludes. |
| `supersedes` | Rule ids this rule wins against on overlapping text. |
| `[rules.tests]` | `match` / `no_match` examples, run by `nymize rules test`. `{{gen:alnum32}}` and similar expand to generated fake data, so no real secrets go in the file. |

`nymize rules add` builds a rule from a sample you type (not echoed): it
suggests a pattern, keyword and severity, writes a generated test case
(never your sample) and shows the TOML before saving it.

## Safe list

Values listed here are never reported:

| Key | Meaning |
|---|---|
| `hashes` | `sha256:<hex>` of the exact value. `nymize:allow-always` in Claude Code adds these to the user file. |
| `regexes` | A finding is dropped if its value matches. |
| `paths` | Files (globs) that are never scanned for findings. |
| `[[safe.rules]]` | Per rule: `rule` id with `regexes`, `stopwords` (substring), `hashes`, `paths`. |

### Changing lists from the command line

These commands edit your user config (or, with `--project`, the
project's `.nymize.toml`) and keep its comments and layout. Values come
from stdin, one per line (`-0`: separated by NUL bytes), or are typed
hidden on a terminal, so they never appear in your shell history or in
process listings. Nothing prints them.

| Command | Changes |
|---|---|
| `nymize safe add` / `remove` | `[safe] hashes`: stores the SHA-256 of each value, not the value. |
| `nymize terms add` / `remove` | `[terms] values`: stored as written (terms are matched literally). In a committed `.nymize.toml`, everyone with the repository can read them, so the default is your user config. `add --label PROJECT_X` gives the values their own placeholder name, `add --replace "the client"` a fixed text that `nymize unredact` cannot undo (both from v0.5.0; earlier versions stop with a config error when they read such an entry). |
| `nymize rules disable ID…` / `enable ID…` | `disable`. |

A project file's `[safe]` and `disable` entries apply only after
`nymize trust` (see below). With `--json`, each command prints
`{"version": 1, "file": …, "changed": …, "total": …}`. The Mac app uses
these commands for its Ignore and Redact selection actions.

To hide a value in one run only, without saving it, pass `--extra-terms`:
the first line of stdin is a JSON list of values, the text follows.

```sh
printf '%s\n' '[{"value":"Larkspur","label":"PROJECT_X"},"Bluebell"]' "$text" | nymize --extra-terms
```

Documentation values (AWS `…EXAMPLE` keys, RFC 5737 IP ranges, RFC 2606
domains, 555-01xx phone numbers, published test card numbers) are
already treated as examples. Card, phone, national ID and IBAN matches
that are only one piece of a longer identifier are skipped too: the digit
groups of a UUID, a hex ID, or a name such as `session-0000000000000000.scope`
in a log line (`nymize explain` lists them as "part of a longer ID").

## Project files and trust

A `.nymize.toml` can be committed so a team shares rules and terms. A
project file may **add** rules and terms and make things **stricter**
without any confirmation. Settings that **weaken** protection are
ignored until you run `nymize trust` in that project:

- `disable` entries and any `[safe]` entry;
- `packs` that leave out a default pack;
- a `level` or `[levels]` value lower than what applies without the file;
- `[terms]` with a lower `severity` or `case_sensitive = true`;
- terms with `replace` (until trusted, they get a placeholder);
- overrides of existing rules that lower severity or confidence, or change
  `category`, `pattern`, `keywords`, `min_entropy`, `validator`,
  `secret_group`, `formatter`, `paths`, or add `supersedes`.

`nymize trust --show` lists them. `nymize trust` asks, then records the
file's path and SHA-256 in `~/.local/share/nymize/trust.toml`. Any change
to the file makes it untrusted again. `nymize trust --revoke` removes the
record. The Claude Code plugin says at session start when a project has
untrusted settings.

## Vault

Placeholders are kept in an encrypted vault per project (outside a
project: `global`), so the same value gets the same placeholder and
`nymize unredact` can restore it. See [privacy.md](privacy.md) for the
format and key handling.

```sh
nymize vault status        # which vault, how many entries, where the key is
nymize vault ttl 30d       # keep unused entries for 30 days
nymize vault clear         # delete this project's vault
```

`[vault] enabled = false` or `--no-vault` keeps placeholders for one run
only; the output cannot be unredacted.

## Environment variables

| Variable | Effect |
|---|---|
| `NYMIZE_CONFIG_DIR` | Replaces `~/.config/nymize`. |
| `NYMIZE_DATA_DIR` | Replaces `~/.local/share/nymize` (vaults, key file, trust store, plugin state). |
| `NYMIZE_NO_KEYCHAIN` | Same as `--no-keychain`: use the key file, never the OS keychain. |
| `NYMIZE_NO_CLIPBOARD` | The Claude Code hooks do not copy cleaned prompts to the clipboard. |
