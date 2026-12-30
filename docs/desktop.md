# nymize for macOS (menu bar app)

Nymize.app cleans text before you paste it into an AI tool, a chat or a
ticket, and puts the original values back in the answer. It is a small menu
bar app around the `nymize` command-line tool, which it bundles: detection,
your configuration, project trust and the encrypted vault work exactly as in
the terminal.

## Install

1. Download `nymize-macos-universal.dmg` from the
   [latest release](https://github.com/nicolas5155/nymize/releases/latest)
   (Apple silicon and Intel, macOS 11 or newer).
2. Open it and drag **Nymize** to **Applications**.
3. Open Nymize from Applications. The app is not signed with an Apple
   Developer ID yet, so macOS stops it the first time:
   - macOS 15 and later: open **System Settings → Privacy & Security**,
     scroll to the message about Nymize and click **Open Anyway**.
   - macOS 14 and earlier: Control-click the app, choose **Open**, then
     **Open** again.

   Or, in a terminal: `xattr -d com.apple.quarantine /Applications/Nymize.app`.

The dmg is built on the maintainer's Mac, not by GitHub Actions, so it has
no build attestation. Its checksum is in the release's `SHA256SUMS`: compare
it with `shasum -a 256 nymize-macos-universal.dmg`. If you need more, build
the app yourself (below).

## Build from source

You can build the app yourself on a Mac (macOS 11 or newer).

One-time setup:

```sh
xcode-select --install                                   # Apple's compilers
curl --proto '=https' -sSf https://sh.rustup.rs | sh     # Rust
cargo install tauri-cli --version 2.11.5 --locked        # Tauri's build tool
```

Then, in a checkout of this repository:

```sh
apps/desktop/build-mac.sh                # for this Mac's chip
apps/desktop/build-mac.sh --universal    # Apple silicon and Intel in one app
apps/desktop/build-mac.sh --dmg          # also make a .dmg (combines with --universal)
apps/desktop/build-mac.sh --release      # maintainer: test, then make the release files
```

The script:

1. Builds the `nymize` CLI from the same checkout and places it where the
   app bundles it. Don't bundle an older released binary: the app needs
   commands added with it, such as `nymize unredact --json`.
2. Builds and ad-hoc signs `Nymize.app`.
3. Runs the app's `--self-test`, which redacts and restores fake text
   through the bundled CLI in a throwaway vault.

It prints where the app is, for example
`apps/desktop/target/release/bundle/macos/Nymize.app`, and the command to
copy it to Applications. The first build takes several minutes; later
ones are much faster.

An app you build yourself isn't marked as downloaded, so macOS opens it
without the **Open Anyway** step.

To build by hand instead, copy `target/release/nymize` to
`apps/desktop/binaries/nymize-<target>` (for example
`nymize-aarch64-apple-darwin`; see `rustc -vV`), then run
`cargo tauri build --bundles app` in `apps/desktop`.

## Menu bar

The icon sits in the menu bar; the app has no Dock icon.

| Item | Shortcut | What it does |
|---|---|---|
| Redact clipboard | ⌃⌥⌘R | Replaces secrets and personal data in the clipboard text with placeholders such as `<EMAIL_1>`. Paste the result. |
| Restore clipboard | ⌃⌥⌘U | Puts the original values back for placeholders this vault knows, e.g. in an AI answer you copied. |
| Open nymize… | | The window (below). |
| Install command line tool… | | Links `~/.local/bin/nymize` to the `nymize` inside the app, for the terminal and the Claude Code plugin. An existing `nymize` installed another way is left alone. |
| Open at login | | Starts Nymize when you log in. |

After an action the menu bar shows `✓ 3` (values replaced), `✓ clean`, or
`↺ 2` (restored) for a few seconds, and the first menu line says what
happened, e.g. "3 values replaced (2 secret, 1 email)". Only counts and
categories are shown, never the values. If the clipboard holds no text (an
image, files), nothing changes.

## Window

- **Input**: paste text, drop a file, or **Open file…**. Files over 2 MiB
  or not UTF-8 are not shown; **Save redacted copy…** writes a cleaned copy
  next to them instead.
- **Redact** (⌘↩): the cleaned text appears under **Output**; each finding
  is listed with its rule, category, severity and a masked preview, and
  highlighted in the input. The same value found several times by the
  same rule is listed once (`×3`); click the row to jump through them;
  **Edit** returns to editing.
- **Ignore…** on a finding, for every occurrence of that value:
  - **This time only**: left as it is in this output; nothing is saved.
    **Undo** replaces it again.
  - **Always (this value)**: never reported again, by the app, the command
    line or the Claude Code plugin. Only the value's SHA-256 is saved, in
    `[safe] hashes` of your nymize config.
  - **Turn off *rule* everywhere**: adds the rule to `disable` in your
    nymize config. For rules that are only noise for you. Not offered for
    your own terms: remove the term instead.
- **Redact selection…** (from v0.5.0): select text nymize missed, such as a
  project or customer name, and click it. In the panel that opens, choose:
  - **This time only**: every place it occurs is replaced in this output.
    Nothing is saved to your config; it is forgotten when the input changes.
  - **Always**: also saved in `[terms]` of your nymize config and hidden from
    then on, everywhere. Unlike ignored values, terms are saved as written,
    because nymize has to find them literally; don't use this for passwords
    or keys: for a token format, create a rule with `nymize rules add`.

  Type something in **Replace with** to choose the placeholder: `project x`
  gives `<PROJECT_X_1>` (letters, digits, at most 32 characters). Without it
  you get `<TERM_1>`. The value is kept in the encrypted vault, so
  **Restore** works. Select whole words: a part of a word is not replaced.

  Tick **Exactly as typed, without < >** to put your text there as it is,
  for example `the client`. With **Always** it is saved in your nymize
  config and used everywhere, by the command line and the Claude Code
  plugin too. **Restore** cannot bring the original back.
- **Your own text for a finding** (from v0.5.0): click the replacement in
  its row, type another text and press Return or **Apply**. It is used for
  every occurrence of that value in this output, also for a value that was
  only a warning. Apply an empty field to go back to the default; Esc
  cancels. Nothing is saved, and it is forgotten when the input changes.
  To keep a text, use **Redact selection…** and **Always**.

  **Restore cannot bring back a value replaced with your own text**: only
  placeholders can be recognised in an answer. The status line says how many
  there are. A text that contains the value, or looks like a placeholder
  (`<EMAIL_1>`), is refused.
- Changes saved to your config, and text redacted this time only, are
  listed above the findings with **Undo** while the window is open. Later, use `nymize safe remove`,
  `nymize terms remove` or `nymize rules enable` (see
  [config.md](config.md#changing-lists-from-the-command-line)).
- **Clear**: empties the input, output and findings and closes the opened
  file, ready for new text. Your settings, the vault and changes saved to
  your config are kept.
- **Restore**: put the original values back into the input text.
- **Copy** / **Save…** the output.
- **Level**: strict, balanced or relaxed for the app; "from config" uses
  your nymize configuration.
- **Project**: a folder whose `.nymize.toml` and vault the app uses. Without
  one, the app works like `nymize` in your home folder: your user
  configuration and the global vault. A file you open or drop uses its own
  folder, so its project's rules and vault apply.
- **Shortcuts**: turn the global shortcuts off if they clash with another
  app.

## Vaults and restoring

Placeholders are stored in the vault of the project (or the global vault)
that redacted the text, encrypted with the key in your login keychain.
**Restore** only knows placeholders from the same vault: restore text from
a project with that project chosen, and text redacted in Claude Code with
the project folder the session ran in. Unknown placeholders are left as
they are and counted. Entries expire after 7 days of disuse by default
(`nymize vault ttl`).

## Settings and data

- App preferences (level, project folder, shortcuts):
  `~/Library/Application Support/dev.nymize.app/settings.json`.
- nymize configuration, vaults and trust: the same as the command-line tool
  (`~/.config/nymize`, `~/.local/share/nymize`), see [config.md](config.md).
- Open at login: a launch agent in `~/Library/LaunchAgents`.

## Privacy

- The app makes no network connections: no updates, no telemetry. Its
  window loads only files from inside the app.
- It reads the clipboard only when you choose Redact or Restore clipboard,
  and writes back only the result.
- It keeps no copy of your text and writes no logs.
- A clipboard manager or Universal Clipboard may already have a copy of
  what you copied before you redacted it.

## Limits

- Not notarized: see Install. Signing and a Homebrew cask are planned.
- Text only: images and PDFs in the clipboard are not scanned.
- Restore needs the vault that redacted the text (see above).

## Manual check (release checklist)

On a Mac, with the dmg from the release:

1. Install as above; the icon appears in the menu bar, no Dock icon.
2. Copy `password=` followed by any 12 random letters and digits; press
   ⌃⌥⌘R; paste: it reads `password=<PASSWORD_1>` and the menu bar showed
   `✓ 1`.
3. Copy that line; press ⌃⌥⌘U; paste: the original line is back.
4. Open nymize…: paste text with an email address, Redact; the finding is
   listed and highlighted; Copy, then Restore gives the original.
5. In the window, paste a few lines with the same email address twice
   and another one once: two rows, one with `×2`. **Ignore… → This time
   only** on the first: both stay in the output, **Undo** replaces them
   again. **Always (this value)**: the row disappears and an Undo line
   appears; Undo brings it back.
6. Select a word in the input that was not found, **Redact selection… →
   This time only**: it is replaced as `<TERM_1>`; Undo brings it back. Do
   it again in the highlighted view, now typing `project x` in the
   panel: `<PROJECT_X_1>`. **Always** does the same and shows a "Saved
   to your nymize config" line; Undo removes it.
   Click the replacement in a finding, type `the client`, Return: the output
   has that text; apply an empty field and the placeholder is back.
7. **Clear**: input, output and findings are empty and the cursor is in the
   input; paste new text and Redact works.
8. Drop a file from a folder with a `.nymize.toml` that sets
   `level = "strict"`: the project's rules apply.
9. Install command line tool…; in a new terminal `nymize --version` prints
   the app's version.
10. Toggle Open at login; log out and in.
