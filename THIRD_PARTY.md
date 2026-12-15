# Third-party material

## gitleaks rules

`crates/nymize-rules/packs/gitleaks.toml` is generated from the gitleaks default
configuration (`third_party/gitleaks/gitleaks.toml`, version pinned in
`third_party/gitleaks/VERSION`) by `cargo xtask import-gitleaks`.
What was imported, changed or skipped is listed in `third_party/gitleaks/IMPORT_REPORT.md`.

gitleaks — https://github.com/gitleaks/gitleaks — Copyright (c) 2019 Zachary Rice.
Licensed under the MIT License; see `third_party/gitleaks/LICENSE`.

## macOS app (Nymize.app)

The app is built with Tauri (MIT or Apache-2.0) and its dependencies, listed
in `apps/desktop/Cargo.lock`. Most are MIT or Apache-2.0. These are under the
Mozilla Public License 2.0 and are used unmodified; their source is
available from crates.io and their repositories:

- `cssparser`, `cssparser-macros`, `selectors`, `dtoa-short`
  (https://github.com/servo/rust-cssparser, https://github.com/servo/stylo)
- `option-ext` (https://github.com/soc/option-ext)

The app bundles the `nymize` command-line tool from this repository.
