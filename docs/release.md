# Release checklist

Milestone 1 ships as a git tag; users install with
`cargo install --git … --tag vX.Y.Z nymize-cli` and the plugin from the
repository's marketplace. Prebuilt binaries come later (see the end).

## Before the first public release

- [x] GitHub location: `nicolas5155/nymize` (`Cargo.toml` `repository`,
      `README.md`, `docs/claude-code.md`, the install hint in
      `plugin/nymize/scripts/nymize-hook`).
- [x] Name: `nymize`. The binary is `nymize`; the crates are `nymize-cli`,
      `nymize-core`, `nymize-rules`, `nymize-vault`, `nymize-platform` and
      `nymize-agent` (all free on crates.io on 2026-12-03). To publish,
      also reserve `nymize` itself.
- [x] Enable GitHub secret scanning and push protection on the repository.
      The test corpus is generated, so nothing in it should trigger.
- [x] `marketplace.json` `owner` and `plugin.json` `author`: `nicolas5155`.

## Every release

1. **Version.** Set the same `X.Y.Z` in:
   - `Cargo.toml` (`[workspace.package] version`, and the `version` of
     each internal crate in `[workspace.dependencies]`; a mismatch stops
     the build)
   - `plugin/nymize/.claude-plugin/plugin.json` (`version`)
   - `plugin/nymize/scripts/nymize-hook` (`want=X.Y`, the CLI versions the
     plugin accepts)

   `cargo test -p nymize-cli --test plugin` fails if they disagree.
2. **Gates** (all also run in CI):
   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo check -p nymize-core -p nymize-rules -p nymize-vault --target wasm32-unknown-unknown
   cargo xtask gen-schema --check
   cargo xtask import-gitleaks --check
   cargo xtask eval --check --seeds 50
   cargo deny check
   claude plugin validate --strict plugin/nymize
   claude plugin validate --strict .
   ```
3. **Nightly** job green on the release commit (1 GiB memory gate,
   50-seed detection gate, 5 minutes of fuzzing per target in `fuzz/`); throughput numbers recorded in
   `docs/performance.md` if they changed.
4. **Claude Code.** Note the Claude Code version tested. If the hook API
   changed, re-run the payload capture from Step 1 (`docs/claude-code.md`,
   "Results"), update `testdata/hooks/` and `engines` in `plugin.json`.
5. **Manual end-to-end check** in an interactive session with fake data
   (`docs/claude-code.md`, "End-to-end checks"): blocked prompt and
   `nymize:allow`, slash command block (no "Original prompt" echo), denied
   private-key read, `ask` for `cat app.env`, redacted Read and Bash
   output, nothing raw in the session transcript.
6. **Docs.** README install lines point at the new tag; known gaps in
   `docs/threat-model.md` still match what was verified.
7. **Changelog** in the GitHub release notes: detection changes (new or
   changed rules, eval numbers), behavior changes, known gaps.
8. **Tag and push:** `git tag -s vX.Y.Z -m "nymize X.Y.Z"`, then
   `git push origin vX.Y.Z`.
9. **Install check from the tag** on a clean machine or container:
   `cargo install --git https://github.com/nicolas5155/nymize --tag vX.Y.Z nymize-cli`,
   `/plugin marketplace add nicolas5155/nymize`, `/plugin install nymize@nymize`,
   one blocked prompt.

## Later: prebuilt releases

Not part of Milestone 1:

- Build with `cargo-dist` for Linux (x86_64, aarch64) and macOS, with a
  shell installer.
- Sign artifacts (Sigstore / GitHub artifact attestations) and publish
  SHA-256 checksums.
- Let the plugin shim offer the installer when `nymize` is missing.
