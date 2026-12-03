# Release checklist

Milestone 1 ships as a git tag; users install with
`cargo install --git … --tag vX.Y.Z redact-cli` and the plugin from the
repository's marketplace. Prebuilt binaries come later (see the end).

## Before the first public release

- [ ] Choose the GitHub location and replace `OWNER` everywhere:
      `grep -rn OWNER --exclude-dir=target --exclude-dir=.git .`
      (`Cargo.toml` `repository`, `README.md`, `docs/claude-code.md`, the
      install hint in `plugin/redact/scripts/redact-hook`).
- [ ] Decide the crate name if publishing to crates.io (`redact` is
      taken; the binary stays `redact`).
- [ ] Enable GitHub secret scanning and push protection on the repository.
      The test corpus is generated, so nothing in it should trigger.
- [ ] Set the `marketplace.json` `owner` and the `plugin.json` `author`.

## Every release

1. **Version.** Set the same `X.Y.Z` in:
   - `Cargo.toml` (`[workspace.package] version`)
   - `plugin/redact/.claude-plugin/plugin.json` (`version`)
   - `plugin/redact/scripts/redact-hook` (`want=X.Y`, the CLI versions the
     plugin accepts)

   `cargo test -p redact-cli --test plugin` fails if they disagree.
2. **Gates** (all also run in CI):
   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo check -p redact-core -p redact-rules -p redact-vault --target wasm32-unknown-unknown
   cargo xtask gen-schema --check
   cargo xtask import-gitleaks --check
   cargo xtask eval --check --seeds 50
   cargo deny check
   claude plugin validate --strict plugin/redact
   claude plugin validate --strict .
   ```
3. **Nightly** job green on the release commit (1 GiB memory gate,
   50-seed detection gate); throughput numbers recorded in
   `docs/performance.md` if they changed.
4. **Claude Code.** Note the Claude Code version tested. If the hook API
   changed, re-run the payload capture from Step 1 (`docs/claude-code.md`,
   "Results"), update `testdata/hooks/` and `engines` in `plugin.json`.
5. **Manual end-to-end check** in an interactive session with fake data
   (`docs/claude-code.md`, "End-to-end checks"): blocked prompt and
   `redact:allow`, slash command block (no "Original prompt" echo), denied
   private-key read, `ask` for `cat app.env`, redacted Read and Bash
   output, nothing raw in the session transcript.
6. **Docs.** README install lines point at the new tag; known gaps in
   `docs/threat-model.md` still match what was verified.
7. **Changelog** in the GitHub release notes: detection changes (new or
   changed rules, eval numbers), behavior changes, known gaps.
8. **Tag and push:** `git tag -s vX.Y.Z -m "redact X.Y.Z"`, then
   `git push origin vX.Y.Z`.
9. **Install check from the tag** on a clean machine or container:
   `cargo install --git https://github.com/OWNER/redact --tag vX.Y.Z redact-cli`,
   `/plugin marketplace add OWNER/redact`, `/plugin install redact@redact`,
   one blocked prompt.

## Later: prebuilt releases

Not part of Milestone 1:

- Build with `cargo-dist` for Linux (x86_64, aarch64) and macOS, with a
  shell installer.
- Sign artifacts (Sigstore / GitHub artifact attestations) and publish
  SHA-256 checksums.
- Let the plugin shim offer the installer when `redact` is missing.
