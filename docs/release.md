# Release checklist

A release is a signed git tag. Pushing it runs the Release workflow
(`.github/workflows/release.yml`), which tests and builds nymize for Linux
x86_64, Linux aarch64 and macOS arm64, attests the archives and uploads them
with `SHA256SUMS` to a **draft** GitHub release. Users install with
`install.sh` (prebuilt) or `cargo install --git … --tag vX.Y.Z nymize-cli`,
and the plugin from the repository's marketplace. v0.1.0 had no prebuilt
binaries.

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

   Then run `cargo update -w` in the root and in `fuzz/` so both lockfiles
   carry the new version (the Release workflow builds with `--locked`).
   `cargo test -p nymize-cli --test plugin` fails if the versions disagree.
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
8. **Dry run** (optional): Actions → Release → Run workflow on `main`
   builds and tests every platform without releasing; the archives are
   kept as workflow artifacts.
9. **Tag and push:** `git tag -s vX.Y.Z -m "nymize X.Y.Z"`, then
   `git push origin vX.Y.Z`. The Release workflow fails if the tag and
   `nymize --version` disagree.
10. **Publish the draft** once the workflow is green: paste the changelog
    into the draft release and publish it. `install.sh` installs the latest
    *published* release.
11. **Install check from the release** on a clean machine or container:
    `curl -fsSL https://raw.githubusercontent.com/nicolas5155/nymize/main/install.sh | sh`
    (with `gh` 2.49+ logged in, so the attestation is checked) and
    `cargo install --git https://github.com/nicolas5155/nymize --tag vX.Y.Z nymize-cli`,
    then `/plugin marketplace add nicolas5155/nymize`,
    `/plugin install nymize@nymize`, one blocked prompt.

## Prebuilt binaries

- Built natively on GitHub's runners: `ubuntu-22.04` (glibc 2.35, so the
  binary runs on most current distributions), `ubuntu-22.04-arm` and
  `macos-latest` (binaries target macOS 11 or newer). Each job runs the
  whole test suite first.
- Archives: `nymize-<target>.tar.gz` with the binary, `LICENSE`,
  `README.md` and `THIRD_PARTY.md`. Names carry no version, so
  `releases/latest/download/…` always points at the newest release.
- Provenance: GitHub artifact attestations (Sigstore), checked by
  `install.sh` when `gh` 2.49 or later is logged in, or by hand with
  `gh attestation verify <archive> --repo nicolas5155/nymize`.
- macOS arm64 runners are sometimes short of capacity: the job is
  cancelled with "not acquired by Runner … after multiple attempts" and
  the draft is not created, since the release job waits for all builds.
  Re-run the failed job (`gh run rerun <run-id> --failed`) until it runs;
  for v0.2.0 that took about 12 hours. Nothing is published meanwhile.
- musl (static) Linux builds work (the dependencies are pure Rust) but are
  slow with musl's allocator: on the dev VM, 1.6–2× slower on one thread,
  and with 4 threads slower than with one (secret-dense logs 2.6 MiB/s vs.
  16.5 MiB/s for glibc). Shipping one needs another global allocator
  (for example mimalloc, a C dependency) for the musl target.
- Not yet: Intel macOS, Windows, musl (static) Linux builds, and package
  managers.
