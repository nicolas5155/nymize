#!/usr/bin/env bash
# Add the macOS files made by build-mac.sh --release to the draft release of
# this version, and list them in its SHA256SUMS. Running it again replaces
# them. It does not publish the release.
#
#   apps/desktop/upload-mac.sh
#
# Needs the GitHub CLI (gh), logged in with write access to the repository.
set -euo pipefail

fail() {
    echo "upload-mac.sh: $*" >&2
    exit 1
}

app_dir=$(cd "$(dirname "$0")" && pwd)
dist=$app_dir/target/release-files
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$app_dir/Cargo.toml" | head -1)
tag=v$version
repo=nicolas5155/nymize
files=(nymize-aarch64-apple-darwin.tar.gz nymize-x86_64-apple-darwin.tar.gz nymize-macos-universal.dmg)

command -v gh >/dev/null || fail "the GitHub CLI is missing: https://cli.github.com"
cd "$dist" 2>/dev/null || fail "no release files: run apps/desktop/build-mac.sh --release first"
for f in "${files[@]}"; do
    [ -f "$f" ] || fail "$dist/$f is missing: run apps/desktop/build-mac.sh --release first"
done
# The files must come from the tagged commit: the tag may have moved since.
tagged=$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag^{}" | cut -f1)
[ -n "$tagged" ] || fail "cannot find the signed tag $tag on GitHub"
[ "$(cat COMMIT)" = "$tagged" ] ||
    fail "the files were not built from $tag ($tagged): git fetch --tags --force && git checkout $tag, then build-mac.sh --release"

draft=$(gh release view "$tag" --repo "$repo" --json isDraft -q .isDraft) ||
    fail "there is no draft release $tag yet: wait for the Release workflow"
[ "$draft" = true ] || fail "$tag is already published; its files are not changed"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
gh release download "$tag" --repo "$repo" --pattern SHA256SUMS --dir "$tmp"
{
    grep -v -e '-apple-darwin\.tar\.gz$' -e '  nymize-macos-universal\.dmg$' "$tmp/SHA256SUMS" || true
    shasum -a 256 "${files[@]}"
} >"$tmp/new"
mv "$tmp/new" "$tmp/SHA256SUMS"
gh release upload "$tag" --repo "$repo" --clobber "${files[@]}" "$tmp/SHA256SUMS"
echo "Added to the draft $tag:"
cat "$tmp/SHA256SUMS"
