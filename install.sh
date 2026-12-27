#!/bin/sh
# Installs a prebuilt nymize from the GitHub releases.
#
#   curl -fsSL https://raw.githubusercontent.com/nicolas5155/nymize/main/install.sh | sh
#
# Environment:
#   NYMIZE_VERSION      version to install, e.g. 0.2.0 (default: latest)
#   NYMIZE_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#
# The archive is checked against the release's SHA256SUMS. If the GitHub CLI
# (gh) is installed and logged in, its build provenance attestation is verified as well,
# which proves it was built by this repository's release workflow. The macOS
# files are built on the maintainer's Mac from 0.4.0 on and have no attestation:
# for them, only the checksum is checked.

set -eu

repo=nicolas5155/nymize

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64 | Linux-amd64) target=x86_64-unknown-linux-gnu ;;
    Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-gnu ;;
    Darwin-arm64) target=aarch64-apple-darwin ;;
    Darwin-x86_64)
        # An Intel shell on Apple silicon (Rosetta) still gets the native build.
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
            target=aarch64-apple-darwin
        else
            target=x86_64-apple-darwin
        fi
        ;;
    *)
        echo "nymize: no prebuilt binary for $(uname -s) $(uname -m)." >&2
        echo "Build it from source: cargo install --git https://github.com/$repo nymize-cli" >&2
        exit 1
        ;;
esac

version=${NYMIZE_VERSION:-latest}
case $version in
    latest) base=https://github.com/$repo/releases/latest/download ;;
    *) base=https://github.com/$repo/releases/download/v${version#v} ;;
esac
# The macOS files of 0.2 and 0.3 were built, and attested, by GitHub.
case $target-${version#v} in
    *-apple-darwin-0.[23].*) attested=yes ;;
    *-apple-darwin-*) attested=no ;;
    *) attested=yes ;;
esac
dir=${NYMIZE_INSTALL_DIR:-$HOME/.local/bin}
archive=nymize-$target.tar.gz

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() {
    curl --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2"
}

echo "Downloading $archive ($version)"
fetch "$base/$archive" "$tmp/$archive" || {
    echo "nymize: could not download $archive ($version); this release may have no" >&2
    echo "build for your platform. Build it from source: cargo install --git https://github.com/$repo nymize-cli" >&2
    exit 1
}
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"

(
    cd "$tmp"
    grep "  $archive\$" SHA256SUMS > expected || {
        echo "nymize: $archive is not listed in SHA256SUMS" >&2
        exit 1
    }
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c expected >/dev/null
    else
        shasum -a 256 -c expected >/dev/null
    fi
) || {
    echo "nymize: checksum mismatch, nothing installed" >&2
    exit 1
}
echo "Checksum OK"

# `gh attestation` exists from gh 2.49; older versions cannot check it.
if command -v gh >/dev/null 2>&1 && gh attestation --help >/dev/null 2>&1 &&
    gh auth status >/dev/null 2>&1; then
    if gh attestation verify "$tmp/$archive" --repo "$repo" >/dev/null 2>&1; then
        echo "Attestation OK (built by $repo's release workflow)"
    elif [ "$attested" = no ]; then
        echo "No attestation: macOS files are built on the maintainer's Mac, not by GitHub"
    else
        echo "nymize: attestation check failed, nothing installed" >&2
        echo "(run: gh attestation verify $archive --repo $repo)" >&2
        exit 1
    fi
else
    echo "Attestation not checked (needs the GitHub CLI 'gh' 2.49 or later, logged in)"
fi

tar -xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$dir"
cp "$tmp/nymize-$target/nymize" "$dir/nymize.new"
chmod 755 "$dir/nymize.new"
mv "$dir/nymize.new" "$dir/nymize"
echo "Installed $("$dir/nymize" --version) to $dir/nymize"

case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "Add $dir to your PATH to run it as 'nymize'." ;;
esac
