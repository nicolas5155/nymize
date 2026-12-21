#!/usr/bin/env bash
# Build Nymize.app from this checkout, on a Mac.
#
#   apps/desktop/build-mac.sh              # for this Mac's chip
#   apps/desktop/build-mac.sh --universal  # Apple silicon and Intel in one app
#   apps/desktop/build-mac.sh --dmg        # also make a .dmg (combine freely)
#
# Needs the Xcode command line tools, Rust (rustup) and the Tauri CLI:
#   cargo install tauri-cli --version 2.11.5 --locked
# The bundled nymize is built from the same checkout, so the app and its CLI
# always match. The app is signed ad hoc, like the release build.
set -euo pipefail

universal=false
bundles=app
for arg in "$@"; do
    case $arg in
        --universal) universal=true ;;
        --dmg) bundles=app,dmg ;;
        -h | --help)
            sed -n '2,11s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        *)
            echo "build-mac.sh: unknown option $arg (try --help)" >&2
            exit 2
            ;;
    esac
done

fail() {
    echo "build-mac.sh: $*" >&2
    exit 1
}

[ "$(uname -s)" = Darwin ] || fail "Nymize.app can only be built on macOS"
command -v cargo >/dev/null || fail "Rust is not installed: https://rustup.rs"
command -v lipo >/dev/null || fail "the Xcode command line tools are missing: run xcode-select --install"
cargo tauri --version >/dev/null 2>&1 ||
    fail "the Tauri CLI is missing: cargo install tauri-cli --version 2.11.5 --locked"

root=$(cd "$(dirname "$0")/../.." && pwd)
app_dir=$root/apps/desktop
bins=$app_dir/binaries
mkdir -p "$bins"

if $universal; then
    targets=(aarch64-apple-darwin x86_64-apple-darwin)
    rustup target add "${targets[@]}" >/dev/null
    for t in "${targets[@]}"; do
        echo "==> nymize CLI for $t"
        cargo build --release --locked -p nymize-cli --target "$t" --manifest-path "$root/Cargo.toml"
        cp "$root/target/$t/release/nymize" "$bins/nymize-$t"
    done
    lipo -create -output "$bins/nymize-universal-apple-darwin" \
        "$bins/nymize-aarch64-apple-darwin" "$bins/nymize-x86_64-apple-darwin"
    target_args=(--target universal-apple-darwin)
    out=$app_dir/target/universal-apple-darwin/release/bundle
else
    host=$(rustc -vV | sed -n 's/^host: //p')
    echo "==> nymize CLI for $host"
    cargo build --release --locked -p nymize-cli --manifest-path "$root/Cargo.toml"
    cp "$root/target/release/nymize" "$bins/nymize-$host"
    target_args=()
    out=$app_dir/target/release/bundle
fi

echo "==> Nymize.app ($bundles)"
(cd "$app_dir" && cargo tauri build ${target_args[@]+"${target_args[@]}"} --bundles "$bundles")

app=$out/macos/Nymize.app
"$app/Contents/MacOS/nymize-desktop" --self-test

echo
echo "Built $app"
if [ "$bundles" = app,dmg ]; then
    ls "$out"/dmg/*.dmg
fi
echo "Install it with:"
echo "  rm -rf /Applications/Nymize.app && cp -R \"$app\" /Applications/"
