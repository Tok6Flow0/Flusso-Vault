#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-run}
case "$mode" in run|--verify|--package) ;; *) echo "Usage: $0 [--verify|--package]" >&2; exit 2;; esac
bundle="$PWD/dist/Vault.app"
contents="$bundle/Contents"
# Stop only a previous launch of this checkout. Other apps also use the name Vault.
if [[ "$mode" != --package ]]; then
  pkill -f -x "$contents/MacOS/Vault" 2>/dev/null || true
fi
flags=(-c release)
if [[ "$mode" == --package ]]; then flags+=(--arch arm64 --arch x86_64); fi
swift build "${flags[@]}" --product Vault
bin="$(swift build "${flags[@]}" --show-bin-path)/Vault"
rm -rf "$bundle"
mkdir -p "$contents/MacOS" "$contents/Resources"
cp "$bin" "$contents/MacOS/Vault"
cp Artwork/Info.plist "$contents/"
cp LICENSE "$contents/Resources/"
mkdir "$contents/Resources/Providers"
cp Artwork/Providers/*.png "$contents/Resources/Providers/"
icons="$(mktemp -d)/Vault.iconset"
trap 'rm -rf "$(dirname "$icons")"' EXIT
mkdir "$icons"
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    px=$((size * scale))
    name="icon_${size}x${size}"
    if [[ "$scale" == 2 ]]; then name+="@2x"; fi
    sips -s format png -z "$px" "$px" Artwork/vault.svg --out "$icons/$name.png" >/dev/null
  done
done
iconutil --convert icns "$icons" --output "$contents/Resources/Vault.icns"
codesign --force --options runtime --sign "${VAULT_SIGN_IDENTITY:--}" "$bundle"
codesign --verify --strict --deep "$bundle"
if [[ "$mode" == --package ]]; then
  archive="dist/Vault-macOS-universal.zip"
  ditto -c -k --keepParent --norsrc "$bundle" "$archive"
  shasum -a 256 "$archive"
else
  open -n "$bundle"
  if [[ "$mode" == --verify ]]; then
    sleep 2
    pgrep -f -x "$contents/MacOS/Vault" >/dev/null
  fi
fi
