#!/bin/sh
# Packs target/TARGET/release/kinko into dist/kinko-OS-ARCH.tar.gz. The name has
# no version, so .../releases/latest/download/NAME always works.
set -eu
cd "$(dirname "$0")/.."
case $1 in
    x86_64-*linux*) name=kinko-linux-x64 ;; aarch64-*linux*) name=kinko-linux-arm64 ;;
    x86_64-*darwin*) name=kinko-macos-x64 ;; aarch64-*darwin*) name=kinko-macos-arm64 ;;
    *) echo "unknown target $1" >&2; exit 1 ;;
esac
mkdir -p "dist/$name"
cp "target/$1/release/kinko" README.md LICENSE "dist/$name/"
tar -C dist -czf "dist/$name.tar.gz" "$name"
rm -r "dist/$name"
