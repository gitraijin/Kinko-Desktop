#!/usr/bin/env bash
# Takes the archives of a green build from GitHub, checks and signs them for a release:
#   GNUPGHOME=... SIGN_PASSFILE=... scripts/release.sh RUN-ID
# Leaves them in dist/ with SHA256SUMS and SHA256SUMS.asc.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=gitraijin/Kinko-Desktop key=774A9E0791652C79EB27EC20CF80DE653E9A3C20
rm -rf dist; mkdir dist
[[ $(gh run view "$1" -R $repo --json conclusion -q .conclusion) == success ]] || { echo "this build is not green" >&2; exit 1; }
[[ $(gh run view "$1" -R $repo --json headSha -q .headSha) == $(gh api repos/$repo/commits/main -q .sha) ]] || { echo "this build is not of main" >&2; exit 1; }
gh run download "$1" -R $repo -D dist/run
mv dist/run/*/*.tar.gz dist/; rm -r dist/run
for name in linux-x64 linux-arm64 macos-x64 macos-arm64; do tar -tzf dist/kinko-$name.tar.gz "kinko-$name/kinko" >/dev/null; done
cp scripts/install-online.sh dist/install.sh
cd dist
sha256sum kinko-*.tar.gz install.sh > SHA256SUMS
gpg ${SIGN_PASSFILE:+--pinentry-mode loopback --passphrase-file "$SIGN_PASSFILE"} --batch --yes --local-user $key --armor --detach-sign -o SHA256SUMS.asc SHA256SUMS
ls -l
