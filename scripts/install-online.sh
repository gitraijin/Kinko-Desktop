#!/bin/sh
# Installs Kinko for the command line (https://raijinhub.com/kinko/) for your user:
#
#   curl -fsSL https://raijinhub.com/kinko/install.sh | sh
#
# It downloads the release for this computer from GitHub and checks it before anything
# is installed: with gpgv or gpg the signature of SHA256SUMS against the RaijinHub release
# key built into this script, without them the sums that raijinhub.com itself has. Then
# it puts the program into ~/.local/bin. The same line updates it.
#
#   sh -s -- --dir DIR       another folder than ~/.local/bin
#   sh -s -- --version 0.1.0 this release instead of the newest
#   sh -s -- --remove        take the program away; your keys stay where they are
#
# The whole script is a function, so a download that breaks off runs nothing.
set -eu

main() {
    repo=gitraijin/Kinko-Desktop
    base=${KINKO_BASE_URL:-https://github.com/$repo/releases}
    site=${KINKO_SITE_URL:-https://raijinhub.com/kinko}
    dir=${HOME:?}/.local/bin version=latest remove=0
    # RaijinHub Releases <raijinhub@proton.me>, also at
    # https://raijinhub.com/assets/raijinhub-release-key.asc
    fpr=774A9E0791652C79EB27EC20CF80DE653E9A3C20
    key="mDMEawX83RYJKwYBBAHaRw8BAQdAzfEwpUuglClMh+fvLu/LW2UaYfeGnm5W4PFuegMUmHq0KFJh
aWppbkh1YiBSZWxlYXNlcyA8cmFpamluaHViQHByb3Rvbi5tZT6ImQQTFgoAQRYhBHdKngeRZSx5
6yfsIM+A3mU+mjwgBQJrBfzdAhsDBQkJZgGABQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJ
EM+A3mU+mjwgYdUA/1A4gBVvFsa11Y7cjyb/UjQNFlMs//v6NajlzDwxcpOaAQCBGpQDkuyNHjJq
wd3WmUvLmD36fQzXRVs47r4ll2h0Dg=="

    while [ $# -gt 0 ]; do
        case $1 in
            --dir) dir=${2:?--dir needs a folder}; shift 2 ;;
            --version) version=${2:?--version needs a number}; version=${version#v}; shift 2 ;;
            --remove) remove=1; shift ;;
            *) die "unknown option $1" ;;
        esac
    done
    if [ "$remove" = 1 ]; then
        [ -x "$dir/kinko" ] || die "there is no kinko in $dir"
        "$dir/kinko" agent uninstall >/dev/null 2>&1 || true
        "$dir/kinko" agent stop >/dev/null 2>&1 || true
        rm -f "$dir/kinko"
        echo "kinko is gone. Your keys are still there, in the folder of Kinko."
        return
    fi

    case $(uname -s) in Linux) os=linux ;; Darwin) os=macos ;; *) die "there is no Kinko for $(uname -s) yet" ;; esac
    case $(uname -m) in x86_64|amd64) arch=x64 ;; aarch64|arm64) arch=arm64 ;; *) die "there is no Kinko for $(uname -m)" ;; esac
    # A shell under Rosetta says x86_64 on an Apple chip.
    if [ "$os" = macos ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then arch=arm64; fi
    command -v curl >/dev/null || die "curl is needed"
    if command -v sha256sum >/dev/null; then sum="sha256sum"; elif command -v shasum >/dev/null; then sum="shasum -a 256"; else die "sha256sum or shasum is needed"; fi

    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    file=kinko-$os-$arch.tar.gz
    if [ "$version" = latest ]; then url=$base/latest/download; else url=$base/download/v$version; fi
    echo "downloading $file ($version) ..."
    get "$url/$file" "$file"
    if command -v gpgv >/dev/null || command -v gpg >/dev/null; then
        get "$url/SHA256SUMS" SHA256SUMS; get "$url/SHA256SUMS.asc" SHA256SUMS.asc
        printf '%s' "$key" | tr -d '\n' | base64 -d > "$tmp/key.gpg" 2>/dev/null || printf '%s' "$key" | tr -d '\n' | base64 -D > "$tmp/key.gpg"
        if command -v gpgv >/dev/null; then
            gpgv --keyring "$tmp/key.gpg" --status-fd 1 "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" > "$tmp/status" 2>/dev/null || true
        else
            mkdir -m 700 "$tmp/gnupg"
            gpg --homedir "$tmp/gnupg" --batch --quiet --import "$tmp/key.gpg" 2>/dev/null || true
            gpg --homedir "$tmp/gnupg" --batch --status-fd 1 --verify "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" > "$tmp/status" 2>/dev/null || true
        fi
        grep -q "^\[GNUPG:\] VALIDSIG $fpr " "$tmp/status" || die "the signature is not valid, nothing was installed"
        echo "the signature is right (RaijinHub release key)"
    else
        [ "$version" = latest ] || die "an older version needs gpg, to check its signature"
        get "$site/SHA256SUMS" SHA256SUMS
        echo "no gpg here: checking with the sums of raijinhub.com"
    fi
    grep " $file\$" "$tmp/SHA256SUMS" > "$tmp/one" || die "$file is not in the list of sums, nothing was installed"
    (cd "$tmp" && $sum -c one >/dev/null 2>&1) || die "the sum of $file is wrong, nothing was installed"
    tar -xzf "$tmp/$file" -C "$tmp"
    new=$tmp/kinko-$os-$arch/kinko
    "$new" --version >/dev/null || die "this kinko does not run here, nothing was installed"

    mkdir -p "$dir"
    # An agent of the old version would not understand the new one.
    if [ -x "$dir/kinko" ]; then "$dir/kinko" agent stop >/dev/null 2>&1 || true; fi
    cp "$new" "$dir/.kinko.new"; chmod 755 "$dir/.kinko.new"; mv -f "$dir/.kinko.new" "$dir/kinko"
    echo "installed: $dir/kinko ($("$dir/kinko" --version))"
    case ":$PATH:" in *":$dir:"*) ;; *) echo "$dir is not in your PATH yet. Add this to your shell's profile:"; echo "  export PATH=\"$dir:\$PATH\"" ;; esac
    echo "start with: kinko account new Main     (or: kinko help)"
}

die() { echo "kinko install: $*" >&2; exit 1; }
get() { curl -fsSL --proto '=https,http' -o "$tmp/$2" "$1" || die "cannot download $1"; }

main "$@"
