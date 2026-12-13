#!/bin/sh
# Install from source until a signed release is available.
set -eu

fail() { printf '%s\n' "lockjaw: $*" >&2; exit 1; }

command -v go >/dev/null 2>&1 || fail 'install Go 1.27 or newer, then retry'
dest=${LOCKJAW_BIN_DIR:-"$HOME/.local/bin"}
case "$dest" in
  /*) ;;
  *) fail 'LOCKJAW_BIN_DIR must be an absolute path' ;;
esac
ref=${LOCKJAW_REF:-main}
if [ "$ref" != main ]; then
  case "$ref" in *[!0-9a-f]*) fail 'LOCKJAW_REF must be main or a full commit SHA' ;; esac
  [ "${#ref}" -eq 40 ] || fail 'LOCKJAW_REF must be main or a full commit SHA'
fi

mkdir -p "$dest"
target=$dest/lockjaw
[ ! -d "$target" ] && [ ! -L "$target" ] || fail "refusing to replace directory or symlink at $target"
work=$(mktemp -d "$dest/.lockjaw.XXXXXXXX")
trap 'rm -f "$work/lockjaw"; rmdir "$work"' EXIT
trap 'exit 1' HUP INT TERM
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
unset AZURE_DEVOPS_EXT_PAT SYSTEM_ACCESSTOKEN AZDO_PERSONAL_ACCESS_TOKEN
unset AZURE_DEVOPS_TOKEN AZURE_DEVOPS_PAT AZDO_PAT ADO_PAT ADO_TOKEN
GOWORK=off GOBIN="$work" CGO_ENABLED=0 go install -trimpath "github.com/Excoriate/lockjaw/cmd/lockjaw@$ref"
"$work/lockjaw" version
mv -f "$work/lockjaw" "$target"
printf 'Installed %s\n' "$target"
case ":${PATH}:" in
  *":$dest:"*) ;;
  *) printf 'Add %s to PATH to run lockjaw from your shell.\n' "$dest" ;;
esac
