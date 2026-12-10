#!/usr/bin/env bash
# Writes testdata/compat/<tag>.bin: the payload krakend-audit <tag> builds from
# testdata/compat/config.json. It runs in a throwaway Go module pinned to that
# tag (and to the lura version the tag requires), so nothing here touches this
# module's go.mod.
#
# Usage: testdata/compat/gen/gen.sh <tag> [workdir]
set -euo pipefail

tag="$1"
here="$(cd "$(dirname "$0")" && pwd)"
compat="$(dirname "$here")"
work="${2:-$(mktemp -d)}"

case "$tag" in
  v0.0.* | v0.1.* | v0.2.*) module=github.com/krakendio/krakend-audit; tmpl=main_lura2.go.tmpl ;;
  v0.*) module=github.com/krakend/krakend-audit; tmpl=main_lura2.go.tmpl ;;
  v2.*) module=github.com/krakend/krakend-audit/v2; tmpl=main_lura3.go.tmpl ;;
  *) echo "unsupported tag $tag" >&2; exit 2 ;;
esac

# krakend-ce v2.2.x and v2.3.x (krakend-audit v0.0.1 and v0.0.2) mapped
# qos/ratelimit/* to the juju rate limit namespaces.
flags=()
case "$tag" in
  v0.0.1 | v0.0.2) flags=(-juju) ;;
esac

mkdir -p "$work"
cd "$work"
rm -f go.mod go.sum main.go
go mod init compatgen >/dev/null 2>&1
go get "$module@$tag"
sed "s#AUDIT_MODULE#$module#" "$here/$tmpl" > main.go
go mod tidy
go run . "${flags[@]}" "$compat/config.json" "$compat/$tag.bin"
echo "wrote $compat/$tag.bin with $(grep -E "$module |luraproject/lura" go.mod | xargs)"
