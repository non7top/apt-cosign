#!/bin/sh
# License handling for the Go modules linked into the shipped binaries.
#   licenses.sh check          fail if a module has a license outside the allow list
#   licenses.sh save <dir>     write every module's license text into <dir> (must not exist)
# Run it where Go and network access are available (the dev container).
set -eu

cd "$(dirname "$0")/.."

GO_LICENSES=github.com/google/go-licenses@v1.6.0
ALLOWED=Apache-2.0,BSD-2-Clause,BSD-3-Clause,MIT,ISC

run() {
  mode=$1
  shift
  go run "$GO_LICENSES" "$mode" ./cmd/apt-cosign-method ./cmd/apt-cosign-sign --ignore apt-cosign "$@"
}

case "${1:-}" in
  check)
    run check --allowed_licenses="$ALLOWED"
    ;;
  save)
    dest=${2:?usage: licenses.sh save <dir>}
    run save --save_path="$dest"
    # go-licenses skips the standard library, which is linked in too.
    install -D -m 0644 "$(go env GOROOT)/LICENSE" "$dest/go-standard-library/LICENSE"
    # Module cache files are read-only and may be owner-only.
    find "$dest" -type d -exec chmod 0755 {} +
    find "$dest" -type f -exec chmod 0644 {} +
    ;;
  *)
    echo "usage: $0 check | save <dir>" >&2
    exit 2
    ;;
esac
