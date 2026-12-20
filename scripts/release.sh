#!/usr/bin/env bash
# Build and publish an authcli release (ENGINEERING.md §10, plan.md D9).
#
#   scripts/release.sh [--dry-run] <version>      version is semver with a v: v0.1.0
#
# Builds the four static binaries (make dist), packs them as authcli_<version>_<os>_<arch>.tar.gz,
# writes SHA256SUMS and checks it (make release). Without --dry-run it then tags <version> on
# master, pushes the tag and publishes the archives and SHA256SUMS with `gh release create`.
#
# --dry-run builds and checksums everything in dist/ and prints what it would publish. It works on
# any branch and with local changes; a real release needs a clean master equal to origin/master,
# `make check` green, and the release gates of ENGINEERING.md §10 done by hand first (fuzz ≥ 5 min
# per target, a secret scan of the history, AEGIS's N1 sign-off).
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "release: $*" >&2; exit 1; }

DRY=0; VERSION=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option: $1" ;;
    *) [[ -z "$VERSION" ]] || die "unexpected argument: $1"; VERSION="$1"; shift ;;
  esac
done
[[ -n "$VERSION" ]] || die "usage: scripts/release.sh [--dry-run] <version>, e.g. v0.1.0"
[[ "$VERSION" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] \
  || die "version must be semver with a leading v, e.g. v0.1.0 (got $VERSION)"

if [[ "$DRY" == 0 ]]; then
  command -v gh >/dev/null || die "gh is not installed"
  [[ "$(git rev-parse --abbrev-ref HEAD)" == master ]] || die "release from master only"
  [[ -z "$(git status --porcelain)" ]] || die "the working tree has changes; commit or remove them"
  git fetch -q origin master --tags
  [[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/master)" ]] || die "master is not equal to origin/master"
  if git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null; then
    die "tag $VERSION already exists"
  fi
  make check
fi

COMMIT="$(git rev-parse --short HEAD)"
make release VERSION="$VERSION" COMMIT="$COMMIT"

ASSETS=()
for p in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64; do
  [[ -x "dist/authcli_$p" ]] || die "missing binary dist/authcli_$p"
  a="dist/authcli_${VERSION}_$p.tar.gz"
  [[ -f "$a" ]] || die "missing archive $a"
  ASSETS+=("$a")
done
ASSETS+=(dist/SHA256SUMS)
if command -v sha256sum >/dev/null; then
  (cd dist && sha256sum -c --quiet SHA256SUMS)
else
  (cd dist && shasum -a 256 -c --quiet SHA256SUMS)
fi
echo "SHA256SUMS verified."

NOTES="authcli $VERSION ($COMMIT). Static binaries for macOS and Linux, arm64 and amd64.

Install: download the archive for your machine, check it with \`sha256sum -c SHA256SUMS --ignore-missing\`
(macOS: \`shasum -a 256 -c SHA256SUMS --ignore-missing\`), unpack it and put \`authcli\` on your PATH.
On macOS the binary is unsigned: run \`xattr -d com.apple.quarantine authcli\` once. Then \`authcli init\`.
See the README for \`go install\` and shell completions."

if [[ "$DRY" == 1 ]]; then
  echo
  echo "Dry run: nothing tagged or published. A real run would do:"
  echo "  git tag -a $VERSION -m \"authcli $VERSION\" $COMMIT && git push origin $VERSION"
  echo "  gh release create $VERSION --verify-tag --title \"authcli $VERSION\" ${ASSETS[*]}"
  exit 0
fi

git tag -a "$VERSION" -m "authcli $VERSION"
git push origin "$VERSION"
gh release create "$VERSION" --verify-tag --title "authcli $VERSION" --notes "$NOTES" "${ASSETS[@]}"
