#!/usr/bin/env bash
# Called by the Luna hub's scripts/verify-component.sh (and its pre-push hook).
# Quick run: format, vet, build, race tests. With LUNA_VERIFY_FULL=1: every `make check` target
# (adds tidy, govulncheck, the Base32 call-site check and staticcheck) and the four `make dist` binaries.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${LUNA_VERIFY_FULL:-0}" == 1 ]]; then
  make check build dist
  ls -l dist/
else
  make fmt-check vet build test
fi
