# authcli build, check and release targets (ENGINEERING.md §10).
#
#   make build     bin/authcli for this machine
#   make test      go test -race ./...
#   make vet       go vet ./...
#   make lint      gofmt check + staticcheck
#   make check     every required check: fmt, vet, tidy, test, govulncheck, Base32 call sites, lint
#   make install   build and copy to ~/.local/bin/authcli
#   make dist      the four release binaries in dist/ (darwin, linux × arm64, amd64; CGO_ENABLED=0)
#   make release   dist + authcli_<version>_<os>_<arch>.tar.gz archives + SHA256SUMS
#                  (scripts/release.sh <version> builds this and publishes it as a GitHub release)

BINARY     := authcli
PKG        := ./cmd/authcli
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS    := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
GOFLAGS_BUILD := -trimpath -ldflags "$(LDFLAGS)"
PLATFORMS  := darwin/arm64 darwin/amd64 linux/arm64 linux/amd64
INSTALL_DIR ?= $(HOME)/.local/bin

STATICCHECK_VERSION ?= 2026.2.2
GOVULNCHECK_VERSION ?= v1.11.0
STATICCHECK := go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

export CGO_ENABLED := 0

.DEFAULT_GOAL := build
.PHONY: build test vet fmt fmt-check lint tidy-check vuln base32-check check install dist release clean

build:
	go build $(GOFLAGS_BUILD) -o bin/$(BINARY) $(PKG)

# -race needs cgo, so the test run turns it back on.
test:
	CGO_ENABLED=1 go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(git ls-files '*.go')

fmt-check:
	@out="$$(gofmt -l $$(git ls-files --cached --others --exclude-standard '*.go'))"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

lint: fmt-check
	$(STATICCHECK) ./...

tidy-check:
	@cp go.mod go.mod.tidy-bak; [ -f go.sum ] && cp go.sum go.sum.tidy-bak || true; \
	go mod tidy; \
	diff -q go.mod go.mod.tidy-bak >/dev/null && { [ ! -f go.sum.tidy-bak ] || diff -q go.sum go.sum.tidy-bak >/dev/null; } \
	  && { [ -f go.sum.tidy-bak ] || [ ! -f go.sum ]; }; rc=$$?; \
	mv go.mod.tidy-bak go.mod; if [ -f go.sum.tidy-bak ]; then mv go.sum.tidy-bak go.sum; else rm -f go.sum; fi; \
	if [ $$rc -ne 0 ]; then echo "go mod tidy changes go.mod or go.sum: run it and commit"; exit 1; fi

vuln:
	$(GOVULNCHECK) ./...

# otp.Secret.Base32() may only be called from internal/vault and tests (ENGINEERING.md §7).
base32-check:
	@hits="$$(git grep -n --untracked -e '\.Base32()' -- '*.go' ':!internal/vault/**' ':!internal/otp/**' ':!*_test.go' || true)"; \
	if [ -n "$$hits" ]; then echo ".Base32() called outside internal/vault:"; echo "$$hits"; exit 1; fi

check: fmt-check vet tidy-check test vuln base32-check lint

install: build
	install -d $(INSTALL_DIR)
	install -m 0755 bin/$(BINARY) $(INSTALL_DIR)/$(BINARY)

dist:
	rm -rf dist && mkdir -p dist
	@set -e; for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; \
	  echo "go build $$os/$$arch -> dist/$(BINARY)_$${os}_$${arch}"; \
	  GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_BUILD) -o dist/$(BINARY)_$${os}_$${arch} $(PKG); \
	done

release: dist
	@set -e; cd dist; for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; d=$(BINARY)_$(VERSION)_$${os}_$${arch}; \
	  mkdir -p $$d; cp $(BINARY)_$${os}_$${arch} $$d/$(BINARY); cp ../LICENSE ../README.md $$d/; \
	  tar -czf $$d.tar.gz $$d; rm -rf $$d; \
	done; \
	if command -v sha256sum >/dev/null; then sha256sum *.tar.gz; else shasum -a 256 *.tar.gz; fi > SHA256SUMS; \
	cat SHA256SUMS

clean:
	rm -rf bin dist
