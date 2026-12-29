GO ?= go
SHIM_DIR := internal/shim/embed
SHIM_AMD64 := $(SHIM_DIR)/cohotfs-shim-linux-amd64
SHIM_ARM64 := $(SHIM_DIR)/cohotfs-shim-linux-arm64

.PHONY: all build-shim build build-dev test test-race vet clean

all: build

build-shim:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -o $(SHIM_AMD64) ./cmd/cohotfs-shim
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -o $(SHIM_ARM64) ./cmd/cohotfs-shim

build: build-shim
	$(GO) build -tags embed_shim -o cohotfs ./cmd/cohotfs

build-dev:
	$(GO) build -o cohotfs ./cmd/cohotfs

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

clean:
	rm -f cohotfs cohotfs.exe cohotfs-shim $(SHIM_AMD64) $(SHIM_ARM64)
