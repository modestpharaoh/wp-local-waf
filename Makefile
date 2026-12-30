.PHONY: all bpf web build build-amd64 build-arm64 build-all-arch wp-plugin version test clean check-ebpf

# Independent single-file version controls (format: vx.x.x)
SERVICE_VERSION := $(shell tr -d '[:space:]' < SERVICE_VERSION)
PLUGIN_VERSION  := $(shell tr -d '[:space:]' < wp-plugin/PLUGIN_VERSION)
PLUGIN_SEMVER   := $(patsubst v%,%,$(PLUGIN_VERSION))

HOST_GOARCH := $(shell go env GOARCH 2>/dev/null || echo amd64)
SERVICE_BIN_AMD64 := bin/wp-local-waf-$(SERVICE_VERSION)-linux-amd64
SERVICE_BIN_ARM64 := bin/wp-local-waf-$(SERVICE_VERSION)-linux-arm64
SERVICE_BIN_HOST  := bin/wp-local-waf-$(SERVICE_VERSION)-linux-$(HOST_GOARCH)
PLUGIN_ZIP        := dist/wp-local-waf-$(PLUGIN_VERSION).zip

CLANG ?= $(shell which clang 2>/dev/null || ls /home/modes/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/clang 2>/dev/null | head -n 1)
LLVM_STRIP ?= $(shell which llvm-strip 2>/dev/null || ls /home/modes/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip 2>/dev/null | head -n 1)
VERSION_PKG := github.com/modestpharaoh/wp-local-waf/internal/version
GO_LDFLAGS  := -s -w -X $(VERSION_PKG).ServiceVersion=$(SERVICE_VERSION)

all: bpf web build-all-arch wp-plugin

version:
	@echo "eBPF/Go Service Version (SERVICE_VERSION):           $(SERVICE_VERSION)"
	@echo "  - linux/amd64: $(SERVICE_BIN_AMD64)"
	@echo "  - linux/arm64: $(SERVICE_BIN_ARM64)"
	@echo "WordPress Plugin Version (wp-plugin/PLUGIN_VERSION): $(PLUGIN_VERSION) -> $(PLUGIN_ZIP)"

bpf:
	@echo "Compiling eBPF/XDP programs (amd64 + arm64) with $(CLANG)..."
	BPF_CLANG="$(CLANG)" BPF_STRIP="$(LLVM_STRIP)" go generate ./internal/firewall/ebpf/...

web:
	@echo "Building embedded Web Dashboard..."
	cd web && npm run build

build-amd64:
	@echo "Building static linux/amd64 binary $(SERVICE_BIN_AMD64)..."
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(SERVICE_BIN_AMD64) ./cmd/wp-local-waf
	@ls -lh $(SERVICE_BIN_AMD64)

build-arm64:
	@echo "Building static linux/arm64 binary $(SERVICE_BIN_ARM64)..."
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(SERVICE_BIN_ARM64) ./cmd/wp-local-waf
	@ls -lh $(SERVICE_BIN_ARM64)

build: build-$(HOST_GOARCH)
	@ln -sf wp-local-waf-$(SERVICE_VERSION)-linux-$(HOST_GOARCH) bin/wp-local-waf
	@ls -lh bin/wp-local-waf

build-all-arch: build-amd64 build-arm64
	@ln -sf wp-local-waf-$(SERVICE_VERSION)-linux-$(HOST_GOARCH) bin/wp-local-waf
	@cd bin && sha256sum wp-local-waf-$(SERVICE_VERSION)-linux-amd64 wp-local-waf-$(SERVICE_VERSION)-linux-arm64 > SHA256SUMS-$(SERVICE_VERSION).txt
	@cat bin/SHA256SUMS-$(SERVICE_VERSION).txt

wp-plugin:
	@echo "Syncing plugin version $(PLUGIN_VERSION) into wp-local-waf.php and packaging $(PLUGIN_ZIP)..."
	@mkdir -p dist
	python3 -c 'import os, re, zipfile; \
		ver = "$(PLUGIN_SEMVER)"; \
		p = "wp-plugin/wp-local-waf/wp-local-waf.php"; \
		txt = open(p, "r", encoding="utf-8").read(); \
		txt = re.sub(r"(?m)^(\s*\*\s*Version:\s*).*$$", r"\g<1>" + ver, txt); \
		txt = re.sub(r"define\(\s*'\''WPLW_VERSION'\'',\s*'\''[^'\'']*'\''\s*\);", "define( '\''WPLW_VERSION'\'', '\''" + ver + "'\'' );", txt); \
		open(p, "w", encoding="utf-8").write(txt); \
		zf = zipfile.ZipFile("$(PLUGIN_ZIP)", "w", zipfile.ZIP_DEFLATED); \
		[zf.write(os.path.join(r, f), os.path.relpath(os.path.join(r, f), "wp-plugin")) for r, _, fs in os.walk("wp-plugin/wp-local-waf") for f in sorted(fs)]; \
		zf.close()'
	@ls -lh $(PLUGIN_ZIP)

test:
	go test -race -v ./...

check-ebpf:
	@echo "Kernel: $$(uname -r)"
	@test -f /sys/kernel/btf/vmlinux && echo "BTF: OK (/sys/kernel/btf/vmlinux)" || echo "BTF: MISSING"
	@echo "Clang: $(CLANG)"
	@echo "Strip: $(LLVM_STRIP)"

clean:
	rm -rf bin/ dist/ web/dist/
