.PHONY: all bpf web build wp-plugin version test clean check-ebpf

# Independent single-file version controls (format: vx.x.x)
SERVICE_VERSION := $(shell tr -d '[:space:]' < SERVICE_VERSION)
PLUGIN_VERSION  := $(shell tr -d '[:space:]' < wp-plugin/PLUGIN_VERSION)
PLUGIN_SEMVER   := $(patsubst v%,%,$(PLUGIN_VERSION))

SERVICE_BIN := bin/wp-local-waf-$(SERVICE_VERSION)
PLUGIN_ZIP  := dist/wp-local-waf-$(PLUGIN_VERSION).zip

CLANG ?= $(shell which clang 2>/dev/null || ls /home/modes/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/clang 2>/dev/null | head -n 1)
LLVM_STRIP ?= $(shell which llvm-strip 2>/dev/null || ls /home/modes/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip 2>/dev/null | head -n 1)
VERSION_PKG := github.com/modestpharaoh/wp-local-waf/internal/version

all: bpf web build wp-plugin

version:
	@echo "eBPF/Go Service Version (SERVICE_VERSION):          $(SERVICE_VERSION) -> $(SERVICE_BIN)"
	@echo "WordPress Plugin Version (wp-plugin/PLUGIN_VERSION): $(PLUGIN_VERSION) -> $(PLUGIN_ZIP)"

bpf:
	@echo "Compiling eBPF/XDP programs with $(CLANG)..."
	BPF_CLANG="$(CLANG)" BPF_STRIP="$(LLVM_STRIP)" go generate ./internal/firewall/ebpf/...

web:
	@echo "Building embedded Web Dashboard..."
	cd web && npm run build

build:
	@echo "Building eBPF/WAF service binary $(SERVICE_BIN) (version $(SERVICE_VERSION))..."
	@mkdir -p bin
	go build -ldflags="-s -w -X $(VERSION_PKG).ServiceVersion=$(SERVICE_VERSION)" -o $(SERVICE_BIN) ./cmd/wp-local-waf
	@ln -sf wp-local-waf-$(SERVICE_VERSION) bin/wp-local-waf
	@ls -lh $(SERVICE_BIN) bin/wp-local-waf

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
