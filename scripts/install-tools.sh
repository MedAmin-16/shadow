#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# Shadow Twin — Security Tool Installer (VPS)
# Installs nuclei, subfinder, dalfox, sqlmap into /usr/local/bin
# Run as root (or with sudo) on a fresh Debian/Ubuntu VPS.
#
# Usage: sudo bash scripts/install-tools.sh
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'
info() { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()   { echo -e "${GREEN}[OK]${NC}    $*"; }

INSTALL_DIR="/usr/local/bin"
GO_VERSION="1.22.0"
ARCH="amd64"

# ── Go (required for nuclei, subfinder, dalfox) ───────────────────
info "Installing Go ${GO_VERSION}…"
if ! go version 2>/dev/null | grep -q "go${GO_VERSION}"; then
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" -o /tmp/go.tar.gz
  rm -rf /usr/local/go
  tar -C /usr/local -xzf /tmp/go.tar.gz
  export PATH="/usr/local/go/bin:$PATH"
  echo 'export PATH="/usr/local/go/bin:$PATH"' >> /etc/profile.d/go.sh
fi
ok "Go $(go version)"

export GOPATH="/tmp/gopath"
export PATH="/usr/local/go/bin:$GOPATH/bin:$PATH"

# ── Nuclei (vulnerability scanner) ───────────────────────────────
info "Installing nuclei…"
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
cp "$GOPATH/bin/nuclei" "$INSTALL_DIR/"
ok "nuclei $(nuclei -version 2>&1 | head -1)"

# ── Subfinder (subdomain discovery) ──────────────────────────────
info "Installing subfinder…"
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
cp "$GOPATH/bin/subfinder" "$INSTALL_DIR/"
ok "subfinder $(subfinder -version 2>&1 | head -1)"

# ── Dalfox (XSS scanner) ─────────────────────────────────────────
info "Installing dalfox…"
go install github.com/hahwul/dalfox/v2@latest
cp "$GOPATH/bin/dalfox" "$INSTALL_DIR/"
ok "dalfox $(dalfox version 2>&1 | head -1)"

# ── SQLMap (SQL injection) ────────────────────────────────────────
info "Installing sqlmap…"
apt-get install -y sqlmap 2>/dev/null || {
  pip3 install sqlmap 2>/dev/null || {
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap
    ln -sf /opt/sqlmap/sqlmap.py "$INSTALL_DIR/sqlmap"
    chmod +x "$INSTALL_DIR/sqlmap"
  }
}
ok "sqlmap $(sqlmap --version 2>&1 | head -1)"

# ── assetfinder ───────────────────────────────────────────────────
info "Installing assetfinder…"
go install github.com/tomnomnom/assetfinder@latest
cp "$GOPATH/bin/assetfinder" "$INSTALL_DIR/"
ok "assetfinder installed"

echo ""
echo "All security tools installed to ${INSTALL_DIR}"
echo "Set in .env:  TOOLS_BIN_DIR=${INSTALL_DIR}"
