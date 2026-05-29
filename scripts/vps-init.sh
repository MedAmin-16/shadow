#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# Shadow Twin — VPS Initialization Script
# Run this once on a fresh VPS after cloning the repository.
#
# Prerequisites:
#   - Node.js 20+    (curl -fsSL https://deb.nodesource.com/setup_20.x | bash -)
#   - PostgreSQL 15+ (apt install postgresql)
#   - .env file      (cp .env.example .env && nano .env)
#
# Usage:
#   chmod +x scripts/vps-init.sh
#   sudo bash scripts/vps-init.sh
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║        Shadow Twin — VPS Initialization              ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ── 1. Check .env ────────────────────────────────────────────────
info "Checking .env file…"
if [[ ! -f ".env" ]]; then
  error ".env not found. Run: cp .env.example .env && nano .env"
fi

# shellcheck disable=SC1091
set -a; source .env; set +a

[[ -z "${DATABASE_URL:-}" ]]    && error "DATABASE_URL is not set in .env"
[[ -z "${SESSION_SECRET:-}" ]]  && error "SESSION_SECRET is not set in .env"
[[ -z "${ENCRYPTION_KEY:-}" ]]  && error "ENCRYPTION_KEY is not set in .env"
[[ "${#ENCRYPTION_KEY}" -ne 32 ]] && warn "ENCRYPTION_KEY should be exactly 32 characters (got ${#ENCRYPTION_KEY})"
ok ".env loaded"

# ── 2. Node.js version ───────────────────────────────────────────
info "Checking Node.js…"
NODE_VER=$(node -e "process.stdout.write(process.version)" 2>/dev/null || echo "not found")
MAJOR=$(echo "$NODE_VER" | sed 's/v//;s/\..*//')
if [[ "$MAJOR" -lt 20 ]]; then
  error "Node.js 20+ required. Found: $NODE_VER"
fi
ok "Node.js $NODE_VER"

# ── 3. Install npm dependencies ───────────────────────────────────
info "Installing npm dependencies…"
npm ci --omit=dev 2>&1 | tail -5
ok "Dependencies installed"

# ── 4. Push database schema (creates all 37 tables) ──────────────
info "Pushing database schema (all 37 tables)…"
echo "   Target: ${DATABASE_URL%%@*}@…"

if npm run db:push 2>&1 | tee /tmp/db-push.log | grep -q "No changes detected\|All changes applied"; then
  ok "Database schema is up-to-date"
elif grep -q "error\|Error\|ERROR" /tmp/db-push.log; then
  echo "--- db:push output ---"
  cat /tmp/db-push.log
  error "Database push failed. Check DATABASE_URL and that PostgreSQL is running."
else
  ok "Database schema applied"
fi

# ── 5. Seed admin user ────────────────────────────────────────────
echo ""
info "Admin user setup…"
if [[ -z "${ADMIN_EMAIL:-}" ]]; then
  warn "ADMIN_EMAIL not set — skipping admin seed. Set it and run: tsx scripts/seed-admin.ts"
else
  echo -n "   Enter admin password (will not echo): "
  read -rs ADMIN_PASS
  echo ""
  export ADMIN_EMAIL ADMIN_PASS
  if npx tsx scripts/seed-admin.ts; then
    ok "Admin user seeded: ${ADMIN_EMAIL}"
  else
    warn "Admin seed failed — you can run it manually: ADMIN_EMAIL=... ADMIN_PASS=... npx tsx scripts/seed-admin.ts"
  fi
fi

# ── 6. Build for production ───────────────────────────────────────
info "Building production bundle…"
if npm run build 2>&1 | tail -5; then
  ok "Production build complete (dist/)"
else
  warn "Build failed — you can run it manually: npm run build"
fi

# ── 7. Redis check ────────────────────────────────────────────────
echo ""
info "Redis check…"
if [[ -n "${REDIS_URL:-}" ]]; then
  REDIS_HOST_PARSED=$(echo "$REDIS_URL" | sed 's|redis://||;s|:.*||')
  if redis-cli -u "$REDIS_URL" ping 2>/dev/null | grep -q "PONG"; then
    ok "Redis connected — BullMQ queue active (31 agents)"
  else
    warn "Redis not reachable at $REDIS_URL — agents will run in-process"
  fi
else
  warn "REDIS_URL not set — agents will run in-process (functional but single-threaded)"
fi

# ── 8. Systemd service ────────────────────────────────────────────
echo ""
info "Creating systemd service…"
SERVICE_FILE="/etc/systemd/system/shadowtwin.service"
NODE_BIN=$(which node)
APP_DIR="$ROOT_DIR"

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Shadow Twin Cybersecurity Platform
After=network.target postgresql.service

[Service]
Type=simple
User=$USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$NODE_BIN dist/index.cjs
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=shadowtwin

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable shadowtwin
ok "Systemd service created: shadowtwin.service"

# ── 9. Summary ────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║                   Setup Complete!                    ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
echo "  Start now:     systemctl start shadowtwin"
echo "  View logs:     journalctl -u shadowtwin -f"
echo "  Check status:  systemctl status shadowtwin"
echo "  Queue health:  curl http://localhost:${PORT:-5000}/api/queue/status"
echo ""
echo "  Security tools (optional):"
echo "    bash scripts/install-tools.sh"
echo ""
