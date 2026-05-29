#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ShadowTwin — Local Deployment Orchestrator
# Usage: ./deploy.sh [--with-redis] [--no-cache]
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${CYAN}[DEPLOY]${NC} $*"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $*"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $*"; }
fail() { echo -e "${RED}[ FAIL ]${NC} $*"; exit 1; }

echo -e "${BOLD}"
echo "  ╔══════════════════════════════════════╗"
echo "  ║   ShadowTwin Deployment Orchestrator ║"
echo "  ╚══════════════════════════════════════╝"
echo -e "${NC}"

# ── Argument parsing ──────────────────────────────────────────────────────────
WITH_REDIS=false
NO_CACHE=""
for arg in "$@"; do
  case $arg in
    --with-redis) WITH_REDIS=true ;;
    --no-cache)   NO_CACHE="--no-cache" ;;
  esac
done

COMPOSE_PROFILES=""
if $WITH_REDIS; then
  COMPOSE_PROFILES="--profile with-redis"
  log "Redis sidecar: ENABLED"
fi

# ── Pre-flight checks ─────────────────────────────────────────────────────────
log "Running pre-flight checks…"

command -v docker        &>/dev/null || fail "Docker not found in PATH"
command -v docker-compose &>/dev/null || fail "docker-compose not found in PATH"

[[ -f ".env" ]] || warn ".env file not found — container will use environment variables"
[[ -f "docker-compose.yml" ]] || fail "docker-compose.yml not found"

ok "Pre-flight checks passed"

# ── Tear down ─────────────────────────────────────────────────────────────────
log "Stopping existing containers…"
docker-compose $COMPOSE_PROFILES down --remove-orphans 2>/dev/null || true
ok "Previous containers stopped"

# ── Build ─────────────────────────────────────────────────────────────────────
log "Building Docker image ${NO_CACHE:+(--no-cache)}…"
docker-compose $COMPOSE_PROFILES build $NO_CACHE
ok "Image built successfully"

# ── Launch ────────────────────────────────────────────────────────────────────
log "Starting services in detached mode…"
docker-compose $COMPOSE_PROFILES up -d
ok "Services started"

# ── Wait for health ───────────────────────────────────────────────────────────
HEALTH_URL="http://localhost:5000/api/devops/health"
MAX_WAIT=90  # seconds
WAIT_STEP=5
elapsed=0

log "Waiting for /api/devops/health to become responsive (max ${MAX_WAIT}s)…"

until curl -sf "$HEALTH_URL" > /tmp/shadowtwin_health.json 2>/dev/null; do
  sleep $WAIT_STEP
  elapsed=$((elapsed + WAIT_STEP))
  if [[ $elapsed -ge $MAX_WAIT ]]; then
    fail "Health endpoint did not respond within ${MAX_WAIT}s — check 'docker-compose logs'"
  fi
  log "  … waiting (${elapsed}s elapsed)"
done

# ── Validate health payload ───────────────────────────────────────────────────
OVERALL=$(python3 -c "import json,sys; d=json.load(open('/tmp/shadowtwin_health.json')); print(d.get('overall','unknown'))" 2>/dev/null || echo "unknown")

echo ""
echo -e "${BOLD}── Health Report ──────────────────────────────────────${NC}"
python3 -c "
import json, sys
try:
    d = json.load(open('/tmp/shadowtwin_health.json'))
    print(f'  Overall:    {d[\"overall\"].upper()}')
    print(f'  Database:   {d[\"database\"][\"status\"].upper()} ({d[\"database\"][\"latencyMs\"]}ms)')
    print(f'  Playwright: {d[\"playwright\"][\"status\"].upper()} — {d[\"playwright\"][\"message\"]}')
    print()
    print('  Binaries:')
    for b in d['binaries']:
        mark = '✓' if b['status'] == 'ok' else '✗'
        ver  = b['version'] or 'not found'
        print(f'    {mark}  {b[\"name\"]:<14}  {ver[:60]}')
    r = d['resources']
    print()
    print(f'  Resources:  CPU {r[\"cpuLoadPercent\"]}%  MEM {r[\"memUsedPercent\"]}%  Disk {r[\"diskFreeGB\"]}GB free')
except Exception as e:
    print(f'  (could not parse health payload: {e})')
" 2>/dev/null || true
echo -e "${BOLD}────────────────────────────────────────────────────────${NC}"
echo ""

if [[ "$OVERALL" == "ok" ]]; then
  ok "ShadowTwin is LIVE at http://localhost:5000 ✓"
elif [[ "$OVERALL" == "degraded" ]]; then
  warn "ShadowTwin started in DEGRADED state — some services are offline"
  warn "Run: docker-compose logs shadowtwin-app"
else
  fail "ShadowTwin health check returned: ${OVERALL} — check logs"
fi

rm -f /tmp/shadowtwin_health.json
