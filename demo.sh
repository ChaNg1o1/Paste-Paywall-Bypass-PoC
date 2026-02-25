#!/bin/bash
# =============================================================
# Paste Paywall Bypass
# =============================================================
#
# Usage:
#   chmod +x demo.sh
#   ./demo.sh              # Full flow: resign + compile + launch
#   ./demo.sh --run-only   # Skip resign/compile, just launch
#   ./demo.sh --clean      # Remove test app and artifacts
#
# Prerequisites:
#   - macOS with Xcode command line tools (clang, codesign)
#   - Paste.app installed in /Applications
#   - arm64 (Apple Silicon) Mac
#
# =============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOURCE="${SCRIPT_DIR}/paste_bypass.m"
DYLIB="/tmp/paste_bypass.dylib"
TEST_APP="/tmp/Paste_test.app"
ORIGINAL_APP="/Applications/Paste.app"
ENTITLEMENTS="/tmp/paste_debug_entitlements.plist"
LOG_FILE="/tmp/paste_bypass_demo.log"

log_step() { echo -e "${CYAN}[*]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1"; }
log_head() { echo -e "\n${BOLD}=== $1 ===${NC}\n"; }

# --- Clean mode ---
if [[ "${1:-}" == "--clean" ]]; then
    log_head "Cleanup"
    rm -rf "$TEST_APP" && log_ok "Removed $TEST_APP" || true
    rm -f "$ENTITLEMENTS" && log_ok "Removed entitlements" || true
    rm -f "$DYLIB" && log_ok "Removed dylib" || true
    rm -f /tmp/paste_bypass_demo.log && log_ok "Removed log" || true
    log_ok "Done. Original Paste.app is untouched."
    exit 0
fi

RUN_ONLY=false
if [[ "${1:-}" == "--run-only" ]]; then
    RUN_ONLY=true
fi

# --- Check prerequisites ---
log_head "Checking Prerequisites"

if [[ ! -d "$ORIGINAL_APP" ]]; then
    log_err "Paste.app not found at $ORIGINAL_APP"
    log_err "Install Paste from the App Store first."
    exit 1
fi
log_ok "Found Paste.app"

if ! command -v clang &>/dev/null; then
    log_err "clang not found. Install Xcode command line tools: xcode-select --install"
    exit 1
fi
log_ok "clang available"

if [[ ! -f "$SOURCE" ]]; then
    log_err "Source file not found: $SOURCE"
    exit 1
fi
log_ok "Source file: paste_bypass.m"

ARCH=$(uname -m)
if [[ "$ARCH" != "arm64" ]]; then
    log_warn "This PoC targets arm64. Current arch: $ARCH"
    log_warn "It may not work on Intel Macs."
fi

# --- Kill existing Paste processes ---
if pgrep -x Paste &>/dev/null; then
    log_warn "Paste is running. Killing..."
    killall Paste 2>/dev/null || true
    sleep 1
fi

if [[ "$RUN_ONLY" == true ]]; then
    log_head "Run-Only Mode"
    if [[ ! -d "$TEST_APP" ]]; then
        log_err "Test app not found. Run without --run-only first."
        exit 1
    fi
    if [[ ! -f "$DYLIB" ]]; then
        log_err "Bypass dylib not found. Run without --run-only first."
        exit 1
    fi
else
    # --- Phase 1: Re-sign the app ---
    log_head "Phase 1: Preparing Test Binary"

    if [[ -d "$TEST_APP" ]]; then
        log_warn "Test app already exists. Removing..."
        rm -rf "$TEST_APP"
    fi

    log_step "Copying Paste.app to /tmp..."
    cp -R "$ORIGINAL_APP" "$TEST_APP"
    log_ok "Copied to $TEST_APP"

    log_step "Creating debug entitlements..."
    cat > "$ENTITLEMENTS" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
    <key>com.apple.security.network.client</key>
    <true/>
    <key>com.apple.security.files.user-selected.read-only</key>
    <true/>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.com.wiheads.paste</string>
    </array>
    <key>keychain-access-groups</key>
    <array>
        <string>4788TTJ39Y.com.wiheads.paste</string>
    </array>
</dict>
</plist>
PLIST
    log_ok "Entitlements created"

    log_step "Removing quarantine attributes..."
    xattr -cr "$TEST_APP" 2>/dev/null || true

    log_step "Re-signing with ad-hoc identity (removes Hardened Runtime)..."
    codesign --remove-signature "$TEST_APP" 2>/dev/null || true
    codesign --force --deep --sign - \
        --entitlements "$ENTITLEMENTS" \
        "$TEST_APP" 2>/dev/null
    log_ok "Re-signed (ad-hoc, Hardened Runtime removed)"

    # Verify
    if codesign -dvv "$TEST_APP" 2>&1 | grep -q "flags=0x10000"; then
        log_warn "Hardened Runtime still present. DYLD injection may fail."
    else
        log_ok "Hardened Runtime confirmed removed"
    fi

    # --- Phase 2: Compile the bypass dylib ---
    log_head "Phase 2: Compiling Bypass Dylib"

    log_step "Compiling paste_bypass.m -> paste_bypass.dylib..."
    clang -dynamiclib \
        -framework Foundation -framework AppKit -framework CloudKit \
        -lobjc -Wl,-U,_swift_allocObject \
        -arch arm64 \
        -o "$DYLIB" "$SOURCE" 2>&1

    if [[ ! -f "$DYLIB" ]]; then
        log_err "Compilation failed!"
        exit 1
    fi
    log_ok "Compiled: $DYLIB ($(du -h "$DYLIB" | cut -f1))"
fi

# --- Phase 3: Launch with bypass ---
log_head "Phase 3: Launching Paste with Bypass"

echo -e "${BOLD}Attack chain:${NC}"
echo "  1. DYLD_INSERT_LIBRARIES injects bypass dylib"
echo "  2. swift_allocObject interpose captures license objects"
echo "  3. DebugLicenseProvider.isLicenseValid forced to YES"
echo "  4. Onboarding window closed + isInitialized set"
echo "  5. applicationShouldHandleReopen: triggers MainWindowController creation"
echo "  6. PaywallViewController.viewDidLoad intercepted (class_addMethod)"
echo ""

log_step "Launching... (log: $LOG_FILE)"
echo ""

DYLD_INSERT_LIBRARIES="$DYLIB" "$TEST_APP/Contents/MacOS/Paste" > "$LOG_FILE" 2>&1 &
APP_PID=$!

log_ok "Paste launched (PID: $APP_PID)"
echo ""

# --- Monitor progress ---
log_step "Monitoring bypass phases (15s)..."
echo ""

LAST_LINE=0
for i in $(seq 1 30); do
    sleep 0.5
    if ! kill -0 "$APP_PID" 2>/dev/null; then
        echo ""
        log_err "Process died! Check log: $LOG_FILE"
        tail -5 "$LOG_FILE"
        exit 1
    fi

    # Stream new [BYPASS] lines
    CURRENT=$(grep -c "\[BYPASS\]" "$LOG_FILE" 2>/dev/null || echo 0)
    if [[ "$CURRENT" -gt "$LAST_LINE" ]]; then
        grep "\[BYPASS\]" "$LOG_FILE" | tail -n +"$((LAST_LINE + 1))" | head -n "$((CURRENT - LAST_LINE))" | while IFS= read -r line; do
            # Colorize key events
            if echo "$line" | grep -q "SUCCESS"; then
                echo -e "  ${GREEN}${line##*[BYPASS] }${NC}"
            elif echo "$line" | grep -q "INTERCEPTED\|BLOCKED"; then
                echo -e "  ${YELLOW}${line##*[BYPASS] }${NC}"
            elif echo "$line" | grep -q "Phase 8\|Step [0-9]\|isInitialized\|mainWindowController\|MainWindow"; then
                echo -e "  ${CYAN}${line##*[BYPASS] }${NC}"
            elif echo "$line" | grep -q "Phase\|Constructor\|ACTIVE"; then
                echo -e "  ${line##*[BYPASS] }"
            fi
        done
        LAST_LINE=$CURRENT
    fi

    # Check for success
    if grep -q "SUCCESS: Main window created" "$LOG_FILE" 2>/dev/null; then
        echo ""
        log_ok "Bypass successful! Main window is visible."
        break
    fi
done

# --- Final status ---
echo ""
log_head "Result"

if grep -q "SUCCESS: Main window created" "$LOG_FILE" 2>/dev/null; then
    echo -e "  ${GREEN}${BOLD}BYPASS SUCCESSFUL${NC}"
    echo ""
    echo "  Paste is running with:"
    echo "    - License validation bypassed"
    echo "    - Onboarding flow skipped"
    echo "    - Paywall UI suppressed"
    echo "    - Main window active"
    echo ""
    echo "  Process: PID $APP_PID"
    echo "  Full log: $LOG_FILE"
    echo ""
    echo -e "  ${YELLOW}Press Ctrl+C or kill $APP_PID to stop.${NC}"
else
    echo -e "  ${YELLOW}Bypass still in progress or partially successful.${NC}"
    echo "  Check log: $LOG_FILE"
    echo ""
    echo "  Quick check:"
    echo "    grep '\[BYPASS\]' $LOG_FILE | tail -20"
fi
