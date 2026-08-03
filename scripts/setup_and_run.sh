#!/usr/bin/env bash
# setup_and_run.sh — One-shot build, SBOM generation, vuln scan, and demo run
#
# Usage: ./scripts/setup_and_run.sh
#
# Prerequisites (Ubuntu/Debian):
#   sudo apt-get install cmake gcc pkg-config libsodium-dev libssl-dev
#
# syft and grype are installed into /tmp/bin by this script if not found.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="/tmp/leica-sec-tools"
mkdir -p "${BIN_DIR}"

bold()  { printf '\033[1m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
red()   { printf '\033[31m%s\033[0m\n' "$*"; }
info()  { printf '\033[34m[INFO]\033[0m %s\n' "$*"; }

# ---------------------------------------------------------------------------
# 1. Install syft if not present
# ---------------------------------------------------------------------------
if ! command -v syft &>/dev/null && [ ! -f "${BIN_DIR}/syft" ]; then
    info "Installing syft..."
    curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
        | sh -s -- -b "${BIN_DIR}"
fi
export PATH="${BIN_DIR}:${PATH}"

# ---------------------------------------------------------------------------
# 2. Install grype if not present
# ---------------------------------------------------------------------------
if ! command -v grype &>/dev/null && [ ! -f "${BIN_DIR}/grype" ]; then
    info "Installing grype..."
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
        | sh -s -- -b "${BIN_DIR}"
fi

# ---------------------------------------------------------------------------
# 3. Build firmware simulation
# ---------------------------------------------------------------------------
bold ""
bold "=== Step 1: Build (CMake + hardened flags) ==="
cd "${REPO_ROOT}/firmware"
cmake -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo 2>&1
cmake --build build --parallel "$(nproc 2>/dev/null || echo 2)" 2>&1
green "Build succeeded: firmware/build/cam_security"

# ---------------------------------------------------------------------------
# 4. Run the demo binary
# ---------------------------------------------------------------------------
bold ""
bold "=== Step 2: Run demo binary ==="
"${REPO_ROOT}/firmware/build/cam_security"

# ---------------------------------------------------------------------------
# 5. Generate SBOM
# ---------------------------------------------------------------------------
bold ""
bold "=== Step 3: Generate CycloneDX SBOM with syft ==="
cd "${REPO_ROOT}"
syft dir:. \
    --output cyclonedx-json="${REPO_ROOT}/sbom/sbom-generated.cdx.json" \
    --output table
green "SBOM written to sbom/sbom-generated.cdx.json"

# ---------------------------------------------------------------------------
# 6. Run vulnerability scan
# ---------------------------------------------------------------------------
bold ""
bold "=== Step 4: Vulnerability scan with grype ==="
GRYPE_YAML="${REPO_ROOT}/sbom/.grype.yaml"
grype "sbom:${REPO_ROOT}/sbom/sbom-generated.cdx.json" \
    --config "${GRYPE_YAML}" \
    --output json \
    --file "${REPO_ROOT}/sbom/grype-results-local.json" || true

# Always print table for quick review
grype "sbom:${REPO_ROOT}/sbom/sbom-generated.cdx.json" \
    --config "${GRYPE_YAML}" \
    --output table || true

green "Scan results written to sbom/grype-results-local.json"

bold ""
bold "=== All steps complete ==="
echo ""
echo "Files created:"
echo "  firmware/build/cam_security       (demo binary)"
echo "  sbom/sbom-generated.cdx.json      (CycloneDX SBOM)"
echo "  sbom/grype-results-local.json     (vulnerability scan output)"
echo ""
echo "For the interview:"
echo "  - Run: firmware/build/cam_security"
echo "  - Show: threat-model/THREAT_MODEL.md"
echo "  - Show: sbom/VULNERABILITY_TRIAGE.md"
echo "  - Show: .github/workflows/security.yml"
