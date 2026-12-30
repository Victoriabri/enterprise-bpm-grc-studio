#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Validates canonical OMG BPMN 2.0.2 & DMN 1.5 XML against official OMG XSDs in CI
# Zero OMG XSD files are committed to this repository (@RightsLead hygiene).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XSD_DIR="${TMPDIR:-/tmp}/omg-xsd-cache"
SHA256_MANIFEST="${OMG_XSD_SHA256_FILE:-${SCRIPT_DIR}/omg-xsd.sha256}"
mkdir -p "$XSD_DIR/bpmn" "$XSD_DIR/dmn"

fetch_xsd() {
  local url="$1"
  local dest="$2"
  curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "$dest"
  if [[ ! -s "$dest" ]] || ! grep -Eq '<(xsd:|xs:)?schema\b' "$dest"; then
    echo "[XSD][FAIL] Downloaded schema is empty or invalid XML: $url" >&2
    exit 1
  fi
  if grep -Eiq '<!(DOCTYPE|ENTITY)' "$dest"; then
    echo "[XSD][FAIL] Forbidden DOCTYPE/ENTITY in downloaded schema: $url" >&2
    exit 1
  fi
}

echo "[XSD] Downloading OMG BPMN 2.0.2 XSDs (HTTPS/TLS >= 1.2)..."
for f in BPMN20.xsd BPMNDI.xsd DC.xsd DI.xsd Semantic.xsd; do
  fetch_xsd "https://www.omg.org/spec/BPMN/20100501/${f}" "$XSD_DIR/bpmn/${f}"
done

echo "[XSD] Downloading OMG DMN 1.5 XSDs (HTTPS/TLS >= 1.2)..."
fetch_xsd "https://www.omg.org/spec/DMN/20230324/DMN15.xsd" "$XSD_DIR/dmn/DMN15.xsd"
fetch_xsd "https://www.omg.org/spec/DMN/20230324/DMNDI15.xsd" "$XSD_DIR/dmn/DMNDI15.xsd"
fetch_xsd "https://www.omg.org/spec/DMN/20180521/DC.xsd" "$XSD_DIR/dmn/DC.xsd"
fetch_xsd "https://www.omg.org/spec/DMN/20180521/DI.xsd" "$XSD_DIR/dmn/DI.xsd"

echo "[XSD] Computed SHA-256 digests for downloaded OMG XSDs:"
(cd "$XSD_DIR" && sha256sum bpmn/*.xsd dmn/*.xsd)
if [[ -f "$SHA256_MANIFEST" ]]; then
  echo "[XSD] Verifying downloaded OMG XSDs against $SHA256_MANIFEST..."
  (cd "$XSD_DIR" && sha256sum -c "$SHA256_MANIFEST")
else
  echo "[XSD][INFO] No pinned SHA-256 manifest at $SHA256_MANIFEST; relying on HTTPS/TLS 1.2 + schema sanity checks."
fi

echo "[XSD] Validating models/bpmn/*.bpmn against BPMN20.xsd..."
for model in models/bpmn/*.bpmn; do
  xmllint --noout --nonet --path "$XSD_DIR/bpmn" --schema "$XSD_DIR/bpmn/BPMN20.xsd" "$model"
  echo "  [PASS] $model"
done

echo "[XSD] Validating models/dmn/*.dmn against DMN15.xsd..."
for model in models/dmn/*.dmn; do
  xmllint --noout --nonet --path "$XSD_DIR/dmn" --schema "$XSD_DIR/dmn/DMN15.xsd" "$model"
  echo "  [PASS] $model"
done

echo "[XSD] All canonical BPMN 2.0.2 and DMN 1.5 models passed OMG XSD validation."
