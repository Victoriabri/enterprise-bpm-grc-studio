#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Validates canonical OMG BPMN 2.0.2 & DMN 1.5 XML against official OMG XSDs in CI
# Zero OMG XSD files are committed to this repository (@RightsLead hygiene).

set -euo pipefail

XSD_DIR="${TMPDIR:-/tmp}/omg-xsd-cache"
mkdir -p "$XSD_DIR/bpmn" "$XSD_DIR/dmn"

echo "[XSD] Downloading OMG BPMN 2.0.2 XSDs..."
for f in BPMN20.xsd BPMNDI.xsd DC.xsd DI.xsd Semantic.xsd; do
  curl -fsSL "https://www.omg.org/spec/BPMN/20100501/${f}" -o "$XSD_DIR/bpmn/${f}"
done

echo "[XSD] Downloading OMG DMN 1.5 XSDs..."
curl -fsSL "https://www.omg.org/spec/DMN/20230324/DMN15.xsd" -o "$XSD_DIR/dmn/DMN15.xsd"
curl -fsSL "https://www.omg.org/spec/DMN/20230324/DMNDI15.xsd" -o "$XSD_DIR/dmn/DMNDI15.xsd"
curl -fsSL "https://www.omg.org/spec/DMN/20180521/DC.xsd" -o "$XSD_DIR/dmn/DC.xsd"
curl -fsSL "https://www.omg.org/spec/DMN/20180521/DI.xsd" -o "$XSD_DIR/dmn/DI.xsd"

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
