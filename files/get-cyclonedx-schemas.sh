#!/usr/bin/env bash
# Optional: download the official CycloneDX 1.6 JSON schemas so 10_discover.yml and
# 30_verify.yml also validate every CBOM against them (needs python3-jsonschema).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p schema
for f in bom-1.6.schema.json spdx.schema.json jsf-0.82.schema.json; do
  curl -fsSL "https://cyclonedx.org/schema/$f" -o "schema/$f"
  echo "downloaded schema/$f"
done
echo "Done. Install the validator library if needed: sudo dnf install -y python3-jsonschema"
