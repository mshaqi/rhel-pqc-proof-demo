#!/usr/bin/env bash
# rhel-pqc-proof-demo: guided 10-minute run.
#   ./demo.sh            discover -> remediate -> verify, pausing between steps
#   ./demo.sh <step>     preflight | selftest | setup | discover | remediate | verify | drift | reset | report | cbom
# Environment:
#   PQC_NO_PAUSE=1             run without pauses (rehearsals)
#   PQC_ANSIBLE_ARGS="-K"      extra ansible-playbook arguments (for example -K for a sudo password)
set -euo pipefail
cd "$(dirname "$0")"

RED=$'\033[1;31m'; DIM=$'\033[2m'; OFF=$'\033[0m'
ARGS=${PQC_ANSIBLE_ARGS:-}

banner() { printf '\n%s━━━ %s ━━━%s\n%s%s%s\n\n' "$RED" "$1" "$OFF" "$DIM" "$2" "$OFF"; }
pause()  { [[ "${PQC_NO_PAUSE:-0}" == "1" ]] || read -rp $'\n▶ Enter to continue ' _; }
play()   { # shellcheck disable=SC2086
           ansible-playbook $ARGS "$@"; }

show_cbom() {
  local f
  f=$(ls -1 evidence/"${1:-before}"/*.cbom.cdx.json 2>/dev/null | grep -v '/ctrl\.' | head -1 || true)
  [[ -n "$f" ]] || { echo "No CBOM yet. Run ./demo.sh discover first."; return; }
  echo "${DIM}$f (CycloneDX 1.6): what the TLS endpoint really negotiates${OFF}"
  python3 - "$f" <<'PY'
import json, sys
bom = json.load(open(sys.argv[1]))
props = lambda c: {p["name"].split(":", 1)[1]: p["value"] for p in c.get("properties", [])}
for c in bom["components"]:
    if c.get("type") != "cryptographic-asset":
        continue
    p = props(c)
    if p.get("usage") in ("capability", "allowed"):
        continue
    cp = c["cryptoProperties"]
    if cp["assetType"] in ("protocol", "certificate") or (cp["assetType"] == "algorithm" and p.get("threat") != "n/a"):
        q = cp.get("algorithmProperties", {}).get("nistQuantumSecurityLevel", "")
        print("  %-17s %-46s %-24s %s" % (cp["assetType"], c["name"][:46], p.get("status", ""),
                                          ("NIST PQ level %s" % q) if q != "" else ""))
meta = {p["name"].split(":", 1)[1]: p["value"] for p in bom["metadata"].get("properties", [])}
print("\n  readiness score: %s%%   in-use quantum-vulnerable assets: %s   in-use PQ/hybrid assets: %s" % (
    meta.get("readiness-score"), meta.get("assets-in-use-quantum-vulnerable"), meta.get("assets-in-use-pq-or-hybrid")))
PY
}

serve_report() {
  local port=${PQC_REPORT_PORT:-8088}
  [[ -f evidence/report.html ]] || { echo "No report yet. Run ./demo.sh discover first."; exit 1; }
  echo "Report: http://localhost:${port}/report.html"
  echo "${DIM}From your laptop: ssh -L ${port}:localhost:${port} <user>@<control-node>, then open the URL above. Ctrl-C stops the server.${OFF}"
  python3 -m http.server "$port" --bind 127.0.0.1 --directory evidence
}

case "${1:-all}" in
  preflight) play 00_preflight.yml ;;
  selftest)  bash files/pqc_selftest.sh ;;
  setup)     play 01_setup_lab.yml ;;
  discover)  play 10_discover.yml ;;
  remediate) play 20_remediate.yml ;;
  verify)    play 30_verify.yml ;;
  drift)     play 40_drift.yml ;;
  reset)     play 99_reset.yml ;;
  report)    serve_report ;;
  cbom)      show_cbom "${2:-before}" ;;
  all)
    banner "1/3  DISCOVER" "Agentless inventory of the cryptography each RHEL host really uses, plus a CycloneDX 1.6 CBOM."
    play 10_discover.yml
    pause
    show_cbom before
    pause
    banner "2/3  REMEDIATE" "Capability-aware plan, one crypto policy change, an ML-DSA identity from a PQC CA, dual certificates."
    play 20_remediate.yml
    pause
    banner "3/3  VERIFY" "Prove it from the outside, re-inventory, and sign the evidence with ML-DSA-87."
    play 30_verify.yml
    echo
    echo "Open the report:  ./demo.sh report"
    ;;
  *) sed -n '2,8p' "$0"; exit 1 ;;
esac
