#!/usr/bin/env bash
# rhel-pqc-proof-demo self-test (about 5 seconds, runs on the control node, changes nothing).
# Executes the exact OpenSSL operations the demo depends on, in a temporary folder:
#   ML-DSA-87 root CA, ML-DSA-65 key + CSR, CA signing with extensions, chain verification,
#   a dual-certificate (ML-DSA + RSA) s_server, a PQ client and a legacy client,
#   ML-DSA-87 evidence signing, and the kit's own s_client parser on this OpenSSL's real output.
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
PORT=$(( 44300 + RANDOM % 500 ))
FAILS=0
SP=""
cleanup() { [[ -n "$SP" ]] && kill "$SP" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
cd "$T" || exit 2

step() { printf '  %-62s' "$1"; }
pass() { echo "PASS"; }
fail() { echo "FAIL  ${1:-}"; FAILS=$((FAILS + 1)); }
run()  { "$@" >"$T/last.log" 2>&1; }

cat > ext.cnf <<'EOF'
[v3_server_pq]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

echo "PQC self-test on $(hostname) with $(openssl version)"

step "PQC root CA with an ML-DSA-87 key (req -x509 -newkey mldsa87)"
run openssl req -x509 -newkey mldsa87 -nodes -days 1 -subj "/O=Selftest/CN=Selftest PQC Root" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.crt && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "ML-DSA-65 server key (openssl genpkey -algorithm mldsa65)"
run openssl genpkey -algorithm mldsa65 -out leaf.key && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "Certificate request signed with the ML-DSA key"
run openssl req -new -key leaf.key -subj "/O=Selftest/CN=localhost" -out leaf.csr && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "PQC CA signs the request with server extensions"
run openssl x509 -req -days 1 -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -CAserial ca.srl \
  -extfile ext.cnf -extensions v3_server_pq -out leaf.crt && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "Chain verifies (openssl verify)"
run openssl verify -CAfile ca.crt leaf.crt && grep -q "OK" last.log && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "Classical RSA-2048 identity for legacy clients"
run openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout rsa.key -out rsa.crt && pass || fail "$(tail -1 last.log | cut -c1-110)"

step "Dual-certificate server (s_server -cert ML-DSA -dcert RSA)"
openssl s_server -accept "127.0.0.1:$PORT" -cert leaf.crt -key leaf.key -dcert rsa.crt -dkey rsa.key -www \
  >server.log 2>&1 &
SP=$!
for _ in $(seq 1 30); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.1; done
if kill -0 "$SP" 2>/dev/null; then pass; else fail "$(tail -1 server.log)"; fi

step "PQ client: X25519MLKEM768 + mldsa65, chain + name verified"
openssl s_client -connect "127.0.0.1:$PORT" -groups X25519MLKEM768 -sigalgs mldsa65 -CAfile ca.crt \
  -verify_return_error -verify_hostname localhost </dev/null >pq.log 2>&1
if grep -q "Negotiated TLS1.3 group: X25519MLKEM768" pq.log && grep -q "Peer signature type: mldsa65" pq.log \
   && grep -q "Verify return code: 0" pq.log; then pass; else fail "see the s_client output below"; sed 's/^/      /' pq.log | grep -E "group|signature|Verify|error" | head -5; fi

step "Legacy client: X25519 + RSA-PSS, still served"
openssl s_client -connect "127.0.0.1:$PORT" -groups X25519:secp256r1 -sigalgs rsa_pss_rsae_sha256:rsa_pkcs1_sha256 \
  -CAfile rsa.crt -verify_return_error </dev/null >legacy.log 2>&1
# The classical group line depends on the OpenSSL build: "Peer Temp Key: X25519, 253 bits" (OpenSSL 3.5.9 on RHEL 10),
# "Server Temp Key: X25519, 253 bits" (older builds) or "Negotiated TLS1.3 group: X25519". The signature is
# "rsa_pss_rsae_sha256" (OpenSSL 3.5 on RHEL) or "RSA-PSS" (older builds).
if grep -Eq "(Server Temp Key|Peer Temp Key|Negotiated TLS1\.3 group): X25519([ ,]|$)" legacy.log \
   && grep -Eiq "Peer signature type: (RSA-PSS|rsa_pss)" legacy.log && grep -q "Verify return code: 0" legacy.log; then pass
else fail "see the s_client output below"; sed 's/^/      /' legacy.log | grep -E "Temp Key|group|signature|Verify|error" | head -6; fi

step "Evidence signing with ML-DSA-87 (dgst -sign / -verify)"
openssl genpkey -algorithm mldsa87 -out sign.key >/dev/null 2>&1 && openssl pkey -in sign.key -pubout -out sign.pub >/dev/null 2>&1
echo "manifest $(date -u)" > MANIFEST
{ openssl dgst -sign sign.key -out MANIFEST.sig MANIFEST 2>/dev/null \
  || openssl pkeyutl -sign -rawin -inkey sign.key -in MANIFEST -out MANIFEST.sig; } >/dev/null 2>&1
VER=$(openssl dgst -verify sign.pub -signature MANIFEST.sig MANIFEST 2>/dev/null \
  || openssl pkeyutl -verify -rawin -pubin -inkey sign.pub -in MANIFEST -sigfile MANIFEST.sig 2>/dev/null)
if echo "$VER" | grep -Eq "Verified OK|Verified Successfully"; then pass; else fail "$VER"; fi

step "Kit parser reads this OpenSSL's real output (pqc_tls_probe)"
PYOUT=$(python3 - "$KIT" "$PORT" "$T" <<'PY' 2>&1
import sys
sys.path.insert(0, sys.argv[1] + "/library")
import pqc_tls_probe as t
port, tmp = int(sys.argv[2]), sys.argv[3]
res = t.run_probes({"host": "127.0.0.1", "ports": [port], "timeout": 6, "verify_name": "127.0.0.1", "probes": [
    {"name": "pq", "groups": "X25519MLKEM768", "sigalgs": "mldsa65", "cafile": tmp + "/ca.crt", "strict": True},
    {"name": "legacy", "groups": "X25519", "sigalgs": "rsa_pss_rsae_sha256", "cafile": tmp + "/rsa.crt", "strict": True}]})
pq, legacy = res[0]["probes"]
ok = (pq["group"] == "X25519MLKEM768" and pq["peer_signature_type"] == "mldsa65" and pq["verify_code"] == 0
      and (pq["certificate"] or {}).get("public_key_algorithm") == "ML-DSA-65"
      and legacy["group"] == "X25519" and str(legacy["peer_signature_type"]).upper().startswith("RSA"))
print("OK" if ok else "MISMATCH pq=%s/%s/%s legacy=%s/%s" % (pq["group"], pq["peer_signature_type"], pq["verify_code"],
                                                            legacy["group"], legacy["peer_signature_type"]))
PY
)
if [[ "$PYOUT" == "OK" ]]; then pass; else fail "$PYOUT"; fi

echo
if [[ $FAILS -eq 0 ]]; then
  echo "SELFTEST PASSED: this control node can run every PQC step of the demo."
else
  echo "SELFTEST FAILED: $FAILS step(s). Use a RHEL 10.1+ control node (OpenSSL 3.5) and see README troubleshooting."
fi
exit "$FAILS"
