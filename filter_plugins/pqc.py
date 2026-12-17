# -*- coding: utf-8 -*-
#
# rhel-pqc-proof-demo :: filter plugins
# Turns raw scan/probe data into (1) a scored PQC assessment, (2) a CycloneDX 1.6
# CBOM that links crypto assets to the RPM packages that implement them (SBOM),
# (3) proof results and (4) the evidence report model. Pure Python, no I/O.
#
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import datetime
import hashlib
import re
import uuid

KIT_NAME = "rhel-pqc-proof-demo"
KIT_VERSION = "1.0.0"
NS = "pqc-demo"  # CycloneDX property namespace used by this kit

HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024"}
PURE_PQ_GROUPS = {"MLKEM512", "MLKEM768", "MLKEM1024"}
PQ_SSH_KEX = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
NONSTD_PQ_SSH_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

# name -> (primitive, parameterSetIdentifier, curve, classical bits, NIST quantum level or None, family)
ALGS = {
    # TLS groups / key establishment
    "X25519": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "X448": ("key-agree", None, "Curve448", 224, 0, "ECDH"),
    "secp256r1": ("key-agree", None, "secp256r1", 128, 0, "ECDH"),
    "secp384r1": ("key-agree", None, "secp384r1", 192, 0, "ECDH"),
    "secp521r1": ("key-agree", None, "secp521r1", 256, 0, "ECDH"),
    "ffdhe2048": ("key-agree", "2048", None, 112, 0, "FFDH"),
    "ffdhe3072": ("key-agree", "3072", None, 128, 0, "FFDH"),
    "X25519MLKEM768": ("kem", "768", None, 128, 3, "ML-KEM hybrid"),
    "SecP256r1MLKEM768": ("kem", "768", "secp256r1", 128, 3, "ML-KEM hybrid"),
    "SecP384r1MLKEM1024": ("kem", "1024", "secp384r1", 192, 5, "ML-KEM hybrid"),
    "X448MLKEM1024": ("kem", "1024", None, 224, 5, "ML-KEM hybrid"),
    "ML-KEM-512": ("kem", "512", None, 128, 1, "ML-KEM"),
    "ML-KEM-768": ("kem", "768", None, 192, 3, "ML-KEM"),
    "ML-KEM-1024": ("kem", "1024", None, 256, 5, "ML-KEM"),
    # SSH key exchange
    "mlkem768x25519-sha256": ("kem", "768", None, 128, 3, "ML-KEM hybrid"),
    "mlkem768nistp256-sha256": ("kem", "768", "secp256r1", 128, 3, "ML-KEM hybrid"),
    "mlkem1024nistp384-sha384": ("kem", "1024", "secp384r1", 192, 5, "ML-KEM hybrid"),
    "sntrup761x25519-sha512": ("kem", "761", None, 128, None, "NTRU Prime hybrid"),
    "sntrup761x25519-sha512@openssh.com": ("kem", "761", None, 128, None, "NTRU Prime hybrid"),
    "curve25519-sha256": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "curve25519-sha256@libssh.org": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "ecdh-sha2-nistp256": ("key-agree", None, "secp256r1", 128, 0, "ECDH"),
    "ecdh-sha2-nistp384": ("key-agree", None, "secp384r1", 192, 0, "ECDH"),
    "ecdh-sha2-nistp521": ("key-agree", None, "secp521r1", 256, 0, "ECDH"),
    "diffie-hellman-group14-sha256": ("key-agree", "2048", None, 112, 0, "FFDH"),
    "diffie-hellman-group16-sha512": ("key-agree", "4096", None, 150, 0, "FFDH"),
    "diffie-hellman-group18-sha512": ("key-agree", "8192", None, 192, 0, "FFDH"),
    "diffie-hellman-group-exchange-sha256": ("key-agree", None, None, 112, 0, "FFDH"),
    # signatures
    "ML-DSA-44": ("signature", "44", None, 128, 2, "ML-DSA"),
    "ML-DSA-65": ("signature", "65", None, 192, 3, "ML-DSA"),
    "ML-DSA-87": ("signature", "87", None, 256, 5, "ML-DSA"),
    "ML-DSA-87+Ed448": ("signature", "87", None, 256, 5, "ML-DSA hybrid"),
    "Ed25519": ("signature", None, "Curve25519", 128, 0, "EdDSA"),
    "Ed448": ("signature", None, "Curve448", 224, 0, "EdDSA"),
    # symmetric / hash
    "AES-128-GCM": ("ae", "128", None, 128, 1, "AES"),
    "AES-256-GCM": ("ae", "256", None, 256, 5, "AES"),
    "AES-128-CCM": ("ae", "128", None, 128, 1, "AES"),
    "AES-256-XTS": ("block-cipher", "256", None, 256, 5, "AES"),
    "CHACHA20-POLY1305": ("ae", "256", None, 256, None, "ChaCha20"),
    "SHA-256": ("hash", "256", None, 128, 2, "SHA-2"),
    "SHA-384": ("hash", "384", None, 192, 4, "SHA-2"),
}
RSA_LEVELS = {1024: 80, 2048: 112, 3072: 128, 4096: 150, 7680: 192, 8192: 200, 15360: 256}
EC_LEVELS = {"P-256": 128, "P-384": 192, "P-521": 256}
TLS13_SUITES = {
    "TLS_AES_256_GCM_SHA384": (["AES-256-GCM", "SHA-384"], ["0x13", "0x02"]),
    "TLS_AES_128_GCM_SHA256": (["AES-128-GCM", "SHA-256"], ["0x13", "0x01"]),
    "TLS_CHACHA20_POLY1305_SHA256": (["CHACHA20-POLY1305", "SHA-256"], ["0x13", "0x03"]),
    "TLS_AES_128_CCM_SHA256": (["AES-128-CCM", "SHA-256"], ["0x13", "0x04"]),
}
CNSA2_OK = {"ML-KEM-1024", "SecP384r1MLKEM1024", "mlkem1024nistp384-sha384", "ML-DSA-87",
            "ML-DSA-87+Ed448", "AES-256-GCM", "AES-256-XTS", "SHA-384"}
SSH_HOSTKEY_ALG = {"ssh-ed25519": "Ed25519", "ssh-ed448": "Ed448", "ecdsa-sha2-nistp256": "ECDSA-P256",
                   "ecdsa-sha2-nistp384": "ECDSA-P384", "ecdsa-sha2-nistp521": "ECDSA-P521",
                   "rsa-sha2-512": "RSA", "rsa-sha2-256": "RSA", "ssh-rsa": "RSA"}


# ---------------------------------------------------------------- helpers
def _now():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._@+-]+", "-", str(text)).strip("-")


def _prop(name, value):
    return {"name": "%s:%s" % (NS, name), "value": str(value)}


def _endpoints(tls):
    if not isinstance(tls, dict) or tls.get("skipped"):
        return []
    return [e for e in (tls.get("endpoints") or []) if isinstance(e, dict)]


def _probe(endpoint, *names):
    for name in names:
        for probe in endpoint.get("probes") or []:
            if probe.get("name") == name:
                return probe
    return None


def _ssh(ssh):
    if not isinstance(ssh, dict) or ssh.get("skipped") or not ssh.get("default"):
        return None
    return ssh


def alg_status(name):
    """Classify an algorithm name for PQC readiness."""
    if not name:
        return "unknown"
    if name in HYBRID_GROUPS or name in PQ_SSH_KEX or name == "ML-DSA-87+Ed448":
        return "pq-hybrid"
    if name in NONSTD_PQ_SSH_KEX:
        return "pq-hybrid-nonstandard"
    if name.startswith("ML-KEM") or name.startswith("ML-DSA") or name in PURE_PQ_GROUPS or name.startswith("SLH-DSA"):
        return "pq"
    meta = ALGS.get(name)
    if meta:
        primitive, _, _, _, level, _ = meta
        if primitive in ("ae", "hash", "block-cipher"):
            return "quantum-safe-symmetric"
        return "quantum-vulnerable" if level == 0 else "unknown"
    if re.match(r"^(RSA|ECDSA|Ed25519|Ed448|DSA)", name):
        return "quantum-vulnerable"
    return "unknown"


def alg_threat(name):
    meta = ALGS.get(name)
    primitive = meta[0] if meta else ("signature" if re.match(r"^(RSA|ECDSA|Ed|ML-DSA|SLH)", name or "") else None)
    if primitive in ("key-agree", "kem"):
        return "harvest-now-decrypt-later"
    if primitive == "signature":
        return "quantum-forgery"
    return "n/a"


def cnsa2_param(name):
    if name in CNSA2_OK:
        return "meets"
    status = alg_status(name)
    if status in ("pq", "pq-hybrid", "pq-hybrid-nonstandard", "quantum-safe-symmetric"):
        return "below"
    if status == "quantum-vulnerable":
        return "classical"
    return "n/a"


def cert_key_name(cert):
    """'RSA' + 2048 -> 'RSA-2048'; 'ECDSA' + P-256 -> 'ECDSA-P256'; ML-DSA stays."""
    alg = cert.get("public_key_algorithm") or "unknown"
    if alg in ("RSA", "RSA-PSS"):
        return "%s-%s" % (alg, cert.get("public_key_bits") or "?")
    if alg == "ECDSA":
        return "ECDSA-%s" % (cert.get("curve") or "?").replace("-", "")
    return alg


def _dynamic_alg(name):
    """Return (primitive, param, curve, classical, quantum, family) for dynamic names like RSA-2048."""
    if name in ALGS:
        return ALGS[name]
    match = re.match(r"^(RSA|RSA-PSS)-(\d+)$", name)
    if match:
        bits = int(match.group(2))
        return ("signature", str(bits), None, RSA_LEVELS.get(bits, 112), 0, "RSA")
    match = re.match(r"^ECDSA-P(\d+)$", name)
    if match:
        curve = "P-%s" % match.group(1)
        return ("signature", None, "secp%sr1" % match.group(1), EC_LEVELS.get(curve, 128), 0, "ECDSA")
    match = re.match(r"^(RSA|ECDSA)-SHA-(\d+)$", name)
    if match:
        return ("signature", None, None, None, 0, match.group(1))
    if name == "RSA-PSS":
        return ("signature", None, None, None, 0, "RSA")
    return ("other", None, None, None, None, None)


def _peer_sig_name(peer_sig, cert):
    """Map s_client 'Peer signature type' to an algorithm asset name."""
    low = (peer_sig or "").lower()
    match = re.match(r"mldsa(44|65|87)", low)
    if match:
        return "ML-DSA-" + match.group(1)
    if cert:
        return cert_key_name(cert)
    if low.startswith("rsa"):
        return "RSA"
    if low.startswith("ecdsa"):
        return "ECDSA"
    if low == "ed25519":
        return "Ed25519"
    return peer_sig or None


# ---------------------------------------------------------------- assessment
def pqc_assess(scan, tls=None, ssh=None, meta=None):
    """Score one host. Returns a compact, report-friendly summary."""
    meta = meta or {}
    scan = scan or {}
    osi = scan.get("os") or {}
    pol = scan.get("crypto_policy") or {}
    caps = scan.get("capabilities") or {}
    host = meta.get("host") or osi.get("hostname") or "host"
    services = {s.get("port"): s for s in scan.get("services") or []}
    summary = {
        "host": host, "address": meta.get("address"), "phase": meta.get("phase"),
        "role": meta.get("role", "target"),
        "os": "%s %s" % ("RHEL" if osi.get("id") == "rhel" else (osi.get("name") or "Linux"), osi.get("version_id") or "?"),
        "os_major": osi.get("major"), "os_minor": osi.get("minor"), "fips": bool(osi.get("fips")),
        "policy": {"current": pol.get("current"), "pq_active": bool(pol.get("pq_active")),
                   "recommendation": pol.get("recommendation") or {}},
        "openssl": (scan.get("openssl") or {}).get("version"),
        "openssh": (scan.get("ssh") or {}).get("openssh_version"),
        "capabilities": caps, "endpoints": [], "findings": [], "checks": [],
        "collector_errors": scan.get("collector_errors") or [],
    }
    # ---- TLS endpoints
    for ep in _endpoints(tls):
        if not ep.get("speaks_tls"):
            continue
        default = _probe(ep, "default-client", "default")
        pqk = _probe(ep, "pq-client", "pq-kex")
        pqa = _probe(ep, "pq-client", "pq-auth")
        legacy = _probe(ep, "legacy-client", "classical")
        shown = default if default and default.get("handshake") else (legacy or pqk or {})
        # the classical identity is what legacy clients get; fall back to whatever was presented
        cert = ((legacy or {}).get("certificate") if legacy and legacy.get("handshake") else None) \
            or (shown or {}).get("certificate") or {}
        hybrid = any(p and p.get("handshake") and p.get("group") in HYBRID_GROUPS for p in (default, pqk))
        identity = bool(pqa and pqa.get("handshake") and str(pqa.get("peer_signature_type") or "").lower().startswith("mldsa"))
        pq_cert = ((pqa or {}).get("certificate") or {}) if identity else {}
        svc = services.get(ep.get("port")) or {}
        entry = {
            "port": ep.get("port"), "process": svc.get("process"), "package": svc.get("package"),
            "kex": shown.get("group"), "kex_status": alg_status(shown.get("group")),
            "protocol": shown.get("protocol"), "cipher": shown.get("cipher"),
            "hybrid_supported": hybrid, "pq_identity": identity,
            "legacy_ok": bool(legacy and legacy.get("handshake")),
            "cert": {"key": cert_key_name(cert) if cert else None, "sig": cert.get("signature_algorithm"),
                     "issuer": cert.get("issuer"), "status": alg_status(cert_key_name(cert)) if cert else "unknown"},
            "pq_cert": {"key": cert_key_name(pq_cert), "issuer": pq_cert.get("issuer"),
                        "sig": pq_cert.get("signature_algorithm")} if pq_cert else None,
        }
        summary["endpoints"].append(entry)
    # ---- SSH
    sp = _ssh(ssh)
    sshi = scan.get("ssh") or {}
    if sp:
        kex = sp["default"].get("kex")
        summary["ssh"] = {"kex": kex, "status": alg_status(kex) if kex else "unknown",
                          "server_accepts_pq": bool(sp.get("server_accepts_pq")),
                          "capable": bool(caps.get("ssh_mlkem")), "hostkey": sp["default"].get("hostkey_algorithm"),
                          "error": sp["default"].get("error")}
    else:
        summary["ssh"] = None
    # ---- checks
    checks = summary["checks"]
    rec = summary["policy"]["recommendation"]
    checks.append({"id": "policy", "label": "System-wide crypto policy enables PQC",
                   "result": "pass" if summary["policy"]["pq_active"] else "fail",
                   "detail": "%s%s" % (pol.get("current"), " (PQ algorithms active)" if summary["policy"]["pq_active"]
                                       else " (no ML-KEM/ML-DSA in CURRENT.pol)")})
    eps = summary["endpoints"]
    if eps:
        bad = [e for e in eps if not e["hybrid_supported"]]
        checks.append({"id": "tls_kex", "label": "TLS key exchange uses hybrid ML-KEM (harvest-now-decrypt-later)",
                       "result": "fail" if bad else "pass",
                       "detail": ", ".join("%s:%s %s" % (host, e["port"], e["kex"] or "?") for e in eps)})
        id_ports = meta.get("identity_ports")
        id_eps = [e for e in eps if not id_ports or e["port"] in id_ports]
        bad = [e for e in id_eps if not e["pq_identity"]]
        blocked = not caps.get("mldsa_certificates")
        if id_eps:
            checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity to PQ clients (quantum forgery)",
                           "result": "fail" if bad else "pass",
                           "detail": ("blocked: " + ("FIPS mode - ML-DSA awaits FIPS 140-3 validation" if caps.get("fips")
                                                     else "OpenSSL on this host has no ML-DSA")) if (bad and blocked)
                           else ", ".join("%s:%s %s" % (host, e["port"], (e["pq_cert"] or {}).get("key") or e["cert"]["key"] or "?") for e in id_eps)})
        else:
            checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity to PQ clients (quantum forgery)",
                           "result": "na", "detail": "no TLS service on the demo identity ports %s" % (id_ports,)})
    else:
        checks.append({"id": "tls_kex", "label": "TLS key exchange uses hybrid ML-KEM", "result": "na",
                       "detail": "no TLS service reachable from the control node"})
        checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity", "result": "na",
                       "detail": "no TLS service reachable from the control node"})
    if summary["ssh"] and summary["ssh"]["kex"]:
        ok = summary["ssh"]["kex"] in PQ_SSH_KEX
        detail = summary["ssh"]["kex"]
        if not ok and not summary["ssh"]["capable"]:
            detail += " - OpenSSH on this release has no ML-KEM (RHEL 9.8+ or 10.x needed)"
        checks.append({"id": "ssh_kex", "label": "SSH (the Ansible channel) negotiates hybrid ML-KEM",
                       "result": "pass" if ok else "fail", "detail": detail})
    else:
        checks.append({"id": "ssh_kex", "label": "SSH (the Ansible channel) negotiates hybrid ML-KEM", "result": "na",
                       "detail": (summary["ssh"] or {}).get("error") or "SSH probe not run"})
    applicable = [c for c in checks if c["result"] != "na"]
    passed = [c for c in applicable if c["result"] == "pass"]
    summary["passed"], summary["applicable"] = len(passed), len(applicable)
    summary["score"] = int(round(100.0 * len(passed) / len(applicable))) if applicable else 0
    # ---- findings (what to tell the customer)
    f = summary["findings"]
    if not summary["policy"]["pq_active"]:
        f.append({"severity": "high", "area": "Policy", "asset": "crypto-policies (%s)" % pol.get("current"),
                  "issue": "Post-quantum algorithms are disabled system-wide.",
                  "fix": rec.get("reason") or "Enable PQC in the system-wide policy."})
    for e in eps:
        if not e["hybrid_supported"]:
            f.append({"severity": "high", "area": "TLS", "asset": "%s:%s (%s)" % (host, e["port"], e["process"] or "?"),
                      "issue": "Key exchange %s is quantum-vulnerable: recorded traffic can be decrypted later." % (e["kex"] or "?"),
                      "fix": "Enable hybrid ML-KEM through the crypto policy, then restart the service."})
        if not e["pq_identity"]:
            in_scope = not meta.get("identity_ports") or e["port"] in meta.get("identity_ports")
            f.append({"severity": "medium" if in_scope else "info", "area": "TLS",
                      "asset": "%s:%s certificate (%s)" % (host, e["port"], e["process"] or "?"),
                      "issue": "Only a %s certificate is offered (quantum forgery risk)." % (e["cert"]["key"] or "classical"),
                      "fix": "Issue an ML-DSA certificate from a private PQC CA and serve it alongside the classical one."
                      + ("" if in_scope else " (not part of this demo's scope)")})
    if summary["ssh"] and summary["ssh"]["kex"] and summary["ssh"]["kex"] not in PQ_SSH_KEX:
        f.append({"severity": "high", "area": "SSH", "asset": "%s:%s sshd" % (host, sshi.get("port") or 22),
                  "issue": "Automation channel key exchange %s is quantum-vulnerable." % summary["ssh"]["kex"],
                  "fix": ("The PQ subpolicy (RHEL 9.8+) or RHEL 10.1+ enables mlkem768x25519-sha256. If it is still missing "
                          "from 'sshd -T' with PQ enabled, update the crypto-policies package (RHBA-2026:18629).")
                  if summary["ssh"]["capable"]
                  else "Update to RHEL 9.8+ (OpenSSH 9.9) or RHEL 10.x for ML-KEM SSH key exchange."})
    hk = [k for k in sshi.get("host_keys") or []]
    if hk:
        f.append({"severity": "info", "area": "SSH", "asset": "SSH host keys",
                  "issue": "Host keys are classical (%s); no standardized PQ SSH signature exists yet." %
                  ", ".join(sorted(set("%s-%s" % (k["type"], k["bits"]) for k in hk))),
                  "fix": "Track IETF ML-DSA-for-SSH work; key exchange is the priority (HNDL)."})
    disk = [c for c in scan.get("certificates") or [] if alg_status(cert_key_name(c)) == "quantum-vulnerable"]
    if disk:
        f.append({"severity": "info", "area": "PKI", "asset": "%d certificate(s) on disk" % len(disk),
                  "issue": "Classical public keys found in %s." % ", ".join(sorted(set(c["path"].rsplit("/", 1)[0] for c in disk))[:3]),
                  "fix": "Plan re-issuance with ML-DSA where clients support it (NIST IR 8547: deprecated after 2030)."})
    pkgs = scan.get("packages") or {}
    pq_keys = [k for k in pkgs.get("rpm_signing_keys") or [] if k.get("post_quantum")]
    if pq_keys:
        f.append({"severity": "good", "area": "Supply chain", "asset": "RPM signing",
                  "issue": "Red Hat post-quantum release key is installed (ML-DSA-87+Ed448).", "fix": "-"})
    for vol in scan.get("luks") or []:
        f.append({"severity": "good", "area": "Data at rest", "asset": vol.get("device"),
                  "issue": "LUKS %s %s-bit: symmetric, not affected by Shor's algorithm." % (vol.get("cipher"), vol.get("key_bits")),
                  "fix": "-"})
    if any(p.get("error") == "client-unsupported" for ep in _endpoints(tls) for p in ep.get("probes") or []):
        f.insert(0, {"severity": "high", "area": "Tooling", "asset": "control node OpenSSL",
                     "issue": "The probe client does not support ML-KEM/ML-DSA, so PQ results for this host are not conclusive.",
                     "fix": "Run the demo from a RHEL 10.1+ control node (OpenSSL 3.5)."})
        summary["probe_client_limited"] = True
    consumers = pkgs.get("consumers") or {}
    summary["sbom"] = {lib: len(names) for lib, names in consumers.items()}
    summary["sbom_providers"] = ["%s-%s-%s" % (p["name"], p["version"], p["release"]) for p in pkgs.get("providers") or []]
    summary["pq_rpm_key"] = bool(pq_keys)
    return summary


# ---------------------------------------------------------------- CBOM (CycloneDX 1.6)
def _purl(pkg, distro):
    purl = "pkg:rpm/redhat/%s@%s-%s?arch=%s" % (pkg["name"], pkg["version"], pkg["release"], pkg["arch"])
    if pkg.get("epoch"):
        purl += "&epoch=%s" % pkg["epoch"]
    if distro:
        purl += "&distro=%s" % distro
    return purl


class _Bom(object):
    def __init__(self):
        self.components = []
        self.refs = {}
        self.deps = {}

    def add(self, comp):
        ref = comp["bom-ref"]
        if ref not in self.refs:
            self.refs[ref] = comp
            self.components.append(comp)
        return ref

    def dep(self, ref, depends=None, provides=None):
        entry = self.deps.setdefault(ref, {"ref": ref, "dependsOn": [], "provides": []})
        for r in depends or []:
            if r not in entry["dependsOn"] and r != ref:
                entry["dependsOn"].append(r)
        for r in provides or []:
            if r not in entry["provides"] and r != ref:
                entry["provides"].append(r)

    def algorithm(self, name, observed_by, location=None, usage="in-use", arch=None):
        if not name:
            return None
        ref = "crypto/algorithm/%s" % _slug(name)
        if ref in self.refs:
            comp = self.refs[ref]
            rank = {"capability": 0, "allowed": 1, "in-use": 2}
            for p in comp["properties"]:
                if p["name"] == "%s:usage" % NS and rank.get(usage, 2) > rank.get(p["value"], 2):
                    p["value"] = usage
            return ref
        primitive, param, curve, classical, quantum, family = _dynamic_alg(name)
        props = {"primitive": primitive}
        if param:
            props["parameterSetIdentifier"] = param
        if curve:
            props["curve"] = curve
        if classical is not None:
            props["classicalSecurityLevel"] = classical
        if quantum is not None:
            props["nistQuantumSecurityLevel"] = quantum
        props["executionEnvironment"] = "software-plain-ram"
        plat = {"x86_64": "x86_64", "aarch64": "armv8-a", "s390x": "s390x", "ppc64le": "ppc64le"}.get(arch or "")
        if plat:
            props["implementationPlatform"] = plat
        if primitive == "ae" and "GCM" in name:
            props["mode"] = "gcm"
        if primitive == "ae" and "CCM" in name:
            props["mode"] = "ccm"
        status = alg_status(name)
        comp = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [
                _prop("status", status), _prop("threat", alg_threat(name)), _prop("usage", usage),
                _prop("cnsa2-parameters", cnsa2_param(name)), _prop("observed-by", observed_by),
            ],
        }
        if family:
            comp["properties"].append(_prop("family", family))
        if status == "quantum-vulnerable":
            comp["properties"].append(_prop("nist-ir-8547", "deprecated after 2030, disallowed after 2035"))
        if location:
            comp["properties"].append(_prop("location", location))
        return self.add(comp)


def _cert_component(bom, cert, observed_by, location, arch):
    key_name = cert_key_name(cert)
    sig_name = cert.get("signature_algorithm") or "unknown"
    sig_ref = bom.algorithm(_sig_asset(sig_name, cert), observed_by, location, arch=arch)
    key_ref = bom.algorithm(key_name, observed_by, location, arch=arch)
    fp = cert.get("sha256") or hashlib.sha256((cert.get("subject", "") + cert.get("serial", "")).encode()).hexdigest()
    pk_ref = "crypto/key/%s" % fp[:24]
    if pk_ref not in bom.refs:
        pk = {"type": "cryptographic-asset", "bom-ref": pk_ref, "name": "%s public key (%s)" % (key_name, cert.get("subject")),
              "cryptoProperties": {"assetType": "related-crypto-material",
                                   "relatedCryptoMaterialProperties": {"type": "public-key", "state": "active", "algorithmRef": key_ref}},
              "properties": [_prop("status", alg_status(key_name)), _prop("threat", "quantum-forgery")]}
        if cert.get("public_key_bits"):
            pk["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = int(cert["public_key_bits"])
        bom.add(pk)
    ref = "crypto/certificate/%s" % fp[:24]
    if ref in bom.refs:
        comp = bom.refs[ref]
        locs = [p for p in comp["properties"] if p["name"] == "%s:location" % NS]
        if locs and location not in locs[0]["value"].split("; "):
            locs[0]["value"] += "; " + location
        return ref
    cprops = {"subjectName": cert.get("subject") or "", "issuerName": cert.get("issuer") or "",
              "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": pk_ref,
              "certificateFormat": "X.509", "certificateExtension": "pem"}
    if cert.get("not_before"):
        cprops["notValidBefore"] = cert["not_before"]
    if cert.get("not_after"):
        cprops["notValidAfter"] = cert["not_after"]
    comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": "Certificate %s (%s)" % (cert.get("subject") or fp[:12], key_name),
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cprops},
            "properties": [_prop("status", alg_status(key_name)), _prop("threat", "quantum-forgery"),
                           _prop("location", location), _prop("observed-by", observed_by),
                           _prop("is-ca", str(bool(cert.get("is_ca"))).lower())]}
    if cert.get("sha256"):
        comp["hashes"] = [{"alg": "SHA-256", "content": cert["sha256"]}]
    bom.add(comp)
    bom.dep(ref, depends=[pk_ref, sig_ref])
    return ref


def _sig_asset(sig_name, cert):
    """Name the asset for a certificate's signature algorithm (keeps ML-DSA, maps RSA-SHA-256 etc.)."""
    if sig_name.startswith("ML-DSA"):
        return sig_name
    return sig_name


def pqc_cbom(scan, tls=None, ssh=None, meta=None):
    """Build a CycloneDX 1.6 BOM: crypto assets (CBOM) + crypto-relevant RPMs (SBOM) + links."""
    meta = meta or {}
    scan = scan or {}
    osi = scan.get("os") or {}
    pol = scan.get("crypto_policy") or {}
    host = meta.get("host") or osi.get("hostname") or "host"
    arch = osi.get("arch")
    distro = "%s-%s" % (osi.get("id") or "rhel", osi.get("version_id") or "")
    bom = _Bom()
    # ---- SBOM: providers, consumers, (optionally) everything
    pkgs = scan.get("packages") or {}
    by_name = {}
    app_names = {"nginx", "nginx-core", "httpd", "openssh-server", "openssh-clients", "crypto-policies-scripts", "sequoia-sq"}
    for pkg in pkgs.get("providers") or []:
        ref = _purl(pkg, distro)
        by_name[pkg["name"]] = ref
        bom.add({"type": "application" if pkg["name"] in app_names else "library", "bom-ref": ref, "name": pkg["name"],
                 "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref,
                 "supplier": {"name": pkg.get("vendor") or "Red Hat, Inc."},
                 "properties": [_prop("role", "crypto-provider")]})
    consumers = pkgs.get("consumers") or {}
    consumer_pkgs = pkgs.get("consumer_packages") or {}
    lib_provider = {"openssl": "openssl-libs", "gnutls": "gnutls", "nss": "nss", "libgcrypt": "libgcrypt"}
    for lib, names in consumers.items():
        prov = by_name.get(lib_provider.get(lib))
        for name in names:
            pkg = consumer_pkgs.get(name)
            if pkg:
                ref = _purl(pkg, distro)
                comp = {"type": "application" if name in app_names else "library", "bom-ref": ref, "name": name,
                        "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref}
            else:
                ref = "pkg:rpm/redhat/%s?distro=%s" % (name, distro)
                comp = {"type": "library", "bom-ref": ref, "name": name, "purl": ref}
            comp["properties"] = [_prop("role", "crypto-consumer"), _prop("inherits-policy-via", lib)]
            ref = bom.add(comp) if ref not in bom.refs else ref
            by_name.setdefault(name, ref)
            if prov:
                bom.dep(ref, depends=[prov])
    for pkg in pkgs.get("all") or []:
        ref = _purl(pkg, distro)
        if ref not in bom.refs:
            bom.add({"type": "library", "bom-ref": ref, "name": pkg["name"],
                     "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref})
    openssl_ref = by_name.get("openssl-libs")
    openssh_ref = by_name.get("openssh-server") or by_name.get("openssh")
    # ---- OpenSSL PQ capability (provided, possibly unused)
    ossl = scan.get("openssl") or {}
    cap_refs = []
    if ossl.get("mlkem"):
        cap_refs += [bom.algorithm("ML-KEM-768", "openssl list -kem-algorithms", usage="capability", arch=arch),
                     bom.algorithm("ML-KEM-1024", "openssl list -kem-algorithms", usage="capability", arch=arch)]
    if ossl.get("mldsa"):
        cap_refs += [bom.algorithm("ML-DSA-65", "openssl list -signature-algorithms", usage="capability", arch=arch),
                     bom.algorithm("ML-DSA-87", "openssl list -signature-algorithms", usage="capability", arch=arch)]
    if openssl_ref and cap_refs:
        bom.dep(openssl_ref, provides=[r for r in cap_refs if r])
    services = {s.get("port"): s for s in scan.get("services") or []}
    # ---- TLS endpoints observed from outside
    for ep in _endpoints(tls):
        if not ep.get("speaks_tls"):
            continue
        port = ep.get("port")
        loc = "%s:%s" % (meta.get("address") or host, port)
        alg_refs, cert_refs, suites = [], [], {}
        seen_groups = []
        for probe in ep.get("probes") or []:
            if not probe.get("handshake"):
                continue
            g = probe.get("group")
            if g:
                if g not in seen_groups:
                    seen_groups.append(g)
                alg_refs.append(bom.algorithm(g, "TLS handshake from control node", loc, arch=arch))
            cert = probe.get("certificate")
            if cert:
                cert_refs.append(_cert_component(bom, cert, "presented in TLS handshake", loc, arch))
                alg_refs.append(bom.algorithm(_peer_sig_name(probe.get("peer_signature_type"), cert),
                                              "TLS handshake from control node", loc, arch=arch))
            cipher = probe.get("cipher")
            if cipher and cipher not in suites:
                algs, ids = TLS13_SUITES.get(cipher, ([], []))
                suites[cipher] = {"name": cipher,
                                  "algorithms": [bom.algorithm(a, "TLS handshake from control node", loc, arch=arch) for a in algs],
                                  "identifiers": ids}
        alg_refs = [r for r in dict.fromkeys(alg_refs) if r]
        cert_refs = list(dict.fromkeys(cert_refs))
        svc = services.get(port) or {}
        proto_ref = "crypto/protocol/tls/%s" % _slug(loc)
        versions = sorted(set(p.get("protocol") for p in ep.get("probes") or [] if p.get("protocol")))
        best = "pq-hybrid" if any(g in HYBRID_GROUPS for g in seen_groups) else (
            "quantum-vulnerable" if seen_groups else "unknown")
        proto = {"type": "cryptographic-asset", "bom-ref": proto_ref, "name": "TLS endpoint %s" % loc,
                 "cryptoProperties": {"assetType": "protocol",
                                      "protocolProperties": {"type": "tls",
                                                             "version": (versions[-1].replace("TLSv", "") if versions else "unknown"),
                                                             "cipherSuites": list(suites.values()),
                                                             "cryptoRefArray": alg_refs + cert_refs}},
                 "properties": [_prop("status", best), _prop("location", loc),
                                _prop("observed-by", "outside-in openssl s_client probes from the control node"),
                                _prop("groups-negotiated", ",".join(seen_groups) or "none"),
                                _prop("service", svc.get("process") or "unknown")]}
        bom.add(proto)
        bom.dep(proto_ref, depends=alg_refs + cert_refs)
        svc_pkg = by_name.get(svc.get("package") or "")
        if not svc_pkg and svc.get("process") == "nginx":
            svc_pkg = by_name.get("nginx-core") or by_name.get("nginx")
        if svc_pkg:
            bom.dep(svc_pkg, depends=[proto_ref] + ([openssl_ref] if openssl_ref else []))
        if openssl_ref:
            bom.dep(openssl_ref, provides=[r for r in alg_refs])
    # ---- SSH service
    sshi = scan.get("ssh") or {}
    sp = _ssh(ssh)
    ssh_algs = list(sshi.get("server_kex") or [])
    if sp and sp["default"].get("kex") and sp["default"]["kex"] not in ssh_algs:
        ssh_algs.insert(0, sp["default"]["kex"])
    if ssh_algs or sp:
        loc = "%s:%s" % (meta.get("address") or host, sshi.get("port") or 22)
        neg_kex = sp["default"].get("kex") if sp else None
        refs = [bom.algorithm(a, "ssh -v from the control node" if a == neg_kex else "sshd -T (effective server configuration)",
                              loc, usage="in-use" if a == neg_kex else "allowed", arch=arch) for a in ssh_algs]
        hk_refs = []
        for key in sshi.get("host_keys") or []:
            name = "RSA-%s" % key["bits"] if key["type"] == "RSA" else (
                "ECDSA-P%s" % key["bits"] if key["type"] == "ECDSA" else ("Ed25519" if key["type"] == "ED25519" else key["type"]))
            aref = bom.algorithm(name, "ssh host key", loc, arch=arch)
            kref = "crypto/key/ssh-host-%s" % _slug(key["fingerprint"])[-24:]
            bom.add({"type": "cryptographic-asset", "bom-ref": kref, "name": "SSH host key %s (%s)" % (name, key["path"]),
                     "cryptoProperties": {"assetType": "related-crypto-material",
                                          "relatedCryptoMaterialProperties": {"type": "public-key", "state": "active",
                                                                              "algorithmRef": aref, "size": int(key["bits"]),
                                                                              "id": key["fingerprint"]}},
                     "properties": [_prop("status", alg_status(name)), _prop("threat", "quantum-forgery"), _prop("location", key["path"])]})
            hk_refs.append(kref)
            refs.append(aref)
        refs = [r for r in dict.fromkeys(refs) if r]
        neg = sp["default"].get("kex") if sp else None
        sref = "crypto/protocol/ssh/%s" % _slug(loc)
        bom.add({"type": "cryptographic-asset", "bom-ref": sref, "name": "SSH service %s" % loc,
                 "cryptoProperties": {"assetType": "protocol",
                                      "protocolProperties": {"type": "ssh", "version": "2.0", "cryptoRefArray": refs + hk_refs}},
                 "properties": [_prop("status", alg_status(neg) if neg else "unknown"), _prop("location", loc),
                                _prop("kex-negotiated", neg or "unknown"),
                                _prop("server-accepts-mlkem", str(bool(sp and sp.get("server_accepts_pq"))).lower()),
                                _prop("observed-by", "ssh -v from the control node (the Ansible channel) and sshd -T")]})
        bom.dep(sref, depends=refs + hk_refs)
        if openssh_ref:
            bom.dep(openssh_ref, depends=[sref] + ([openssl_ref] if openssl_ref else []), provides=refs)
    # ---- certificates on disk
    for cert in scan.get("certificates") or []:
        cref = _cert_component(bom, cert, "filesystem scan", cert.get("path"), arch)
        for user in cert.get("used_by") or []:
            pref = by_name.get(user) or by_name.get(user + "-core")
            if pref:
                bom.dep(pref, depends=[cref])
    # ---- data at rest and software signing
    for vol in scan.get("luks") or []:
        if (vol.get("cipher") or "").startswith("aes-xts") and vol.get("key_bits") == 512:
            bom.algorithm("AES-256-XTS", "cryptsetup luksDump", vol.get("device"), arch=arch)
    if any(k.get("post_quantum") for k in pkgs.get("rpm_signing_keys") or []):
        ref = bom.algorithm("ML-DSA-87+Ed448", "rpm -q gpg-pubkey (Red Hat PQ release key)", "rpmdb", arch=arch)
        if by_name.get("rpm-sequoia"):
            bom.dep(by_name["rpm-sequoia"], provides=[ref])
    summary = pqc_assess(scan, tls, ssh, meta)
    deps = []
    for entry in bom.deps.values():
        clean = {"ref": entry["ref"]}
        if entry["dependsOn"]:
            clean["dependsOn"] = [r for r in entry["dependsOn"] if r in bom.refs]
        if entry["provides"]:
            clean["provides"] = [r for r in entry["provides"] if r in bom.refs]
        if entry["ref"] in bom.refs:
            deps.append(clean)
    counts = {}
    for comp in bom.components:
        if comp["type"] == "cryptographic-asset":
            status = [p["value"] for p in comp.get("properties", []) if p["name"] == "%s:status" % NS]
            usage = [p["value"] for p in comp.get("properties", []) if p["name"] == "%s:usage" % NS]
            if usage and usage[0] in ("capability", "allowed"):
                continue
            key = status[0] if status else "unknown"
            counts[key] = counts.get(key, 0) + 1
    host_ref = "host/%s" % _slug(host)
    bom_doc = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {
            "timestamp": meta.get("generated_at") or _now(),
            "lifecycles": [{"phase": "operations"}, {"phase": "discovery"}],
            "tools": {"components": [{"type": "application", "name": KIT_NAME, "version": KIT_VERSION,
                                      "description": "Agentless discovery with Ansible (pqc_host_scan, pqc_tls_probe, pqc_ssh_probe)"}]},
            "component": {"type": "operating-system", "bom-ref": host_ref, "name": osi.get("name") or "Linux",
                          "version": osi.get("version_id") or "unknown",
                          "description": "%s (%s)" % (host, arch or "?"),
                          "properties": [_prop("hostname", host), _prop("fqdn", osi.get("fqdn") or host),
                                         _prop("kernel", osi.get("kernel") or "?"), _prop("fips-mode", str(bool(osi.get("fips"))).lower()),
                                         _prop("crypto-policy", pol.get("current") or "?"),
                                         _prop("crypto-policy-pq-active", str(bool(pol.get("pq_active"))).lower())]},
            "properties": [_prop("phase", meta.get("phase") or "discovery"), _prop("run-id", meta.get("run_id") or "-"),
                           _prop("profile", meta.get("profile") or "nist"),
                           _prop("readiness-score", summary["score"]),
                           _prop("assets-in-use-quantum-vulnerable", counts.get("quantum-vulnerable", 0)),
                           _prop("assets-in-use-pq-or-hybrid", counts.get("pq", 0) + counts.get("pq-hybrid", 0)),
                           _prop("note", "usage=in-use: negotiated or presented; allowed: enabled fallback; capability: implemented, unused")],
        },
        "components": bom.components,
        "dependencies": deps,
    }
    return bom_doc


def pqc_cbom_stats(bom):
    """Small summary of a CBOM for console and report (in-use assets only in by_status)."""
    stats = {"components": 0, "crypto_assets": 0, "packages": 0, "by_status": {}, "by_type": {}, "allowed": 0}
    for comp in (bom or {}).get("components") or []:
        stats["components"] += 1
        if comp.get("type") == "cryptographic-asset":
            props = {p["name"]: p["value"] for p in comp.get("properties") or []}
            if props.get("%s:usage" % NS) == "capability":
                continue
            stats["crypto_assets"] += 1
            if props.get("%s:usage" % NS) == "allowed":
                stats["allowed"] += 1
                continue
            st = props.get("%s:status" % NS, "unknown")
            stats["by_status"][st] = stats["by_status"].get(st, 0) + 1
            at = comp["cryptoProperties"]["assetType"]
            stats["by_type"][at] = stats["by_type"].get(at, 0) + 1
        else:
            stats["packages"] += 1
    return stats


# ---------------------------------------------------------------- proofs
def pqc_proofs(tls=None, ssh=None, scan=None, meta=None):
    """Evaluate the verification probes for one host into PASS/FAIL/WARN/INFO proofs."""
    meta = meta or {}
    scan = scan or {}
    caps = scan.get("capabilities") or {}
    pol = scan.get("crypto_policy") or {}
    host = meta.get("host") or "host"
    profile = meta.get("profile") or "nist"
    proofs = []

    def add(pid, label, result, expected, observed, evidence=None):
        proofs.append({"id": pid, "host": host, "label": label, "result": result,
                       "expected": expected, "observed": observed, "evidence": evidence or []})

    eps = [e for e in _endpoints(tls) if e.get("speaks_tls")]
    for ep in eps:
        port = ep.get("port")
        pq = _probe(ep, "pq-client") or {}
        legacy = _probe(ep, "legacy-client") or {}
        cnsa = _probe(ep, "cnsa2")
        group_ok = pq.get("handshake") and pq.get("group") in HYBRID_GROUPS
        add("tls-pq-kex", "%s:%s  PQ client gets hybrid ML-KEM key exchange" % (host, port),
            "pass" if group_ok else "fail", "X25519MLKEM768 (or another hybrid ML-KEM group)",
            pq.get("group") or pq.get("error") or "-", pq.get("evidence_lines"))
        sig = str(pq.get("peer_signature_type") or "")
        auth_ok = pq.get("handshake") and sig.lower().startswith("mldsa") and pq.get("verify_code") == 0
        if not caps.get("mldsa_certificates") and not auth_ok:
            add("tls-pq-auth", "%s:%s  PQ client authenticates the server with ML-DSA" % (host, port), "warn",
                "mldsa65 signature, chain verified to the PQC root, name checked",
                "not deployed: %s" % ("FIPS mode" if caps.get("fips") else "no ML-DSA on host"), pq.get("evidence_lines"))
        else:
            add("tls-pq-auth", "%s:%s  PQ client authenticates the server with ML-DSA" % (host, port),
                "pass" if auth_ok else "fail", "mldsa65 signature, chain verified to the PQC root, name checked",
                "%s, verify=%s" % (sig or pq.get("error") or "-", pq.get("verify_text") or pq.get("verify_code")),
                pq.get("evidence_lines"))
        leg_ok = legacy.get("handshake") and legacy.get("verify_code") == 0 and \
            str(legacy.get("peer_signature_type") or "").upper().startswith("RSA")
        add("tls-legacy", "%s:%s  Legacy client still connects (no outage)" % (host, port),
            "pass" if leg_ok else "fail", "RSA-PSS signature with a classical group, verified to the legacy CA",
            "%s / %s" % (legacy.get("peer_signature_type") or legacy.get("error") or "-", legacy.get("group") or "-"),
            legacy.get("evidence_lines"))
        if cnsa is not None:
            c_ok = cnsa.get("handshake") and cnsa.get("group") == "SecP384r1MLKEM1024" and \
                str(cnsa.get("peer_signature_type") or "").lower() == "mldsa87"
            add("tls-cnsa2", "%s:%s  CNSA 2.0 parameter check (ML-KEM-1024 + ML-DSA-87)" % (host, port),
                "pass" if c_ok else ("fail" if profile == "cnsa2" else "info"),
                "SecP384r1MLKEM1024 with an mldsa87 signature",
                "%s / %s" % (cnsa.get("group") or cnsa.get("error") or "-", cnsa.get("peer_signature_type") or "-"),
                cnsa.get("evidence_lines"))
    sp = _ssh(ssh)
    if sp:
        kex = sp["default"].get("kex")
        ok = kex in PQ_SSH_KEX
        res = "pass" if ok else ("warn" if not caps.get("ssh_mlkem") else "fail")
        hint = ""
        if not ok and not caps.get("ssh_mlkem"):
            hint = " (OpenSSH on this release has no ML-KEM)"
        elif not ok:
            hint = " (server does not offer ML-KEM: check 'sshd -T'; update crypto-policies, RHBA-2026:18629)"
        add("ssh-kex", "%s  Ansible SSH channel negotiates hybrid ML-KEM" % host, res, "mlkem768x25519-sha256",
            (kex or sp["default"].get("error") or "-") + hint,
            ["kex: algorithm: %s" % kex, "server accepts mlkem768x25519-sha256: %s" % sp.get("server_accepts_pq")])
    add("policy", "%s  System-wide crypto policy has PQC enabled" % host,
        "pass" if pol.get("pq_active") else "fail", "ML-KEM/ML-DSA present in /etc/crypto-policies/state/CURRENT.pol",
        "%s (%s)" % (pol.get("current"), "PQ active" if pol.get("pq_active") else "PQ off"),
        ["update-crypto-policies --show -> %s" % pol.get("current")] + ["CURRENT.pol: %s" % ", ".join((pol.get("pq_tokens") or [])[:6])])
    return proofs


# ---------------------------------------------------------------- console + report
def _bar(score, width=20):
    filled = int(round(width * (score or 0) / 100.0))
    return "#" * filled + "." * (width - filled)


def pqc_console(summaries, title="PQC DISCOVERY"):
    lines = ["%s  (%d host%s)" % (title, len(summaries or []), "" if len(summaries or []) == 1 else "s")]
    for s in summaries or []:
        lines.append("")
        lines.append("%-8s %-10s policy=%-12s readiness [%s] %3d%%  (%d/%d checks)" % (
            s["host"], s["os"], s["policy"]["current"], _bar(s["score"]), s["score"], s["passed"], s["applicable"]))
        for e in s["endpoints"]:
            lines.append("   TLS %-5s %-8s kex=%-18s cert=%-10s %s" % (
                e["port"], e["process"] or "?", e["kex"] or "?",
                ((e["pq_cert"] or {}).get("key") + "+" if e["pq_cert"] else "") + (e["cert"]["key"] or "?"),
                "HYBRID-PQ" if e["hybrid_supported"] else "QUANTUM-VULNERABLE"))
        if s.get("ssh"):
            lines.append("   SSH       sshd     kex=%-30s %s" % (s["ssh"]["kex"], "HYBRID-PQ" if s["ssh"]["kex"] in PQ_SSH_KEX else "QUANTUM-VULNERABLE"))
        for c in s["checks"]:
            lines.append("   [%s] %s" % ({"pass": "PASS", "fail": "FAIL", "na": " NA "}[c["result"]], c["label"]))
        if s["policy"]["recommendation"].get("action") in ("set", "upgrade"):
            lines.append("   next: %s" % s["policy"]["recommendation"]["reason"])
    return lines


def pqc_proof_console(proofs):
    icons = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "info": "INFO"}
    lines = []
    for p in proofs or []:
        lines.append("[%s] %s" % (icons.get(p["result"], p["result"]), p["label"]))
        lines.append("       expected: %s" % p["expected"])
        lines.append("       observed: %s" % p["observed"])
    passed = len([p for p in proofs or [] if p["result"] == "pass"])
    failed = len([p for p in proofs or [] if p["result"] == "fail"])
    lines.append("")
    lines.append("%d passed, %d failed, %d warnings/info" % (passed, failed, len(proofs or []) - passed - failed))
    return lines


def pqc_report_model(before=None, after=None, proofs=None, evidence=None, meta=None):
    """Assemble everything the HTML report needs (keeps the Jinja template simple)."""
    meta = meta or {}
    before = before or []
    after = after or []

    def fleet(summaries):
        if not summaries:
            return None
        targets = [s for s in summaries if s.get("role") != "reference"] or summaries
        return {"score": int(round(sum(s["score"] for s in targets) / float(len(targets)))),
                "hosts": len(summaries),
                "high": sum(1 for s in summaries for f in s["findings"] if f["severity"] == "high"),
                "vulnerable_endpoints": sum(1 for s in summaries for e in s["endpoints"] if not e["hybrid_supported"]),
                "ssh_vulnerable": sum(1 for s in summaries if s.get("ssh") and s["ssh"]["kex"] not in PQ_SSH_KEX)}

    hosts = []
    names = [s["host"] for s in after] + [s["host"] for s in before if s["host"] not in [a["host"] for a in after]]
    for name in names:
        b = next((s for s in before if s["host"] == name), None)
        a = next((s for s in after if s["host"] == name), None)
        hosts.append({"name": name, "before": b, "after": a, "current": a or b,
                      "proofs": [p for p in proofs or [] if p.get("host") == name]})
    proofs = proofs or []
    return {
        "title": meta.get("title") or "Post-Quantum Readiness Proof",
        "org": meta.get("org") or "Agency",
        "profile": meta.get("profile") or "nist",
        "generated_at": meta.get("generated_at") or _now(),
        "run_id": meta.get("run_id"),
        "fleet_before": fleet(before), "fleet_after": fleet(after),
        "hosts": hosts,
        "proofs": proofs,
        "proof_counts": {k: len([p for p in proofs if p["result"] == k]) for k in ("pass", "fail", "warn", "info")},
        "evidence": evidence or {},
        "kit": "%s %s" % (KIT_NAME, KIT_VERSION),
    }


def pqc_score_lines(before, after=None):
    """'app1   RHEL 9.9   readiness   0% -> 100%' for every host seen in either phase."""
    before = before or []
    after = after or []
    lines = []
    names = [s["host"] for s in before] + [s["host"] for s in after if s["host"] not in [b["host"] for b in before]]
    for name in names:
        b = next((s for s in before if s["host"] == name), None)
        a = next((s for s in after if s["host"] == name), None)
        cur = a or b
        lines.append("%-8s %-10s readiness %4s -> %4s   [%s]%s" % (
            name, cur["os"], ("%d%%" % b["score"]) if b else "-", ("%d%%" % a["score"]) if a else "-",
            _bar(a["score"] if a else b["score"]), "  (reference host, scanned only)" if cur.get("role") == "reference" else ""))
    return lines


def pqc_preflight_table(results, title="PREFLIGHT"):
    """results: list of {host, check, status PASS|WARN|FAIL|INFO, detail, fix}"""
    lines = [title]
    for r in results or []:
        lines.append("[%-4s] %-10s %s" % (r.get("status"), r.get("host", ""), r.get("check")))
        if r.get("detail"):
            lines.append("              %s" % str(r.get("detail"))[:160])
        if r.get("status") in ("FAIL", "WARN") and r.get("fix"):
            lines.append("              fix: %s" % r.get("fix"))
    fails = len([r for r in results or [] if r.get("status") == "FAIL"])
    warns = len([r for r in results or [] if r.get("status") == "WARN"])
    lines.append("")
    lines.append("RESULT: %s  (%d fail, %d warn)" % ("READY" if not fails else "NOT READY", fails, warns))
    return lines


class FilterModule(object):
    def filters(self):
        return {
            "pqc_preflight_table": pqc_preflight_table,
            "pqc_score_lines": pqc_score_lines,
            "pqc_assess": pqc_assess,
            "pqc_cbom": pqc_cbom,
            "pqc_cbom_stats": pqc_cbom_stats,
            "pqc_proofs": pqc_proofs,
            "pqc_console": pqc_console,
            "pqc_proof_console": pqc_proof_console,
            "pqc_report_model": pqc_report_model,
        }
