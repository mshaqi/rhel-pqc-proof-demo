#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Offline tests for rhel-pqc-proof-demo (no Ansible, no RHEL needed).

Emulates RHEL 9.9 / 10.3 / 9.6 / 8.10 command output, runs the real scanner,
probe parsers, assessment, CycloneDX CBOM builder, CBOM validator, proof
evaluation, console output and the HTML report template.

  python3 tests/test_offline.py [--out DIR]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(KIT, "library"))
sys.path.insert(0, os.path.join(KIT, "filter_plugins"))
sys.path.insert(0, HERE)

import fixtures as F            # noqa: E402
import pqc_host_scan as scan_mod  # noqa: E402
import pqc_tls_probe as tls_mod   # noqa: E402
import pqc_ssh_probe as ssh_mod   # noqa: E402
import pqc as flt                 # noqa: E402

FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


# ------------------------------------------------------------------ certificates
def make_certs(root):
    """RSA leaf from a legacy CA; ML-DSA-65 leaf from an ML-DSA-87 CA (python-cryptography if it can)."""
    os.makedirs(os.path.join(root, "etc/pki/nginx/private"), exist_ok=True)
    os.makedirs(os.path.join(root, "etc/pki/tls/certs"), exist_ok=True)
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    now = datetime.datetime.now(datetime.timezone.utc)

    def name(o, cn):
        return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, o), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def build(subject, issuer, pub, key, alg, ca=False):
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
             .serial_number(x509.random_serial_number()).not_valid_before(now)
             .not_valid_after(now + datetime.timedelta(days=90))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if not ca:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("app1")]), critical=False) \
                 .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        return b.sign(key, alg)

    ca_k = rsa.generate_private_key(65537, 2048)
    ca = build(name("Agency", "Agency Legacy Issuing CA"), name("Agency", "Agency Legacy Issuing CA"), ca_k.public_key(), ca_k, hashes.SHA256(), True)
    lk = rsa.generate_private_key(65537, 2048)
    leaf = build(name("Agency", "app1"), ca.subject, lk.public_key(), ca_k, hashes.SHA256())
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()
    open(os.path.join(root, "etc/pki/nginx/app1-rsa.crt"), "w").write(pem(leaf))
    open(os.path.join(root, "etc/pki/nginx/private/app1-rsa.key"), "w").write("not a cert\n")
    open(os.path.join(root, "etc/pki/nginx/app1-rsa.csr"), "w").write("-----BEGIN CERTIFICATE REQUEST-----\n")
    open(os.path.join(root, "etc/pki/tls/certs/ca-bundle.crt"), "w").write(pem(ca) * 3)  # must be skipped
    out = {"rsa": pem(leaf), "legacy_ca": pem(ca), "mldsa": None}
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        pk = mldsa.MLDSA87PrivateKey.generate()
        pca = build(name("Agency", "Agency Post-Quantum Root CA"), name("Agency", "Agency Post-Quantum Root CA"), pk.public_key(), pk, None, True)
        sk = mldsa.MLDSA65PrivateKey.generate()
        pleaf = build(name("Agency", "app1"), pca.subject, sk.public_key(), pk, None)
        out["mldsa"], out["pqc_ca"] = pem(pleaf), pem(pca)
    except Exception as exc:  # older python-cryptography: ML-DSA parts are skipped
        print("  note: ML-DSA certificate generation unavailable here (%s)" % exc)
    return out


def x509_dict(pem):
    proc = subprocess.run(["openssl", "x509", "-noout", "-text", "-fingerprint", "-sha256"],
                          input=pem, capture_output=True, text=True)
    return tls_mod.parse_x509_text(proc.stdout)


# ------------------------------------------------------------------ fake RHEL host
class FakeHost(object):
    def __init__(self, osname, policy, pol_text, ossl, kem, sig, sshq, kex, ss, providers, gpg,
                 modules, root, nginx=None, fips="0"):
        self.files = {"/etc/os-release": F.OS_RELEASE[osname],
                      "/proc/sys/crypto/fips_enabled": fips,
                      "/etc/crypto-policies/state/CURRENT.pol": pol_text,
                      "/etc/crypto-policies/back-ends/opensslcnf.config": "Groups = *X25519MLKEM768:X25519\n" if "MLKEM" in pol_text else "Groups = X25519:secp256r1\n"}
        self.policy, self.ossl, self.kem, self.sig = policy, ossl, kem, sig
        self.sshq, self.kex, self.ss, self.providers, self.gpg = sshq, kex, ss, providers, gpg
        self.modules, self.root, self.nginx = modules, root, nginx

    def run(self, cmd, data=None, timeout=30):
        c = " ".join(cmd)
        if c == "update-crypto-policies --show":
            return 0, self.policy + "\n", ""
        if c == "openssl version":
            return 0, self.ossl + "\n", ""
        if c == "openssl list -kem-algorithms":
            return 0, self.kem, ""
        if c == "openssl list -signature-algorithms":
            return 0, self.sig, ""
        if c == "ssh -V":
            return 0, "", ("OpenSSH_9.9p1, " if "mlkem" in self.sshq else "OpenSSH_8.7p1, ") + self.ossl + "\n"
        if c == "ssh -Q kex":
            return 0, self.sshq, ""
        if c == "sshd -T":
            return 0, F.SSHD_T.format(kex=self.kex), ""
        if cmd[:2] == ["ssh-keygen", "-lf"]:
            typ = cmd[2].split("ssh_host_")[1].split("_key")[0]
            bits = {"rsa": 3072, "ecdsa": 256, "ed25519": 256}[typ]
            return 0, "%d SHA256:fake%s root@app1 (%s)\n" % (bits, typ, typ.upper()), ""
        if c == "ss -Htlnp":
            return 0, self.ss, ""
        if cmd[:2] == ["rpm", "-qf"]:
            return 0, "nginx-core|1.20.1-22.el9_6.x86_64", ""
        if c == "nginx -T":
            if not self.nginx:
                return 127, "", "No such file or directory"
            return 0, self.nginx, "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
        if cmd[:2] == ["openssl", "x509"]:
            proc = scan_mod.subprocess.run(cmd, capture_output=True, text=True)
            return proc.returncode, proc.stdout, proc.stderr
        if cmd[:2] == ["rpm", "-q"] and "--whatrequires" in cmd:
            cap = cmd[cmd.index("--whatrequires") + 1]
            lib = [k for k, caps in scan_mod.LIB_CAPABILITIES.items() if cap in caps][0]
            lines = "".join("%s|(none)|1.0|1.el9|x86_64|Red Hat, Inc.\n" % n for n in F.CONSUMERS[lib])
            return 0, lines, ""
        if cmd[:3] == ["rpm", "-q", "gpg-pubkey"]:
            return 0, self.gpg, ""
        if cmd[:2] == ["rpm", "-q"]:
            have = {p[0]: p for p in self.providers}
            out = ""
            for n in cmd[4:]:
                if n in have:
                    p = have[n]
                    out += "%s|%s|%s|%s|%s|Red Hat, Inc.\n" % p
                else:
                    out += "package %s is not installed\n" % n
            return 1, out, ""
        if c.startswith("lsblk"):
            return 0, "vda\nvda1 xfs\nvda2 LVM2_member\n", ""
        return 127, "", "unknown command in test: %s" % c

    def read(self, path, limit=0):
        return self.files.get(path)

    def glob(self, pattern):
        if pattern.endswith("modules/*.pmod") and pattern.startswith("/usr/share"):
            return ["/usr/share/crypto-policies/policies/modules/%s.pmod" % m for m in self.modules]
        if pattern.endswith("policies/*.pol") and pattern.startswith("/usr/share"):
            return ["/usr/share/crypto-policies/policies/%s.pol" % p for p in ("DEFAULT", "FIPS", "FUTURE", "LEGACY")]
        if pattern == "/etc/ssh/ssh_host_*_key.pub":
            return ["/etc/ssh/ssh_host_%s_key.pub" % t for t in ("ecdsa", "ed25519", "rsa")]
        return []


def scan_with(host, cert_paths):
    scan_mod._run, scan_mod._read, scan_mod._glob = host.run, host.read, host.glob
    real_readlink = os.readlink
    os.readlink = lambda p: "/usr/sbin/nginx" if p.startswith("/proc/") else real_readlink(p)
    try:
        return scan_mod.run_scan({"cert_paths": cert_paths, "sbom_scope": "crypto",
                                  "probe_skip_ports": [22, 25, 53, 80, 111, 2049, 5355], "max_cert_files": 50})
    finally:
        os.readlink = real_readlink


# ------------------------------------------------------------------ probe fixtures
def s_ok(issuer, pem, sig, group, vcode=0, vtext="ok"):
    groupline = ("Negotiated TLS1.3 group: %s" % group) if "MLKEM" in group else ("Server Temp Key: %s, 253 bits" % group)
    sigline = "Peer signature type: %s" % sig if sig.startswith("mldsa") else "Peer signing digest: SHA256\nPeer signature type: %s" % sig
    body = pem.replace("-----BEGIN CERTIFICATE-----\n", "").replace("-----END CERTIFICATE-----\n", "").strip()
    return F.S_CLIENT_OK.format(issuer=issuer, pem=body, sigline=sigline, groupline=groupline,
                                verification="OK" if vcode == 0 else "unable to verify the first certificate",
                                vcode=vcode, vtext=vtext)


def probe_result(name, text, port=443):
    res = tls_mod.parse_s_client(text, 0 if "Cipher is (NONE)" not in text else 1)
    pems = tls_mod.PEM_RE.findall(text)
    res.update({"name": name, "port": port, "certificate": x509_dict(pems[0] + "\n") if pems else None,
                "evidence_lines": [l.strip() for l in text.splitlines() if any(k in l for k in
                                   ("Peer signature type", "Negotiated TLS1.3 group", "Server Temp Key", "Peer Temp Key", "Verify return code", "Cipher is"))]})
    return res


def tls_reg(probes, port=443):
    return {"changed": False, "endpoints": [{"host": "192.168.122.11", "port": port, "speaks_tls": True, "probes": probes}]}


def ssh_reg(host, default_kex, server_pq):
    d = ssh_mod.parse_ssh_debug(F.SSH_DEBUG.format(host=host, kex=default_kex))
    p = ssh_mod.parse_ssh_debug(F.SSH_DEBUG.format(host=host, kex="mlkem768x25519-sha256") if server_pq
                                else F.SSH_NOMATCH.format(host=host))
    return {"host": host, "port": 22, "default": d, "pq_only": p,
            "server_accepts_pq": p.get("kex") == "mlkem768x25519-sha256", "negotiated_pq": bool(d.get("pq"))}


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="keep the generated evidence here")
    ap.add_argument("--sample", default=None, help="also write a labelled sample report (simulated data) to this path")
    args = ap.parse_args()
    work = tempfile.mkdtemp(prefix="pqc-offline-")
    out = args.out or os.path.join(work, "evidence")
    for d in ("before", "after"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    root = os.path.join(work, "root")
    certs = make_certs(root)
    have_mldsa = bool(certs.get("mldsa"))
    paths = [os.path.join(root, "etc/pki/tls/certs"), os.path.join(root, "etc/pki/nginx")]

    print("\n[1] Scanner on emulated hosts")
    mods99 = ["AD-SUPPORT", "ECDHE-ONLY", "NO-CAMELLIA", "NO-ENFORCE-EMS", "NO-SHA1", "OSPP", "PQ", "SHA1"]
    mods103 = ["AD-SUPPORT", "AD-SUPPORT-LEGACY", "NO-CAMELLIA", "NO-ENFORCE-EMS", "NO-HMAC-SHA1", "NO-PQ", "OSPP", "PQ", "TEST-PQ"]
    prov99 = F.PROVIDERS["rhel99"]
    app_before = FakeHost("rhel99", "DEFAULT", F.POL_CLASSICAL, "OpenSSL 3.5.1 1 Jul 2025", F.KEM_35, F.SIG_35, F.SSH_Q_99,
                          F.KEX_CLASSICAL, F.SS_APP, prov99, F.GPG_KEYS["rhel99"], mods99, root,
                          nginx=F.NGINX_T.format(root=root, extra=""))
    s_before = scan_with(app_before, paths)
    rec = s_before["crypto_policy"]["recommendation"]
    check(s_before["os"]["major"] == 9 and s_before["os"]["minor"] == 9, "RHEL 9.9 detected")
    check(not s_before["crypto_policy"]["pq_active"], "PQ off on RHEL 9.9 DEFAULT (no MLKEM in CURRENT.pol)")
    check(rec["action"] == "set" and rec["target"] == "DEFAULT:PQ", "RHEL 9.9 plan: DEFAULT -> DEFAULT:PQ  (%s)" % rec["target"])
    check(s_before["capabilities"]["mldsa_certificates"] and s_before["capabilities"]["tls_hybrid_mlkem"], "OpenSSL 3.5 ML-KEM/ML-DSA capability")
    check(s_before["capabilities"]["ssh_mlkem"], "OpenSSH 9.9 ML-KEM capability (RHEL 9.8+)")
    check(s_before["tls_candidate_ports"] == [443], "TLS candidates = [443] (22/80/111 skipped, 25 loopback) -> %s" % s_before["tls_candidate_ports"])
    check(len(s_before["certificates"]) == 1 and s_before["certificates"][0]["public_key_algorithm"] == "RSA",
          "cert scan: 1 RSA cert, CA bundle and key/CSR skipped -> %s" % [c["path"].rsplit('/', 1)[1] for c in s_before["certificates"]])
    check(s_before["certificates"][0]["used_by"] == ["nginx"], "certificate linked to nginx via nginx -T")
    check(len(s_before["ssh"]["host_keys"]) == 3, "3 SSH host keys found")
    check(len(s_before["packages"]["consumers"]["openssl"]) == len(F.CONSUMERS["openssl"]), "SBOM: OpenSSL consumers listed")
    check(not s_before["collector_errors"], "no collector errors (%s)" % s_before["collector_errors"])

    if have_mldsa:
        open(os.path.join(root, "etc/pki/nginx/app1-mldsa.crt"), "w").write(certs["mldsa"])
    app_after = FakeHost("rhel99", "DEFAULT:PQ", F.POL_PQ, "OpenSSL 3.5.1 1 Jul 2025", F.KEM_35, F.SIG_35, F.SSH_Q_99,
                         F.KEX_PQ, F.SS_APP, prov99, F.GPG_KEYS["rhel99"], mods99, root,
                         nginx=F.NGINX_T.format(root=root, extra=F.NGINX_DUAL.format(root=root) if have_mldsa else ""))
    s_after = scan_with(app_after, paths)
    check(s_after["crypto_policy"]["pq_active"] and s_after["crypto_policy"]["recommendation"]["action"] == "none",
          "after: PQ active, no further policy change")
    check(s_after["ssh"]["mlkem_enabled_server"], "after: sshd -T lists mlkem768x25519-sha256")
    if have_mldsa:
        algs = sorted(c["public_key_algorithm"] for c in s_after["certificates"])
        check(algs == ["ML-DSA-65", "RSA"], "after: certificates on disk = RSA + ML-DSA-65 -> %s" % algs)

    ctrl = FakeHost("rhel103", "DEFAULT", F.POL_PQ.replace("DEFAULT:PQ", "DEFAULT"), "OpenSSL 3.5.4 30 Sep 2025",
                    F.KEM_35, F.SIG_35, F.SSH_Q_99, F.KEX_PQ, F.SS_CTRL, F.PROVIDERS["rhel103"], F.GPG_KEYS["rhel103"], mods103, root)
    s_ctrl = scan_with(ctrl, [os.path.join(root, "nonexistent")])
    check(s_ctrl["crypto_policy"]["pq_active"] and s_ctrl["crypto_policy"]["recommendation"]["action"] == "none",
          "RHEL 10.3 DEFAULT: PQ on by default, nothing to do")
    check(s_ctrl["tls_candidate_ports"] == [], "control node: no TLS services")
    check(any(k["post_quantum"] for k in s_ctrl["packages"]["rpm_signing_keys"]), "RHEL 10.x: PQ RPM release key recognised")

    nopq = FakeHost("rhel103", "DEFAULT:NO-PQ", F.POL_CLASSICAL, "OpenSSL 3.5.4", F.KEM_35, F.SIG_35, F.SSH_Q_99,
                    F.KEX_CLASSICAL, F.SS_CTRL, F.PROVIDERS["rhel103"], "", mods103, root)
    r = scan_with(nopq, [])["crypto_policy"]["recommendation"]
    check(r["action"] == "set" and r["target"] == "DEFAULT", "RHEL 10.3 DEFAULT:NO-PQ plan: remove NO-PQ -> %s" % r["target"])
    old96 = FakeHost("rhel96", "DEFAULT", F.POL_CLASSICAL, "OpenSSL 3.2.2", F.KEM_32, F.SIG_32, F.SSH_Q_87,
                     F.KEX_CLASSICAL, F.SS_CTRL, prov99, "", ["AD-SUPPORT", "NO-SHA1", "OSPP"], root)
    s96 = scan_with(old96, [])
    check(s96["crypto_policy"]["recommendation"]["action"] == "upgrade" and not s96["capabilities"]["mldsa_certificates"],
          "RHEL 9.6: no PQ subpolicy -> upgrade recommended, no ML-DSA")
    old8 = FakeHost("rhel810", "DEFAULT", F.POL_CLASSICAL, "OpenSSL 1.1.1k", F.KEM_32, F.SIG_32, F.SSH_Q_87,
                    F.KEX_CLASSICAL, F.SS_CTRL, prov99, "", ["AD-SUPPORT"], root)
    check(scan_with(old8, [])["crypto_policy"]["recommendation"]["action"] == "upgrade", "RHEL 8.10: upgrade (Leapp) recommended")
    fips = FakeHost("rhel99", "FIPS", F.POL_CLASSICAL, "OpenSSL 3.5.1", F.KEM_35, F.SIG_35, F.SSH_Q_99, F.KEX_CLASSICAL,
                    F.SS_CTRL, prov99, "", mods99, root, fips="1")
    sf = scan_with(fips, [])
    check(sf["crypto_policy"]["recommendation"]["target"] == "FIPS:PQ" and not sf["capabilities"]["mldsa_certificates"],
          "FIPS mode RHEL 9.9: FIPS:PQ planned, ML-DSA identity skipped")

    print("\n[2] Probe parsers (OpenSSL 3.5 / OpenSSH 9.9 output)")
    rsa_pem, ml_pem = certs["rsa"], certs.get("mldsa") or certs["rsa"]
    legacy_issuer, pq_issuer = "Agency Legacy Issuing CA", "Agency Post-Quantum Root CA"
    fail = probe_result("x", F.S_CLIENT_FAIL)
    check(not fail["handshake"] and fail["error"] == "handshake-failure", "handshake failure classified")
    b_default = probe_result("default", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519", 21, "unable to verify the first certificate"))
    check(b_default["handshake"] and b_default["group"] == "X25519" and b_default["group_source"] == "server-temp-key"
          and b_default["peer_signature_type"] == "RSA-PSS", "before: X25519 + RSA-PSS parsed (Server Temp Key line)")
    a_pq = probe_result("pq-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768"))
    check(a_pq["group"] == "X25519MLKEM768" and a_pq["group_source"] == "negotiated" and a_pq["peer_signature_type"] == "mldsa65"
          and a_pq["verify_code"] == 0, "after: 'Negotiated TLS1.3 group: X25519MLKEM768' + 'Peer signature type: mldsa65' parsed")
    d = ssh_mod.parse_ssh_debug(F.SSH_DEBUG.format(host="h", kex="mlkem768x25519-sha256"))
    check(d["kex"] == "mlkem768x25519-sha256" and d["pq"] and d["hostkey_algorithm"] == "ecdsa-sha2-nistp256", "ssh -v kex line parsed")
    n = ssh_mod.parse_ssh_debug(F.SSH_NOMATCH.format(host="h"))
    check(n["kex"] is None and n["error"] == "kex-unsupported", "ssh 'no matching key exchange method' classified")
    check(tls_mod.build_cmd("openssl", "app1.example.com", 443, {"groups": "X25519MLKEM768", "strict": True}, "app1.example.com")
          == ["openssl", "s_client", "-connect", "app1.example.com:443", "-showcerts", "-servername", "app1.example.com",
              "-groups", "X25519MLKEM768", "-verify_return_error", "-verify_hostname", "app1.example.com"],
          "s_client command (name): SNI + -verify_hostname")
    cmd_ip = tls_mod.build_cmd("openssl", "192.168.122.11", 443, {"strict": True, "cafile": "ca.crt"}, "192.168.122.11")
    check("-servername" not in cmd_ip and cmd_ip[-2:] == ["-verify_ip", "192.168.122.11"], "s_client command (IP): no SNI, -verify_ip")

    print("\n[3] Assessment, CBOM and validation")
    tls_before = tls_reg([b_default, probe_result("pq-kex", F.S_CLIENT_FAIL), probe_result("pq-auth", F.S_CLIENT_FAIL),
                          probe_result("classical", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519", 21, "x"))])
    tls_after = tls_reg([probe_result("default", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768", 21, "x")),
                         probe_result("pq-kex", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768", 21, "x")),
                         probe_result("pq-auth", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768", 21, "x")),
                         probe_result("classical", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519", 21, "x"))])
    meta = lambda h, ph, role="target": {"host": h, "address": "192.168.122.11" if h == "app1" else "127.0.0.1", "phase": ph,
                                         "run_id": "20261129T230000Z", "generated_at": "2026-11-29T23:00:00Z", "profile": "nist",
                                         "role": role, "identity_ports": [443]}
    ssh_b, ssh_a = ssh_reg("192.168.122.11", "curve25519-sha256", False), ssh_reg("192.168.122.11", "mlkem768x25519-sha256", True)
    ssh_c = ssh_reg("127.0.0.1", "mlkem768x25519-sha256", True)
    skipped = {"changed": False, "skipped": True, "skip_reason": "Conditional result was False"}
    sum_b = flt.pqc_assess(s_before, tls_before, ssh_b, meta("app1", "before"))
    sum_a = flt.pqc_assess(s_after, tls_after, ssh_a, meta("app1", "after"))
    sum_c = flt.pqc_assess(s_ctrl, skipped, ssh_c, meta("ctrl", "before", "reference"))
    check(sum_b["score"] == 0 and [c["result"] for c in sum_b["checks"]] == ["fail"] * 4, "app1 before: 0%% (4/4 checks fail) -> %s%%" % sum_b["score"])
    check(sum_a["score"] == (100 if have_mldsa else 75), "app1 after: %s%%" % sum_a["score"])
    check(sum_c["score"] == 100 and sum_c["applicable"] == 2, "ctrl (RHEL 10.3 reference): 100%% with TLS checks n/a")
    check(any(f["area"] == "SSH" and f["severity"] == "high" for f in sum_b["findings"]), "before: SSH channel flagged high")
    for phase, items in (("before", [("app1", s_before, tls_before, ssh_b, "target"), ("ctrl", s_ctrl, skipped, ssh_c, "reference")]),
                         ("after", [("app1", s_after, tls_after, ssh_a, "target"), ("ctrl", s_ctrl, skipped, ssh_c, "reference")])):
        sums = []
        for host, s, t, sh, role in items:
            bom = flt.pqc_cbom(s, t, sh, meta(host, phase, role))
            json.dump(bom, open(os.path.join(out, phase, "%s.cbom.cdx.json" % host), "w"), indent=2)
            sums.append(flt.pqc_assess(s, t, sh, meta(host, phase, role)))
            st = flt.pqc_cbom_stats(bom)
            print("       %s/%s: %d components, %d crypto assets %s" % (phase, host, st["components"], st["crypto_assets"], st["by_status"]))
        json.dump(sums, open(os.path.join(out, phase, "summary.json"), "w"), indent=2)
    val = subprocess.run([sys.executable, os.path.join(KIT, "files", "validate_cbom.py"), os.path.join(out, "before"),
                          os.path.join(out, "after")], capture_output=True, text=True)
    print("\n".join("       " + l for l in val.stdout.splitlines()))
    check(val.returncode == 0, "every CBOM passes the built-in CycloneDX 1.6 validator")
    bom_a = json.load(open(os.path.join(out, "after", "app1.cbom.cdx.json")))
    names = [c["name"] for c in bom_a["components"]]
    check("X25519MLKEM768" in names and "mlkem768x25519-sha256" in names, "after CBOM lists X25519MLKEM768 and mlkem768x25519-sha256")
    alg = next(c for c in bom_a["components"] if c["name"] == "X25519MLKEM768")
    check(alg["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3, "X25519MLKEM768 tagged NIST PQ level 3")
    deps = {d["ref"]: d for d in bom_a["dependencies"]}
    ossl_ref = next(c["bom-ref"] for c in bom_a["components"] if c["name"] == "openssl-libs")
    check(any("X25519MLKEM768" in r for r in deps[ossl_ref].get("provides", [])), "openssl-libs 'provides' the hybrid group (SBOM <-> CBOM link)")
    check(ossl_ref.startswith("pkg:rpm/redhat/openssl-libs@3.5.1-4.el9_7?arch=x86_64&epoch=1&distro=rhel-9.9"), "RPM purl: %s" % ossl_ref)
    bad = json.load(open(os.path.join(out, "after", "app1.cbom.cdx.json")))
    bad["components"][0]["type"] = "crypto-asset"
    bad["dependencies"][0]["dependsOn"] = ["does-not-exist"]
    sys.path.insert(0, os.path.join(KIT, "files"))
    import validate_cbom
    errs = validate_cbom.check_builtin(bad)
    check(len(errs) >= 2, "validator catches a bad component type and a dangling reference (%d errors)" % len(errs))

    print("\n[4] Proofs")
    v_ok = tls_reg([probe_result("default-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                    probe_result("pq-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                    probe_result("legacy-client", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519")),
                    probe_result("cnsa2", F.S_CLIENT_FAIL)])
    proofs = flt.pqc_proofs(v_ok, ssh_a, s_after, meta("app1", "after"))
    res = {p["id"]: p["result"] for p in proofs}
    check(res == {"tls-pq-kex": "pass", "tls-pq-auth": "pass" if have_mldsa else res.get("tls-pq-auth"),
                  "tls-legacy": "pass", "tls-cnsa2": "info", "ssh-kex": "pass", "policy": "pass"}, "after: proofs %s" % res)
    proofs_b = flt.pqc_proofs(tls_reg([probe_result("default-client", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519")),
                                       probe_result("pq-client", F.S_CLIENT_FAIL),
                                       probe_result("legacy-client", s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519")),
                                       probe_result("cnsa2", F.S_CLIENT_FAIL)]), ssh_b, s_before, meta("app1", "drift"))
    rb = {p["id"]: p["result"] for p in proofs_b}
    check(rb["tls-pq-kex"] == "fail" and rb["ssh-kex"] == "fail" and rb["policy"] == "fail" and rb["tls-legacy"] == "pass",
          "drift/before: PQ proofs fail, legacy still passes -> %s" % rb)
    # OpenSSL 3.5 builds may print the classical group as "Negotiated TLS1.3 group: X25519" and the
    # signature by its TLS name; the legacy proof and the CBOM must read both styles.
    leg_text = s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519").replace(
        "Server Temp Key: X25519, 253 bits", "Negotiated TLS1.3 group: X25519").replace(
        "Peer signature type: RSA-PSS", "Peer signature type: rsa_pss_rsae_sha256")
    leg35 = probe_result("legacy-client", leg_text)
    check(leg35["group"] == "X25519" and leg35["peer_signature_type"] == "rsa_pss_rsae_sha256",
          "OpenSSL 3.5 style legacy output parsed (negotiated group line, TLS sigalg name)")
    v35 = tls_reg([probe_result("default-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                   probe_result("pq-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                   leg35, probe_result("cnsa2", F.S_CLIENT_FAIL)])
    r35 = {p["id"]: p["result"] for p in flt.pqc_proofs(v35, ssh_a, s_after, meta("app1", "after"))}
    check(r35["tls-legacy"] == "pass", "legacy proof passes with the rsa_pss_rsae_sha256 spelling -> %s" % r35["tls-legacy"])
    check(flt._peer_sig_name("rsa_pss_rsae_sha256", None) == "RSA", "CBOM maps rsa_pss_rsae_sha256 to RSA")
    # Real output from a RHEL 10 control node (OpenSSL 3.5.9, 29 Sep 2026), legacy client against the dual-cert server:
    #   Peer signature type: rsa_pss_rsae_sha256 / Peer Temp Key: X25519, 253 bits / Verify return code: 0 (ok)
    rhel = s_ok(legacy_issuer, rsa_pem, "RSA-PSS", "X25519").replace(
        "Server Temp Key: X25519, 253 bits", "Peer Temp Key: X25519, 253 bits").replace(
        "Peer signature type: RSA-PSS", "Peer signature type: rsa_pss_rsae_sha256")
    leg_rhel = probe_result("legacy-client", rhel)
    check(leg_rhel["group"] == "X25519" and leg_rhel["group_source"] == "server-temp-key"
          and leg_rhel["peer_signature_type"] == "rsa_pss_rsae_sha256" and leg_rhel["verify_code"] == 0,
          "RHEL 10 OpenSSL 3.5.9 legacy output parsed ('Peer Temp Key: X25519', rsa_pss_rsae_sha256)")
    check("Peer Temp Key: X25519" in " ".join(leg_rhel["evidence_lines"]), "the 'Peer Temp Key' line is kept as report evidence")
    v_rhel = tls_reg([probe_result("default-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                      probe_result("pq-client", s_ok(pq_issuer, ml_pem, "mldsa65", "X25519MLKEM768")),
                      leg_rhel, probe_result("cnsa2", F.S_CLIENT_FAIL)])
    r_rhel = {p["id"]: (p["result"], p["observed"]) for p in flt.pqc_proofs(v_rhel, ssh_a, s_after, meta("app1", "after"))}
    check(r_rhel["tls-legacy"] == ("pass", "rsa_pss_rsae_sha256 / X25519"),
          "legacy proof on RHEL output: pass, observed 'rsa_pss_rsae_sha256 / X25519' -> %s" % (r_rhel["tls-legacy"],))
    # before state on RHEL output: the default client gets classical X25519 + RSA, so the PQ KEX proof must FAIL with group X25519
    b_rhel = probe_result("default-client", rhel.replace("Verify return code: 0 (ok)", "Verify return code: 21 (unable to verify the first certificate)"))
    check(b_rhel["group"] == "X25519", "before state on RHEL output: default client group X25519 (not blank)")
    old_ssh = flt.pqc_proofs(skipped, ssh_reg("h", "curve25519-sha256", False), s96, meta("old", "after"))
    check({p["id"]: p["result"] for p in old_ssh}.get("ssh-kex") == "warn", "RHEL 9.6/9.7 SSH without ML-KEM -> WARN, not FAIL")
    fleet = [{"id": "cbom-valid", "host": "fleet", "label": "Every CBOM is valid CycloneDX 1.6", "result": "pass",
              "expected": "valid", "observed": val.stdout.splitlines()[-1], "evidence": val.stdout.splitlines()},
             {"id": "evidence-signed", "host": "fleet", "label": "Evidence manifest is signed with ML-DSA-87 and verifies",
              "result": "pass", "expected": "Verified OK", "observed": "Verified OK", "evidence": ["MANIFEST.sha256: 9 files"]}]
    all_proofs = proofs + fleet

    print("\n[5] Console output")
    for line in flt.pqc_console(json.load(open(os.path.join(out, "before", "summary.json"))), "PQC DISCOVERY | phase=before"):
        print("       " + line)
    for line in flt.pqc_proof_console(all_proofs):
        print("       " + line)
    for line in flt.pqc_score_lines(json.load(open(os.path.join(out, "before", "summary.json"))),
                                    json.load(open(os.path.join(out, "after", "summary.json")))):
        print("       " + line)

    print("\n[6] Report template (Ansible-strict undefined)")
    import jinja2

    class AnsibleLikeUndefined(jinja2.StrictUndefined):
        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            return self

        def __getitem__(self, key):
            return self

    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(KIT, "templates")), undefined=AnsibleLikeUndefined)
    tpl = env.get_template("report.html.j2")
    before = json.load(open(os.path.join(out, "before", "summary.json")))
    after = json.load(open(os.path.join(out, "after", "summary.json")))
    m1 = flt.pqc_report_model(before, [], [], {"validation": val.stdout.splitlines()},
                              {"org": "Agency", "profile": "nist", "run_id": "20261129T225500Z", "generated_at": "2026-11-29T22:55:00Z",
                               "title": "Post-Quantum Discovery Report"})
    m2 = flt.pqc_report_model(before, after, all_proofs,
                              {"validation": val.stdout.splitlines(), "pack": "pack-20261129T230000Z", "manifest_files": "9",
                               "signature": "Verified OK", "algorithm": "ML-DSA-87"},
                              {"org": "Agency", "profile": "nist", "run_id": "20261129T230000Z", "generated_at": "2026-11-29T23:00:00Z",
                               "title": "Post-Quantum Readiness Proof"})
    for name, model in (("report-before.html", m1), ("report-after.html", m2)):
        html = tpl.render(model=model)
        open(os.path.join(out, name), "w").write(html)
        check("<html" in html and "AnsibleLikeUndefined" not in html, "%s rendered (%d bytes)" % (name, len(html)))
    if args.sample:
        m2["title"] = "SAMPLE: Post-Quantum Readiness Proof (simulated lab data)"
        html = tpl.render(model=m2).replace(root, "")
        open(args.sample, "w").write(html)
        print("  sample report written to %s" % args.sample)

    print("\n%s  (%d failure%s)  evidence: %s" % ("ALL TESTS PASSED" if not FAILS else "TESTS FAILED", len(FAILS),
                                                 "" if len(FAILS) == 1 else "s", out))
    if not args.out:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
