#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluates the playbooks' most important Jinja expressions with Ansible-compatible
filters/tests against realistic data (no Ansible needed):
  SAN list, before-state policy choice, remediation plan, preflight verdicts,
  fleet aggregation, verify proofs, report model and console messages.
  python3 tests/eval_expressions.py
"""
import base64
import json
import os
import re
import sys

import jinja2
import yaml
from jinja2.nativetypes import NativeEnvironment

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(KIT, "filter_plugins"))
sys.path.insert(0, HERE)
import pqc  # noqa: E402

FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


class AnsibleUndefined(jinja2.StrictUndefined):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return self

    def __getitem__(self, key):
        return self


def vtuple(v):
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-]", str(v)))


def t_version(value, ver, op=">="):
    a, b = vtuple(value), vtuple(ver)
    return {">=": a >= b, ">": a > b, "<": a < b, "<=": a <= b, "==": a == b, "!=": a != b}[op]


def make_env():
    env = NativeEnvironment(undefined=AnsibleUndefined)

    def f_default(value, default_value="", boolean=False):
        if isinstance(value, jinja2.Undefined) or (boolean and not value):
            return default_value
        return value

    def f_extract(item, container, morekeys=None):
        try:
            value = container[item]
            if morekeys is not None:
                value = value[morekeys]
            return value
        except (KeyError, TypeError):
            return env.undefined("missing")

    def f_regex_search(value, pattern, *groups):
        m = re.search(pattern, value or "")
        if not m:
            return None
        return [m.group(int(g.lstrip("\\"))) for g in groups] if groups else m.group(0)

    def f_flatten(value):
        out = []
        for v in value:
            out.extend(v if isinstance(v, list) else [v])
        return out

    env.filters.update({
        "default": f_default, "d": f_default,
        "bool": lambda v: v if isinstance(v, bool) else str(v).lower() in ("true", "yes", "1", "on"),
        "ternary": lambda v, a, b: a if v else b,
        "to_json": lambda v: json.dumps(v), "to_nice_json": lambda v, indent=4: json.dumps(v, indent=indent),
        "from_json": lambda v: json.loads(v), "regex_search": f_regex_search,
        "regex_replace": lambda v, p, r="": re.sub(p, r, v or ""),
        "b64decode": lambda v: base64.b64decode(v).decode(), "flatten": f_flatten, "extract": f_extract,
        "unique": lambda v: list(dict.fromkeys(v)),
    })
    env.filters.update(pqc.FilterModule().filters())
    env.tests.update({
        "version": t_version, "regex": lambda v, p: bool(re.search(p, v or "")),
        "search": lambda v, p, ignorecase=False: bool(re.search(p, v or "", re.I if ignorecase else 0)),
        "match": lambda v, p: bool(re.match(p, v or "")), "file": lambda v: os.path.isfile(v),
    })
    return env


ENV = make_env()


def ev(value, ctx):
    """Template a YAML value roughly the way Ansible does (single expression -> native type)."""
    if isinstance(value, dict):
        return {k: ev(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [ev(v, ctx) for v in value]
    if not isinstance(value, str) or "{{" not in value and "{%" not in value:
        return value
    s = value.strip()
    m = re.fullmatch(r"\{\{(.*)\}\}", s, re.S)
    if m and "}}" not in m.group(1) and "{{" not in m.group(1):
        return ENV.compile_expression(m.group(1).strip(), undefined_to_none=False)(**ctx)
    return ENV.from_string(value).render(**ctx)


def task(playbook, name_prefix):
    for play in yaml.safe_load(open(os.path.join(KIT, playbook))):
        for t in play.get("tasks") or []:
            if t.get("name", "").startswith(name_prefix):
                return t
    raise KeyError(name_prefix)


def main():
    gv = yaml.safe_load(open(os.path.join(KIT, "group_vars", "all.yml")))

    print("[1] Subject Alternative Names")
    for addr, facts, expect in (
        ("192.168.122.11", {"fqdn": "app1.lab.example.com", "hostname": "app1", "default_ipv4": {"address": "192.168.122.11"}},
         "DNS:app1,IP:192.168.122.11,DNS:app1.lab.example.com"),
        ("app1.lab.example.com", {"fqdn": "app1.lab.example.com", "hostname": "app1", "default_ipv4": {"address": "10.0.0.5"}},
         "DNS:app1,DNS:app1.lab.example.com,IP:10.0.0.5"),
        ("10.1.1.9", {"fqdn": "localhost.localdomain", "hostname": "localhost"}, "DNS:app1,IP:10.1.1.9"),
    ):
        ctx = {"inventory_hostname": "app1", "ansible_facts": facts, "pqc_address": addr}
        san = ev(gv["pqc_san"], ctx)
        check(san == expect, "pqc_san(%s) = %s" % (addr, san))

    print("[2] Before-state policy choice (tasks/before_state.yml)")
    bs = yaml.safe_load(open(os.path.join(KIT, "tasks", "before_state.yml")))
    expr = bs[0]["ansible.builtin.set_fact"]["pqc_before_policy"]
    for ver, expect in (("9.9", "DEFAULT"), ("9.7", "DEFAULT"), ("10.3", "DEFAULT:NO-PQ"), ("10.1", "DEFAULT:NO-PQ"), ("10.0", "DEFAULT")):
        got = ev(expr, {"ansible_facts": {"distribution_major_version": ver.split(".")[0], "distribution_version": ver}})
        check(str(got).strip() == expect, "RHEL %s -> %s" % (ver, str(got).strip()))

    print("[3] Remediation plan (20_remediate.yml) from scanner output")
    import test_offline as T
    root = "/tmp/pqc-eval-root"
    T.make_certs(root)
    import fixtures as F
    mods99 = ["AD-SUPPORT", "NO-SHA1", "OSPP", "PQ"]
    host = T.FakeHost("rhel99", "DEFAULT", F.POL_CLASSICAL, "OpenSSL 3.5.1", F.KEM_35, F.SIG_35, F.SSH_Q_99, F.KEX_CLASSICAL,
                      F.SS_APP, F.PROVIDERS["rhel99"], "", mods99, root, nginx=F.NGINX_T.format(root=root, extra=""))
    plan_scan = json.loads(json.dumps(T.scan_with(host, [root + "/etc/pki/nginx"])))
    sf = task("20_remediate.yml", "Build the plan")["ansible.builtin.set_fact"]
    ctx = {"plan_scan": plan_scan}
    plan = ev(sf["pqc_plan"], ctx)
    has_nginx = ev(sf["pqc_has_nginx"], ctx)
    check(plan["policy_action"] == "set" and plan["policy_target"] == "DEFAULT:PQ" and plan["pq_identity"] is True
          and plan["ssh_pq"] is True and has_nginx is True, "RHEL 9.9 plan: %s nginx=%s" % (plan, has_nginx))
    show = task("20_remediate.yml", "The plan for this host")["ansible.builtin.debug"]["msg"]
    lines = ev(show, {"inventory_hostname": "app1", "plan_scan": plan_scan, "pqc_plan": plan, "pqc_leaf_algorithm": "mldsa65"})
    for line in lines:
        print("       " + line)
    check("add an ML-DSA-65 certificate" in lines[3], "plan text names ML-DSA-65")
    nonginx = dict(plan_scan, webservers={"nginx": None, "httpd": None})
    check(ev(sf["pqc_plan"], {"plan_scan": nonginx})["pq_identity"] is False and ev(sf["pqc_has_nginx"], {"plan_scan": nonginx}) is False,
          "no nginx -> no PQ identity, nginx tasks skipped")
    summ = task("20_remediate.yml", "Changes made")["ansible.builtin.debug"]["msg"]
    out = ev(summ, {"item": "app1", "hostvars": {"app1": {"pqc_plan": plan}}})
    print("       " + " ".join(out.split()))
    check("DEFAULT -> DEFAULT:PQ" in " ".join(out.split()), "summary line rendered")

    print("[4] Preflight verdicts (00_preflight.yml)")
    ctrl = task("00_preflight.yml", "Evaluate control node checks")["ansible.builtin.set_fact"]["pf_results"]
    good = {"ansible_version": {"full": "2.16.14"}, "lookup": lambda *a, **k: "/root",
            "pf_algs": {"stdout": F.KEM_35 + F.SIG_35}, "pf_ossl": {"stdout": "OpenSSL 3.5.4 30 Sep 2025"},
            "pf_kex": {"stdout_lines": F.SSH_Q_99.split()}, "pf_pol": {"stdout": "DEFAULT"}, "pf_polpq": {"stdout": "9"},
            "pf_role": {"results": [{"item": "/usr/share/ansible/collections/ansible_collections/redhat/rhel_system_roles/roles/crypto_policies",
                                     "stat": {"exists": True}}, {"item": "x", "stat": {"exists": False}}]},
            "pf_sudo": {"rc": 0}, "pf_js": {"rc": 1}, "pf_schema": {"stat": {"exists": False}}, "pqc_kit_dir": KIT,
            "pf_selftest": {"rc": 0, "stdout_lines": ["  step PASS", "SELFTEST PASSED: this control node can run every PQC step of the demo."]}}
    res = ev(ctrl, good)
    check([r["status"] for r in res] == ["PASS", "PASS", "PASS", "PASS", "PASS", "PASS", "PASS", "INFO"],
          "control node (RHEL 10.3) -> %s" % [r["status"] for r in res])
    bad = dict(good, ansible_version={"full": "2.12.0"}, pf_algs={"stdout": F.KEM_32 + F.SIG_32}, pf_kex={"stdout_lines": F.SSH_Q_87.split()},
               pf_polpq={"stdout": "0"}, pf_role={"results": [{"item": "a", "stat": {"exists": False}}]}, pf_sudo={"rc": 1},
               pf_selftest={"rc": 10, "stdout_lines": ["  PQC root CA with an ML-DSA-87 key   FAIL  unsupported", "SELFTEST FAILED: 10 step(s)."]})
    res_bad = ev(ctrl, bad)
    check([r["status"] for r in res_bad] == ["FAIL", "FAIL", "FAIL", "WARN", "WARN", "FAIL", "WARN", "INFO"],
          "old control node -> %s" % [r["status"] for r in res_bad])
    tgt = task("00_preflight.yml", "Evaluate target checks")
    tctx = {"inventory_hostname": "app1", "ansible_user": "demo", "lookup": lambda *a, **k: "demo",
            "ansible_facts": {"distribution": "RedHat", "distribution_version": "9.9"},
            "pf_t_algs": {"stdout": "OpenSSL 3.5.1\n" + F.KEM_35 + F.SIG_35, "stdout_lines": ["OpenSSL 3.5.1 1 Jul 2025"]},
            "pf_t_pol": {"stdout": "DEFAULT\nAD-SUPPORT.pmod\nPQ.pmod\n", "stdout_lines": ["DEFAULT", "AD-SUPPORT.pmod", "PQ.pmod"]},
            "pf_t_kex": {"stdout_lines": F.SSH_Q_99.split()}, "pf_t_nginx": {"rc": 0, "stdout_lines": ["nginx-1.20.1-22.el9_6.x86_64"]},
            "pf_t_port": {"stdout": "", "stdout_lines": []}, "pqc_tls_port": 443}
    for k, v in tgt["vars"].items():  # Ansible resolves task vars lazily; evaluate in dependency order
        tctx[k] = ev(v, tctx)
    res_t = ev(tgt["ansible.builtin.set_fact"]["pf_results"], tctx)
    check([r["status"] for r in res_t] == ["PASS"] * 7, "RHEL 9.9 target -> %s" % [r["status"] for r in res_t])
    old = dict(tctx, ansible_facts={"distribution": "RedHat", "distribution_version": "9.6"},
               pf_t_pol={"stdout": "DEFAULT\nAD-SUPPORT.pmod\n", "stdout_lines": ["DEFAULT"]},
               pf_t_kex={"stdout_lines": F.SSH_Q_87.split()},
               pf_t_port={"stdout": "LISTEN 0 511 0.0.0.0:443 users:((\"httpd\",pid=9,fd=4))", "stdout_lines": ["LISTEN 0 511 0.0.0.0:443 httpd"]})
    for k, v in tgt["vars"].items():
        old[k] = ev(v, old)
    res_o = ev(tgt["ansible.builtin.set_fact"]["pf_results"], old)
    check([r["status"] for r in res_o] == ["PASS", "WARN", "PASS", "WARN", "INFO", "PASS", "FAIL"],
          "RHEL 9.6 target with httpd on 443 -> %s" % [r["status"] for r in res_o])
    check(res_bad[2]["detail"].startswith("PQC root CA with an ML-DSA-87 key"), "self-test failure detail shows the failing step")
    table = pqc.pqc_preflight_table(res + res_t, "PREFLIGHT")
    for line in pqc.pqc_preflight_table(res_bad[:4], "PREFLIGHT (old control node, excerpt)"):
        print("       " + line)
    check(table[-1].startswith("RESULT: READY"), "preflight table: %s" % table[-1])
    collect = task("00_preflight.yml", "Collect results")["ansible.builtin.set_fact"]
    hv = {"localhost": {"pf_results": res}, "app1": {"pf_results": res_t}, "app2": {}}
    cctx = {"hostvars": hv, "groups": {"pqc_targets": ["app1", "app2"]}}
    check(len(ev(collect["pf_all"], cctx)) == len(res) + len(res_t) and int(ev(collect["pf_missing_count"], cctx)) == 1,
          "aggregation counts the unreachable target")

    print("[5] Discovery aggregation and meta (10_discover.yml)")
    meta = task("10_discover.yml", "Score the host")["ansible.builtin.set_fact"]["pqc_meta"]
    run = {"pqc_phase": "before", "pqc_run_id": "R1", "pqc_generated_at": "2026-11-29T23:00:00Z"}
    m_app = ev(meta, {"inventory_hostname": "app1", "pqc_address": "192.168.122.11", "run": run, "pqc_profile": "nist",
                      "groups": {"pqc_reference": ["ctrl"]}, "pqc_identity_ports": [443]})
    m_ctrl = ev(meta, {"inventory_hostname": "ctrl", "pqc_address": "127.0.0.1", "run": run, "pqc_profile": "nist",
                       "groups": {"pqc_reference": ["ctrl"]}, "pqc_identity_ports": [443]})
    check(m_app["role"] == "target" and m_ctrl["role"] == "reference" and m_app["identity_ports"] == [443], "roles: app1 target, ctrl reference")
    gather = task("10_discover.yml", "Gather the host assessments")["ansible.builtin.set_fact"]["pqc_summaries"]
    sums = ev(gather, {"groups": {"pqc_targets": ["app1"], "pqc_reference": ["ctrl"]},
                       "hostvars": {"app1": {"pqc_summary": {"host": "app1"}}, "ctrl": {"pqc_summary": {"host": "ctrl"}}}})
    check([s["host"] for s in sums] == ["app1", "ctrl"], "summaries gathered from hostvars")
    sums2 = ev(gather, {"groups": {"pqc_targets": ["app1", "dead"], "pqc_reference": []},
                        "hostvars": {"app1": {"pqc_summary": {"host": "app1"}}, "dead": {}}})
    check([s["host"] for s in sums2] == ["app1"], "unreachable host is skipped, not an error")

    print("[6] Verify: fleet proofs, report model, final message (30_verify.yml)")
    evd = os.environ.get("PQC_TEST_EVIDENCE", "/tmp/pqc-offline-evidence")
    if not os.path.isfile(os.path.join(evd, "after", "summary.json")):
        import subprocess
        subprocess.run([sys.executable, os.path.join(HERE, "test_offline.py"), "--out", evd], capture_output=True)
    before = json.load(open(os.path.join(evd, "before", "summary.json")))
    after = json.load(open(os.path.join(evd, "after", "summary.json")))
    fp = task("30_verify.yml", "Add the fleet-level proofs")["ansible.builtin.set_fact"]["pqc_all_proofs"]
    vctx = {"pqc_all_proofs": [{"id": "x", "host": "app1", "label": "l", "result": "pass", "expected": "e", "observed": "o", "evidence": []}],
            "pqc_val": {"rc": 0, "stdout_lines": ["PASS a", "ALL VALID: 4/4 CBOM files valid"]},
            "pqc_sigcheck": {"stdout": "Verified OK\n", "stderr": ""}, "pqc_manifest": {"stdout_lines": ["      9"]}}
    allp = ev(fp, vctx)
    check([p["result"] for p in allp] == ["pass", "pass", "pass"] and allp[2]["evidence"][0] == "MANIFEST.sha256: 9 files",
          "fleet proofs pass on 'Verified OK' and valid CBOMs")
    vctx2 = dict(vctx, pqc_val={"rc": 1, "stdout_lines": []}, pqc_sigcheck={"stdout": "", "stderr": "Verification failure"})
    allp2 = ev(fp, vctx2)
    check([p["result"] for p in allp2[1:]] == ["fail", "fail"] and allp2[1]["observed"] == "validator did not run",
          "fleet proofs fail correctly (empty validator output, bad signature)")
    rep = task("30_verify.yml", "Write the before/after report")["vars"]["model"]
    model = ev(rep, {"pqc_before": before, "pqc_summaries": after, "pqc_all_proofs": allp, "pqc_val": vctx["pqc_val"],
                     "pqc_run_id": "R1", "pqc_manifest": vctx["pqc_manifest"], "pqc_sigcheck": vctx["pqc_sigcheck"],
                     "pqc_evidence_algorithm": "mldsa87", "pqc_org_name": "Agency", "pqc_profile": "nist",
                     "pqc_generated_at": "2026-11-29T23:00:00Z"})
    check(model["evidence"]["algorithm"] == "ML-DSA-87" and model["fleet_after"]["score"] == 100 and model["fleet_before"]["score"] == 0,
          "report model: ML-DSA-87, fleet 0% -> 100%")
    final = task("30_verify.yml", "The proof")["ansible.builtin.debug"]["msg"]
    lines = ev(final, {"pqc_run_id": "R1", "pqc_all_proofs": allp, "pqc_before": before, "pqc_summaries": after,
                       "pqc_evidence_dir": "/home/demo/rhel-pqc-proof-demo/evidence",
                       "pack": "/home/demo/rhel-pqc-proof-demo/evidence/pack-R1"})
    check(isinstance(lines, list) and any("readiness   0% -> 100%" in l for l in lines), "final console message renders")
    disc = task("10_discover.yml", "What we found")["ansible.builtin.debug"]["msg"]
    dl = ev(disc, {"pqc_summaries": before, "pqc_phase": "before", "pqc_run_id": "R1",
                   "pqc_validation": {"stdout_lines": ["ALL VALID"]}, "pqc_evidence_dir": "/x/evidence"})
    check(isinstance(dl, list) and dl[0].startswith("PQC DISCOVERY | phase=before"), "discovery console message renders")
    dm = task("10_discover.yml", "Write the report")["vars"]["model"]
    m1 = ev(dm, {"pqc_summaries": before, "pqc_validation": {"stdout_lines": ["ALL VALID"]}, "pqc_org_name": "Agency",
                 "pqc_profile": "nist", "pqc_run_id": "R1", "pqc_generated_at": "2026-11-29T23:00:00Z"})
    check(m1["fleet_before"]["score"] == 0 and m1["fleet_after"] is None, "discovery report model (before only)")

    print("\n%s (%d failure%s)" % ("EXPRESSIONS OK" if not FAILS else "EXPRESSION FAILURES", len(FAILS), "" if len(FAILS) == 1 else "s"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
