# RHEL PQC Proof Demo (Ansible)

A 10-minute, two-VM demo that takes a RHEL host from quantum-vulnerable to hybrid post-quantum cryptography (PQC), and proves it:

1. **Discover**: agentless scan of the crypto policy, OpenSSL/OpenSSH, sshd, certificates, services and crypto RPMs, plus probes **from outside** that show what TLS and SSH actually negotiate.
2. **CBOM + SBOM**: a CycloneDX 1.6 CBOM per host. Each asset is tagged with its NIST PQ level, threat, NIST IR 8547 status and a CNSA 2.0 parameter check, and linked to the RPM that implements it.
3. **Remediate**: capability-aware per host. The crypto policy is changed through the supported RHEL system role, then a post-quantum CA (ML-DSA-87) issues an ML-DSA identity that nginx serves **next to** the RSA one (dual certificate).
4. **Verify**: strict PQ and legacy clients run from the control node, which also checks the SSH channel Ansible itself uses. Then the hosts are re-inventoried.
5. **Evidence**: before/after CBOMs, proofs and an HTML report, with a manifest signed with ML-DSA-87.

Everything uses documented RHEL features: system-wide crypto policies (`DEFAULT:PQ` on RHEL 9.7+, `NO-PQ` on 10.1+), the `crypto_policies` RHEL system role, OpenSSL 3.5 ML-DSA certificates, and dual classical/PQ certificates.

---

## What you need

| Machine | RHEL | Size | Notes |
|---|---|---|---|
| **ctrl** (control node, also the "auditor") | **10.1 or later** (10.3 ideal) | 2 vCPU, 4 GB | Runs Ansible, the proof clients and the demo CAs |
| **app1** (target) | **9.8+** (9.9 ideal) or **10.1+** | 2 vCPU, 2 GB | The "agency web app" the demo fixes |

* Both are registered (`dnf` works) and up to date (`sudo dnf -y update`).
* ctrl can reach app1 on TCP **22** and **443**.
* **RHEL 9.9 target** (recommended): shows the common fleet case, where PQC is opt-in.
* **RHEL 10.1+ target**: setup first turns PQC off (`DEFAULT:NO-PQ`) so there is a "before".
* **RHEL 9.7 target**: works, but its OpenSSH has no ML-KEM, so the SSH proof shows a WARN.

**On AWS?** Skip step 1: follow **aws/README.md**. `./aws/aws-lab.sh up` builds both VMs with everything installed and validates every step; `./aws/aws-lab.sh clean` removes everything again.

---

## 1. Prepare the VMs (once, about 15 minutes)

**On app1, as root:**
```bash
useradd demo && passwd demo
echo 'demo ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/demo
dnf -y update
```

**On ctrl, as a user with passwordless sudo (for example `demo`):**
```bash
sudo dnf -y install ansible-core rhel-system-roles
sudo dnf -y install python3-jsonschema               # optional: full CycloneDX schema validation
sudo dnf -y update
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519      # skip if you already have a key
ssh-copy-id demo@<app1-ip>
tar xzf rhel-pqc-proof-demo.tar.gz && cd rhel-pqc-proof-demo
```
To get the kit onto ctrl from your laptop: `scp rhel-pqc-proof-demo.tar.gz demo@<ctrl-ip>:`

**Edit `inventory.ini`** (two lines): set app1's IP or DNS name in `ansible_host`, and the SSH user in `ansible_user`.

## 2. Check the lab (about 2 minutes)
```bash
./demo.sh preflight
```
It checks both machines and runs `files/pqc_selftest.sh`. The self-test runs every OpenSSL step of the demo on ctrl:
* ML-DSA CA, CSR and signing
* a dual-certificate `s_server` with a PQ client and a legacy client
* ML-DSA-87 evidence signing

You want `RESULT: READY`. Each FAIL line shows its fix.

## 3. Build the "before" state (once, about 2 minutes)
```bash
./demo.sh setup
```
This installs nginx on app1 with an RSA-2048 certificate from a classical "legacy" CA, opens HTTPS in firewalld, and turns PQC off in the system policy.

## 4. Run the demo (10 minutes)
```bash
./demo.sh          # discover -> remediate -> verify, pausing between steps
./demo.sh report   # serve evidence/report.html on http://localhost:8088
```
To view the report from your laptop: `ssh -L 8088:localhost:8088 demo@<ctrl>`, then open http://localhost:8088/report.html. The talk track with timings is in **DEMO-SCRIPT.md**.

## 5. Reset for the next audience (about 1 minute)
```bash
./demo.sh reset
```
Add `-e pqc_reset_pki=true` to also delete the PQC CA and signing key:
```bash
PQC_ANSIBLE_ARGS="-e pqc_reset_pki=true" ./demo.sh reset
```

---

## Optional extras

* **Drift detection (1 minute):**
  1. `./demo.sh drift` rolls PQC back out of band.
  2. `./demo.sh verify` shows the FAILs.
  3. `./demo.sh remediate` self-heals.
* **CNSA 2.0 profile:** set `pqc_profile: cnsa2` in `group_vars/all.yml` and run `./demo.sh reset` before remediating. The identity becomes ML-DSA-87, and the CNSA 2.0 check (SecP384r1MLKEM1024 + ML-DSA-87) becomes a pass/fail gate.
* **One-VM mode (rehearsals):** replace the `[pqc_targets]` line with `app1 ansible_host=127.0.0.1 ansible_connection=local` and delete the `[pqc_reference]` section.
  * Setup turns PQC off on the control node itself.
  * When you're done, put its original policy back with `PQC_ANSIBLE_ARGS="-e pqc_restore_original=true" ./demo.sh reset`.
* **Official schema validation:** run `files/get-cyclonedx-schemas.sh` once. The built-in CycloneDX 1.6 structural check always runs.
* **Ansible Automation Platform:**
  * Import this folder as a project.
  * Create job templates for `10_discover.yml`, `20_remediate.yml` and `30_verify.yml`, and chain them in a workflow with an approval step.
  * Schedule `30_verify.yml` to catch drift.
  * The proof clients run inside the execution environment, so use one based on RHEL 10 / UBI 10 (OpenSSL 3.5, OpenSSH 9.9).
* **Sudo password instead of NOPASSWD:** `PQC_ANSIBLE_ARGS="-K" ./demo.sh`

---

## What is in the kit

| Path | What it does |
|---|---|
| `demo.sh` | Guided run; also `preflight`, `selftest`, `setup`, `discover`, `remediate`, `verify`, `drift`, `reset`, `report`, `cbom` |
| `00_preflight.yml` | Lab readiness checks plus the OpenSSL PQC self-test |
| `01_setup_lab.yml` | Builds the "before" state (`tasks/before_state.yml`) |
| `10_discover.yml` | Scan, outside-in probes, CycloneDX 1.6 CBOM per host, validation, report |
| `20_remediate.yml` | Capability-aware plan, `crypto_policies` system role, PQC CA, ML-DSA identity, dual certificate |
| `30_verify.yml` | Re-inventory, strict proof clients, evidence pack signed with ML-DSA-87, before/after report |
| `40_drift.yml`, `99_reset.yml` | Simulate drift; return to the "before" state |
| `library/` | `pqc_host_scan` (read-only scanner), `pqc_tls_probe`, `pqc_ssh_probe` (standard library only) |
| `filter_plugins/pqc.py` | Scoring, CBOM builder, proofs, report model |
| `files/validate_cbom.py`, `files/pqc_selftest.sh` | Offline CBOM validator; OpenSSL PQC self-test |
| `aws/` | `aws-lab.sh` + CloudFormation template: builds the two-VM lab on AWS, ready for step 2 (see `aws/README.md`) |
| `tests/` | Offline tests, run all with `tests/run-all.sh` (about 20 s; scanner, parsers, CBOM, proofs, report, lint, expressions, AWS lab script, CloudFormation template) |
| `docs/sample-report.html` | What the final report looks like, rendered from the simulated lab (labelled SAMPLE) |
| `evidence/`, `pki/` | Created at run time on ctrl (CBOMs, proofs, report, demo CAs) |

---

## How this was tested

**Tested before delivery (no RHEL or Ansible needed):**
* **Scanner:** the real module ran against emulated RHEL 9.9, 10.3, 10.3 with `NO-PQ`, 9.6, 8.10 and FIPS command output.
* **Remediation plans:** the expected plan for each emulated host:
  * `DEFAULT:PQ` on 9.9
  * remove `NO-PQ` on 10.3
  * upgrade on 9.6 and 8.10
  * `FIPS:PQ` without ML-DSA in FIPS mode
* **TLS probe module:**
  * Real handshakes against a live OpenSSL 3.5.9 server serving RSA + ML-DSA-65 dual certificates.
  * The output parser checked against the `s_client` lines documented in the RHEL 10 guide.
  * ML-DSA certificate parsing.
* **CBOMs:** valid CycloneDX 1.6 structure, enums and references. The validator also catches deliberately broken BOMs.
* **Proof logic:** pass/fail evaluation, the HTML report under Ansible-strict undefined rules, and the console output.
* **Playbooks:** every task, module argument and Jinja expression statically linted (112 tasks). The key expressions were evaluated with Ansible-compatible filters against realistic data.

* **AWS lab script:** `tests/test_aws_lab.sh` runs 24 checks against a fake AWS account and fake SSH hosts: build, rerun, changed IP, stop/start, a lost key, the old key location, `clean` (confirmation, a failed stack delete, a stray VM, missing permissions) and `check`. The CloudFormation template is checked statically.

**Not tested by me:** I couldn't call AWS from my build environment, so the first real `./aws/aws-lab.sh up` is the live test of the AWS script. I couldn't run the playbooks on real RHEL machines, because my build environment has no RHEL or Ansible.
* The preflight and self-test check the RHEL-specific parts on your lab.
* **Do one full rehearsal (`./demo.sh`, then `./demo.sh reset`) before showing it to a customer.**

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Preflight: self-test FAIL | Run `bash files/pqc_selftest.sh`; it names the failing OpenSSL step. The control node must be RHEL 10.1+ (OpenSSL 3.5). |
| `Missing sudo password` | Give the user NOPASSWD sudo, or run with `PQC_ANSIBLE_ARGS="-K"`. |
| TLS probes `refused` / `timeout` | Check firewalld on app1 (`firewall-cmd --list-services` must include https) and `curl -k https://<app1>` from ctrl. |
| SSH proof WARN | app1 is RHEL 9.7, whose OpenSSH has no ML-KEM. Use 9.8+ or 10.x. |
| SSH proof FAIL on 9.8+ | `sshd -T \| grep kexalgorithms` lacks `mlkem768x25519-sha256`: update `crypto-policies` (RHBA-2026:18629), then rerun remediate. |
| `nginx -t` fails after remediate | Check `openssl version` on app1 (needs 3.5) and `update-crypto-policies --show`. Run `./demo.sh reset`, then try again. |
| FIPS-mode hosts | By design, the ML-DSA identity is skipped until the PQC modules complete FIPS 140-3 validation. FIPS mode uses only hybrids built on NIST curves. |
| `client-unsupported` in the report | The control node's OpenSSL cannot do PQC. Use RHEL 10.1+. |

## Scope and honesty notes
* This is a lab demo. Its CAs are demo CAs kept in `pki/` on ctrl. In production, use Red Hat Certificate System or your enterprise PKI.
* Browsers do not accept ML-DSA certificates yet. That is why the RSA certificate stays: hybrid ML-KEM key exchange already protects modern browsers, and ML-DSA serves PQ-capable clients (APIs, services).
* SSH host keys stay classical, because there is no standardized PQ SSH signature yet.
* The report maps evidence to mandates (EO 14412, NIST IR 8547, CNSA 2.0). It is not a compliance determination.

## Red Hat sources
* RHEL 10 *Securing networks*: post-quantum algorithms in OpenSSL (ML-DSA keys and certificates, dual classical/PQ certificates, `s_client` checks)
* RHEL 10 *Security hardening*: system-wide cryptographic policies; disabling PQC with `NO-PQ`
* RHEL 9.7 release notes: OpenSSL 3.5, `PQ` subpolicy
* RHEL 10.1 release notes: PQC on by default in all predefined policies
* RHBA-2026:18629: `mlkem768x25519-sha256` for RHEL 9 OpenSSH in the PQ subpolicy
* RHEL *Automating system administration by using RHEL system roles*: `crypto_policies` role
* Red Hat PQC status page for RHEL: access.redhat.com/security/pqc/rhel
