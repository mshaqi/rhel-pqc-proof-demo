# 10-minute demo script

**Before the audience arrives:**
* `./demo.sh preflight` shows READY and `./demo.sh setup` has run (or `./demo.sh reset` after a rehearsal).
* Have a terminal on ctrl at about 120 columns.
* Open a second tab for the report (`ssh -L 8088:localhost:8088 demo@<ctrl>`).

| Time | You type | You show | You say |
|---|---|---|---|
| 0:00 | `cat inventory.ini` | Two hosts | "app1 is an agency web app on RHEL 9.9, the most common case in a federal fleet. ctrl is RHEL 10 running Ansible, and it also plays the auditor." |
| 0:45 | `./demo.sh` | Step 1 banner | "Every PQC mandate starts with the same three questions: where are we exposed, can we fix it without breaking users, and can we prove it?" |
| 1:00 | *(discover runs, about 40 s)* | The DISCOVER table | "Agentless. Ansible reads the crypto policy, OpenSSL and OpenSSH, sshd's effective settings, certificates, listening services and the RPMs that do crypto. Then ctrl probes from outside, like an adversary recording traffic today to decrypt later." |
| 2:00 | | `app1 ... 0%`, `kex=X25519`, `cert=RSA-2048`, `SSH kex=curve25519-sha256` | "Three findings. Recorded TLS traffic is harvestable. The identity is forgeable once a quantum computer exists. And the SSH channel Ansible uses to push config and secrets is harvestable too, which most programs never check. The RHEL 10 control node scores 100%: PQC is on by default from 10.1." |
| 2:45 | Enter | The CBOM view | "This is the CycloneDX 1.6 CBOM, one per host. Every asset carries its NIST PQ level and its NIST IR 8547 status, deprecated after 2030. It is linked to the RPM that implements it: openssl-libs *provides* these algorithms. The report counts how many installed packages consume OpenSSL, and one policy change protects all of them." |
| 3:30 | Enter | Step 2 banner, then the **plan** | "Remediation decides per host from what that RHEL release can actually do. RHEL 9.7+ gets the PQ subpolicy. 10.1+ just drops NO-PQ. RHEL 8 gets an upgrade path. FIPS hosts skip ML-DSA until the PQC modules finish FIPS 140-3 validation." |
| 4:15 | *(remediate runs, about 60 s)* | `crypto_policies` role, CA, CSR, cert, nginx | "The policy goes through the supported RHEL system role. Our PQC root CA uses ML-DSA-87. app1 generates its ML-DSA key locally, so the key never leaves the host. nginx now serves two identities: ML-DSA for PQ clients, RSA for everyone else. Nobody gets cut off." |
| 5:30 | Enter | Step 3 banner | "Changing a setting is not proof. Now we prove it from the outside." |
| 6:30 | *(verify runs, about 60 s)* | `[PASS]` lines | Read three of them aloud: "A PQ client negotiates **X25519MLKEM768** and verifies an **ML-DSA** chain with the hostname checked. A **legacy** client still gets RSA, so there is no outage. Ansible's own SSH channel now uses **mlkem768x25519-sha256**." |
| 7:30 | | `readiness 0% -> 100%`, evidence path | "Before and after CBOMs, the raw proofs and the report are in one pack. The manifest is signed with ML-DSA-87, and an auditor checks it with one openssl command." |
| 8:00 | `./demo.sh report` (other tab) | Report: KPIs, *What this maps to*, Proofs | "EO 14412 wants PQC key exchange by 2030 and signatures by 2031 for high-value assets, and CBOM guidance is due next March. This page shows where that evidence lives. The grey boxes under each proof are the actual openssl output, so nothing here is a claim we cannot reproduce." |
| 9:15 | | Back to slide 5 | "Same playbooks in Ansible Automation Platform: a workflow with an approval step, plus a scheduled verify that catches drift. Satellite gives you the fleet, and Certificate System 11 replaces the demo CA." |
| 10:00 | | | "Next step: two hosts of your choosing, one hour, and you leave with your own signed CBOMs." |

**Afterwards:** `./demo.sh reset` (about 1 minute).

**If you have 2 extra minutes:**
1. `./demo.sh drift` (someone "fixes" a ticket by turning PQC off).
2. `./demo.sh verify` (the proofs go red).
3. `./demo.sh remediate` (self-heal).

## Likely questions

* **"Browsers don't accept ML-DSA certificates."**
  * Correct, so the RSA certificate stays.
  * Modern browsers already negotiate X25519MLKEM768, so their traffic is protected against harvest-now-decrypt-later today.
  * ML-DSA serves PQ-capable clients such as APIs and services, and gets you ready for signatures.
* **"Is this FIPS-approved?"**
  * X25519MLKEM768 is not FIPS-approved. In FIPS mode RHEL uses SecP256r1MLKEM768 and SecP384r1MLKEM1024.
  * ML-DSA is not yet in the validated FIPS provider; Red Hat is working through FIPS 140-3 validation.
  * The demo detects FIPS mode and adapts.
* **"CNSA 2.0?"**
  * One variable, `pqc_profile: cnsa2`, issues ML-DSA-87 identities and turns the ML-KEM-1024 + ML-DSA-87 check into a gate.
  * Under the default NIST profile it is reported as information.
* **"Does Red Hat give us a CBOM?"**
  * Red Hat publishes SBOMs and VEX data and per-capability PQC status pages.
  * This demo produces the *deployment* CBOM: what your hosts actually use, linked to the packages.
* **"Performance?"**
  * Red Hat's documentation notes a slight delay at connection start with ML-KEM, and no impact after the handshake.
* **"RHEL 8?"**
  * It shows up as "upgrade required", with the Leapp path. There is no PQC on RHEL 8.
* **"Why trust the report?"**
  * Raw observations are kept, every PASS shows the openssl lines behind it, and the pack is signed with ML-DSA-87.
