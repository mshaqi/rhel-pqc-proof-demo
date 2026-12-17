# Run the lab on AWS

`aws-lab.sh` builds both VMs with everything installed and stops there. You run the demo steps yourself.
Every step below ends with a **Check**: the line you should see before going on. If you don't see it, stop there; the message on screen names the fix.

**What it creates** (one CloudFormation stack, `pqc-demo-lab`; every resource is tagged `Project=rhel-pqc-proof-demo`):

| | ctrl (control node) | app1 (target) |
|---|---|---|
| OS | newest RHEL 10.1+ (Red Hat pay-as-you-go AMI) | newest RHEL 10.1+ (or 9.8+ with `PQC_APP1_OS=9`) |
| Size | t3.medium, 20 GB encrypted gp3 | t3.small, 20 GB encrypted gp3 |
| Private IP | 10.42.1.10 | 10.42.1.11 |
| Who can connect | SSH from **your IP only** | SSH and HTTPS from **ctrl only** |
| Installed | updates, ansible-core, rhel-system-roles, the kit, inventory set | updates; nginx comes from `./demo.sh setup` |

It also creates a dedicated VPC and an EC2 key pair. **The private key is saved in `~/.pqc-demo-lab/`**, outside the kit folder, so deleting or replacing the kit never locks you out. It is the only way into the VMs; AWS keeps no copy.

**What you need:** an AWS account and a user or role that can create CloudFormation stacks, VPCs, security groups, EC2 instances and key pairs (for example AdministratorAccess or PowerUserAccess). The VMs bill hourly, including the RHEL subscription fee, until you stop them.

---

## From a clean slate to a running demo (AWS CloudShell, no access keys)

**1. Open CloudShell.** Sign in to the AWS console, choose **US East (N. Virginia)** (or your region) in the top-right corner, then click the `>_` icon in the top bar.
Always use the same region: CloudShell keeps a separate home folder, and the lab key, per region.

**2. Upload and unpack the kit.** **Actions > Upload file** > `rhel-pqc-proof-demo.tar.gz` (overwrite if asked), then:
```bash
cd ~ && tar xzf rhel-pqc-proof-demo.tar.gz && cd rhel-pqc-proof-demo
./aws/aws-lab.sh | grep clean
```
**Check:** it prints the `clean` line. That confirms you have this version.

**3. Remove anything left from earlier attempts** (safe on an empty account; it shows what it found and asks before deleting):
```bash
./aws/aws-lab.sh clean
```
Type `clean` when asked.
**Check:** `RESULT: CLEAN`, with seven PASS lines (stacks, VMs, disks, network, security groups, key pairs, local files).

**4. Build the lab** (about 12 minutes; keep the tab open):
```bash
./aws/aws-lab.sh up
```
Every step prints `OK`, and it ends with a 13-line **Lab check**.
**Check:** all 13 lines are PASS and the last line is `RESULT: READY`.

**5. Log in to ctrl:**
```bash
./aws/aws-lab.sh ssh
```
**Check:** the prompt is `[ec2-user@ctrl rhel-pqc-proof-demo]$`.

**6. Check the lab from Ansible** (on ctrl):
```bash
./demo.sh preflight
```
**Check:** `RESULT: READY`. If a line says FAIL, its `fix:` line says what to do.

**7. Build the "before" state:**
```bash
./demo.sh setup
```
**Check:** the PLAY RECAP shows `failed=0` for every host.

**8. Run the demo** (10 minutes, it pauses between steps):
```bash
./demo.sh
```
**Check:** the verify step ends with `0 failed`, and app1's readiness goes from 0% to 100%.

**9. Get the report:** type `exit` to leave ctrl, then in CloudShell:
```bash
./aws/aws-lab.sh report
```
**Actions > Download file** > `rhel-pqc-proof-demo/pqc-report.html`.

**10. Reset and stop:**
```bash
./aws/aws-lab.sh ssh        # then on ctrl: ./demo.sh reset ; exit
./aws/aws-lab.sh stop
```
**Check:** `both instances stopped`. Stopped VMs cost only their disks.

---

## Next time
```bash
cd ~/rhel-pqc-proof-demo
./aws/aws-lab.sh start      # also updates the SSH rule if your IP changed
./aws/aws-lab.sh check      # RESULT: READY
./aws/aws-lab.sh ssh
```

## Updating the kit (when I send you a new version)
Steps 1-2 above, then `./aws/aws-lab.sh up` (about 2 minutes on an existing lab: it keeps the VMs and recopies the kit to ctrl).
**Check:** `RESULT: READY`.

## Finished for good
```bash
./aws/aws-lab.sh clean      # type clean; RESULT: CLEAN means nothing from the lab is left
cd ~ && rm -rf rhel-pqc-proof-demo rhel-pqc-proof-demo.tar.gz   # optional: remove the kit from CloudShell
```

## Three rules that prevent lockouts
1. **Don't delete `~/.pqc-demo-lab`** while the lab exists. The kit folder is safe to delete or replace.
2. **Use the same CloudShell region** you built the lab from (or the same laptop).
3. **When in doubt, run `./aws/aws-lab.sh check`.** The first FAIL line names the fix. If the key is ever lost, `clean` then `up` gives you a fresh lab in about 15 minutes.

---

## From your laptop instead
You need AWS CLI v2 configured (`aws configure`, or `AWS_PROFILE=...`), plus `ssh`, `tar` and `curl` (macOS and Linux have them). Same steps from step 2. For the report, use a tunnel instead of step 9:
```bash
./aws/aws-lab.sh tunnel            # terminal 1, leave it running
./aws/aws-lab.sh ssh               # terminal 2, then: ./demo.sh report
```
and open http://localhost:8088/report.html.

## All commands

| Command | What it does |
|---|---|
| `up` | create the lab (or update an existing one), install everything, then run `check` |
| `check` | validate every part, step by step: credentials, key, stack, VMs, SSH rule, SSH, first boot, ctrl to app1, Ansible, kit, releases (read-only) |
| `ssh` / `app1` | log in to ctrl / app1 (updates the SSH rule if your IP changed) |
| `tunnel` | forward localhost:8088 to ctrl (laptop only) |
| `report` | copy the latest report to `./pqc-report.html` |
| `status` | show both VMs and their state |
| `stop` / `start` | stop or start both VMs |
| `clean` | delete everything the lab created in this region, even without the key, then verify nothing is left (`down` is the same) |

Options: `AWS_REGION=us-east-2`, `PQC_APP1_OS=9`, `PQC_STACK=name`, `PQC_ADMIN_CIDR=x.x.x.x/32`, `PQC_CTRL_AMI=ami-...`, `PQC_APP1_AMI=ami-...`.

## If something goes wrong

| What you see | What to do |
|---|---|
| `AWS credentials are not working` | Laptop: `aws configure`. CloudShell: reload the page. |
| `no RHEL 10.1+ pay-as-you-go AMI found` | Use another region, or set `PQC_CTRL_AMI` / `PQC_APP1_AMI`. |
| `stack deploy failed` | CloudFormation console > stack `pqc-demo-lab` > Events shows why (often an instance-type or quota limit). Fix it and run `up` again. |
| `the lab exists but its private key is not on this machine` | Run it from where you built the lab (same CloudShell region or laptop). If the key is lost: `clean`, then `up`. |
| `first-boot setup failed` | The lines above the error show the dnf problem; run `up` again. |
| `check`: `SSH rule allows your IP` FAIL | `./aws/aws-lab.sh start` (or just `ssh`) updates the rule. |
| `clean`: `could not list the lab's resources` | Your AWS user lacks read access to CloudFormation or EC2. Nothing was deleted. |
| `clean`: `RESULT: NOT CLEAN` | Run `clean` again; the FAIL line names what is left and where to look in the console. |
