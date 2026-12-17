#!/usr/bin/env bash
# Tests aws/aws-lab.sh end to end against a fake AWS account and fake SSH hosts
# (tests/aws-fakes). Nothing reaches AWS or the network. About 20 seconds.
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
FAKES="$KIT/tests/aws-fakes"
ROOT="$(mktemp -d)"; trap 'rm -rf "$ROOT"' EXIT
export SIM="$ROOT/sim" HOME="$ROOT/home" PATH="$FAKES/bin:$PATH"
unset AWS_REGION AWS_DEFAULT_REGION AWS_PROFILE PQC_STACK PQC_ADMIN_CIDR PQC_STATE_DIR PQC_ASSUME_YES 2>/dev/null || true
FAILS=0
check() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; FAILS=$((FAILS + 1)); fi; }

world() {  # fresh fake account, fake ctrl/app1, fresh copy of the kit
  rm -rf "$SIM" "$HOME"; mkdir -p "$SIM/ctrl/rsr" "$SIM/app1" "$HOME"
  cp -a "$FAKES/remotebin" "$SIM/remotebin"
  for h in ctrl app1; do touch "$SIM/$h/ready"; echo "Red Hat Enterprise Linux release 10.1 (Coughlan)" > "$SIM/$h/redhat-release"; done
  ( cd "$KIT" && tar cf - --exclude ./aws/.state --exclude ./pki --exclude ./evidence . ) | { mkdir -p "$HOME/kit"; tar xf - -C "$HOME/kit"; }
  cd "$HOME/kit" || exit 2
}
lab() { timeout 120 ./aws/aws-lab.sh "$@" 2>&1; }
state() { python3 -c "import json,sys;s=json.load(open('$SIM/aws.json'));print(eval(sys.argv[1]))" "$1"; }

echo "[aws-lab] build"
world
out="$(lab up)"
check "up builds the lab and ends READY"                     'grep -q "RESULT: READY" <<<"$out"'
check "newest pay-as-you-go RHEL 10 AMI (no beta, no Access)" 'grep -q "ctrl AMI: ami-102" <<<"$out"'
check "key saved outside the kit, validated, mode 600"        '[ "$(stat -c %a ~/.pqc-demo-lab/pqc-demo-lab-us-east-1/pqc-demo-lab-us-east-1.pem)" = 600 ] && grep -q "saved and validated" <<<"$out"'
check "SSH only from your IP"                                 'grep -q "SSH to ctrl allowed from: 203.0.113.9/32 only" <<<"$out"'
check "kit on ctrl, inventory set to app1 / ec2-user"         'grep -q "^app1 ansible_host=10.42.1.11" "$SIM/ctrl/rhel-pqc-proof-demo/inventory.ini" && grep -q "^ansible_user=ec2-user" "$SIM/ctrl/rhel-pqc-proof-demo/inventory.ini"'
check "key pair tagged Project for clean"                     '[ "$(state "s[\"keys\"][\"pqc-demo-lab-us-east-1\"].get(\"Project\")")" = rhel-pqc-proof-demo ]'
out="$(lab up)"
check "second up keeps the lab (no redeploy)"                 'grep -q "kept as is" <<<"$out" && [ "$(grep -c "cloudformation deploy" "$SIM/aws.log")" = 1 ]'
check "authorized_keys has no duplicates"                     '[ "$(wc -l < "$SIM/app1/.ssh/authorized_keys")" = 1 ]'

echo "[aws-lab] day-2"
rm -rf "$HOME/kit"
( cd "$KIT" && tar cf - --exclude ./aws/.state . ) | { mkdir -p "$HOME/kit"; tar xf - -C "$HOME/kit"; }; cd "$HOME/kit"
out="$(lab check)"
check "deleting the kit folder keeps access (key in ~/.pqc-demo-lab)" 'grep -q "RESULT: READY" <<<"$out"'
out="$(MYIP=198.18.0.5 lab check)"
check "check flags a changed public IP"                       'grep -q "\[FAIL\] SSH rule allows your IP" <<<"$out"'
out="$(MYIP=198.18.0.5 lab ssh)"
check "ssh updates the SSH rule by itself"                    'grep -q "SSH rule now allows 198.18.0.5/32" <<<"$out"'
lab stop >/dev/null
out="$(MYIP=198.18.0.5 lab check)"
check "check flags stopped VMs with the fix"                  'grep -q "fix first: ./aws/aws-lab.sh start" <<<"$out"'
MYIP=198.18.0.5 lab start >/dev/null
check "start brings it back to READY"                         'MYIP=198.18.0.5 lab check | grep -q "RESULT: READY"'

echo "[aws-lab] lost key (old kit kept the key inside the kit folder)"
mkdir -p aws/.state && mv ~/.pqc-demo-lab/pqc-demo-lab-us-east-1 aws/.state/ && rmdir ~/.pqc-demo-lab
check "old key location is migrated to ~/.pqc-demo-lab"       'MYIP=198.18.0.5 lab check | grep -q "RESULT: READY" && [ -f ~/.pqc-demo-lab/pqc-demo-lab-us-east-1/pqc-demo-lab-us-east-1.pem ]'
rm -rf ~/.pqc-demo-lab
out="$(MYIP=198.18.0.5 lab check)"
check "check: key missing, AWS rows still shown, SSH skipped" 'grep -q "\[FAIL\] Lab key" <<<"$out" && grep -q "\[PASS\] Instances running" <<<"$out" && grep -q "\[SKIP\] SSH to ctrl" <<<"$out"'
out="$(MYIP=198.18.0.5 lab up)"
check "up refuses and says: clean, then up"                   'grep -q "Otherwise rebuild: ./aws/aws-lab.sh clean, then ./aws/aws-lab.sh up" <<<"$out"'

echo "[aws-lab] clean"
out="$(echo yes | lab clean)"
check "clean needs the word 'clean'; nothing deleted"         'grep -q "nothing deleted" <<<"$out" && [ "$(state "len(s[\"stacks\"])")" = 1 ]'
out="$(echo clean | lab clean)"
check "clean works without the key and ends CLEAN"            'grep -q "RESULT: CLEAN" <<<"$out"'
check "fake account is empty (stacks, VMs, disks, VPC, SG, keys)" '[ "$(state "(len(s[\"stacks\"]),[i for i,v in s[\"instances\"].items() if v[\"state\"]!=\"terminated\"],len(s[\"vols\"]),len(s[\"vpcs\"]),len(s[\"sgs\"]),len(s[\"keys\"]))")" = "(0, [], 0, 0, 0, 0)" ]'
check "local lab files removed"                               '[ ! -e ~/.pqc-demo-lab ]'
out="$(PQC_ASSUME_YES=1 lab clean)"
check "clean on an empty account: nothing to delete, CLEAN"   'grep -q "nothing to delete" <<<"$out" && grep -q "RESULT: CLEAN" <<<"$out"'
lab up >/dev/null
out="$(DELETE_FAIL_ONCE=1 STRAY=1 PQC_ASSUME_YES=1 lab clean)"
check "clean retries a failed stack delete, removes a stray VM" 'grep -q "retrying once" <<<"$out" && grep -q "terminated: i-stray" <<<"$out" && grep -q "RESULT: CLEAN" <<<"$out"'
lab up >/dev/null
out="$(DENY=describe-key-pairs PQC_ASSUME_YES=1 lab clean)"
check "clean deletes nothing when it cannot see everything"   'grep -q "Nothing was deleted" <<<"$out" && [ "$(state "len(s[\"stacks\"])")" = 1 ]'
out="$(FAIL_CREDS=1 lab check)"
check "bad credentials: one FAIL with the fix"                'grep -q "\[FAIL\] AWS credentials" <<<"$out" && grep -q "RESULT: NOT READY  (1 failed)" <<<"$out"'
PQC_ASSUME_YES=1 lab clean >/dev/null

echo
if [ "$FAILS" -eq 0 ]; then echo "AWS LAB TESTS PASSED"; else echo "AWS LAB TESTS FAILED ($FAILS)"; fi
exit "$FAILS"
