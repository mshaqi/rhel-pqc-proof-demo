#!/usr/bin/env bash
# Runs every offline check (no RHEL or Ansible needed): ~10 seconds.
set -e
cd "$(dirname "$0")/.."
python3 tests/lint_playbooks.py
EVD="${1:-/tmp/pqc-offline-evidence}"
python3 tests/test_offline.py --out "$EVD"
PQC_TEST_EVIDENCE="$EVD" python3 tests/eval_expressions.py
bash -n demo.sh files/pqc_selftest.sh files/get-cyclonedx-schemas.sh aws/aws-lab.sh && echo "shell syntax OK"
if ! AWS_OUT="$(bash tests/test_aws_lab.sh)"; then echo "$AWS_OUT"; exit 1; fi; echo "$AWS_OUT" | tail -1
if python3 -c "import yaml" 2>/dev/null; then python3 tests/check_cfn_template.py; fi
