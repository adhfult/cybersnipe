#!/usr/bin/env bash
# Run from a checkout after uv sync --locked --extra dev --no-install-project.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.venv/bin:$PATH"
python -I tools/review_lock.py
uv lock --check --offline
python -m pytest -q tests/test_{monthly_statements,desktop_speed,accessibility_review,case_recovery,maintenance_install,backup_checker}.py
python -m pytest -q tests/test_{native,desktop_release,smoke_desktop,desktop_controls,desktop_metrics,desktop_spend,desktop_feedback,desktop_journey,case_cli,offline_terminal,beta,beta_study,cleanup_contracts,security_controls,assurance,performance_contracts,portable_maintenance,approval_policy,boundaries,maintenance,local_admin,saved_plans,release_audit,release_privacy,offline_reliability,submission_safeguards,review_guard,pipeline_guard,handoff_guard,scope_guard}.py
python -m pytest -q tests/test_{release_workflow_policy,field_trial}.py
python -m pytest -q tests/test_core_fsm.py tests/test_predeploy_hardening.py \
  -k 'notification_outbox or notification_dispatcher or approval_consumption or naive_timestamp or store_enforces or example_configs or validate_configs'
if [[ $# == 1 && $1 == --tests-only ]]; then
  exit 0
fi
python -m tools.build_admin
python -m tools.release_audit "$@"
