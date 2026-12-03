#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
RESOLVED_ROOT="$(realpath "$ROOT_DIR")"

cd "$ROOT_DIR"

if [ "$(pwd -P)" != "$RESOLVED_ROOT" ]; then
  printf 'ERROR: unable to resolve repository root safely.\n' >&2
  exit 1
fi

scripts/validate-origin.sh "$(git remote get-url origin)"

required_tools=(tofu actionlint markdownlint php prettier python3 reuse shellcheck yamllint)
missing_tools=()
for tool in "${required_tools[@]}"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    missing_tools+=("$tool")
  fi
done
if [ "${#missing_tools[@]}" -ne 0 ]; then
  printf 'ERROR: required local validation tool(s) missing: %s\n' "${missing_tools[*]}" >&2
  printf 'Install the pinned organization-standard tools before rerunning; preflight never installs dependencies.\n' >&2
  exit 1
fi

if ! python3 -c 'import jsonschema, yaml' >/dev/null 2>&1; then
  printf 'ERROR: required Python modules missing: jsonschema and/or PyYAML\n' >&2
  exit 1
fi

{
  git ls-files -z
  git ls-files --others --exclude-standard -z -- . ':!node_modules' ':!playwright-report' ':!test-results'
  git ls-files --others --ignored --exclude-standard -z -- . ':!.context' ':!node_modules' ':!playwright-report' ':!test-results'
} | scripts/reject-sensitive-paths.sh

git diff --check
git diff --cached --check

# Git hooks export the commit repository's context. Fixture Git commands must
# resolve their own repositories so tests cannot write to the caller's index.
mapfile -t git_local_environment < <(git rev-parse --local-env-vars)
unset "${git_local_environment[@]}"

python3 scripts/ci-cloud/workload-purity.py

mapfile -d '' shell_files < <(find scripts tests -type f -name '*.sh' -print0 | sort -z)
if [ "${#shell_files[@]}" -eq 0 ]; then
  printf 'ERROR: no shell validation files found.\n' >&2
  exit 1
fi

bash -n "${shell_files[@]}"
shellcheck "${shell_files[@]}"
php -l scripts/production-secret-bootstrap.php
php -l scripts/production-verify-global-identity-roots.php
php -l scripts/production-migrate.php
php -l scripts/phase-b-runtime-probe.php
php -l scripts/seed-fcos-application-poc.php
php -l tests/fcos-poc-database-authority.php
python3 tests/dependabot-ci-enrollment.py
python3 tests/fcos-lab-discovery.py
python3 tests/fcos-lab-proposal.py
python3 tests/capacity-capability-contract.py
python3 tests/image-consumption-evidence-contract.py
python3 tests/integration-current-topology.py
python3 tests/node-baseline-contract.py
python3 tests/oci-attestation-bundle-contract.py
python3 tests/postgres-fixture-contract.py
python3 tests/postgresql-qualification-contract.py
python3 tests/quadlet-integration-contract.py
python3 tests/fcos-application-poc.py
bash tests/fcos-lab-postgres-tls.sh
python3 tests/fcos-lab-rollout.py
python3 tests/fcos-lab-rollout-adapter.py
python3 tests/reference-update.py
python3 tests/quadlet-integration-lifecycle.py
python3 tests/ci-cloud-contract.py
python3 tests/opentofu-reconciliation.py
python3 tests/opentofu-delivery.py
python3 tests/ci-cloud-rocky-control.py
python3 tests/ci-cloud-rocky-readiness.py
python3 tests/ci-cloud-rocky-runtime-user-readiness.py
python3 tests/ci-cloud-rocky-replay-witness.py
python3 tests/ci-cloud-rocky-target-diagnostics.py
python3 tests/selinux-isolation-contract.py
bash tests/production-host-signal-contract.sh
python3 tests/rocky-evidence-architecture.py
python3 tests/ci-cloud-evidence.py
python3 tests/ci-cloud-gcp-janitor.py
python3 tests/ci-cloud-gcp-rocky-janitor.py
python3 tests/ci-cloud-rocky-cleanup.py
python3 tests/ci-cloud-janitor.py
python3 tests/ci-cloud-quadlet-fixture.py
python3 tests/ci-cloud-target-diagnostic.py
python3 tests/ci-cloud-workload-evidence.py
python3 tests/ci-cloud-workload-layers.py
python3 tests/ci-cloud-workload-purity.py
python3 tests/rocky-workload-integration.py
bash tests/ci-cloud-init-retry.sh
python3 tests/production-contract-regressions.py
python3 tests/production-inventory-contract.py
python3 tests/standard-installation.py
python3 tests/native-host-qualification.py
python3 tests/native-postgresql-production-contract.py
python3 tests/certbot-package-provenance.py
python3 tests/production-state-contract.py
python3 tests/product-backend-contract.py
python3 tests/haproxy-base-contract.py
python3 tests/haproxy-direct-contract.py
python3 tests/direct-viewer-tls-contract.py
php -l tests/haproxy-direct-api.php
python3 scripts/validate-haproxy-reference.py
python3 scripts/validate-haproxy-direct-reference.py
python3 tests/product-backend-qualification.py
python3 tests/production-postgres-retirement.py
python3 tests/cloudfront-origin-prefix-lkg.py
python3 tests/host-firewall-contract.py
python3 tests/public-findings.py
python3 tests/provider-capability-contract.py
python3 tests/fcos-prepare.py
python3 tests/fcos-artifacts.py
python3 tests/hetzner-broker.py
python3 tests/provider-firewall-contract.py
python3 tests/endpoint-switch.py
python3 tests/cloudfront-viewer-edge.py
python3 tests/cloudfront-waf.py
bash tests/production-state-native-lifecycle-gate.sh
bash tests/production-state-native-lifecycle.sh
bash tests/compose-prohibition-contract.sh
bash tests/repository-contract.sh
python3 tests/repository-security.py
bash tests/production-host-contract.sh
bash tests/runtime-secret-contract.sh
bash tests/preflight-origin-contract.sh
bash tests/sensitive-path-contract.sh
bash tests/workflow-action-pin-contract.sh
python3 scripts/validate-ci-cloud.py
scripts/validate-rocky-evidence-architecture.py
scripts/validate-postgresql-qualification.py
scripts/validate-product-backend-qualification.py

mapfile -d '' markdown_files < <(find . \( -path ./.git -o -path ./.context -o -name .terraform -o -path ./node_modules -o -path ./playwright-report -o -path ./test-results \) -prune -o -type f -name '*.md' -print0 | sort -z)
markdownlint --config .markdownlint.json "${markdown_files[@]}"

mapfile -d '' yaml_files < <(find . \( -path ./.git -o -path ./.context -o -name .terraform -o -path ./node_modules -o -path ./playwright-report -o -path ./test-results \) -prune -o -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)
yamllint -c .yamllint.yml "${yaml_files[@]}"

mapfile -d '' workflow_files < <(find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)
actionlint "${workflow_files[@]}"

mapfile -d '' formatted_files < <(find . \( -path ./.git -o -path ./.context -o -name .terraform -o -path ./node_modules -o -path ./playwright-report -o -path ./test-results \) -prune -o -type f \( \
  -name '*.md' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' \
\) -print0 | sort -z)
prettier --check "${formatted_files[@]}"

reuse lint

printf 'SecPal deployment preflight passed.\n'
