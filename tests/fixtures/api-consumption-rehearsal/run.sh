#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

# Exact disposable API migration and recovery rehearsal for Deployment #93.
set -Eeuo pipefail
umask 077

repo=${1:?reviewed Deployment checkout}
evidence=${2:?exact published pair evidence}
result=${3:?output directory}
mkdir -m 0700 -- "$result"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) exit 64 ;;
esac
test "$(podman info --format '{{.Host.Security.Rootless}}')" = true
prefix="secpal-migration-proof-$(openssl rand -hex 6)"
db="secpal-update-proof-${prefix##*-}"
values() {
  jq -er --arg arch "linux/$arch" --arg role "$1" '
    .images[$role].platforms[] | select(.platform == $arch) |
    [.manifest_digest, .config_digest, .labels["org.opencontainers.image.revision"]] | @tsv
  ' "$evidence/$2/runtime-pair.json"
}
image() {
  local manifest config revision name info
  read -r manifest config revision < <(values "$1" "$2")
  name="ghcr.io/secpal/api@$manifest"
  if ! podman image exists "$name"; then podman pull --quiet "$name" >&2; fi
  info=$(podman image inspect --format '{{.Digest}} {{.Id}} {{.Architecture}} {{index .Labels "org.opencontainers.image.revision"}}' "$name")
  test "$info" = "$manifest $config $arch $revision"
  printf '%s\n' "$name"
}
old_fpm=$(image php-fpm api-production)
new_fpm=$(image php-fpm api-live)
old_nginx=$(image nginx api-production)
new_nginx=$(image nginx api-live)
postgres=$(PYTHONPATH="$repo/scripts" python3 -c 'from integration_runtime_contract import POSTGRES_FIXTURE; print(POSTGRES_FIXTURE.image)')
if ! podman image exists "$postgres"; then podman pull --quiet "$postgres" >&2; fi
volumes=()
network=
clean() {
  local name
  for name in "$prefix-http" "$prefix-fpm" "$prefix-general" "$prefix-hash-chain" "$prefix-scheduler" "$db"; do
    if podman container exists "$name"; then podman rm -f -v "$name" >/dev/null; fi
  done
  if [[ -n $network && ${RUNNER_ENVIRONMENT:-} != github-hosted ]]; then
    podman rm -f --ignore "$prefix-network-anchor" >/dev/null
    podman network rm "$prefix" >/dev/null
  fi
  for name in "${volumes[@]}"; do podman volume rm "$name" >/dev/null; done
}
trap clean EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
exec 3>&2
stage=runtime
trap 'printf "Failed at %s line %s\n" "$stage" "$LINENO" >&3' ERR
for suffix in secrets private identity source clone socket; do
  name="$prefix-$suffix"
  podman volume create --label "io.secpal.migration.rehearsal=$prefix" "$name" >/dev/null
  volumes+=("$name")
done
podman network create --internal --label "io.secpal.migration.rehearsal=$prefix" "$prefix" >/dev/null
network=$prefix
base=(--pull=never --http-proxy=false --label "io.secpal.migration.rehearsal=$prefix")
# Keep the internal network namespace alive through the source and restore swap.
# The hosted VM releases the network after the time-limited holder exits.
podman run -d --rm "${base[@]}" --network "$network" --name "$prefix-network-anchor" \
  --entrypoint /usr/bin/sleep "$postgres" 600 >/dev/null
mounts=(
  -v "$prefix-secrets:/run/secpal-secrets"
  -v "$prefix-private:/mnt/secpal-private-storage"
  -v "$prefix-identity:/run/secpal/global-identity-roots"
)
stage=initialize
for asset in init-local-secrets.sh production-secret-bootstrap.php production-migrate.php phase-b-runtime-probe.php; do
  install -m 0444 "$repo/scripts/$asset" "$result/$asset"
done
install -m 0444 "$repo/config/production/php/99-secpal-secrets.ini" "$result/99-secpal-secrets.ini"
podman run --rm "${base[@]}" --network none --user 0:0   "${mounts[@]}" -v "$prefix-source:/var/lib/postgresql"   -v "$result/init-local-secrets.sh:/entrypoint.sh:ro,z"   -e SECPAL_POSTGRES_DATA_DIR=/var/lib/postgresql/18/docker   -e SECPAL_PRIVATE_STORAGE_DIR=/mnt/secpal-private-storage   -e SECPAL_FIXTURE_IDENTITY_ROOTS=/run/secpal/global-identity-roots   --entrypoint /bin/sh "$old_fpm" /entrypoint.sh
storage=$(podman volume inspect --format '{{.Mountpoint}}' "$prefix-secrets")
podman unshare bash -s -- "$storage" <<'PRIVATE'
set -eu
umask 077
storage=$1
for purpose in runtime migration; do
  root="$storage/$purpose-database"
  install -d -m 0710 -o 10001 -g 10001 -- "$root"
  case "$purpose" in
    runtime) printf 'secpal_poc_runtime\n' > "$root/postgres-username" ;;
    migration) printf 'secpal_poc_migrate\n' > "$root/postgres-username" ;;
  esac
  openssl rand -hex 32 > "$root/postgres-password"
  cp -- "$storage/postgresql/server.crt" "$root/postgres-ca.crt"
  chown 10001:10001 "$root"/*
  chmod 0400 "$root"/*
done
install -m 0400 -o 999 -g 999 "$storage/postgres-password" "$storage/postgresql/bootstrap-password"
PRIVATE
kek_id=$(cat /proc/sys/kernel/random/uuid)
kek_hash=$(podman unshare sha256sum "$storage/api/tenant-kek" | cut -d ' ' -f 1)
awk '/^cat > "\$storage\/pg_hba.separated" <<.HBA./ {emit=1; next} /^HBA$/ {emit=0} emit' "$repo/scripts/fcos-poc-db-roles.sh" \
  > "$result/pg_hba.conf"
test -s "$result/pg_hba.conf"
podman unshare install -m 0400 -o 999 -g 999 "$result/pg_hba.conf" "$storage/postgresql/pg_hba.conf"
sql() {
  podman exec -i "$db" psql -X -qAt -w -v ON_ERROR_STOP=1 -U secpal_fixture_admin -d secpal "$@"
}
db_start() {
  local -a db_network=(--network "$network" --network-alias db.secpal.internal)
  if [[ ${2:-} == none ]]; then db_network=(--network none); fi
  podman run -d "${base[@]}" "${db_network[@]}" --label io.secpal.fcos.schema-rehearsal=true \
    --name "$db" -v "$prefix-$1:/var/lib/postgresql" \
    -v "$prefix-secrets:/run/secpal-secrets:ro" \
    -e POSTGRES_DB=secpal -e POSTGRES_USER=secpal_fixture_admin \
    -e POSTGRES_PASSWORD_FILE=/run/secpal-secrets/postgresql/bootstrap-password "$postgres" \
    -c ssl=on -c ssl_cert_file=/run/secpal-secrets/postgresql/server.crt \
    -c ssl_key_file=/run/secpal-secrets/postgresql/server.key \
    -c hba_file=/run/secpal-secrets/postgresql/pg_hba.conf \
    -c password_encryption=scram-sha-256 >/dev/null
  for _ in {1..60}; do
    if [[ $(sql -c 'SELECT 1' 2>/dev/null) == 1 ]] &&
       podman exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres'; then
      return 0
    fi
    sleep 1
  done
  printf 'Isolated PostgreSQL did not reach readiness\n' >&2
  return 1
}
roles() {
  awk '/^stage=grant-role-contract$/ {contract=1; next} contract && /^sql <<.SQL./ {emit=1; next} /^SQL$/ {emit=0} emit'     "$repo/scripts/fcos-poc-db-roles.sh" | sql
  password runtime secpal_poc_runtime
  sql -c 'ALTER ROLE secpal_poc_runtime LOGIN'
}
password() {
  podman unshare bash -c 'cat -- "$1"; cat -- "$1"' bash "$storage/$1-database/postgres-password" |
    sql -c "\\password $2" >/dev/null
}
api_mounts=(
  -e APP_ENV=local -e APP_DEBUG=false -e LOG_CHANNEL=stderr -e FILESYSTEM_DISK=local
  -e APP_URL=http://api.secpal.test:8080 -e FRONTEND_URL=http://api.secpal.test:8080
  -e GLOBAL_IDENTITY_ROOT_DIRECTORY=/run/secpal/global-identity-roots
  -e "TENANT_KEK_ID=$kek_id" -e TENANT_KEK_GENERATION=1 -e "TENANT_KEK_FINGERPRINT=$kek_hash"
  -e ADDRESS_DATA_IMPORT_ON_SETUP=false
  --mount "type=volume,src=$prefix-secrets,dst=/run/secpal/secrets/api,ro=true,volume-subpath=api"
  -v "$prefix-identity:/run/secpal/global-identity-roots:ro"
  -v "$prefix-private:/app/storage/app/private"
  -v "$result/production-secret-bootstrap.php:/run/secpal/bootstrap/production-secret-bootstrap.php:ro,z"
  -v "$result/99-secpal-secrets.ini:/usr/local/etc/php/conf.d/99-secpal-secrets.ini:ro,z"
)
database_mount() {
  printf 'type=volume,src=%s-secrets,dst=/run/secpal/secrets/database,ro=true,volume-subpath=%s-database\n' \
    "$prefix" "$1"
}
run_php() {
  local image=$1 purpose=$2
  shift 2
  podman run -i --rm "${base[@]}" --network "$network" --user 10001:10001 \
    "${api_mounts[@]}" --mount "$(database_mount "$purpose")" \
    -v "$result/production-migrate.php:/run/secpal/bootstrap/production-migrate.php:ro,z" \
    -v "$evidence/migration-http.php:/migration-http.php:ro,z" \
    -v "$evidence/migration-additive-data.php:/migration-additive-data.php:ro,z" \
    -v "$result/phase-b-runtime-probe.php:/runtime-probe.php:ro,z" \
    --entrypoint php "$image" "$@"
}
start_api() {
  local fpm=$1 http=$2
  podman run -d "${base[@]}" --network "$network" --name "$prefix-fpm" --user 10001:10001 \
    "${api_mounts[@]}" --mount "$(database_mount runtime)" \
    -v "$prefix-socket:/run/secpal-fpm" "$fpm" >/dev/null
  podman run -d "${base[@]}" --network "$network" --network-alias api.secpal.test --name "$prefix-http" \
    -v "$prefix-socket:/run/secpal-fpm:ro" "$http" >/dev/null
  start_background "$fpm" general queue:work database --queue=merkle,opentimestamp,default --sleep=1 --tries=1
  start_background "$fpm" hash-chain queue:work database --queue=activity-hash-chain --sleep=1 --tries=1
  start_background "$fpm" scheduler schedule:work
  for _ in {1..100}; do
    if podman exec "$prefix-http" wget -q -O /dev/null http://127.0.0.1:8080/health/ready 2>/dev/null; then return; fi
    sleep 1
  done
  podman logs --tail 8 "$prefix-fpm" >&2
  podman logs --tail 8 "$prefix-general" >&2
  podman logs --tail 8 "$prefix-hash-chain" >&2
  podman logs --tail 8 "$prefix-scheduler" >&2
  return 1
}
start_background() {
  local image=$1 role=$2
  shift 2
  podman run -d "${base[@]}" --network "$network" --name "$prefix-$role" --user 10001:10001 \
    "${api_mounts[@]}" --mount "$(database_mount runtime)" --entrypoint php "$image" /app/artisan "$@" >/dev/null
}
stop_api() {
  podman rm -f -v --ignore "$prefix-http" "$prefix-fpm" "$prefix-general" "$prefix-hash-chain" "$prefix-scheduler" >/dev/null
}

runtime_probe() {
  local image=$1
  shift
  run_php "$image" runtime -d auto_prepend_file=/run/secpal/bootstrap/production-secret-bootstrap.php \
    /runtime-probe.php "$@"
}
api_check() {
  local mode=$1 input=$2 image=$3 output=$4
  { printf '%s\n' "$mode"; cat "$input"; } | run_php "$image" runtime -d auto_prepend_file= /migration-http.php > "$output"
}

migrate() {
  local image=$1 status=0
  password migration secpal_poc_migrate
  sql -v expires="$(date -u -d '+10 minutes' '+%Y-%m-%d %H:%M:%S+00')" <<'SQL'
ALTER ROLE secpal_poc_migrate LOGIN VALID UNTIL :'expires';
SQL
  run_php "$image" migration -d auto_prepend_file=/run/secpal/bootstrap/production-secret-bootstrap.php \
    /run/secpal/bootstrap/production-migrate.php || status=$?
  sql -c 'ALTER ROLE secpal_poc_migrate NOLOGIN PASSWORD NULL'
  test "$status" = 0
}
artisan() {
  local image=$1 command=$2
  shift 2
  # The PHP process interprets its own argument variables.
  # shellcheck disable=SC2016
  run_php "$image" runtime -r     'require "/run/secpal/bootstrap/production-secret-bootstrap.php"; $argv[0] = "/app/artisan"; $_SERVER["argv"] = $argv; require "/app/artisan";' "$command" "$@"
}
cluster() {
  sql -c 'SELECT system_identifier FROM pg_control_system()'
}
ledger() {
  sql -c "SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY id), '[]'::jsonb) FROM public.migrations AS m"
}
schema() {
  podman exec "$db" pg_dump --schema-only --no-owner --no-privileges -U secpal_fixture_admin -d secpal |
    sed -E '/^\\(un)?restrict /d'
}
pg_dump() {
  podman exec "$db" pg_dump --format=custom -U secpal_fixture_admin -d secpal
}
pg_restore() {
  podman exec -i "$db" pg_restore --single-transaction --exit-on-error --no-owner --no-acl     --role=secpal_owner -U secpal_fixture_admin -d secpal
}
restrict_ledger() {
  sql -c 'REVOKE INSERT, UPDATE, DELETE ON TABLE public.migrations FROM secpal_runtime'
}
# The retained FCOS authority probe targets the previous organization schema.
# Exercise the identical operations against the current predecessor's tenant table.
sed 's/public.organizational_units/public.tenants/g' "$repo/tests/fcos-poc-database-authority.php" > "$result/database-authority.php"
stage=predecessor
db_start source
roles
migrate "$old_fpm"
restrict_ledger
artisan "$old_fpm" identity:bootstrap integration-fixture 1 --force
openssl rand -hex 24 > "$result/synthetic-password"
artisan "$old_fpm" db:seed --force --no-interaction
artisan "$old_fpm" identity:seed-preview --no-interaction < "$result/synthetic-password"
# Use the same probe-owned permissions as the existing focused database authority fixture.
sql <<'SQL'
SET ROLE secpal_owner;
CREATE TABLE public.fcos_privilege_witness (id bigint GENERATED ALWAYS AS IDENTITY, marker text NOT NULL);
SQL
run_php "$old_fpm" runtime < "$result/database-authority.php" > "$result/before-authority.json"
schema > "$result/before-schema.sql"
ledger > "$result/before-ledger.json"
sql < "$repo/scripts/fcos-lab-check-catalog.sql" > "$result/source-check-catalog.json"
cluster > "$result/source-cluster"
sql -c "SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM tenants o), (SELECT jsonb_agg(to_jsonb(u) - 'password' ORDER BY id) FROM users u))" > "$result/before-records.json"
pg_dump > "$result/synthetic.pgdump"
podman rm -f -v "$db" >/dev/null

stage=disposable-restore
db_start clone none
roles
pg_restore < "$result/synthetic.pgdump"
restrict_ledger
test "$(cluster)" != "$(cat "$result/source-cluster")"
cluster > "$result/clone-cluster"
validator="${SECPAL_REHEARSAL_VALIDATOR:-/var/home/codex/.local/lib/secpal-fcos-lab-rollout/evidence-architecture/scripts/secpal-evidence-architecture.py}"
TMPDIR="$result" "$repo/scripts/fcos-lab-compare-restored-schema.sh" "$validator" "$result/before-schema.sql" \
  "$result/source-check-catalog.json" "$db" > "$result/before-schema.sha256"
ledger | cmp "$result/before-ledger.json"
podman rm -f -v "$db" >/dev/null
db_start clone
test "$(cluster)" = "$(cat "$result/clone-cluster")"
ledger | cmp "$result/before-ledger.json"
run_php "$old_fpm" runtime < "$result/database-authority.php" > "$result/restored-authority.json"
artisan "$old_fpm" migrate:status --no-ansi > "$result/old-status"
if grep -Fq Pending "$result/old-status"; then exit 1; fi
start_api "$old_fpm" "$old_nginx"
api_check login "$result/synthetic-password" "$old_fpm" "$result/old-token"
api_check read "$result/old-token" "$old_fpm" "$result/old-identity.json"
stop_api

stage=successor-migrations
artisan "$new_fpm" migrate:status --no-ansi > "$result/pending-status"
grep Pending "$result/pending-status" | awk '{print $1}' > "$result/pending-names"
cat > "$result/expected-migrations" <<'MIGRATIONS'
2026_12_01_181500_create_work_endpoint_proof_challenges
2026_12_01_190000_create_work_endpoint_registry
2026_12_01_220000_create_native_credential_adoptions
MIGRATIONS
cmp "$result/pending-names" "$result/expected-migrations"
migrate "$new_fpm"
test "$(sql -c "SELECT NOT rolcanlogin AND rolpassword IS NULL FROM pg_authid WHERE rolname='secpal_poc_migrate'")" = t
artisan "$new_fpm" migrate:status --no-ansi > "$result/new-status"
if grep -Fq Pending "$result/new-status"; then exit 1; fi
ledger > "$result/after-ledger.json"
jq -er --slurpfile before "$result/before-ledger.json" '
  select(.[:($before[0]|length)] == $before[0]) |
  .[($before[0]|length):][].migration
' "$result/after-ledger.json" | cmp "$result/expected-migrations"
schema > "$result/after-schema.sql"
test "$(cluster)" = "$(cat "$result/clone-cluster")"
run_php "$new_fpm" runtime < "$result/database-authority.php" > "$result/successor-authority.json"
sql -c "SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM tenants o), (SELECT jsonb_agg(to_jsonb(u) - 'password' ORDER BY id) FROM users u))" |
  cmp "$result/before-records.json"
printf 'Exact %s successor applied the three additions over the restored exact predecessor. Verifying application recovery.\n' "$arch"
stage=successor-http
start_api "$new_fpm" "$new_nginx"
api_check read "$result/old-token" "$new_fpm" "$result/successor-identity.json"
cmp "$result/old-identity.json" "$result/successor-identity.json"
api_check login "$result/synthetic-password" "$new_fpm" "$result/new-token"
api_check read "$result/new-token" "$new_fpm" "$result/new-identity.json"
cmp "$result/old-identity.json" "$result/new-identity.json"
{ printf 'write\n'; } | run_php "$new_fpm" runtime -d auto_prepend_file= /migration-additive-data.php > "$result/successor-additions.json"
podman rm -f -v "$prefix-general" "$prefix-hash-chain" "$prefix-scheduler" >/dev/null
key="integration-queue-general-${prefix##*-}"
hashkey="integration-queue-hash-chain-${prefix##*-}"
runtime_probe "$new_fpm" queue-dispatch "$key" default
runtime_probe "$new_fpm" queue-dispatch "$hashkey" activity-hash-chain
test "$(sql -c 'SELECT COUNT(*) FROM jobs')" -ge 2
stop_api

stage=compatible-image-rollback
start_api "$old_fpm" "$old_nginx"
api_check read "$result/new-token" "$old_fpm" "$result/rollback-identity.json"
cmp "$result/new-identity.json" "$result/rollback-identity.json"
printf 'read\n' | run_php "$old_fpm" runtime -d auto_prepend_file= /migration-additive-data.php > "$result/rollback-additions.json"
cmp "$result/successor-additions.json" "$result/rollback-additions.json"
test -n "$(runtime_probe "$old_fpm" cache-get "$key")"
test -n "$(runtime_probe "$old_fpm" cache-get "$hashkey")"
artisan "$old_fpm" schedule:list --no-ansi > "$result/rollback-schedule"
podman logs --tail 12 "$prefix-scheduler" > "$result/rollback-scheduler-log" 2>&1
test "$(cluster)" = "$(cat "$result/clone-cluster")"
ledger | cmp "$result/after-ledger.json"
schema | cmp "$result/after-schema.sql"
run_php "$old_fpm" runtime < "$result/database-authority.php" > "$result/rollback-authority.json"
stop_api
printf 'Exact %s predecessor authenticated successor data and drained both queues with the successor migrations left applied.\n' "$arch"
unlink -- "$result/old-token"
unlink -- "$result/new-token"
unlink -- "$result/synthetic-password"
