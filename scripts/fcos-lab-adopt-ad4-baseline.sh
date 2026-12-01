#!/usr/bin/bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

# Attended admission of the exact ad4edb8 basis on the existing FCOS Lab.
# shellcheck disable=SC1091,SC2034,SC2154
set -euo pipefail
umask 077
export PATH=/usr/bin:/usr/sbin LC_ALL=C
[[ $EUID == 0 && $# == 2 && ( $1 == check || $1 == apply ) ]]
operation=$1
target=$2
case "$target" in
    cx23|cx33|cax21) ;;
    *) exit 64 ;;
esac
procedure=scripts/fcos-lab-adopt-ad4-baseline.sh
revision=ad4edb81335a9e7f33b06b4c097e010678451780
previous=51090e98cbdb5f4bf93658e33fb8d1f0439173b3
previous_foundation=9fe12c4ffbc70bcd03f7e50e26d2338aab4a4e0c
prior=3b13fbfe2f4f3f6522f3113d3c2bd626981c18291499fab511e863ff9bc7480b
wanted=d991c790e727d2f777d0dbb7bca0518b8e18e87c6dc3036b136e48ff087fdad0
old_nginx=sha256:4bfeca7ead5436c5c4b9d51823d2438be91e5f88c25d07b8695a0a5c614a8b90
old_fpm=sha256:e6bd9bb7608298e2d4ac807883cbb378d58134025a9b5e8dbec88af919112024
guest=/usr/local/libexec/secpal-fcos-lab-rollout/guest
[[ -f $guest && ! -L $guest && $(stat -c '%u:%g:%a' "$guest") == 0:0:755 ]]
[[ $(sha256sum < "$guest") == '55f840f8f7d2f7ebb854c601e19c009236b9830e3de504db3bb9a6d0ff7662f4  -' ]]
# shellcheck source=scripts/fcos-lab-rollout-guest.sh
source "$guest"
cd /
trusted_directory "$store" '0 0 700'
[[ -f $policy && ! -L $policy && $(stat -c '%u:%g:%a' "$policy") == 0:0:600 ]]
jq -e 'keys == ["foundation","host","machine_id","witness"]' "$policy" >/dev/null
host=$(jq -er .host "$policy")
foundation=$(jq -er .foundation "$policy")
witness=$(jq -er '.witness | select(test("^[a-f0-9-]{36}$"))' "$policy")
[[ $host == "$target" && $(cat /etc/machine-id) == "$(jq -er .machine_id "$policy")" ]]
case "$host:$(uname -m)" in
    cx23:x86_64)
        platform=linux/amd64
        layout_before=d4b9dd100eecbc66c9af588979c86e2c8faca2cf3a978c30bba0af6b141a61d5 ;;
    cx33:x86_64)
        platform=linux/amd64
        layout_before=400b58a9122a13cec0d0a4669f54894bcaa213f686b930dffae21f483ca95ff6 ;;
    cax21:aarch64)
        platform=linux/arm64
        layout_before=10997a091000d6b7efed3d9a8da1ef11201073ecc6f13b09b386fdd7522b15e8 ;;
    *) exit 1 ;;
esac
mapfile -t inputs < <(grep -vE '^(#|$)' "$peer/release-paths.txt")
exec 9>"$store/lock"
flock -n 9
scratch=$(mktemp -d /var/tmp/secpal-lab-ad4.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
refresh
admitted "$previous" "$prior"
admitted "$revision" "$wanted"
[[ $(fingerprint "$branch") == "$wanted" ]]
cmp -s "$0" <(git_object show "$branch:$procedure")
installed=$(cat "$store/accepted.json")
matches "$installed"
check_installed
migrations_idle
[[ $(sql "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='secpal_poc_migrate'") == t ]]
[[ $(backend_pins "$previous") == "$(backend_pins "$revision")" ]]
for field in DIGEST SOURCE_COMMIT; do
    pattern=$digest
    [[ $field != SOURCE_COMMIT ]] || pattern=$sha
    [[ $(frontend_field "$previous" "FRONTEND_$field" "$pattern") ==        "$(frontend_field "$revision" "FRONTEND_$field" "$pattern")" ]]
done
mapfile -t pins < <(backend_pins "$revision")
[[ ${#pins[@]} == 5 && ${pins[1]} == sha256:fec1bf683cc4cb545d0b7e1af7038b0b5f317499388b22f828c9b5735c3e4c1e ]]
[[ $(jq -er .backend.pair <<< "$installed") == "${pins[1]}" ]]
read -r recorded fingerprint_read < <(jq -er '[.revision,.fingerprint]|join(" ")' <<< "$installed")
if [[ $foundation == "$revision" && $recorded == "$revision" && $fingerprint_read == "$wanted" ]]; then
    printf '%s %s\n' "$target" "$wanted"
    exit
fi
[[ $foundation == "$previous_foundation" && $recorded == "$previous" && $fingerprint_read == "$prior" ]]
[[ $(sha256sum < "$store/layout") == "$layout_before  -" ]]
if [[ -f $store/prepared.json ]]; then
    jq -e --argjson accepted "$installed" '.next == $accepted' "$store/prepared.json" >/dev/null
fi

static_units=("${backend_roles[@]}" migrate secrets-init)
running_names=$(runtime podman ps --format '{{.Names}}')
if grep -Fxq -e "$slot-migrate" -e "$slot-secrets-init" <<< "$running_names"; then exit 1; fi
mkdir -m 0755 "$scratch/quadlets"
chmod 0711 "$scratch"
cp -a -- "$units"/"$slot"-* "$scratch/quadlets/"
init_asset=$assets/assets/init-local-secrets.sh
release_asset "$init_asset"
cmp -s "$init_asset" <(git_object show "$previous:scripts/init-local-secrets.sh")
git_object show "$revision:scripts/init-local-secrets.sh" > "$scratch/initializer"
for role in "${static_units[@]}"; do
    file="$slot-$role.container"
    release_asset "$units/$file"
    old=$old_fpm
    next=${pins[3]}
    if [[ $role == api ]]; then old=$old_nginx; next=${pins[2]}; fi
    [[ $(sed -n 's/^Image=//p' "$units/$file") == "$api_image@$old" ]]
    sed "s#^Image=$api_image@$old\$#Image=$api_image@$next#" "$units/$file" > "$scratch/quadlets/$file"
    [[ $(sed -n 's/^Image=//p' "$scratch/quadlets/$file") == "$api_image@$next" ]]
    if grep -Eq 'global-identity-roots|SECPAL_FIXTURE_IDENTITY_ROOTS' "$scratch/quadlets/$file"; then
        exit 1
    fi
done
runtime env QUADLET_UNIT_DIRS="$scratch/quadlets" \
    /usr/lib/systemd/system-generators/podman-system-generator --user --dryrun > "$scratch/generated"
for role in "${backend_roles[@]}"; do
    ref=$(sed -n 's/^Image=//p' "$units/$slot-$role.container.d/90-rollout.conf")
    [[ $ref =~ ^$api_image@$digest$ ]]
    grep -Fq -- "$ref" "$scratch/generated"
done
if [[ $operation == check ]]; then
    printf '%s %s\n' "$target" "$wanted"
    exit
fi

running_facts() {
    backend_database
    untouched_instances
    for role in frontend "${backend_roles[@]}" gateway postgres; do
        runtime podman inspect --format '{{.Id}} {{.State.StartedAt}} {{.ImageDigest}} {{json .Mounts}}' "$slot-$role"
    done
    local secrets
    secrets=$(runtime podman inspect --format '{{json .Mounts}}' "$slot-php-fpm" |
        jq -er '.[] | select(.Destination == "/run/secpal/secrets/api") | .Source')
    [[ $secrets == /var/home/secpal-runtime/.local/share/containers/storage/volumes/"$slot"-secrets/_data/api ]]
    local key
    for key in app-key tenant-kek; do
        [[ -f $secrets/$key && ! -L $secrets/$key ]]
        sha256sum -- "$secrets/$key"
    done
    sql "SELECT to_jsonb(o) FROM organizational_units AS o WHERE id='$witness'"
}
before=$(running_facts | sha256sum)
backup=$(mktemp -d "$store/pre-ad4-enrollment.XXXXXXXX")
paths=("$init_asset" "$policy" "$store/layout" "$store/accepted.json")
for role in "${static_units[@]}"; do paths+=("$units/$slot-$role.container"); done
if [[ -f $store/prepared.json ]]; then paths+=("$store/prepared.json"); fi
for path in "${paths[@]}"; do cp -a -- "$path" "$backup/${path##*/}"; done
install_bytes() {
    local path=$1 input=$2 stage
    stage=$(mktemp "${path%/*}/.ad4.XXXXXXXX")
    cp --preserve=mode,ownership,timestamps,context -- "$path" "$stage"
    cat "$input" > "$stage"
    sync -f "$stage"
    mv -T -- "$stage" "$path"
    sync -f "${path%/*}"
}
restore() {
    local rc=$?
    if (( rc != 0 )); then
        for path in "${paths[@]}"; do cp -a -- "$backup/${path##*/}" "$path" || :; done
        runtime systemctl --user daemon-reload || :
    fi
    rm -rf -- "$scratch"
    exit "$rc"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for role in "${static_units[@]}"; do
    file="$slot-$role.container"
    install_bytes "$units/$file" "$scratch/quadlets/$file"
done
install_bytes "$init_asset" "$scratch/initializer"
runtime systemctl --user daemon-reload
frozen_layout > "$scratch/layout"
install_bytes "$store/layout" "$scratch/layout"
candidate=$(jq -c --arg revision "$revision" --arg fingerprint "$wanted" \
    '.revision=$revision | .fingerprint=$fingerprint' <<< "$installed")
health "$candidate"
[[ $(running_facts | sha256sum) == "$before" ]]
persist_accepted "$candidate"
jq --arg foundation "$revision" '.foundation=$foundation' "$policy" > "$scratch/policy"
install_bytes "$policy" "$scratch/policy"
if [[ -f $store/prepared.json ]]; then unlink "$store/prepared.json"; fi
sync -f "$store"
printf '%s %s\n' "$target" "$wanted"
