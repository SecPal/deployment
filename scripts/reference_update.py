#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Run the existing public reference update transactions from protected evidence."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import fcntl
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from urllib.parse import quote
from zipfile import BadZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fcos_lab_rollout_adapter as publisher
from fcos_lab_rollout import RolloutError, fetch_release, git, source_release
from reference_runtime import (
    NATIVE, STATE, UNITS, Container, apply, as_user, exposure, migration_login_disabled,
    observe, postgres_facts, protected, public_accept, run, run_migration,
)

ROOT = Path(__file__).resolve().parent
CONFIG = Path("/etc/secpal/reference-update.json")
LOCK = Path("/run/lock/secpal-reference-frontend.lock")
OCI_STAGING = Path("/run/secpal-reference-oci")
GH = ROOT / "gh"
COMPATIBILITY = "config/quadlet/fcos-lab-rollout/backend-compatibility.json"
SHA = r"[a-f0-9]{40}"
STAGES = ("observation", "publisher", "comparison", "activation")
ERRORS = (BadZipFile, KeyError, OSError, RolloutError, TypeError, ValueError, subprocess.SubprocessError)


@dataclass(frozen=True)
class Pin:
    source: str
    identity: str


def planned_change(installed, selected):
    if installed == selected:
        return None
    if installed.source == selected.source or installed.identity == selected.identity:
        raise ValueError("reference has inconsistent source and OCI identities")
    return selected


def pin(value):
    return Pin(value.source, value.index if isinstance(value, publisher.Frontend) else value.pair)


class ForgeError(ValueError):
    """An authenticated GitHub read failed with a bounded diagnostic."""


def failure_kind(error):
    return str(error) if isinstance(error, ForgeError) else type(error).__name__


@lru_cache(maxsize=1)
def verified_forge_cli(gh):
    publisher.verified_gh(Path(gh), {"PATH": "/usr/bin:/bin", "GH_PROMPT_DISABLED": "1"})


def artifact_cli(gh, *arguments):
    verified_forge_cli(gh)
    return as_user("artifact", ["/usr/bin/env", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1",
                                "GH_NO_EXTENSION_UPDATE_NOTIFIER=1", "GH_TELEMETRY=false", gh, *arguments])


def forge(gh, endpoint):
    hotfix_endpoint = "repos/SecPal/api/branches/" + quote(publisher.HOTFIX_BRANCH, safe="")
    allowed_hotfix = endpoint == hotfix_endpoint or (
        publisher.HOTFIX_SOURCE is not None and endpoint == publisher.api_publisher_runs(publisher.HOTFIX_SOURCE)
    )
    if not allowed_hotfix and not re.fullmatch(
            r"repos/SecPal/(deployment|frontend|api)/[a-zA-Z0-9._/?&=-]+", endpoint):
        raise ValueError("unexpected reference forge route")
    reader = artifact_cli(gh, "api", "--hostname", "github.com", "--method", "GET", "--include", endpoint)
    body_limit = 2 * 1024 * 1024
    output_limit = body_limit + 16 * 1024
    with tempfile.TemporaryFile() as output:
        try:
            run(["/usr/bin/prlimit", f"--fsize={output_limit}:{output_limit}", "--", *reader],
                timeout=25, output=output)
        except subprocess.CalledProcessError:
            output.seek(0)
            headers = output.read(16 * 1024).split(b"\r\n\r\n", 1)[0].lower().splitlines()
            status = re.match(rb"http/[0-9.]+ ([1-5][0-9]{2})(?: |$)", headers[0]) if headers else None
            if status:
                code = status[1].decode()
                if code == "429" or (code == "403" and (b"x-ratelimit-remaining: 0" in headers
                                                        or any(h.startswith(b"retry-after:") for h in headers))):
                    raise ForgeError("github_rate_limit") from None
                if code != "200":
                    raise ForgeError("github_http_" + code) from None
            raise ForgeError("github_authenticated_read_failed") from None
        output.seek(0)
        headers, separator, body = output.read(output_limit + 1).partition(b"\r\n\r\n")
    if (not separator or not re.match(rb"HTTP/[0-9.]+ 200(?: |\r\n)", headers)
            or len(headers) > 16 * 1024 or len(body) > body_limit):
        raise ForgeError("github_response_invalid")
    return json.loads(body)


def protected_head(product, source=None):
    branch = publisher.publisher_branch(product, source)
    if branch == publisher.HOTFIX_BRANCH:
        return publisher.hotfix_head(GH)
    record = forge(GH, f"repos/SecPal/{product}/branches/main")
    commit = record["commit"]
    if (record["name"] != "main" or record["protected"] is not True or
            commit["commit"]["verification"]["verified"] is not True or not re.fullmatch(SHA, commit["sha"])):
        raise ValueError("invalid protected source head")
    return commit["sha"]


def publisher_zip(gh, product, artifact, output, limit):
    # Only the fixed read of the independently identified ZIP uses existing auth.
    # No developer-owned executable, metadata or credential enters the root process.
    if product not in {"api", "frontend"} or type(artifact) is not int or artifact <= 0:
        raise ValueError("invalid publisher artifact identity")
    reader = artifact_cli(gh, "api", "--hostname", "github.com", "--method", "GET",
                          f"repos/SecPal/{product}/actions/artifacts/{artifact}/zip")
    run(["/usr/bin/prlimit", f"--fsize={limit}:{limit}", "--", *reader], timeout=220, output=output)


def describe(declaration):
    for stage in ("source", *STAGES, "rollback"):
        name = "reference-update." + stage
        declaration["external_operations"].append(
            {"id": name, "reachable": True, "fallible": True, "trusted": True,
             "diagnostic_identity": {"id": name, "kind": "semantic"}})
    return declaration


def root_json(path):
    return json.loads(protected(path))


def record(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write((json.dumps(value, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def signed_runtime(target, work, *, current):
    if target == "frontend":
        with publisher.verified_frontend_archive(work, gh=GH, current=current) as result:
            _, run_id, attempt, children, _, root = result
            yield children, run_id, attempt, root
    else:
        retained = api_qualification_path(work) if not current else None
        if retained is not None and not os.path.lexists(retained):
            retained = None
        with publisher.verified_backend_archive(work, gh=GH, current=current, retained=retained) as result:
            _, run_id, attempt, children, pair, _, root = result
            if publisher.api_receipt_invocation(pair) != (run_id, attempt):
                raise ValueError("reference API receipt differs from the verified publisher attempt")
            yield children, run_id, publisher.api_native_attempt(pair, NATIVE, attempt), root


def api_qualification_path(work):
    if not re.fullmatch(publisher.DIGEST, work.pair):
        raise ValueError("invalid reference API receipt")
    return STATE / ("api-qualification-" + work.pair.removeprefix("sha256:"))


def retain_api_qualification(work, root):
    destination = api_qualification_path(work)
    if os.path.lexists(destination):
        publisher.retained_directory(destination)
        return
    with tempfile.TemporaryDirectory(dir=STATE, prefix=".api-qualification-") as directory:
        staged = Path(directory) / "evidence"
        staged.mkdir(mode=0o700)
        shutil.copytree(root / "qualification", staged / "qualification")
        publisher.retained_directory(staged)
        staged.rename(destination)


def binds(target, active, value, children):
    expected = {role: Container(f"ghcr.io/secpal/{target}@{digest}", value.source, digest)
                for (role, platform), digest in children.items() if platform == NATIVE}
    if active != expected:
        raise ValueError("live reference predecessor differs from signed evidence")
    return expected


def compatible(repo, release, before, after, database):
    raw = git(repo, "show", f"{release.revision}:{COMPATIBILITY}")
    if not 0 < len(raw) <= 16384 or hashlib.sha256(raw).hexdigest() != after.compatibility:
        raise ValueError("invalid protected API compatibility digest")
    data = json.loads(raw)
    version = data["schema_version"]
    if type(version) is not int or version not in (1, 2):
        raise ValueError("unsupported API compatibility record")
    if (publisher.publisher_branch("api", after.source) == publisher.HOTFIX_BRANCH
            and (before.source != publisher.HOTFIX_BASELINE or version != 1)):
        raise ValueError("API hotfix requires the enrolled schema-free predecessor")
    expected = {"previous_pair": before.pair, "candidate_pair": after.pair}
    database_keys = {"schema", "ledger"}
    extras = {"migration"} if version == 2 else set()
    if (set(data) != set(expected) | database_keys | {"schema_version", "forward", "rollback"} | extras or
            any(data[key] != value for key, value in expected.items())):
        raise ValueError("reference compatibility record differs from the qualified API pair")
    proofs = []
    for direction in ("forward", "rollback"):
        entries = data[direction]
        if not isinstance(entries, dict) or set(entries) != set(publisher.HOSTS.values()):
            raise ValueError("native forward and reverse API qualification required")
        proofs.extend(entries.values())
    if len(set(proofs)) != 4 or any(re.fullmatch(publisher.DIGEST, evidence) is None for evidence in proofs):
        raise ValueError("invalid native API qualification identities")
    starting = {key: data[key] for key in database_keys}
    live = {key: database[key] for key in database_keys}
    migration = data.get("migration")
    if version == 2 and (not isinstance(migration, dict) or migration.keys() != database_keys
                         or migration["ledger"] == starting["ledger"]):
        raise ValueError("invalid qualified post-migration database")
    for state in (starting,) if migration is None else (starting, migration):
        if not all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) for value in state.values()):
            raise ValueError("invalid qualified database identity")
    if live != starting and live != migration:
        raise ValueError("public database does not match a qualified state")
    return migration


def rollback_findings(result):
    """Compare exact relevant observations independently of scan run timestamps."""
    return {
        json.dumps({
            "identity": finding["identity"],
            "disposition": finding["disposition"],
            "observations": sorted(json.dumps({
                key: value for key, value in observation.items() if key not in {"observed_at", "scanner_run_id"}
            }, sort_keys=True) for observation in finding["observations"]),
        }, sort_keys=True)
        for finding in result["findings"]
        if finding["disposition"] != "VEX_ACCEPTED"
    }


def qualify_api_rollback(before, evidence, qualification, observed_at, *, comparison=None):
    if observed_at < datetime.fromisoformat(before.expires):
        return
    # The protected comparison renews scanner evidence for the installed subject.
    # The old signed receipt binds its previously qualified policy results.
    if comparison is None:
        comparison = publisher.admit_component_update(**evidence, observed_at=observed_at.isoformat())
    historical = publisher.historical_api_policy(qualification)
    if comparison.keys() != historical.keys():
        raise ValueError("incomplete historical API rollback platforms")
    for key, lane in comparison.items():
        fresh, old = lane["predecessor"], historical[key]
        if (fresh["subject"] != old["subject"] or fresh["syft"] != old["syft"]
                or fresh["gate_state"] not in {"CLEAN", "REVIEW_REQUIRED"}
                or rollback_findings(fresh) - rollback_findings(old)):
            raise ValueError("predecessor API rollback security qualification could not be refreshed")


def validate_enrollment(config):
    if (set(config) != {"baseline", "exposure", "data_class"} or
            config["data_class"] != "secpal-owned-synthetic" or
            re.fullmatch(SHA, config["baseline"]) is None):
        raise ValueError("reference update requires an enrolled synthetic target")


def lane(repo, latest, target, baseline, posture, progress):
    print(f"reference-update.{target}.observation: check installed reference", flush=True)
    if (STATE / (target + ".blocked")).exists():
        raise ValueError("a prior rollback requires reconciliation")
    parser = publisher.Frontend if target == "frontend" else publisher.Backend
    saved = STATE / (target + ".json")
    previous = root_json(saved) if saved.exists() else {"revision": baseline, "runtime": None}
    accepted = source_release(repo, previous["revision"])
    git(repo, "merge-base", "--is-ancestor", accepted.revision, latest.revision)
    before = parser.from_source(publisher.admit_source_text(repo, accepted))
    desired = parser.from_source(publisher.admit_source_text(repo, latest))
    active = observe(target)
    serialized = {role: asdict(value) for role, value in active.items()}
    if previous["runtime"] is not None and previous["runtime"] != serialized:
        raise ValueError("reference differs from the last accepted transaction")
    expected_posture = {name: posture[name] for name in (*UNITS[target], "edge")}

    def exposure_matches(*, live=True):
        return exposure(target, live=live) == expected_posture

    if not exposure_matches():
        raise ValueError("root-enrolled public exposure differs")
    with ExitStack() as stack:
        old_children = None
        old_root = None
        # Preserve the already authenticated qualification before Actions
        # expires it. Existing enrollments need this read only once.
        retain_predecessor = target == "api" and not os.path.lexists(api_qualification_path(before))
        if previous["runtime"] is None or retain_predecessor:
            progress[0] = "publisher"
            old_children, _, _, old_root = stack.enter_context(signed_runtime(target, before, current=False))
            binds(target, active, before, old_children)
            if retain_predecessor:
                retain_api_qualification(before, old_root)
        if previous["runtime"] is None:
            record(saved, {"revision": accepted.revision, "runtime": serialized})
        if planned_change(pin(before), pin(desired)) is None:
            print(f"reference-update.{target}: already current ({before.source[:12]})", flush=True)
            return
        progress[0] = "publisher"
        if protected_head(target, desired.source) != desired.source:
            print(f"reference-update.{target}: protected selection superseded", flush=True)
            return
        origin = publisher.api_ancestry_source(before.source) if target == "api" else before.source
        relationship = forge(GH, f"repos/SecPal/{target}/compare/{origin}...{desired.source}")
        if relationship["status"] != "ahead":
            raise ValueError("reference candidate does not advance the accepted source")
        if old_children is None:
            old_children, _, _, old_root = stack.enter_context(signed_runtime(target, before, current=False))
            binds(target, active, before, old_children)
        old_material = old_root or (api_qualification_path(before) if target == "api" else None)
        children, publisher_run, attempt, native_root = stack.enter_context(signed_runtime(target, desired, current=True))
        # Rootless Podman enters its existing mount namespace during import.
        # Only the verified OCI tar is staged outside the service's private tmp.
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=OCI_STAGING, prefix=f"reference-{target}-")))
        root.chmod(0o711)
        native = native_root / "native"
        name = f"{target}-native-amd64-{publisher_run}-{attempt}"
        publisher.download_publisher_artifact(GH, target, publisher_run, desired.source, name, native, publisher.ARCHIVE_MAX)
        stages, archives = {}, {}
        for (role, platform), value in children.items():
            if platform != NATIVE:
                continue
            stages[role] = Container(f"ghcr.io/secpal/{target}@{value}", desired.source, value)
            tarfile = root / (role + ".tar")
            publisher.make_oci_archive((native if target == "frontend" else native / role) / "image", value, tarfile)
            tarfile.chmod(0o644)
            archives[role] = tarfile

        progress[0] = "comparison"
        evidence = publisher.protected_comparison(repo, latest, target, old_children, children)
        database = postgres_facts() if target == "api" else None
        migration = compatible(repo, latest, before, desired, database) if target == "api" else None
        expected = {**database, **migration} if migration is not None else database

        def migrate():
            if postgres_facts() != database:
                raise ValueError("reference database changed before migration")
            run_migration(stages)
            if postgres_facts() != expected:
                raise ValueError("reference migration did not reach its qualified schema and ledger")

        def now():
            return datetime.now(timezone.utc)

        def rollback_allowed(*, observed_at=None, comparison=None):
            if target == "api":
                qualify_api_rollback(before, evidence, old_material / "qualification", observed_at or now(),
                                     comparison=comparison)
            if target == "api" and postgres_facts() not in (database, expected):
                raise ValueError("reference rollback database differs from both qualified states")
            if migration is not None and not migration_login_disabled():
                raise ValueError("reference migration login is active")
            if not exposure_matches(live=False):
                raise ValueError("rollback database or exposure no longer agrees")

        def ready():
            if observe(target) != active or not exposure_matches() or (
                    target == "api" and postgres_facts() != database):
                raise ValueError("reference predecessor, isolation or database changed during staging")
            if protected_head("deployment") != latest.revision or protected_head(target, desired.source) != desired.source:
                raise ValueError("protected source advanced before reference activation")
            public_accept(target=target)
            progress[0] = "comparison"
            observed_at = now()
            comparison = publisher.admit_component_update(**evidence, observed_at=observed_at.isoformat())
            rollback_allowed(observed_at=observed_at, comparison=comparison)
            progress[0] = "activation"

        def finish():
            if not exposure_matches() or (target == "api" and postgres_facts() != expected):
                raise ValueError("reference exposure or database changed during activation")
            public_accept(authenticated=True, target=target, source=desired.source)
            if target == "api":
                retain_api_qualification(desired, native_root)
            record(saved, {"revision": latest.revision, "runtime": {role: asdict(value) for role, value in stages.items()}})

        ready()
        apply(target, active, stages, archives, ready, finish, rollback_allowed,
              migrate=migrate if migration is not None and database != expected else None)
        print(f"reference-update.{target}: activated {desired.source[:12]}", flush=True)


def interrupted(_signo, _frame):
    raise ValueError("reference transaction interrupted")


def main():
    if os.geteuid() != 0 or os.uname().nodename != "secpal.dev" or len(sys.argv) != 1:
        return 1
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    os.umask(0o077)
    tempfile.tempdir = "/var/tmp"
    publisher.github_json = forge
    publisher.fetch_publisher_zip = publisher_zip
    try:
        config = root_json(CONFIG)
        validate_enrollment(config)
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb+") as lock:
            lock_info = os.fstat(lock.fileno())
            if lock_info.st_uid != 0 or lock_info.st_nlink != 1 or lock_info.st_mode & 0o022:
                raise ValueError("unexpected reference lock ownership")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("reference-update: existing reference transaction holds the lock", flush=True)
                return 0
            repo, latest = fetch_release(STATE)
            if protected_head("deployment") != latest.revision:
                raise ValueError("protected deployment source differs from the fetched source")
            publisher.admit_dispatch(repo, latest, describe)
            result = 0
            for product in ("frontend", "api"):
                progress = ["observation"]
                try:
                    lane(repo, latest, product, config["baseline"], config["exposure"], progress)
                except ERRORS as error:
                    print(f"reference-update.{progress[0]}: {product}: {failure_kind(error)}: "
                          "reference admission or operation failed", file=sys.stderr, flush=True)
                    result = 1
            return result
    except ERRORS as error:
        print(f"reference-update.source: {failure_kind(error)}: reference dispatch failed", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
