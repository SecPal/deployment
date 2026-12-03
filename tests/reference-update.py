#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Contract for the bounded public reference transaction."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from subprocess import CalledProcessError
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from reference_update import (Pin, api_qualification_path, compatible, forge, planned_change,
                              qualify_api_rollback, retain_api_qualification, validate_enrollment)
from reference_runtime import Container, apply, lanepaths, render_api_release, render_pin, source_offer


class ReferenceContract(unittest.TestCase):
    def test_retains_immutable_publisher_material_before_the_actions_archive_expires(self):
        work = SimpleNamespace(pair="sha256:" + "d" * 64)
        with TemporaryDirectory() as name:
            root = Path(name)
            qualification = root / "publisher" / "qualification"
            qualification.mkdir(parents=True)
            receipt = qualification / "unpublished-runtime-pair.json"
            receipt.write_text("original signed input")
            with patch("reference_update.STATE", root):
                retain_api_qualification(work, qualification.parent)
                receipt.write_text("different later content")
                retain_api_qualification(work, qualification.parent)
                retained = api_qualification_path(work) / "qualification" / receipt.name
                self.assertEqual(retained.read_text(), "original signed input")

    def test_expired_api_rollback_uses_digest_bound_original_policy_on_both_platforms(self):
        now = datetime(2026, 12, 3, 10, tzinfo=timezone.utc)
        before = SimpleNamespace(expires="2026-12-03T07:01:58Z")
        finding = {"identity": {"vulnerability": "CVE-2026-119170"},
                   "disposition": "REVIEW_REQUIRED", "observations": [{"scanner": "grype", "severity": "HIGH",
                   "observed_at": "old", "scanner_run_id": "old"}]}
        qualified_at = "2026-12-02T10:00:00Z"
        images = {"php-fpm": {"platforms": []}, "nginx": {"platforms": []}}
        fresh = {}
        with TemporaryDirectory() as name:
            qualification = Path(name)
            for index, role in enumerate(images):
                for native, arch in enumerate(("amd64", "arm64")):
                    platform = "linux/" + arch
                    digest = f"sha256:{index * 2 + native:064x}"
                    directory = qualification / role / arch
                    directory.mkdir(parents=True)
                    result = {"subject": {"platform": platform, "oci_digest": digest},
                              "syft": {"spdx_digest": digest}, "evaluated_at": qualified_at,
                              "gate_state": "REVIEW_REQUIRED" if role == "php-fpm" else "CLEAN",
                              "evidence_health": {"state": "HEALTHY"},
                              "findings": [finding] if role == "php-fpm" else []}
                    canonical = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
                    images[role]["platforms"].append({
                        "subject": {"platform": platform, "manifest_digest": digest}, "sbom_sha256": digest,
                        "policy_sha256": "sha256:" + hashlib.sha256(canonical).hexdigest(),
                    })
                    (directory / "policy-result.json").write_text(json.dumps({**result, "evaluated_at": "earlier"}))
                    fresh[role, platform] = {"predecessor": {**result, "findings": [
                        {**item, "observations": [{**item["observations"][0], "observed_at": "fresh",
                                                  "scanner_run_id": "fresh"}]}
                        for item in result["findings"]
                    ]}}
            (qualification / "unpublished-runtime-pair.json").write_text(json.dumps({
                "generated_at": qualified_at, "images": images,
            }))
            with patch("reference_update.publisher.admit_component_update", return_value=fresh) as admit:
                qualify_api_rollback(before, {}, qualification, now)
                admit.assert_called_once_with(observed_at=now.isoformat())

            predecessor = fresh["php-fpm", "linux/amd64"]["predecessor"]
            predecessor["findings"].append({**finding, "disposition": "NON_ACTIONABLE_OBSERVED"})
            with self.assertRaisesRegex(ValueError, "predecessor API rollback"):
                qualify_api_rollback(before, {}, qualification, now, comparison=fresh)
            predecessor["findings"].pop()
            observation = predecessor["findings"][0]["observations"][0]
            observation["severity"] = "CRITICAL"
            with self.assertRaisesRegex(ValueError, "predecessor API rollback"):
                qualify_api_rollback(before, {}, qualification, now, comparison=fresh)
            observation["severity"] = "HIGH"
            predecessor["gate_state"] = "ACTIONABLE"
            with self.assertRaisesRegex(ValueError, "predecessor API rollback"):
                qualify_api_rollback(before, {}, qualification, now, comparison=fresh)
            predecessor["gate_state"] = "REVIEW_REQUIRED"

            path = qualification / "php-fpm/arm64/policy-result.json"
            corrupted = json.loads(path.read_bytes())
            corrupted["subject"]["oci_digest"] = "sha256:" + "a" * 64
            path.write_text(json.dumps(corrupted))
            with self.assertRaisesRegex(ValueError, "historical API policy result"):
                qualify_api_rollback(before, {}, qualification, now, comparison=fresh)

    def test_fresh_api_rollback_does_not_read_historical_policy(self):
        now = datetime(2026, 12, 3, 10, tzinfo=timezone.utc)
        before = SimpleNamespace(expires="2026-12-03T11:00:00Z")
        with patch("reference_update.publisher.historical_api_policy") as history:
            qualify_api_rollback(before, {}, None, now, comparison={})
            history.assert_not_called()

    def test_reference_forge_uses_existing_artifact_identity_for_one_authenticated_get(self):
        endpoint = "repos/SecPal/deployment/branches/main"
        reply = b'HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"protected":true}'

        def read(arguments, *, timeout, output):
            self.assertEqual(arguments[-1], endpoint)
            self.assertLessEqual(timeout, 30)
            output.write(reply)

        with (patch("reference_update.run", side_effect=read) as run,
              patch("reference_update.verified_forge_cli") as verify,
              patch("reference_update.as_user", side_effect=lambda account, args: [account, *args]) as account):
            self.assertEqual(forge("gh", endpoint), {"protected": True})
            self.assertEqual(account.call_args.args[0], "artifact")
            command = account.call_args.args[1]
            self.assertIn("GH_PROMPT_DISABLED=1", command)
            self.assertEqual(command[-8:],
                             ["gh", "api", "--hostname", "github.com", "--method", "GET", "--include", endpoint])
            verify.assert_called_once_with("gh")
            run.assert_called_once()

    def test_reference_forge_reports_rate_limit_without_revealing_the_response(self):
        def limited(arguments, *, timeout, output):
            output.write(b"HTTP/2.0 403 Forbidden\r\nX-Ratelimit-Remaining: 0\r\n\r\nprivate payload")
            raise CalledProcessError(1, arguments)

        with (patch("reference_update.run", side_effect=limited),
              patch("reference_update.verified_forge_cli"),
              patch("reference_update.as_user", return_value=["codex"]),
              self.assertRaisesRegex(ValueError, "^github_rate_limit$")):
            forge("gh", "repos/SecPal/deployment/branches/main")

    def test_reference_forge_allows_only_the_pinned_encoded_hotfix_run_query(self):
        source = "b" * 40
        endpoint = (
            "repos/SecPal/api/actions/workflows/publish-container.yml/runs"
            f"?branch=security%2Fdeployment-93-openssl-composer-native&head_sha={source}&event=push&status=success&per_page=2"
        )
        def read(arguments, *, timeout, output):
            self.assertEqual(arguments[-1], endpoint)
            output.write(b'HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"workflow_runs":[]}')

        with (patch("fcos_lab_rollout_adapter.HOTFIX_SOURCE", source),
              patch("reference_update.verified_forge_cli"),
              patch("reference_update.as_user", side_effect=lambda account, args: [account, *args]),
              patch("reference_update.run", side_effect=read)):
            self.assertEqual(forge("gh", endpoint), {"workflow_runs": []})
            for invalid in (
                endpoint.replace(source, "c" * 40),
                endpoint.replace("security%2Fdeployment-93-openssl-composer-native", "security%2Fother"),
                endpoint.replace("status=success", "status=in_progress"),
            ):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "unexpected reference forge route"):
                    forge("gh", invalid)

    def test_qualified_migration_binds_both_database_states_and_backward_evidence(self):
        previous = SimpleNamespace(source="a" * 40, pair="sha256:" + "a" * 64)
        candidate = SimpleNamespace(source="b" * 40, pair="sha256:" + "b" * 64)
        database = {"schema": "1" * 64, "ledger": "2" * 64}
        advanced = {"schema": "3" * 64, "ledger": "4" * 64}
        record = {
            "schema_version": 2, "previous_pair": previous.pair, "candidate_pair": candidate.pair,
            **database, "migration": advanced,
            "forward": {"linux/amd64": "sha256:" + "5" * 64, "linux/arm64": "sha256:" + "6" * 64},
            "rollback": {"linux/amd64": "sha256:" + "7" * 64, "linux/arm64": "sha256:" + "8" * 64},
        }
        release = SimpleNamespace(revision="a" * 40)

        def validate(contents, observed=database):
            raw = json.dumps(contents).encode()
            candidate.compatibility = hashlib.sha256(raw).hexdigest()
            with patch("reference_update.git", return_value=raw):
                return compatible(None, release, previous, candidate, observed)

        self.assertEqual(validate(record), advanced)
        self.assertEqual(validate(record, advanced), advanced)
        with (patch("fcos_lab_rollout_adapter.HOTFIX_SOURCE", candidate.source),
              patch("fcos_lab_rollout_adapter.HOTFIX_BASELINE", previous.source),
              self.assertRaisesRegex(ValueError, "schema-free predecessor")):
            validate(record)

        for invalid in (
            dict(record, rollback=None),
            dict(record, ledger="9" * 64),
            dict(record, migration=dict(advanced, ledger=database["ledger"])),
            dict(record, migration=dict(advanced, extra="unexpected")),
            dict(record, migration={"ledger": advanced["ledger"]}),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate(invalid)

    def test_acceptance_failure_restores_images_without_repeating_the_migration(self):
        old = Container("ghcr.io/secpal/api@sha256:" + "1" * 64, "a" * 40, "sha256:" + "1" * 64)
        new = Container("ghcr.io/secpal/api@sha256:" + "2" * 64, "b" * 40, "sha256:" + "2" * 64)
        events = []
        with TemporaryDirectory() as directory:
            root = Path(directory)
            pool = root / "fpm.conf"
            path = root / "secpal-php-fpm.container"
            state = root / "state"
            state.mkdir()
            pool.write_text("[secpal]\n")
            original = f"[Container]\nImage={old.image}\nPull=never\n"
            path.write_text(original)
            # Only the source fixture path is a Quadlet input.
            units = root / "units"
            units.mkdir()
            path = path.rename(units / path.name)

            def observe(_):
                return {"php-fpm": new if new.image in path.read_text() else old}

            def unit(_, *arguments, **options):
                if "stop" in arguments:
                    events.append("stop")
                if "start" in arguments:
                    events.append("start")

            def migrate():
                self.assertIn(new.image, path.read_text())
                self.assertEqual(events, ["stop"])
                events.append("migrate")

            def reject():
                raise ValueError("candidate health rejected")

            with patch.multiple("reference_runtime", STATE=state, FPM_POOL=pool,
                                lanepaths=lambda _: {"secpal-php-fpm": path}, protected=Path.read_bytes,
                                as_user=lambda *args: [], run=lambda _: new.image.encode(),
                                replace_protected_config=Path.write_bytes, migration_state=dict,
                                unit=unit, observe=observe, public_accept=lambda **options: None):
                with self.assertRaisesRegex(ValueError, "candidate health rejected"):
                    apply("api", {"php-fpm": old}, {"php-fpm": new}, {}, lambda: None, reject,
                          lambda: events.append("backward proof"), migrate=migrate)
            self.assertEqual(path.read_text(), original)
            self.assertEqual(events, ["stop", "migrate", "start", "start", "backward proof", "stop", "start", "start"])
            self.assertFalse((state / "api.blocked").exists())

    def test_current_and_changed_lanes_are_independent(self):
        frontend = Pin("a" * 40, "sha256:" + "1" * 64)
        previous = Pin("b" * 40, "sha256:" + "2" * 64)
        offered = Pin("c" * 40, "sha256:" + "3" * 64)
        self.assertIsNone(planned_change(frontend, frontend))
        self.assertEqual(planned_change(previous, offered), offered)
        with self.assertRaises(ValueError):
            planned_change(previous, Pin(previous.source, offered.identity))

    def test_reference_scope_requires_explicit_synthetic_enrollment(self):
        valid = {"baseline": "a" * 40, "exposure": {}, "data_class": "secpal-owned-synthetic"}
        validate_enrollment(valid)
        for invalid in (
            {"baseline": valid["baseline"], "exposure": {}},
            {**valid, "data_class": "production"},
            {**valid, "data_class": "customer-test"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_enrollment(invalid)

    def test_release_metadata_uses_the_signed_source_and_preserves_the_pool(self):
        original = "[secpal]\nenv[SESSION_DOMAIN]=$SESSION_DOMAIN\n"
        first = "a" * 40
        next_source = "b" * 40
        update = render_api_release(render_api_release(original, first), next_source)
        self.assertEqual(update, render_api_release(original, next_source))
        self.assertTrue(update.startswith(original))
        self.assertIn("BOOTSTRAP_API_RELEASE_VERSION]=git." + next_source, update)
        self.assertIn("https://codeload.github.com/SecPal/api/tar.gz/" + next_source, update)
        with self.assertRaises(ValueError):
            render_api_release(original, "main")
        with self.assertRaises(ValueError):
            render_api_release(original + "[other]\n", first)

    def test_source_offer_binds_the_frontend_commit_and_verified_contracts(self):
        source = "b" * 40
        offer = source_offer(source)
        self.assertEqual(offer["version"], 1)
        repositories = offer["repositories"]
        self.assertEqual(set(repositories), {"frontend", "contracts"})
        self.assertEqual(repositories["frontend"]["sourceUrl"],
                         "https://codeload.github.com/SecPal/frontend/tar.gz/" + source)
        self.assertEqual(repositories["contracts"]["sourceUrl"],
                         "https://codeload.github.com/SecPal/contracts/tar.gz/f8771b74d887b84b84dcc94e2405df7b47222466")
        with self.assertRaises(ValueError):
            source_offer("main")

    def test_only_exact_running_image_is_replaced(self):
        old = "ghcr.io/secpal/api@sha256:" + "a" * 64
        new = "ghcr.io/secpal/api@sha256:" + "b" * 64
        original = f"[Container]\nImage={old}\nPull=never\nPublishPort=127.0.0.1:18081:8080/tcp\n"
        updated = render_pin(original, old, new)
        self.assertEqual(updated.replace(new, old), original)
        for wrong in (original + f"Image={old}\n", original.replace(old, new)):
            with self.assertRaises(ValueError):
                render_pin(wrong, old, new)
        with self.assertRaises(ValueError):
            lanepaths("../api")


if __name__ == "__main__":
    unittest.main()
