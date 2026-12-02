#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

import base64
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from fcos_lab_proposal import (
    BACKEND_DRAFT_FILE, FILE, BackendProposal, Proposal, backend_candidate, evidence_agrees, proposed_file,
    candidate, main, publish, publisher_archive, sha256, verify_backend_publication, write,
)
from fcos_lab_rollout_adapter import Backend, Frontend
from fcos_lab_rollout import RELEASE_PATHS

OLD = Frontend("sha256:" + "1" * 64, "2" * 40)
NEW = Frontend("sha256:" + "3" * 64, "4" * 40)
CHILDREN = {"linux/amd64": "sha256:" + "5" * 64, "linux/arm64": "sha256:" + "6" * 64}
PROPOSAL = Proposal(NEW.index, NEW.source, 12, 2, CHILDREN["linux/amd64"],
                    CHILDREN["linux/arm64"], "sha256:" + "7" * 64)
BASE = "8" * 40
WRITE_TOKEN_ENV = "FCOS_FRONTEND_PROPOSAL_WRITE_TOKEN"
WRITE_TOKEN = "dedicated-write"
SOURCE = (f'FRONTEND_DIGEST = "{OLD.index}"\n'
          f'LAB_FRONTEND_DIGEST = "{OLD.index}"\nLAB_FRONTEND_SOURCE_COMMIT = "{OLD.source}"\n')


class ProposalContract(unittest.TestCase):
    def test_archived_selection_short_circuits_the_exact_installed_subject(self):
        from fcos_lab_proposal import archived_selection
        from fcos_lab_rollout_adapter import FRONTEND_ARCHIVE
        installed = Frontend(OLD.index, OLD.source, FRONTEND_ARCHIVE)
        with (patch("fcos_lab_proposal.qualified_candidate", return_value=None) as discovery,
              patch("fcos_lab_proposal.github_json") as compare):
            self.assertEqual(archived_selection("frontend", installed, Path("/trusted/gh")), None)
            discovery.assert_called_once_with("frontend", Path("/trusted/gh"), current=False,
                                              installed_source=installed.source)
            compare.assert_not_called()

    def test_archived_selection_rejects_divergence_and_preserves_exact_plan(self):
        from fcos_lab_proposal import archived_selection
        from fcos_lab_rollout_adapter import FRONTEND_ARCHIVE
        report = {"index": NEW.index, "source_commit": NEW.source}
        with (patch("fcos_lab_proposal.qualified_candidate", return_value=report),
              patch("fcos_lab_proposal.github_json", return_value={"status": "diverged"}),
              self.assertRaisesRegex(ValueError, "does not advance")):
            archived_selection("frontend", OLD, Path("/trusted/gh"))
        with (patch("fcos_lab_proposal.qualified_candidate", return_value=report),
              patch("fcos_lab_proposal.github_json", return_value={"status": "ahead"})):
            self.assertEqual(archived_selection("frontend", OLD, Path("/trusted/gh")),
                             Frontend(NEW.index, NEW.source, FRONTEND_ARCHIVE))

    def test_api_evidence_renewal_does_not_propose_an_identical_pair(self):
        from fcos_lab_proposal import archived_selection
        from fcos_lab_rollout_adapter import API_ARCHIVE
        installed = Backend(OLD.source, OLD.index, NEW.index, "sha256:" + "5" * 64,
                            "2026-11-24T12:00:00Z", "6" * 64, API_ARCHIVE)
        report = {"source_commit": installed.source, "indexes": {"nginx": installed.nginx,
                  "php-fpm": installed.fpm}, "receipt": installed.pair,
                  "source_security_expires": "2026-11-25T12:00:00Z"}
        with (patch("fcos_lab_proposal.qualified_candidate", return_value=report),
              patch("fcos_lab_proposal.github_json") as compare):
            self.assertIsNone(archived_selection("api", installed, Path("/trusted/gh")))
            compare.assert_not_called()

    def test_vendor_cache_is_refreshed_when_older_than_security_policy(self):
        from datetime import datetime, timedelta, timezone
        from tempfile import TemporaryDirectory
        from fcos_lab_scan import ScanSnapshot

        now = datetime.now(timezone.utc)
        maximum_age = timedelta(hours=48)
        operation = "--download-java-db-only"

        def write_database(cache, generated_at):
            target = cache / "java-db"
            target.mkdir(exist_ok=True)
            (target / "metadata.json").write_text(json.dumps({
                "UpdatedAt": generated_at.isoformat(),
                "NextUpdate": (now + timedelta(hours=12)).isoformat(),
            }))
            (target / "trivy-java.db").write_text(generated_at.isoformat())

        with TemporaryDirectory() as temporary:
            scanner = ScanSnapshot.__new__(ScanSnapshot)
            scanner.cache = Path(temporary) / "cache"
            scanner.cache.mkdir()
            stale = now - timedelta(hours=60)
            write_database(scanner.cache, stale)
            attempted = []

            def download(args):
                self.assertEqual(args[:3], ["image", operation, "--cache-dir"])
                cache = Path(args[3])
                attempted.append(cache)
                if cache != scanner.cache:
                    write_database(cache, now)

            scanner.trivy_command = download
            scanner.refresh_trivy_database(operation, "java-db", maximum_age)
            self.assertEqual(attempted[0], scanner.cache)
            self.assertNotEqual(attempted[1], scanner.cache)
            self.assertEqual((scanner.cache / "java-db" / "trivy-java.db").read_text(), now.isoformat())
            attempted.clear()
            scanner.refresh_trivy_database(operation, "java-db", maximum_age)
            self.assertEqual(attempted, [scanner.cache])

            write_database(scanner.cache, stale)

            def download_stale(args):
                cache = Path(args[3])
                if cache != scanner.cache:
                    write_database(cache, stale)

            scanner.trivy_command = download_stale
            with self.assertRaisesRegex(ValueError, "older than the security policy"):
                scanner.refresh_trivy_database(operation, "java-db", maximum_age)
            self.assertEqual((scanner.cache / "java-db" / "trivy-java.db").read_text(), stale.isoformat())

    def test_matched_scanner_snapshot_is_required_for_protected_pins(self):
        from fcos_lab_scan import compare_material
        previous = {("frontend", "linux/amd64"): (OLD.index, None, None)}
        candidate = {("frontend", "linux/amd64"): (NEW.index, None, None)}
        calls = []

        def scan(product, platform, artifact):
            calls.append((product, platform, artifact[0]))
            return {"subject": {"oci_digest": artifact[0], "platform": platform}}

        scanner = SimpleNamespace(scan=scan, trivy_database="snapshot", trivy_snapshot=lambda: "snapshot")
        with patch("fcos_lab_scan.admit_component_update") as admit:
            evidence = compare_material("frontend", previous, candidate, scanner)
            self.assertEqual(calls, [("frontend", "linux/amd64", digest) for digest in (OLD.index, NEW.index)])
            self.assertEqual(admit.call_args.kwargs["installed"], {("frontend", "linux/amd64"): OLD.index})
            self.assertEqual(admit.call_args.kwargs["candidate"], evidence["candidate"])
            scanner.trivy_snapshot = lambda: "other snapshot"
            with self.assertRaisesRegex(ValueError, "snapshot changed"):
                compare_material("frontend", previous, candidate, scanner)
            admit.assert_called_once()

    def test_fresh_comparison_can_retry_an_interrupted_signed_proposal(self):
        from fcos_lab_proposal import publish_archive
        gh = Path("/trusted/gh")
        with patch("fcos_lab_proposal.github_json", return_value={"object": {"sha": BASE}}), patch(
            "fcos_lab_proposal.protected_source", return_value=NEW.source
        ), patch("fcos_lab_proposal.get", return_value=[]), patch(
            "fcos_lab_proposal.open_proposal", return_value=("opened", None, None)
        ) as create:
            for content in ("first", "first", "fresh"):
                publish_archive("frontend", BASE, NEW, {FILE: content}, gh)
        original, retry, refreshed = (call.args[0] for call in create.call_args_list)
        self.assertEqual(original, retry)
        self.assertNotEqual(original, refreshed)

    def test_superseded_source_never_schedules_published_proposal(self):
        from fcos_lab_proposal import publish_archive
        with patch("fcos_lab_proposal.github_json", return_value={"object": {"sha": BASE}}), patch(
            "fcos_lab_proposal.protected_source", side_effect=[NEW.source, "a" * 40]
        ), patch("fcos_lab_proposal.get", return_value=[]), patch(
            "fcos_lab_proposal.open_proposal", return_value=("opened", 42, NEW.source)
        ), patch("fcos_lab_proposal.write") as close, patch("fcos_lab_proposal.subprocess.run") as merge:
            message = publish_archive("frontend", BASE, NEW, {FILE: "qualified"}, Path("/trusted/gh"))
        self.assertIn("advanced", message)
        close.assert_called_once_with("PATCH", "repos/SecPal/deployment/pulls/42", {"state": "closed"},
                                      token=None, gh=Path("/trusted/gh"))
        merge.assert_not_called()

    def test_hotfix_is_rechecked_before_writing_and_before_auto_merge(self):
        from fcos_lab_proposal import publish_archive
        from fcos_lab_rollout_adapter import API_ARCHIVE

        gh = Path("/trusted/gh")
        selected = Backend(NEW.source, OLD.index, NEW.index, "sha256:" + "5" * 64,
                           "2026-11-25T12:00:00Z", "6" * 64, API_ARCHIVE)
        with (patch("fcos_lab_proposal.github_json", return_value={"object": {"sha": BASE}}),
              patch("fcos_lab_discovery.HOTFIX_SOURCE", selected.source),
              patch("fcos_lab_discovery.hotfix_head", return_value=selected.source) as hotfix,
              patch("fcos_lab_discovery.github_json") as product_main,
              patch("fcos_lab_proposal.get", return_value=[]),
              patch("fcos_lab_proposal.open_proposal", return_value=("opened", 42, "a" * 40)),
              patch("fcos_lab_proposal.subprocess.run") as merge):
            self.assertEqual(publish_archive("api", BASE, selected, {FILE: "qualified"}, gh), "opened")
        self.assertEqual([call.args for call in hotfix.call_args_list], [(gh,), (gh,)])
        product_main.assert_not_called()
        self.assertEqual(merge.call_args.args[0][-2:], ["--match-head-commit", "a" * 40])

    def test_existing_exact_proposal_resumes_without_writing_another_branch(self):
        from fcos_lab_proposal import BRANCH, proposed_files_digest, publish_archive
        gh = Path("/trusted/gh")
        leaf = "config/quadlet/fcos-lab-rollout/frontend-security/amd64-installed.json"
        record = {"evaluated_at": "old", "scanner_runs": [], "observations": []}
        installed = {FILE: "exact pins", leaf: json.dumps(record)}
        fresh = {**installed, leaf: json.dumps({**record, "evaluated_at": "new"})}
        prefix = BRANCH + NEW.index.removeprefix("sha256:") + "-" + BASE + "-"
        tip = "e" * 40
        pr = {"draft": False, "number": 42, "head": {"sha": tip, "ref": prefix + proposed_files_digest(installed),
              "repo": {"full_name": "SecPal/deployment"}}, "user": {"login": "builder"}}
        commit = {"parents": [{"sha": BASE}], "files": [{"filename": path} for path in installed],
                  "commit": {"verification": {"verified": True}}}
        with patch("fcos_lab_proposal.github_json", side_effect=[{"object": {"sha": BASE}}, {"login": "builder"}]), patch(
            "fcos_lab_proposal.protected_source", return_value=NEW.source
        ), patch("fcos_lab_proposal.get", side_effect=[[pr], commit, *installed.values()]), patch(
            "fcos_lab_proposal.subprocess.check_output",
            return_value=json.dumps({"autoMergeRequest": None, "headRefOid": tip}),
        ), patch("fcos_lab_proposal.subprocess.run") as merge, patch("fcos_lab_proposal.open_proposal") as create:
            self.assertEqual(publish_archive("frontend", BASE, NEW, fresh, gh), "deployment proposal #42 resumed")
        create.assert_not_called()
        self.assertEqual(merge.call_args.args[0][-2:], ["--match-head-commit", tip])

    def test_api_proposal_adopts_the_canonical_compatibility_record_with_the_pair(self):
        from fcos_lab_proposal import BACKEND_COMPATIBILITY, archived_files
        compatibility = b'{"proof":"native"}\n'
        selected = Backend(NEW.source, OLD.index, NEW.index, "sha256:" + "5" * 64,
                           "2026-11-25T12:00:00Z", None, "oci-archive-v1")
        evidence = {"previous": {}, "candidate": {}}
        changed = archived_files("api", SOURCE, selected, evidence, compatibility=compatibility)
        self.assertEqual(changed[BACKEND_COMPATIBILITY], compatibility.decode())
        recovered = Backend.from_source(changed[FILE])
        self.assertEqual(recovered, selected)
        self.assertEqual(recovered.compatibility, hashlib.sha256(compatibility).hexdigest())

    def test_proposal_diagnostics_do_not_emit_external_payloads(self):
        from fcos_lab_rollout_adapter import PROPOSAL_STAGES, ProposalFailure, proposal_stage
        for stage in PROPOSAL_STAGES:
            with self.subTest(stage=stage), self.assertRaisesRegex(
                ProposalFailure, rf"^fcos-lab-proposal\.{stage}: OSError$"
            ), proposal_stage(stage):
                raise OSError("external stderr that must not be logged")

    def test_backend_draft_cannot_change_live_release_inputs(self):
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        plan = BackendProposal(NEW.index, NEW.source, 12, 2, "sha256:" + "a" * 64, "sha256:" + "b" * 64,
                               CHILDREN["linux/amd64"], CHILDREN["linux/arm64"],
                               "sha256:" + "c" * 64, "sha256:" + "d" * 64, expires)
        current = Backend(OLD.source, OLD.index, "sha256:" + "e" * 64, "sha256:" + "f" * 64, expires, None)
        report = dict(plan.publication, source_relationship="ahead")
        for relation in ("behind", "diverged", "identical"):
            self.assertIsNone(backend_candidate(dict(report, source_relationship=relation), current))
        with patch("fcos_lab_proposal.verify_backend_publication", return_value=plan):
            self.assertEqual(backend_candidate(report, current), plan)
            self.assertIsNone(backend_candidate(report, Backend(OLD.source, current.nginx, current.fpm,
                                                                plan.index, expires, None)))
        self.assertTrue(all(BACKEND_DRAFT_FILE != path and not BACKEND_DRAFT_FILE.startswith(path + "/")
                            for path in RELEASE_PATHS))
        self.assertNotEqual(BACKEND_DRAFT_FILE, FILE)
        self.assertIn("Compatibility evidence is outstanding", plan.draft_body())

        text = (f'API_SOURCE_COMMIT = "{current.source}"\nAPI_DIGEST = "{current.nginx}"\n'
                f'PHP_FPM_DIGEST = "{current.fpm}"\nAPI_PAIR_DIGEST = "{current.pair}"\n'
                f'API_VEX_EXPIRES_AT = "{current.expires}"\n')
        ref = {"object": {"sha": BASE}}
        tip = "9" * 40
        workflow = {"workflow_runs": [{"head_branch": "main", "event": "workflow_dispatch",
                    "conclusion": "success", "head_repository": {"full_name": "SecPal/api"},
                    "head_sha": plan.source, "id": plan.run_id, "run_attempt": plan.run_attempt}]}
        commit = {"parents": [{"sha": BASE}], "files": [{"filename": BACKEND_DRAFT_FILE}],
                  "commit": {"verification": {"verified": True}}}
        signed = {"data": {"createCommitOnBranch": {"commit": {"oid": tip}}}}
        with patch("fcos_lab_proposal.get", side_effect=[ref, [], workflow, {"status": "ahead"}, [], commit]) as read, \
                patch("fcos_lab_proposal.write", side_effect=[ref, signed, {"number": 99}]) as writer:
            # Verify the exact read-back using the bytes written to the signed commit.
            def get(endpoint, **kwargs):
                if endpoint.endswith(f"contents/{BACKEND_DRAFT_FILE}?ref={tip}"):
                    payload = writer.call_args_list[1].args[2]["variables"]["input"]["fileChanges"]["additions"]
                    self.assertEqual([item["path"] for item in payload], [BACKEND_DRAFT_FILE])
                    return base64.b64decode(payload[0]["contents"]).decode()
                if read.call_count == 8:
                    return ref
                return responses.pop(0)

            responses = [ref, [], workflow, {"status": "ahead"}, [], commit]
            read.side_effect = get
            self.assertEqual(publish(plan, BASE, text, token=WRITE_TOKEN), "draft proposal #99 created")
            pr = writer.call_args.args[2]
            self.assertTrue(pr["draft"])
            self.assertIn("Compatibility evidence is outstanding", pr["body"])
        expired = BackendProposal(**dict(asdict(plan), expires="2000-01-01T00:00:00Z"))
        with patch("fcos_lab_proposal.get", return_value=ref), patch("fcos_lab_proposal.write") as writer:
            self.assertIn("expired", publish(expired, BASE, text, token=WRITE_TOKEN))
            writer.assert_not_called()

    def test_backend_admission_reads_the_original_or_reattested_acceptance_attempt(self):
        repo = "SecPal/api"
        ref = "https://github.com/" + repo
        workflow = {"repository": repo, "path": ".github/workflows/publish-container.yml",
                    "commit": NEW.source, "run_id": "12", "run_attempt": "1"}
        for attempt, reattested, eligible in ((1, False, True), (2, False, False), (2, True, True)):
            with self.subTest(attempt=attempt, reattested=reattested):
                pair = {"schema_version": "1.0.0", "source": {"repository": ref, "commit": NEW.source},
                        "workflow": workflow, "images": {}}
                files = {}
                def encode(value):
                    return json.dumps(value).encode()
                for role, index, targets in (("php-fpm", "a", ("b", "c")), ("nginx", "d", ("e", "f"))):
                    platforms = [{"platform": f"linux/{arch}", "manifest_digest": "sha256:" + digest * 64,
                                  "labels": {"secpal.dev/runtime-component": role}}
                                 for arch, digest in zip(("amd64", "arm64"), targets)]
                    extension = {"acceptance_execution": {"commit": NEW.source, "run_id": "12", "run_attempt": "2"}}
                    evidence = encode({"subject": {"platforms": platforms}, "source": {"runtime": role},
                                       "extensions": {ref: extension if reattested else {}}})
                    pair["images"][role] = {"reference": "ghcr.io/secpal/api@sha256:" + index * 64,
                                            "platforms": platforms, "build_evidence_sha256": sha256(evidence)}
                    files[f"{role}/build-evidence.json"] = evidence
                    deadline = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
                    files[f"{role}/source-security.json"] = encode({"database": {"next_update": deadline}})
                files["runtime-pair.json"] = encode(pair)
                reader = SimpleNamespace(api_publication_evidence=lambda *_: (OLD.index, 1, files))
                report = {"source_commit": NEW.source, "run_id": 12, "run_attempt": attempt}
                with (patch("fcos_lab_proposal.spec_from_file_location"),
                      patch("fcos_lab_proposal.module_from_spec", return_value=reader),
                      patch("fcos_lab_proposal.get", return_value={"status": "ahead"}),
                      patch("fcos_lab_proposal.evidence_agrees"),
                      patch("fcos_lab_proposal.stage_gh_cli"),
                      patch("fcos_lab_proposal.backend_proof", return_value=[None, None, files["runtime-pair.json"]]) as proof):
                    if not eligible:
                        with self.assertRaises(ValueError):
                            verify_backend_publication(report)
                        proof.assert_not_called()
                        continue
                    self.assertEqual(verify_backend_publication(report).publication, report)
                    proof.assert_called_once()

    def test_only_ahead_and_different_can_be_proposed(self):
        case = {"source_commit": NEW.source, "run_id": 12, "run_attempt": 2}
        for state in ("identical", "behind", "diverged"):
            self.assertIsNone(candidate(dict(case, source_relationship=state), OLD))
        with patch("fcos_lab_proposal.verify_publication", return_value=PROPOSAL):
            self.assertEqual(candidate(dict(case, source_relationship="ahead"), OLD), PROPOSAL)
            self.assertIsNone(candidate(dict(case, source_relationship="ahead"), NEW))
        wrong = Proposal(OLD.index, NEW.source, 12, 2, PROPOSAL.amd64, PROPOSAL.arm64, PROPOSAL.evidence)
        with patch("fcos_lab_proposal.verify_publication", return_value=wrong):
            self.assertIsNone(candidate(dict(case, source_relationship="ahead"), OLD))

    def test_edits_only_the_existing_lab_pair(self):
        text = proposed_file(SOURCE, PROPOSAL)
        self.assertIn(f'FRONTEND_DIGEST = "{OLD.index}"\n', text)
        self.assertIn(f'LAB_FRONTEND_DIGEST = "{NEW.index}"\n', text)
        self.assertNotIn(OLD.source, text)
        with self.assertRaises(ValueError):
            proposed_file(SOURCE + SOURCE, PROPOSAL)

    def test_signed_evidence_requires_exact_both_native_subjects_and_clean_scans(self):
        scan_digest = "sha256:" + "a" * 64
        doc = {"schema_version": "secpal-trivy-repository-scan-v5", "gate_state": "CLEAN",
               "subject": {"repository": "SecPal/frontend", "commit": NEW.source},
               "operation": {"name": "TRIVY_REPOSITORY_SCAN", "status": "SUCCEEDED"},
               "database": {"status": "FRESH"}}
        source = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        evidence = {
            "schema_version": "1.0.0",
            "subject": {"repository": "ghcr.io/secpal/frontend", "index_digest": NEW.index,
                        "platforms": [{"platform": arch, "manifest_digest": digest, "user": "101:101"}
                                      for arch, digest in CHILDREN.items()]},
            "workflow": {"repository": "SecPal/frontend", "path": ".github/workflows/publish-container.yml",
                         "run_id": "12", "run_attempt": "2", "commit": NEW.source},
            "source": {"repository": "https://github.com/SecPal/frontend", "commit": NEW.source},
            "extensions": {"https://github.com/SecPal/frontend": {
                "source_security_sha256": "sha256:" + hashlib.sha256(source).hexdigest()}},
            "sboms": [{"platform": arch, "subject_digest": digest, "spdx_sha256": scan_digest}
                      for arch, digest in CHILDREN.items()],
            "scans": [{"scanner": scanner, "platform": arch, "subject_digest": subject,
                       "status": "SUCCEEDED", "policy_result": "CLEAN"}
                      for arch, digest in CHILDREN.items()
                      for scanner, subject in (("grype", scan_digest), ("trivy", digest))],
            "smoke_tests": [{"platform": arch, "digest": digest, "runner_architecture": arch.split("/")[1],
                             "workflow_run_id": "12", "workflow_run_attempt": "2", "result": "SUCCEEDED"}
                            for arch, digest in CHILDREN.items()],
        }
        evidence_agrees(evidence, doc, PROPOSAL)
        for key, change in (("scans", lambda rows: rows[0].update(policy_result="ACTIONABLE")),
                            ("smoke_tests", lambda rows: rows.pop()),
                            ("subject", lambda row: row["platforms"][0].update(user="root")),
                            ("workflow", lambda row: row.update(run_attempt="3"))):
            with self.subTest(key=key):
                altered = deepcopy(evidence)
                change(altered[key])
                with self.assertRaises(ValueError):
                    evidence_agrees(altered, doc, PROPOSAL)
        for key, value in (("schema_version", "unknown"),
                           ("operation", {"name": "TRIVY_REPOSITORY_SCAN", "status": "FAILED"}),
                           ("database", {"status": "STALE"})):
            with self.subTest(key=key):
                source = dict(doc, **{key: value})
                updated = deepcopy(evidence)
                source_bytes = json.dumps(source, sort_keys=True, separators=(",", ":")).encode()
                updated["extensions"]["https://github.com/SecPal/frontend"]["source_security_sha256"] = (
                    "sha256:" + hashlib.sha256(source_bytes).hexdigest()
                )
                with self.assertRaises(ValueError):
                    evidence_agrees(updated, source, PROPOSAL)

    def test_closed_candidate_pr_and_changed_base_cannot_write(self):
        with patch("fcos_lab_proposal.get", return_value={"object": {"sha": "9" * 40}}), \
                patch("fcos_lab_proposal.write") as writer:
            self.assertEqual(publish(PROPOSAL, BASE, SOURCE, token=WRITE_TOKEN), "base changed")
            writer.assert_not_called()
        with patch("fcos_lab_proposal.get", side_effect=[
            {"object": {"sha": BASE}}, [{"number": 33, "state": "closed", "head": {
                "ref": "fcos-lab-frontend-" + NEW.index.removeprefix("sha256:") + "-" + OLD.source,
                "repo": {"full_name": "SecPal/deployment"},
            }}],
        ]) as reader, patch("fcos_lab_proposal.write") as writer:
            self.assertEqual(publish(PROPOSAL, BASE, SOURCE, token=WRITE_TOKEN), "proposal #33 already exists")
            self.assertTrue(reader.call_args.kwargs["paginate"])
            writer.assert_not_called()
        with patch("fcos_lab_proposal.get", side_effect=[
            {"object": {"sha": BASE}}, [{"state": "open", "head": {
                "ref": "fcos-lab-frontend-existing", "repo": {"full_name": "SecPal/deployment"},
            }}],
        ]), patch("fcos_lab_proposal.write") as writer:
            self.assertEqual(publish(PROPOSAL, BASE, SOURCE, token=WRITE_TOKEN), "another frontend proposal is open")
            writer.assert_not_called()

    def test_workflow_token_is_not_reused_for_the_cross_repository_archive(self):
        gh = Path("/verified/gh")
        listing = {"artifacts": [{
            "name": "frontend-accepted-12-2", "expired": False, "size_in_bytes": 20, "id": 22,
            "digest": "sha256:" + "a" * 64,
        }]}
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GH_TOKEN": "local-workflow-token"},
                        clear=True), patch("fcos_lab_proposal.get", return_value=listing), \
                patch("fcos_lab_proposal.subprocess.run") as download:
            with self.assertRaisesRegex(ValueError, "requires scoped frontend Actions read"):
                publisher_archive(gh, 12, 2)
            download.assert_not_called()

        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GH_TOKEN": "local-workflow-token",
                                     "FCOS_FRONTEND_ACTIONS_READ_TOKEN": "scoped-read"}, clear=True), \
                patch("fcos_lab_proposal.get", return_value=listing) as read, \
                patch("fcos_lab_proposal.subprocess.run") as download:
            download.return_value.stdout = b"wrong archive"
            with self.assertRaisesRegex(ValueError, "archive identity differs"):
                publisher_archive(gh, 12, 2)
            self.assertEqual(read.call_args.kwargs["gh"], gh)
            self.assertEqual(download.call_args.args[0][0], gh)
            self.assertEqual(download.call_args.kwargs["env"]["GH_TOKEN"], "scoped-read")

    def test_publish_requires_a_separate_credential_and_removes_it_from_the_read_environment(self):
        def inspect_publish(proposal, base, source, *, token):
            self.assertEqual((proposal, base, source, token), (PROPOSAL, BASE, SOURCE, WRITE_TOKEN))
            self.assertEqual(os.environ["GH_TOKEN"], "workflow-read")
            self.assertNotIn(WRITE_TOKEN_ENV, os.environ)
            return "draft proposal #99 created"

        for token in ("", WRITE_TOKEN):
            with self.subTest(configured=bool(token)), patch.dict(os.environ, {
                "GH_TOKEN": "workflow-read", "GITHUB_SHA": BASE, WRITE_TOKEN_ENV: token,
            }, clear=True), patch.object(sys, "argv", ["proposal", "publish"]), \
                    patch.object(sys, "stdin", StringIO(json.dumps(asdict(PROPOSAL)))), \
                    patch.object(Path, "read_text", return_value=SOURCE), \
                    patch("fcos_lab_proposal.publish", side_effect=inspect_publish) as publisher, \
                    redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(), 0 if token else 1)
                self.assertEqual(publisher.call_count, int(bool(token)))

    def test_write_uses_the_dedicated_credential_in_the_subprocess_environment(self):
        with patch.dict(os.environ, {"GH_TOKEN": "workflow-read"}, clear=True), \
                patch("fcos_lab_proposal.subprocess.run") as api:
            api.return_value.stdout = '{"number":99}'
            result = write("POST", "repos/SecPal/deployment/pulls", {}, token=WRITE_TOKEN)
            self.assertEqual(result, {"number": 99})
            self.assertIn("github.com", api.call_args.args[0])
            self.assertNotIn(WRITE_TOKEN, api.call_args.args[0])
            self.assertEqual(api.call_args.kwargs["env"]["GH_TOKEN"], WRITE_TOKEN)
            self.assertEqual(os.environ["GH_TOKEN"], "workflow-read")

    def test_only_a_verified_single_file_commit_can_open_a_draft(self):
        tip = "9" * 40
        base_ref = {"object": {"sha": BASE}}
        run = {"head_branch": "main", "event": "push", "status": "completed", "conclusion": "success",
               "path": ".github/workflows/publish-container.yml",
               "head_repository": {"full_name": "SecPal/frontend"}, "head_sha": NEW.source,
               "id": PROPOSAL.run_id, "run_attempt": PROPOSAL.run_attempt}
        snapshot = proposed_file(SOURCE, PROPOSAL)
        branch = "fcos-lab-frontend-" + NEW.index.removeprefix("sha256:") + "-" + BASE
        response = {"data": {"createCommitOnBranch": {"commit": {"oid": tip}}}}
        for signed in (True, False):
            commit = {"parents": [{"sha": BASE}], "files": [{"filename": FILE}],
                      "commit": {"verification": {"verified": signed}}}
            with self.subTest(signed=signed), patch("fcos_lab_proposal.get", side_effect=[
                base_ref, [{"head": {"ref": branch, "repo": {"full_name": "example/deployment"}}}],
                {"workflow_runs": [dict(run, id=run["id"] + 1, status="in_progress", conclusion=None), run]},
                {"status": "ahead"}, [{
                    "ref": "refs/heads/" + branch.replace(BASE, OLD.source), "object": {"sha": OLD.source},
                }],
                commit, snapshot, base_ref,
            ]) as read, patch("fcos_lab_proposal.write", side_effect=[base_ref, response, {"number": 99}]) as writer:
                if not signed:
                    with self.assertRaises(ValueError):
                        publish(PROPOSAL, BASE, SOURCE, token=WRITE_TOKEN)
                    self.assertEqual(writer.call_count, 2)
                    continue
                self.assertEqual(publish(PROPOSAL, BASE, SOURCE, token=WRITE_TOKEN), "draft proposal #99 created")
                self.assertEqual(
                    read.call_args_list[2].args[0],
                    "repos/SecPal/frontend/actions/workflows/publish-container.yml/runs"
                    "?branch=main&event=push&per_page=100&page=1",
                )
                self.assertEqual([call.kwargs["token"] for call in writer.call_args_list], [WRITE_TOKEN] * 3)
                ref, proposed, pr = [call.args for call in writer.call_args_list]
                self.assertEqual(ref[2], {"ref": f"refs/heads/{branch}", "sha": BASE})
                self.assertEqual(proposed[1], "graphql")
                supplied = proposed[2]["variables"]["input"]
                self.assertEqual(supplied["expectedHeadOid"], BASE)
                change, = supplied["fileChanges"]["additions"]
                self.assertEqual(change["path"], FILE)
                self.assertEqual(base64.b64decode(change["contents"]).decode(), snapshot)
                self.assertEqual((pr[2]["head"], pr[2]["base"], pr[2]["draft"]), (branch, "main", True))
                self.assertIn(PROPOSAL.arm64, pr[2]["body"])


if __name__ == "__main__":
    unittest.main()
