#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Contract tests for production persistence and secret handling."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import base64
import unittest
from unittest import mock

import yaml


ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "config" / "production" / "state-contract.json"
INVENTORY_PATH = ROOT / "config" / "production" / "inventory.example.yaml"
RENDERER_PATH = ROOT / "scripts" / "render-production-quadlets.py"
STATE_TOOL_PATH = ROOT / "scripts" / "production-state.py"
BOOTSTRAP_PATH = ROOT / "scripts" / "production-secret-bootstrap.php"
CHECKED_QUADLETS = ROOT / "config" / "production" / "quadlet"
CHECKED_SYSTEMD = ROOT / "config" / "production" / "systemd"

EXPECTED_OBJECTS = {
    "postgresql_data",
    "private_application_storage",
    "public_application_storage",
    "app_key",
    "app_previous_keys",
    "tenant_kek",
    "global_identity_root_keys",
    "global_identity_terminal_journal",
    "postgresql_credentials",
    "postgresql_transport_material",
    "external_service_credentials",
    "acme_state",
    "crowdsec_state",
    "logs",
    "configuration",
    "deployment_state",
    "backup_encryption_credentials",
    "tls_private_keys",
    "operator_ssh_credentials",
    "github_credentials",
    "registry_credentials",
}
FAKE_CA = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(b"bounded test-only certificate bytes") + b"\n-----END CERTIFICATE-----\n"
API_ROLES = {"php-fpm", "migrate", "scheduler", "worker-general", "worker-hash-chain"}
SECRET_SENTINELS = {
    "app-key": "base64:U0VDUEFMX0ZBS0VfQVBQX0tFWV8wMDAwMDAwMDA=",
    "app-previous-keys": "base64:U0VDUEFMX0ZBS0VfT0xEX0tFWV8wMDAwMDAwMDA=",
    "postgres-password": "SECPAL_FAKE_POSTGRES_PASSWORD_4ec96de8",
}


def require_staged_image(case: unittest.TestCase, image: str) -> str:
    podman = shutil.which("podman")
    if podman is None:
        case.skipTest("the native Podman runtime is unavailable")
    result = subprocess.run(
        [podman, "image", "exists", image], capture_output=True, check=False
    )
    if result.returncode == 1:
        case.skipTest("the reviewed production image is not locally staged")
    case.assertEqual(result.returncode, 0, "the available Podman runtime probe failed")
    return podman


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class ProductionStateContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.state = load_module(STATE_TOOL_PATH, "production_state")
        cls.renderer = load_module(RENDERER_PATH, "render_production_quadlets")
        cls.contract = cls.state.load_contract(CONTRACT_PATH)

    def test_canonical_matrix_is_closed_and_complete(self) -> None:
        self.assertEqual(set(self.contract["objects"]), EXPECTED_OBJECTS)
        required = {
            "authority",
            "durability",
            "reconstructable",
            "loss_acceptable",
            "restore_required",
            "backup",
            "confidentiality",
            "integrity",
            "location",
            "consumers",
            "container_identity",
            "host_ownership",
            "type",
            "owner",
            "group",
            "mode",
            "acl",
            "initialization_authority",
            "rotation_migration_authority",
            "destruction_authority",
        }
        for name, row in self.contract["objects"].items():
            with self.subTest(name=name):
                self.assertEqual(set(row), required)

    def test_supplied_matrix_cannot_change_canonical_semantics(self) -> None:
        candidate = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
        candidate["objects"]["postgresql_data"]["restore_required"] = False
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state-contract.json"
            path.write_text(json.dumps(candidate), encoding="utf-8")
            with self.assertRaises(self.state.ContractError):
                self.state.load_contract(path)

    def test_business_critical_recovery_boundary_and_public_decision(self) -> None:
        for name in (
            "postgresql_data",
            "private_application_storage",
            "public_application_storage",
        ):
            row = self.contract["objects"][name]
            with self.subTest(name=name):
                self.assertEqual(row["durability"], "durable")
                self.assertFalse(row["reconstructable"])
                self.assertFalse(row["loss_acceptable"])
                self.assertTrue(row["restore_required"])
                self.assertEqual(row["backup"], "required-d7")

    def test_rootless_mapping_is_deterministic_and_not_host_identity_equality(self) -> None:
        identity = self.contract["rootless_mapping"]
        expected_uids = {0: 20000, 101: 100100, 999: 100998, 10001: 110000, 10002: 110001}
        expected_gids = {0: 20000, 101: 200100, 999: 200998, 10001: 210000, 10002: 210001}
        for container_id, host_id in expected_uids.items():
            with self.subTest(kind="uid", container_id=container_id):
                self.assertEqual(self.state.map_rootless_id(container_id, identity, "uid"), host_id)
        for container_id, host_id in expected_gids.items():
            with self.subTest(kind="gid", container_id=container_id):
                self.assertEqual(self.state.map_rootless_id(container_id, identity, "gid"), host_id)
        self.assertEqual(self.state.map_rootless_id(65536, identity, "uid"), 165535)
        for invalid in (-1, 65537, True, "10001"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(self.state.ContractError):
                    self.state.map_rootless_id(invalid, identity, "uid")

    def test_inventory_is_mechanically_tied_to_the_canonical_state_contract(self) -> None:
        inventory = yaml.safe_load(INVENTORY_PATH.read_text(encoding="utf-8"))
        mapping = self.contract["rootless_mapping"]
        account = inventory["service_account"]
        self.assertEqual(mapping["service_uid"], account["uid"])
        self.assertEqual(mapping["service_gid"], account["gid"])
        self.assertEqual(mapping["uid_start"], account["subordinate_ids"]["uid"]["start"])
        self.assertEqual(mapping["gid_start"], account["subordinate_ids"]["gid"]["start"])
        self.assertEqual(mapping["count"], account["subordinate_ids"]["uid"]["count"])
        self.assertEqual(mapping["count"], account["subordinate_ids"]["gid"]["count"])
        rows = {
            "private_application_storage": "private_application_storage",
            "public_application_storage": "public_application_storage",
            "logs": "logs",
            "configuration": "configuration",
            "deployment_state": "deployment_state",
        }
        for object_name, inventory_name in rows.items():
            with self.subTest(object_name=object_name):
                row = self.contract["objects"][object_name]
                path = inventory["paths"][inventory_name]
                self.assertEqual(path["path"], row["location"])
                self.assertEqual(path["mode"], row["mode"])
        for inventory_name, container_id in {
            "private_application_storage": 10001,
            "public_application_storage": 10001,
        }.items():
            with self.subTest(inventory_name=inventory_name):
                path = inventory["paths"][inventory_name]
                self.assertEqual(path["container_uid"], container_id)
                self.assertEqual(path["container_gid"], container_id)
                self.assertEqual(
                    path["uid"], self.state.map_rootless_id(container_id, mapping, "uid")
                )
                self.assertEqual(
                    path["gid"], self.state.map_rootless_id(container_id, mapping, "gid")
                )

    def test_secret_contract_is_file_scoped_and_least_authority(self) -> None:
        objects = self.contract["objects"]
        self.assertEqual(objects["tenant_kek"]["type"], "raw-32-byte-file")
        self.assertEqual(objects["tenant_kek"]["mode"], "0600")
        self.assertEqual(set(objects["tenant_kek"]["consumers"]), API_ROLES)
        self.assertEqual(objects["app_previous_keys"]["type"], "bounded-key-list-file")
        self.assertEqual(self.contract["secret_policy"]["max_previous_keys"], 3)
        self.assertEqual(objects["postgresql_credentials"]["consumers"], ["runtime-api-roles", "migration-only"])
        for name in (
            "backup_encryption_credentials",
            "tls_private_keys",
            "operator_ssh_credentials",
            "github_credentials",
            "registry_credentials",
        ):
            with self.subTest(name=name):
                self.assertEqual(objects[name]["consumers"], [])
                self.assertTrue(objects[name]["location"].startswith("external-authority://"))

    def test_checked_quadlets_equal_renderer_and_have_exact_mounts(self) -> None:
        rendered = self.renderer.build_units(self.contract)
        checked = {}
        for directory in (CHECKED_QUADLETS, CHECKED_SYSTEMD):
            checked.update(
                {
                    path.name: path.read_text(encoding="utf-8")
                    for path in directory.iterdir()
                    if path.is_file()
                }
            )
        self.assertEqual(checked, rendered)
        self.assertFalse(any(path.suffix in {".service", ".target"} for path in CHECKED_QUADLETS.iterdir()))
        self.assertTrue(all(path.suffix in {".service", ".target"} for path in CHECKED_SYSTEMD.iterdir()))
        combined = "\n".join(rendered.values())
        self.assertNotRegex(combined, r"(?i)docker(?:-compose| compose)|podman(?:-compose| compose)")
        self.assertNotIn("Network=host", combined)
        self.assertNotRegex(combined, r"(?i)(podman|docker)\.sock|tcp://")
        self.assertNotIn("AutoUpdate=", combined)
        self.assertNotIn("latest", combined)
        self.assertNotIn("EnvironmentFile=", combined)
        self.assertIn("Pull=never", combined)
        self.assertNotIn("valkey", combined)
        for role in API_ROLES:
            unit = rendered[f"secpal-{role}.container"]
            self.assertIn("Environment=SESSION_DOMAIN=\n", unit)
            self.assertIn("source=/srv/secpal/private-storage,target=/app/storage/app/private,rw=true", unit)
            self.assertIn("source=/srv/secpal/public-storage,target=/app/storage/app/public,rw=true", unit)
            self.assertIn("/run/secpal/secrets/api/app-key", unit)
            self.assertIn("/run/secpal/secrets/api/tenant-kek", unit)
            edge_memberships = unit.count("Network=secpal-edge.network")
            self.assertEqual(edge_memberships, 0)
        self.assertNotIn("/run/secpal/secrets/postgres/", combined)
        self.assertNotIn("/run/secpal/secrets", rendered["secpal-frontend.container"])
        self.assertIn("Network=secpal-edge.network", rendered["secpal-frontend.container"])
        self.assertIn("Environment=SECPAL_API_URL=https://app.secpal.dev\n", rendered["secpal-frontend.container"])
        logs = self.contract["log_policy"]
        container_units = {
            name: text
            for name, text in rendered.items()
            if name.endswith(".container")
        }
        for unit_name, text in container_units.items():
            container_name = unit_name.removesuffix(".container")
            filename = logs["file_name"].format(container_name=container_name)
            with self.subTest(container_name=container_name):
                self.assertIn(f"LogDriver={logs['driver']}", text)
                self.assertIn(f"LogOpt=path={logs['directory']}/{filename}", text)
                self.assertIn(f"LogOpt=max-size={logs['maximum_file_size']}", text)
                self.assertNotIn(f"source={logs['directory']}", text)
                self.assertIn(
                    "ExecStartPre=/usr/bin/podman unshare "
                    "/usr/local/libexec/secpal/production-state ",
                    text,
                )

    def test_only_identity_consumers_mount_and_authenticate_root_delivery(self) -> None:
        units = self.renderer.build_units(self.contract)
        roots = self.contract["objects"]["global_identity_root_keys"]
        journal = self.contract["objects"]["global_identity_terminal_journal"]
        consumers = {"php-fpm", "worker-general"}
        self.assertEqual(set(roots["consumers"]), consumers)
        self.assertEqual(journal["consumers"], [])
        self.assertTrue(journal["restore_required"])
        for role in API_ROLES | {"api", "frontend"}:
            with self.subTest(role=role):
                unit = units[f"secpal-{role}.container"]
                self.assertNotIn(journal["location"], unit)
                root_mount = (
                    "Mount=type=bind,source=/run/secpal/secrets/global-identity-roots,"
                    "target=/run/secpal/global-identity-roots,ro=true"
                )
                if role in consumers:
                    self.assertIn(root_mount, unit)
                    self.assertIn(
                        "Environment=GLOBAL_IDENTITY_ROOT_DIRECTORY=/run/secpal/global-identity-roots\n",
                        unit,
                    )
                    self.assertIn(
                        "php /run/secpal/bootstrap/production-verify-global-identity-roots.php && ",
                        unit,
                    )
                else:
                    self.assertNotIn("global-identity-roots", unit)

    def test_accepted_fpm_nginx_pair_preserves_private_boundary(self) -> None:
        units = self.renderer.build_units(self.contract)
        fpm = units["secpal-php-fpm.container"]
        http = units["secpal-api.container"]
        http_container = http.split("[Container]\n", 1)[1].split("[Service]\n", 1)[0]
        self.assertIn("Image=ghcr.io/secpal/api@sha256:e6bd9bb7608298e2d4ac807883cbb378d58134025a9b5e8dbec88af919112024", fpm)
        self.assertIn("Image=ghcr.io/secpal/api@sha256:4bfeca7ead5436c5c4b9d51823d2438be91e5f88c25d07b8695a0a5c614a8b90", http)
        self.assertIn("Requires=secpal-php-fpm.service", http)
        self.assertIn("Requires=secpal-migrate.service", fpm)
        self.assertIn("Volume=secpal-fpm.volume:/run/secpal-fpm:rw,z,U", fpm)
        self.assertIn("Volume=secpal-fpm.volume:/run/secpal-fpm:ro,z", http)
        self.assertIn("StopSignal=SIGQUIT", fpm)
        self.assertIn("StopSignal=SIGQUIT", http)
        self.assertIn("HealthCmd=/usr/local/bin/secpal-http-live", http_container)
        self.assertNotRegex(http_container, r"(?m)^(Exec|Entrypoint)=")
        self.assertIn("HealthCmd=php /usr/local/bin/secpal-fpm-live.php", fpm)
        self.assertNotIn("PublishPort=", fpm)
        for forbidden in ("DB_", "secret", "private-storage", "/config", "/data"):
            self.assertNotIn(forbidden, http_container)
        for role in ("migrate", "scheduler", "worker-general", "worker-hash-chain"):
            unit = units[f"secpal-{role}.container"]
            self.assertIn("Image=ghcr.io/secpal/api@sha256:e6bd9bb7608298e2d4ac807883cbb378d58134025a9b5e8dbec88af919112024", unit)
            self.assertIn("StopSignal=SIGTERM", unit)
            self.assertNotIn("/run/secpal-fpm", unit)
            self.assertNotIn("destination=/config", unit)
            self.assertNotIn("destination=/data", unit)

    def test_fixed_product_backend_publication(self) -> None:
        units = self.renderer.build_units(self.contract)
        expected = {
            "secpal-frontend.container": ["PublishPort=127.0.0.1:18080:8080/tcp"],
            "secpal-api.container": ["PublishPort=127.0.0.1:18081:8080/tcp"],
        }
        for name, content in units.items():
            if name.endswith(".container"):
                with self.subTest(unit=name):
                    self.assertEqual(
                        [line for line in content.splitlines() if line.startswith("PublishPort=")],
                        expected.get(name, []),
                    )
        frontend = units["secpal-frontend.container"]
        self.assertNotIn("secpal-application.network", frontend)
        container = frontend.split("[Container]\n", 1)[1].split("[Service]\n", 1)[0]
        self.assertNotRegex(container, r"(?i)DB_|REDIS_|secret|private-storage")
        for name in expected:
            self.assertIn(
                "ExecStartPre=/usr/bin/python3 -I /usr/local/libexec/secpal/product-backend-policy --check",
                units[name],
            )

    def test_native_lifecycle_fixture_has_no_production_storage_authority(self) -> None:
        fixture = Path("/tmp/secpal-native.example")
        rendered = self.renderer.build_native_lifecycle_fixture_unit(
            self.contract, fixture, "native-example"
        )
        self.assertNotIn("D.2", rendered)
        self.assertNotIn("private-storage", rendered)
        self.assertNotIn("/app/storage/app/private", rendered)
        self.assertNotIn("Label=org.secpal.production=true", rendered)
        self.assertNotIn("PartOf=secpal.target", rendered)
        self.assertIn("User=10001", rendered)
        self.assertIn("Group=10001", rendered)
        self.assertEqual(
            [line for line in rendered.splitlines() if line.startswith("Mount=")],
            ["Mount=type=bind,source=/tmp/secpal-native.example/state,"
             "target=/fixture-state,rw=true,relabel=private"],
        )
        # Runtime evidence must not depend on the superseded local-authoritative
        # production storage row. #99 owns the replacement Object Storage contract.
        from copy import deepcopy

        without_storage = deepcopy(self.contract)
        del without_storage["objects"]["private_application_storage"]
        self.assertEqual(
            rendered,
            self.renderer.build_native_lifecycle_fixture_unit(
                without_storage, fixture, "native-example"
            ),
        )
        lifecycle = (ROOT / "tests/production-state-native-lifecycle.sh").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("d2-native", lifecycle)
        self.assertNotIn("private-storage", lifecycle)
        self.assertIn('STATE_PATH="$FIXTURE_ROOT/state"', lifecycle)

    def test_secret_values_never_enter_rendered_or_runtime_metadata(self) -> None:
        rendered = "\n".join(self.renderer.build_units(self.contract).values())
        simulated_surfaces = "\n".join(
            (
                rendered,
                "ExecStart=/usr/bin/podman run --name secpal-api --pull=never",
                "Environment=APP_ENV=production DB_HOST=db.secpal.internal CACHE_STORE=database",
                "secpal state contract validated\nsecpal-api started",
            )
        )
        for name, sentinel in SECRET_SENTINELS.items():
            with self.subTest(name=name, digest=hashlib.sha256(sentinel.encode()).hexdigest()[:12]):
                self.assertNotIn(sentinel, simulated_surfaces)
        bootstrap = BOOTSTRAP_PATH.read_text(encoding="utf-8")
        self.assertNotIn("putenv($name.", bootstrap)
        self.assertIn("putenv($name);", bootstrap)

    def test_state_initializer_is_idempotent_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.state.initialize_fixture(self.contract, root)
            marker = root / "srv/secpal/private-storage/proof"
            marker.write_text("preserve", encoding="utf-8")
            before = marker.stat()
            self.state.initialize_fixture(self.contract, root)
            after = marker.stat()
            self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")
            self.assertEqual(before.st_ino, after.st_ino)

            target = root / "srv/secpal/target"
            target.mkdir()
            private = root / "srv/secpal/private-storage"
            private.rename(root / "srv/secpal/private-storage-real")
            private.symlink_to(target, target_is_directory=True)
            with self.assertRaises(self.state.ContractError):
                self.state.validate_fixture(self.contract, root)

    def test_fixture_root_and_redirecting_descendants_reject_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            target = parent / "target"
            target.mkdir(mode=0o700)
            linked_root = parent / "fixture"
            linked_root.symlink_to(target, target_is_directory=True)
            with self.assertRaises(self.state.ContractError):
                self.state.initialize_fixture(self.contract, linked_root)
            self.assertEqual(list(target.iterdir()), [])

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            (root / "srv").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(self.state.ContractError):
                self.state.initialize_fixture(self.contract, root)
            self.assertEqual(list(outside.iterdir()), [])

    def test_modes_acls_types_links_and_owners_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.state.initialize_fixture(self.contract, root)
            private = root / "srv/secpal/private-storage"
            private.chmod(0o770)
            with self.assertRaises(self.state.ContractError):
                self.state.validate_fixture(self.contract, root)
            private.chmod(0o750)

            if subprocess.run(["setfacl", "-m", "u:12345:rwx", private], check=False).returncode == 0:
                with self.assertRaises(self.state.ContractError):
                    self.state.validate_fixture(self.contract, root)
                subprocess.run(["setfacl", "-b", private], check=True)

            ordinary = root / "owner-proof"
            ordinary.write_text("metadata", encoding="utf-8")
            with self.assertRaises(self.state.ContractError):
                self.state._assert_owner(ordinary, os.getuid() + 1, os.getgid())
            with self.assertRaises(self.state.ContractError):
                self.state._assert_owner(ordinary, os.getuid(), os.getgid() + 1)

            secret = root / "secret"
            secret.write_text("s" * 32, encoding="utf-8")
            secret.chmod(0o400)
            hardlink = root / "secret-link"
            os.link(secret, hardlink)
            with self.assertRaises(self.state.ContractError):
                self.state._assert_safe_component(secret, False, 0o400)

            noncanonical = root / ".." / root.name
            with self.assertRaises(self.state.ContractError):
                self.state.validate_fixture(self.contract, noncanonical)

    def test_secret_validation_rejects_partial_and_malformed_sets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.state.initialize_fixture(self.contract, root)
            secret_root = root / "run/secpal/secrets"
            (secret_root / "api/app-key").write_text("invalid\n", encoding="utf-8")
            with self.assertRaises(self.state.ContractError):
                self.state.validate_fixture(self.contract, root, require_secrets=True)

            (secret_root / "api/app-key").unlink()
            with self.assertRaises(self.state.ContractError):
                self.state.validate_fixture(self.contract, root, require_secrets=True)

    def test_previous_keys_use_strict_lf_grammar(self) -> None:
        key = b"base64:" + b"A" * 43 + b"="
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "previous"
            for invalid in (key + b"\r\n", key + b"\n\n", b"\r"):
                with self.subTest(invalid=invalid):
                    if path.exists():
                        path.chmod(0o600)
                    path.write_bytes(invalid)
                    path.chmod(0o400)
                    with self.assertRaises(self.state.ContractError):
                        self.state._validate_secret(path, "app-previous-keys", 0o400, 3)

    def test_namespace_secret_validation_is_metadata_only(self) -> None:
        import copy

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "secrets"
            root.mkdir(mode=0o710)
            root.chmod(0o710)
            contract = copy.deepcopy(self.contract)
            contract["secret_policy"]["delivery_root"] = os.fspath(root)
            for delivery_name, delivery in contract["secret_delivery"].items():
                directory = root / delivery_name
                delivery["directory"] = os.fspath(directory)
                directory.mkdir(mode=0o710)
                directory.chmod(0o710)
                for name, spec in delivery["files"].items():
                    path = directory / name
                    path.write_bytes(b"not-readable-secret-content")
                    path.chmod(int(spec["mode"], 8))
            with mock.patch.object(self.state, "_assert_owner"), mock.patch.object(
                self.state.Path,
                "read_bytes",
                side_effect=AssertionError("namespace validator read secret bytes"),
            ):
                self.state._validate_secret_deliveries(
                    contract, namespace_view=True, require_secrets=True
                )

    def test_retired_postgres_secret_delivery_is_rejected(self) -> None:
        import copy

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "secrets"
            root.mkdir(mode=0o710)
            root.chmod(0o710)
            contract = copy.deepcopy(self.contract)
            contract["secret_policy"]["delivery_root"] = os.fspath(root)
            for delivery_name, delivery in contract["secret_delivery"].items():
                directory = root / delivery_name
                delivery["directory"] = os.fspath(directory)
                directory.mkdir(mode=int(delivery["directory_mode"], 8))
                directory.chmod(int(delivery["directory_mode"], 8))
                for name, spec in delivery["files"].items():
                    path = directory / name
                    path.write_bytes(b"fixture")
                    path.chmod(int(spec["mode"], 8))
            retired = root / "postgres"
            retired.mkdir(mode=0o710)
            (retired / "password").write_bytes(b"retired-server-secret\n")
            (retired / "password").chmod(0o400)
            with mock.patch.object(self.state, "_assert_owner"):
                with self.assertRaises(self.state.ContractError):
                    self.state._validate_secret_deliveries(
                        contract, namespace_view=True, require_secrets=True
                    )

    def test_atomic_secret_publication_cleans_interruption_and_never_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination_parent = root / "run/secpal"
            destination = destination_parent / "secrets"
            destination_parent.mkdir(parents=True)
            values = {
                "api/app-key": b"base64:" + b"A" * 43 + b"=\n",
                "api/app-previous-keys": b"",
                "api/tenant-kek": b"K" * 32,
                "runtime/postgres-password": b"p" * 64 + b"\n",
                "runtime/postgres-username": b"secpal_runtime_issued\n",
                "runtime/postgres-ca.crt": FAKE_CA,
                "migration/postgres-password": b"m" * 64 + b"\n",
                "migration/postgres-username": b"secpal_migration_issued\n",
                "migration/postgres-ca.crt": FAKE_CA,
            }
            modes = {
                "api/tenant-kek": 0o600,
                **{name: 0o400 for name in values if name != "api/tenant-kek"},
            }
            for name, value in values.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(value)
                path.chmod(modes[name])
            with self.assertRaises(self.state.ContractError):
                self.state.publish_initial_secret_tree(
                    self.contract,
                    source,
                    destination,
                    fixture=True,
                    interrupt_after=2,
                )
            self.assertFalse(destination.exists())
            self.assertEqual(list(destination_parent.glob(".secpal-secrets.*")), [])

            self.state.publish_initial_secret_tree(
                self.contract, source, destination, fixture=True
            )
            before = (destination / "api/app-key").read_bytes()
            with self.assertRaises(self.state.ContractError):
                self.state.publish_initial_secret_tree(
                    self.contract, source, destination, fixture=True
                )
            self.assertEqual((destination / "api/app-key").read_bytes(), before)

    def test_lifecycle_model_preserves_state_across_native_recreation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.state.initialize_fixture(self.contract, root)
            evidence = self.state.prove_fixture_lifecycle(self.contract, root)
            self.assertEqual(
                evidence,
                [
                    "initialize",
                    "quadlet-generate",
                    "systemd-user-start",
                    "roles-start",
                    "systemd-user-stop",
                    "systemd-user-restart",
                    "container-recreate",
                    "state-preserved",
                    "metadata-preserved",
                    "fixture-cleanup-bounded",
                ],
            )

    def test_php_bootstrap_keeps_values_out_of_os_environment(self) -> None:
        if subprocess.run(["php", "-v"], capture_output=True, check=False).returncode != 0:
            self.skipTest("php is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app_key = "base64:" + "A" * 43 + "="
            previous_key = "base64:" + "B" * 43 + "="
            values = {
                "app-key": app_key + "\n",
                "app-previous-keys": previous_key + "\n",
                "database/postgres-password": "a" * 64 + "\n",
                "database/postgres-username": "secpal_runtime_issued\n",
                "database/postgres-ca.crt": FAKE_CA.decode(),
            }
            for name, value in values.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value, encoding="utf-8")
                path.chmod(0o400)
            kek = root / "tenant-kek"
            kek.write_bytes(b"K" * 32)
            kek.chmod(0o600)
            probe = root / "probe.php"
            probe.write_text(
                "<?php define('SECPAL_TEST_SECRET_ROOT', $argv[1]); $_ENV['PGHOST'] = 'untrusted'; require $argv[2]; "
                "$ok = isset($_ENV['APP_KEY'], $_SERVER['DB_PASSWORD']) "
                "&& getenv('APP_KEY') === false && getenv('DB_PASSWORD') === false "
                "&& getenv('PGSSLMODE') === false && getenv('PGHOST') === false "
                "&& !isset($_ENV['PGHOST']) && $_ENV['DB_SSLMODE'] === 'verify-full' "
                "&& $_ENV['DB_HOST'] === 'db.secpal.internal'; "
                "exit($ok ? 0 : 1);\n",
                encoding="utf-8",
            )
            environment = dict(os.environ, PGSSLMODE="disable", PGHOST="untrusted", PGOPTIONS="-c role=secpal_owner", SECPAL_TEST_DATABASE="untrusted")
            result = subprocess.run(
                ["php", os.fspath(probe), os.fspath(root), os.fspath(BOOTSTRAP_PATH)],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")

            previous = root / "app-previous-keys"
            for invalid_previous in (previous_key + "\r\n", previous_key + "\n\n"):
                previous.chmod(0o600)
                previous.write_text(invalid_previous, encoding="utf-8")
                previous.chmod(0o400)
                rejected = subprocess.run(
                    ["php", os.fspath(probe), os.fspath(root), os.fspath(BOOTSTRAP_PATH)],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rejected.returncode, 78)

    def test_live_php_process_arguments_environment_and_logs_do_not_leak(self) -> None:
        self.assert_live_php_secret_surfaces()

    def test_live_php_secret_inspection_survives_delayed_startup(self) -> None:
        self.assert_live_php_secret_surfaces(startup_delay_microseconds=2_100_000)

    def assert_live_php_secret_surfaces(self, startup_delay_microseconds: int = 0) -> None:
        if subprocess.run(["php", "-v"], capture_output=True, check=False).returncode != 0:
            self.skipTest("php is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinels = {
                "app-key": "base64:" + "C" * 43 + "=",
                "app-previous-keys": "base64:" + "D" * 43 + "=",
                "database/postgres-password": "SECPAL_FAKE_POSTGRES_PASSWORD_4ec96de8",
                "database/postgres-username": "secpal_runtime_issued",
                "database/postgres-ca.crt": FAKE_CA.decode().rstrip("\n"),
            }
            for name, value in sentinels.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value + "\n", encoding="utf-8")
                path.chmod(0o400)
            kek = root / "tenant-kek"
            kek.write_bytes(b"Z" * 32)
            kek.chmod(0o600)
            ready = root / "ready"
            probe = root / "sleeping-probe.php"
            probe.write_text(
                "<?php usleep((int) $argv[4]); define('SECPAL_TEST_SECRET_ROOT', $argv[1]); require $argv[2]; "
                "file_put_contents($argv[3], 'ready'); fgets(STDIN);\n",
                encoding="utf-8",
            )
            environment = dict(os.environ)
            process = subprocess.Popen(
                [
                    "php",
                    os.fspath(probe),
                    os.fspath(root),
                    os.fspath(BOOTSTRAP_PATH),
                    os.fspath(ready),
                    str(startup_delay_microseconds),
                ],
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                # Keep the existing combined startup/inspection budget (2 + 3s),
                # but hold PHP until /proc has been inspected instead of racing
                # a fixed 750ms lifetime on a loaded CI runner.
                deadline = time.monotonic() + 5
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), f"PHP secret probe did not become ready (exit={process.poll()})")
                environment_surface = Path(f"/proc/{process.pid}/environ").read_bytes()
                argument_surface = Path(f"/proc/{process.pid}/cmdline").read_bytes()
                stdout, stderr = process.communicate(
                    input=b"inspection-complete\n",
                    timeout=max(0.1, deadline - time.monotonic()),
                )
                self.assertEqual(process.returncode, 0)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.communicate(timeout=3)
                else:
                    for stream in (process.stdin, process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
            surfaces = (environment_surface, argument_surface, stdout, stderr)
            for name, sentinel in sentinels.items():
                with self.subTest(name=name):
                    encoded = sentinel.encode()
                    self.assertTrue(all(encoded not in surface for surface in surfaces))

    def test_runtime_state_tool_has_no_undeclared_yaml_dependency(self) -> None:
        source = STATE_TOOL_PATH.read_text(encoding="utf-8")
        self.assertNotIn("import yaml", source)
        self.assertIn("import json", source)

    def test_secret_bootstrap_uses_fixed_production_root(self) -> None:
        source = BOOTSTRAP_PATH.read_text(encoding="utf-8")
        self.assertNotIn("$_SERVER['SECPAL_SECRET_ROOT']", source)
        self.assertIn("SECPAL_TEST_SECRET_ROOT", source)

    def test_native_cleanup_rejects_fixture_root_symlink_before_following_it(self) -> None:
        source = (ROOT / "tests/production-state-native-lifecycle.sh").read_text(
            encoding="utf-8"
        )
        cleanup = source[source.index("cleanup() {") : source.index("trap cleanup")]
        symlink_guard = cleanup.index('[ -L "$FIXTURE_ROOT" ]')
        recursive_chown = cleanup.index('chown -R 0:0 "$FIXTURE_ROOT"')
        self.assertLess(symlink_guard, recursive_chown)

    def test_runtime_probes_check_podman_availability_first(self) -> None:
        source = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("def require_staged_image", source)
        self.assertIn('shutil.which("podman")', source)
        with mock.patch.object(shutil, "which", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                require_staged_image(self, self.renderer.API_IMAGE)
        invalid = subprocess.CompletedProcess(["podman"], 125)
        with mock.patch.object(shutil, "which", return_value="/usr/bin/podman"), mock.patch.object(
            subprocess, "run", return_value=invalid
        ):
            with self.assertRaises(AssertionError):
                require_staged_image(self, self.renderer.API_IMAGE)

    def test_independent_secret_publication_checks_parent_before_staging(self) -> None:
        import copy

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir(mode=0o700)
            contract = copy.deepcopy(self.contract)
            destination = root / "untrusted-parent/secrets"
            destination.parent.mkdir(mode=0o700)
            contract["secret_policy"]["delivery_root"] = os.fspath(destination)
            with mock.patch.object(self.state.tempfile, "mkdtemp") as staging:
                with self.assertRaises(self.state.ContractError):
                    self.state.publish_initial_secret_tree(
                        contract, source, destination, fixture=False
                    )
                staging.assert_not_called()


if __name__ == "__main__":
    unittest.main()
