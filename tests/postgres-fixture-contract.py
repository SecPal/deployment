#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Contract tests for the one active disposable PostgreSQL fixture."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if os.fspath(SCRIPTS) not in sys.path:
    sys.path.insert(0, os.fspath(SCRIPTS))

import integration_runtime_contract as runtime_contract  # noqa: E402


def load_renderer():
    path = SCRIPTS / "render-integration-quadlets.py"
    spec = importlib.util.spec_from_file_location("integration_renderer", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load integration renderer")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_integration():
    path = SCRIPTS / "quadlet-integration.py"
    spec = importlib.util.spec_from_file_location("quadlet_integration", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load integration runner")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PostgreSQLFixtureContractTests(unittest.TestCase):
    def test_canonical_fixture_is_immutable_postgresql_18(self) -> None:
        fixture = runtime_contract.POSTGRES_FIXTURE

        self.assertEqual(fixture.major, 18)
        self.assertRegex(fixture.version, r"^18\.[1-9][0-9]*$")
        self.assertRegex(
            fixture.image,
            r"^docker\.io/library/postgres@sha256:[0-9a-f]{64}$",
        )
        self.assertRegex(fixture.source, r":18/bookworm$")
        self.assertEqual(fixture.data_directory, "/var/lib/postgresql/18/docker")
        self.assertEqual(fixture.volume_target, "/var/lib/postgresql")

    def test_renderer_consumes_the_canonical_pg18_layout(self) -> None:
        fixture = runtime_contract.POSTGRES_FIXTURE
        renderer = load_renderer()
        with tempfile.TemporaryDirectory() as directory:
            units = renderer.build_units(
                "contract01", 18443, Path(directory)
            )

        initializer = units["secpal-int-contract01-secrets-init.container"]
        postgres = units["secpal-int-contract01-postgres.container"]
        self.assertIn(
            f"Environment=SECPAL_POSTGRES_DATA_DIR={fixture.data_directory}",
            initializer,
        )
        self.assertIn(
            f"Volume=secpal-int-contract01-postgres.volume:{fixture.volume_target}",
            initializer,
        )
        self.assertIn(f"Image={fixture.image}", postgres)
        self.assertIn(
            f"Volume=secpal-int-contract01-postgres.volume:{fixture.volume_target}",
            postgres,
        )

    def test_cloud_observation_boundary_agrees_with_fixture_layout(self) -> None:
        fixture = runtime_contract.POSTGRES_FIXTURE
        collector = runpy.run_path(
            os.fspath(SCRIPTS / "ci-cloud" / "collect-workload-evidence.py")
        )
        contracts = collector["ROLE_CONTRACTS"]
        self.assertEqual(fixture.image.rsplit("@", 1)[1], collector["POSTGRES_DIGEST"])

        self.assertIn(
            ("postgres", fixture.volume_target, True),
            contracts["secrets-init"].volumes,
        )
        self.assertIn(
            ("postgres", fixture.volume_target, True),
            contracts["postgres"].volumes,
        )

    def test_runtime_mount_admission_agrees_with_fixture_layout(self) -> None:
        fixture = runtime_contract.POSTGRES_FIXTURE
        integration = load_integration()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lifecycle = integration.IntegrationLifecycle(
                root=ROOT,
                instance="contract01",
                port=18443,
                fixture_root=root / "fixture",
                output=root / "output.json",
            )

        for role in ("secrets-init", "postgres"):
            with self.subTest(role=role):
                self.assertIn(
                    fixture.volume_target,
                    lifecycle._expected_mounts(role),
                )

    def test_executable_version_admission_requires_the_canonical_version(self) -> None:
        integration = load_integration()
        integration.validate_postgres_version_line(
            "postgres (PostgreSQL) 18.6 (Debian 18.6-1.pgdg12+2)"
        )
        for version in ("18.7", "18.99", "19.1"):
            with self.subTest(version=version), self.assertRaises(
                integration.IntegrationError
            ):
                integration.validate_postgres_version_line(
                    f"postgres (PostgreSQL) {version}"
                )


if __name__ == "__main__":
    unittest.main()
