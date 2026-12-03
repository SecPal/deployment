#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Contract for the disposable PostgreSQL-backed integration."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, os.fspath(SCRIPTS))


def load_renderer():
    specification = importlib.util.spec_from_file_location(
        "render_integration_quadlets", RENDERER
    )
    if specification is None or specification.loader is None:
        raise RuntimeError("unable to load integration renderer")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


RENDERER = SCRIPTS / "render-integration-quadlets.py"
PROBE = SCRIPTS / "phase-b-runtime-probe.php"
INSTANCE = "contract01"


class CurrentIntegrationTopology(unittest.TestCase):
    def render(self) -> dict[str, str]:
        temporary = tempfile.TemporaryDirectory(prefix="secpal-current-topology.")
        self.addCleanup(temporary.cleanup)
        fixture = Path(temporary.name)
        output = fixture / "rendered"
        subprocess.run(
            [
                "python3",
                os.fspath(RENDERER),
                "render",
                "--instance",
                INSTANCE,
                "--port",
                "18443",
                "--fixture-root",
                os.fspath(fixture),
                "--output",
                os.fspath(output),
            ],
            cwd=ROOT,
            check=True,
        )
        return {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted(output.iterdir())
        }

    def test_renderer_emits_only_database_backed_application_state(self) -> None:
        units = self.render()
        application_units = {
            name: content
            for name, content in units.items()
            if name.endswith(
                (
                    "-migrate.container",
                    "-php-fpm.container",
                    "-worker-general.container",
                    "-worker-hash-chain.container",
                    "-scheduler.container",
                )
            )
        }
        self.assertEqual(len(application_units), 5)
        for name, content in application_units.items():
            with self.subTest(unit=name):
                self.assertIn("Environment=CACHE_STORE=database\n", content)
                self.assertIn("Environment=QUEUE_CONNECTION=database\n", content)
                self.assertIn("Environment=SESSION_DRIVER=database\n", content)

    def test_queue_probe_dispatches_on_database_connection(self) -> None:
        probe = PROBE.read_text(encoding="utf-8")
        self.assertIn("->onConnection('database')->onQueue($queue)", probe)

    def test_topology_rejects_malformed_environment_or_wrong_database_driver(self) -> None:
        renderer = load_renderer()
        unit_name = f"secpal-int-{INSTANCE}-php-fpm.container"
        for replacement in ("Environment=UNBOUND", "Environment=CACHE_STORE=array"):
            with self.subTest(replacement=replacement), self.assertRaises(
                renderer.ContractError
            ):
                units = self.render()
                units[unit_name] = units[unit_name].replace(
                    "Environment=CACHE_STORE=database", replacement
                )
                renderer.validate_current_topology(INSTANCE, units)

    def test_topology_requires_exactly_one_hash_chain_worker(self) -> None:
        renderer = load_renderer()
        units = self.render()
        cases = {}

        extra_hash_worker = dict(units)
        extra_hash_worker[
            f"secpal-int-{INSTANCE}-worker-hash-chain-second.container"
        ] = units[f"secpal-int-{INSTANCE}-worker-hash-chain.container"]
        cases["multiple hash-chain workers"] = extra_hash_worker

        missing_hash_worker = dict(units)
        del missing_hash_worker[
            f"secpal-int-{INSTANCE}-worker-hash-chain.container"
        ]
        cases["zero hash-chain workers"] = missing_hash_worker

        for name, mutation in cases.items():
            with self.subTest(mutation=name), self.assertRaises(
                renderer.ContractError
            ):
                renderer.validate_current_topology(INSTANCE, mutation)


if __name__ == "__main__":
    unittest.main(verbosity=2)
