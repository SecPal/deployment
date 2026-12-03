#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT
"""Exercise the two disposable FCOS application bundle profiles."""

import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
renderer = runpy.run_path(str(ROOT / "scripts/render-fcos-application-poc.py"))
build = renderer["build"]
INSTANCE = "testpoc01"
PREFIX = f"secpal-int-{INSTANCE}"


class ApplicationPoC(unittest.TestCase):
    def test_stack_and_restore_use_the_separately_admitted_lab_api_pair(self):
        from integration_runtime_contract import LAB_API_DIGEST, LAB_PHP_FPM_DIGEST

        for arguments in ((), ("lab.example.invalid", "10.0.0.28")):
            units, _ = build(INSTANCE, *arguments)
            self.assertIn(f"Image=ghcr.io/secpal/api@{LAB_API_DIGEST}\n",
                          units[f"{PREFIX}-api.container"])
            self.assertIn(f"Image=ghcr.io/secpal/api@{LAB_PHP_FPM_DIGEST}\n",
                          units[f"{PREFIX}-php-fpm.container"])
            self.assertNotIn(f"{PREFIX}-global-identity-roots.volume", units)

    def test_appsec_has_named_local_interfaces_and_no_application_authority(self):
        with self.assertRaisesRegex(ValueError, "AppSec requires the HAProxy profile"):
            build(INSTANCE, "lab.example.invalid", "10.0.0.28", appsec=True)
        units, config = build(
            INSTANCE, "lab.example.invalid", "10.0.0.28",
            gateway="haproxy", least_privilege=True, appsec=True,
        )
        engine = units[f"{PREFIX}-crowdsec.container"]
        spoa = units[f"{PREFIX}-spoa.container"]
        self.assertIn("Internal=true", units[f"{PREFIX}-security.network"])
        for service in (engine, spoa):
            self.assertIn("User=65532", service)
            self.assertIn("DropCapability=all", service)
            self.assertIn("Pull=never", service)
            self.assertIn("PodmanArgs=--image-volume=ignore", service)
            self.assertNotIn("PublishPort=", service)
            self.assertNotIn("-application.network", service)
        gateway = units[f"{PREFIX}-gateway.container"]
        self.assertIn("/run/secpal-spoa:ro", gateway)
        self.assertNotIn("/run/secpal-credentials", gateway)
        self.assertNotIn(f"{PREFIX}-spoa.service", gateway)
        self.assertIn("security_degraded", config)
        self.assertIn("req.body_size le 32768", config)
        self.assertIn("crowdsec-http-no-body unless within_inspection_limit", config)

    def test_haproxy_keeps_the_original_private_socket_and_split_backends(self):
        with self.assertRaisesRegex(ValueError, "separate database authorities"):
            build(INSTANCE, "lab.example.invalid", "10.0.0.28", gateway="haproxy")
        units, config = build(
            INSTANCE, "lab.example.invalid", "10.0.0.28", 19443, 443,
            least_privilege=True, gateway="haproxy",
        )
        socket = units[f"{PREFIX}-gateway.socket"]
        gateway = units[f"{PREFIX}-gateway.container"]
        self.assertIn("ListenStream=10.0.0.28:19443", socket)
        self.assertIn(f"Sockets={PREFIX}-gateway.socket", gateway)
        self.assertNotIn("PublishPort=", gateway)
        self.assertIn("DropCapability=all", gateway)
        self.assertIn("ReadOnly=true", gateway)
        self.assertIn("Environment=SECPAL_TLS_SOCKET=fd@3", gateway)
        self.assertIn("exec --user 99:99 --env SECPAL_TLS_SOCKET=127.0.0.1:19443", gateway)
        self.assertIn('bind "$SECPAL_TLS_SOCKET" ssl', config)
        self.assertIn("set-uri %[pathq] if { req.ver 2.0 }", config)
        self.assertNotIn("accept-proxy", config)
        self.assertLess(config.index("del-header X-Forwarded-"), config.index("set-header X-Forwarded-For"))
        self.assertIn("set-header X-Forwarded-For %[src]", config)
        self.assertIn("peer=%[fc_src] client=%ci", config)
        self.assertIn("server frontend frontend:8080", config)
        self.assertIn("server api api:8080", config)
        self.assertIn("GET uri /health/ready", config)
        self.assertNotIn(f"{PREFIX}-caddy-data.volume", units)
        self.assertNotIn("[Install]", units[f"{PREFIX}-migrate.container"])

    def test_same_named_validator_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed"
            (root / "scripts").mkdir()
            fake = root / "scripts" / "secpal-evidence-architecture.py"
            fake.write_text(f"open({str(marker)!r}, 'w').close()\n")
            with self.assertRaisesRegex(ValueError, "validator source"):
                renderer["admit_database_dispatch"](fake)
            self.assertFalse(marker.exists())

    def test_database_diagnostic_contract_fails_closed(self):
        helper = (ROOT / "scripts/fcos-poc-db-roles.sh").read_text()
        declaration = json.loads(
            (ROOT / ".secpal/evidence-architecture.json").read_text()
        )
        validate = renderer["validate_database_diagnostics"]
        validate(helper, declaration)
        declaration["external_operations"] = [
            entry
            for entry in declaration["external_operations"]
            if entry["id"] != "fcos-db-roles.start-migration"
        ]
        with self.assertRaisesRegex(ValueError, "diagnostic coverage"):
            validate(helper, declaration)
        with self.assertRaisesRegex(
            ValueError, "maintained evidence architecture validator"
        ):
            renderer["admit_database_dispatch"](None)

    def test_failed_operation_reveals_only_its_stage(self):
        script = ROOT / "scripts/fcos-poc-db-roles.sh"
        result = subprocess.run(
            [
                "bash",
                "-c",
                'podman() { printf "%s\\n" diagnostic-redaction-witness >&2; return 23; }; '
                'export -f podman; bash "$1" prepare fixture01',
                "bash",
                str(script),
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "fcos-db-roles.rootless-runtime: failed\n")

    def test_separate_database_mounts_and_explicit_owner_migration(self):
        units, _ = build(
            INSTANCE, "lab.example.invalid", "10.0.0.28", least_privilege=True
        )
        for role in ("php-fpm", "worker-general", "worker-hash-chain", "scheduler"):
            unit = units[f"{PREFIX}-{role}.container"]
            self.assertIn("Environment=DB_SSLMODE=verify-full", unit)
            self.assertIn("Environment=DB_SSLROOTCERT=/run/secpal/secrets/database/postgres-ca.crt", unit)
            self.assertIn("subpath=runtime-database", unit)
            self.assertIn("subpath=api", unit)
            self.assertNotIn("migration-database", unit)
            self.assertNotIn(f"{PREFIX}-migrate.service", unit)
            self.assertNotIn(f"{PREFIX}-secrets.volume:/run/secpal/secrets", unit)
        postgres = units[f"{PREFIX}-postgres.container"]
        self.assertIn("POSTGRES_USER=secpal_fixture_admin", postgres)
        self.assertIn("subpath=postgresql", postgres)
        self.assertNotIn("subpath=migration-database", postgres)
        migrate = units[f"{PREFIX}-migrate.container"]
        self.assertIn("Environment=DB_SSLMODE=verify-full", migrate)
        self.assertIn("Environment=DB_SSLROOTCERT=/run/secpal/secrets/database/postgres-ca.crt", migrate)
        self.assertIn("subpath=migration-database", migrate)
        self.assertNotIn("subpath=runtime-database", migrate)
        self.assertIn("Exec=/run/secpal/production-migrate.php", migrate)
        self.assertNotIn("[Install]", migrate)

    def test_stack_preserves_roles_state_and_explicit_oneshots(self):
        units, caddy = build(INSTANCE, "lab.example.invalid", "10.0.0.28", 18443)
        for role in (
            "postgres",
            "api",
            "php-fpm",
            "frontend",
            "scheduler",
            "worker-general",
            "worker-hash-chain",
            "gateway",
        ):
            self.assertIn("ReadOnly=true", units[f"{PREFIX}-{role}.container"])
        publications = [
            line
            for content in units.values()
            for line in content.splitlines()
            if line.startswith("PublishPort=")
        ]
        self.assertEqual(publications, ["PublishPort=10.0.0.28:18443:8443"])
        self.assertIn("https://app.lab.example.invalid:8443", caddy)
        self.assertIn("https://api.lab.example.invalid:8443", caddy)
        self.assertIn(
            "SESSION_DOMAIN=.lab.example.invalid", units[f"{PREFIX}-php-fpm.container"]
        )
        self.assertNotIn(
            f"{PREFIX}-migrate.service", units[f"{PREFIX}-php-fpm.container"]
        )
        self.assertNotIn("[Install]", units[f"{PREFIX}-migrate.container"])
        self.assertNotIn("[Install]", units[f"{PREFIX}-secrets-init.container"])
        self.assertIn("Environment=SECPAL_POSTGRES_TLS_PROFILE=persistent-lab",
                      units[f"{PREFIX}-secrets-init.container"])
        self.assertIn("[Install]", units[f"{PREFIX}-gateway.container"])
        self.assertIn(
            f"{PREFIX}-postgres.volume", units[f"{PREFIX}-postgres.container"]
        )

    def test_restore_has_no_external_ingress_or_boot_activation(self):
        units, caddy = build(INSTANCE)
        self.assertIsNone(caddy)
        roles = {name.removeprefix(f"{PREFIX}-") for name in units}
        self.assertEqual(
            roles,
            {
                "api.container",
                "php-fpm.container",
                "postgres.container",
                "secrets-init.container",
                "application.network",
                "postgres.volume",
                "secrets.volume",
                "fpm-socket.volume",
                "private-storage.volume",
            },
        )
        self.assertIn("Internal=true", units[f"{PREFIX}-application.network"])
        self.assertIn(
            f"Network={PREFIX}-application.network", units[f"{PREFIX}-api.container"]
        )
        for content in units.values():
            self.assertNotIn("PublishPort=", content)
            self.assertNotIn("[Install]", content)

    def test_invalid_input_never_enters_unit_files(self):
        for host, address, port in (
            ("host\nExec=sh", "10.0.0.28", 18443),
            ("lab.example.invalid", "8.8.8.8", 18443),
            ("lab.example.invalid", "10.0.0.28", 443),
        ):
            with self.subTest(host=host, address=address, port=port), self.assertRaises(
                ValueError
            ):
                build(INSTANCE, host, address, port)

    def test_direct_oneshots_have_no_ci_wrapper_mount(self):
        for options in ((), ("lab.example.invalid", "10.0.0.28", 18443)):
            units, _ = build(INSTANCE, *options)
            for unit in units.values():
                self.assertNotIn("/run/secpal/quadlet-oneshot-entrypoint.sh", unit)
        units, _ = build(INSTANCE, "lab.example.invalid", "10.0.0.28", 18443)
        self.assertIn('Entrypoint=["php"]', units[f"{PREFIX}-migrate.container"])
        self.assertNotIn("--no-check-certificate", units[f"{PREFIX}-gateway.container"])


if __name__ == "__main__":
    unittest.main()
