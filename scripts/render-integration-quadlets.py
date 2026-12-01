#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Render and validate the closed integration Quadlet contract."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

sys.dont_write_bytecode = True

from integration_runtime_contract import (
    API_DIGEST,
    API_IMAGE, PHP_FPM_IMAGE, PHP_FPM_DIGEST,
    CONTAINER_LOG_DRIVER,
    CONTAINER_PIDS_LIMIT,
    CONTAINER_PODMAN_ARGS,
    CONTAINER_ROLES,
    CONTAINER_STOP_TIMEOUT,
    FRONTEND_DIGEST,
    FRONTEND_IMAGE,
    GATEWAY_HEALTH_FAILURE_SPEC,
    IDENTITY_ROOT_DIRECTORY,
    IDENTITY_ROOT_ROLES,
    IDENTITY_ROOT_VOLUME,
    INTERNAL_NETWORKS,
    POSTGRES_FIXTURE,
    TARGET_REQUIRED_ROLES,
    VOLUME_NAMES,
    health_lines,
    integration_execution_spec,
    role_spec, ROLE_STOP_SIGNALS,
    role_execution_spec,
    tmpfs_mounts,
)

INSTANCE_PATTERN = re.compile(r"[a-z0-9]{8,24}\Z")
SAFE_PATH_PATTERN = re.compile(r"/[A-Za-z0-9._@+/-]*\Z")
FAILURE_CASES = ("migration", "dependency", "health")
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}\Z")
APPLICATION_ROLES = (
    "migrate",
    "php-fpm",
    "worker-general",
    "worker-hash-chain",
    "scheduler",
)
DATABASE_STATE_ENVIRONMENT = {
    "CACHE_STORE": "database",
    "QUEUE_CONNECTION": "database",
    "SESSION_DRIVER": "database",
}


class ContractError(ValueError):
    """Raised when a rendered Quadlet contract is unsafe or incomplete."""


def section(name: str, lines: list[str]) -> str:
    return f"[{name}]\n" + "\n".join(lines) + "\n"


def unit_description(
    description: str,
    dependencies: list[str] | None = None,
    part_of: str | None = None,
    start_limited: bool = False,
) -> str:
    lines = [f"Description={description}"]
    if part_of:
        lines.append(f"PartOf={part_of}")
    if dependencies:
        joined = " ".join(dependencies)
        lines.extend((f"Requires={joined}", f"After={joined}"))
    if start_limited:
        lines.extend(("StartLimitIntervalSec=60", "StartLimitBurst=3"))
    return section("Unit", lines)


def common_container(instance: str, role: str, image: str) -> list[str]:
    contract = role_spec(role)
    return [
        f"ContainerName=secpal-int-{instance}-{role}",
        f"Image={image}",
        "Pull=never",
        f"User={contract.uid}",
        f"Group={contract.gid}",
        "ReadOnly=true",
        "ReadOnlyTmpfs=false",
        "DropCapability=all",
        "NoNewPrivileges=true",
        "RunInit=true",
        f"StopTimeout={CONTAINER_STOP_TIMEOUT}",
        *([f"StopSignal={ROLE_STOP_SIGNALS[role]}"] if role in ROLE_STOP_SIGNALS else []),
        f"LogDriver={CONTAINER_LOG_DRIVER}",
        f"PidsLimit={CONTAINER_PIDS_LIMIT}",
        *(f"PodmanArgs={argument}" for argument in CONTAINER_PODMAN_ARGS),
        "Label=org.secpal.integration=true",
        f"Label=org.secpal.integration.instance={instance}",
        f"Label=org.secpal.role={role}",
    ]


def service(restart: str = "on-failure") -> str:
    lines = [f"Restart={restart}", "TimeoutStartSec=180"]
    if restart != "no":
        lines.append("RestartSec=2")
    return section("Service", lines)


def network_lines(instance: str, role: str) -> list[str]:
    prefix = f"secpal-int-{instance}"
    return [
        "Network=none" if name == "none" else f"Network={prefix}-{name}.network"
        for name in role_spec(role).networks
    ]


def api_environment(port: int) -> list[str]:
    values = {
        "APP_DEBUG": "false",
        "APP_ENV": "local",
        "APP_NAME": "SecPal",
        "APP_URL": f"https://api.secpal.example.invalid:{port}",
        "CACHE_STORE": "database",
        "DB_CONNECTION": "pgsql",
        "DB_DATABASE": "secpal",
        "DB_HOST": "db.secpal.internal",
        "DB_PORT": "5432",
        "DB_USERNAME": "secpal_local",
        "FILESYSTEM_DISK": "local",
        "FRONTEND_URL": f"https://app.secpal.example.invalid:{port}",
        "LOG_CHANNEL": "stderr",
        "QUEUE_CONNECTION": "database",
        "SANCTUM_STATEFUL_DOMAINS": f"app.secpal.example.invalid:{port}",
        "CORS_ALLOWED_HEADERS": "Content-Type,Authorization,X-Requested-With,X-XSRF-TOKEN",
        "CORS_ALLOWED_METHODS": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
        "CORS_ALLOWED_ORIGINS": f"https://app.secpal.example.invalid:{port}",
        "CORS_SUPPORTS_CREDENTIALS": "true",
        "SESSION_DOMAIN": ".secpal.example.invalid",
        "SESSION_DRIVER": "database",
        "SESSION_HTTP_ONLY": "true",
        "SESSION_SAME_SITE": "lax",
        "SESSION_SECURE_COOKIE": "true",
        "TRUSTED_PROXIES": "REMOTE_ADDR",
    }
    return [f"Environment={name}={value}" for name, value in values.items()]


def validate_current_topology(
    instance: str, units: dict[str, str], *, synthetic_identity: bool = True
) -> None:
    """Reject active topology drift, including renamed Redis/Valkey services."""

    prefix = f"secpal-int-{instance}"
    expected_names = {
        *(f"{prefix}-{role}.container" for role in CONTAINER_ROLES),
        *(f"{prefix}-{name}.network" for name in INTERNAL_NETWORKS),
        *(f"{prefix}-{name}.volume" for name in VOLUME_NAMES
          if synthetic_identity or name != IDENTITY_ROOT_VOLUME),
        f"{prefix}.target",
    }
    if set(units) != expected_names:
        raise ContractError("active integration inventory differs from its closed contract")

    expected_dependencies = {
        "secrets-init": (),
        "postgres": ("secrets-init",),
        "migrate": ("postgres",),
        "php-fpm": ("migrate",),
        "api": ("php-fpm",),
        "worker-general": ("migrate",),
        "worker-hash-chain": ("migrate",),
        "scheduler": ("migrate",),
        "frontend": (),
        "gateway": ("api", "frontend"),
    }
    for role, predecessors in expected_dependencies.items():
        content = units[f"{prefix}-{role}.container"]
        requires = tuple(
            line.removeprefix("Requires=")
            for line in content.splitlines()
            if line.startswith("Requires=")
        )
        expected = (
            " ".join(f"{prefix}-{name}.service" for name in predecessors),
        ) if predecessors else ()
        if requires != expected:
            raise ContractError(f"active dependency contract differs for {role}")

    target = units[f"{prefix}.target"]
    target_requires = tuple(
        line.removeprefix("Requires=")
        for line in target.splitlines()
        if line.startswith("Requires=")
    )
    expected_target = " ".join(
        f"{prefix}-{role}.service" for role in TARGET_REQUIRED_ROLES
    )
    if target_requires != (expected_target,):
        raise ContractError("active target cardinality differs from its closed contract")

    backend_name = re.compile(r"(?:^|[-_./:@])(?:redis|valkey)(?:$|[-_./:@])", re.I)
    for unit_name, content in units.items():
        for line in content.splitlines():
            field, separator, value = line.partition("=")
            if not separator:
                continue
            if field in {"Image", "NetworkAlias", "HealthCmd", "Requires", "After"}:
                if backend_name.search(value):
                    raise ContractError(
                        f"active integration backend path is forbidden: {unit_name}"
                    )
            if field == "Environment":
                name, environment_separator, environment_value = value.partition("=")
                if (
                    not environment_separator
                    or name.upper().startswith(("REDIS_", "VALKEY_"))
                    or backend_name.search(environment_value)
                ):
                    raise ContractError(
                        f"active integration backend environment is forbidden: {unit_name}"
                    )

    for role in APPLICATION_ROLES:
        content = units[f"{prefix}-{role}.container"]
        environment = dict(
            line.removeprefix("Environment=").split("=", 1)
            for line in content.splitlines()
            if line.startswith("Environment=")
        )
        for name, value in DATABASE_STATE_ENVIRONMENT.items():
            if environment.get(name) != value:
                raise ContractError(
                    f"{role} does not use the database-backed {name} contract"
                )


def cloud_image_reference(label: str, digest: str) -> str:
    if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", label) is None:
        raise ContractError("cloud image label is outside the closed contract")
    if DIGEST_PATTERN.fullmatch(digest) is None:
        raise ContractError("cloud image digest is outside the closed contract")
    return f"localhost/secpal-ci-{label}@{digest}"


def health_lines_for_runtime(role: str, cloud: bool) -> tuple[str, ...]:
    lines = health_lines(role)
    if cloud and role in {"api", "php-fpm"}:
        return ("HealthCmd=CMD " + role_spec(role).health.command, *lines[1:])
    return lines


def cloud_oneshot_execution_lines(role: str) -> tuple[str, ...]:
    if role == "secrets-init":
        return (
            'Entrypoint=["/bin/sh","/run/secpal/init-local-secrets.sh"]',
        )
    raise ContractError("cloud one-shot role is outside the closed contract")


def api_container(
    instance: str,
    port: int,
    fixture_root: Path,
    role: str,
    failure_case: str | None = None,
    *,
    image: str = PHP_FPM_IMAGE,
    cloud: bool = False,
    synthetic_identity: bool = True,
) -> str:
    prefix = f"secpal-int-{instance}"
    dependencies = [f"{prefix}-migrate.service"] if role != "migrate" else [
        f"{prefix}-postgres.service",
    ]
    lines = common_container(instance, role, image)
    lines.extend(api_environment(port))
    execution = (
        integration_execution_spec(role, failure_case, cloud=cloud)
        if synthetic_identity else role_execution_spec(role, failure_case)
    )
    if execution is None:
        raise ContractError("API role execution contract is missing")
    oneshot = role == "migrate"
    if synthetic_identity and role in IDENTITY_ROOT_ROLES:
        lines.extend((
            f"Environment=GLOBAL_IDENTITY_ROOT_DIRECTORY={IDENTITY_ROOT_DIRECTORY}",
            f"Volume={prefix}-{IDENTITY_ROOT_VOLUME}.volume:{IDENTITY_ROOT_DIRECTORY}:ro",
        ))
    lines.extend(
        (
            *execution.quadlet_lines(),
            f"Mount=type=bind,source={fixture_root}/assets/phase-b-runtime-probe.php,target=/run/secpal/phase-b-runtime-probe.php,ro=true",
            f"Volume={prefix}-secrets.volume:/run/secpal/secrets:ro",
            f"Mount=type=bind,source={fixture_root}/assets/production-secret-bootstrap.php,target=/run/secpal/bootstrap/production-secret-bootstrap.php,ro=true",
            f"Mount=type=bind,source={fixture_root}/assets/99-secpal-secrets.ini,target=/usr/local/etc/php/conf.d/99-secpal-secrets.ini,ro=true",
            f"Volume={prefix}-private-storage.volume:/app/storage/app/private",
            *tmpfs_mounts(role),
        )
    )
    if role == "php-fpm":
        lines.extend((
            f"Volume={prefix}-fpm-socket.volume:/run/secpal-fpm:rw,z,U",
            f"Mount=type=bind,source={fixture_root}/assets/zz-fpm-session.conf,target=/usr/local/etc/php-fpm.d/zz-secpal-deployment.conf,ro=true",
        ))
    if oneshot:
        if cloud:
            lines.append("PodmanArgs=--rm=false")
        lines.append(
            f"Mount=type=bind,source={fixture_root}/assets/quadlet-oneshot-entrypoint.sh,target=/run/secpal/quadlet-oneshot-entrypoint.sh,ro=true"
        )
    lines.extend(network_lines(instance, role))
    lines.append(f"NetworkAlias={role}")
    if role_spec(role).health is not None:
        lines.extend(health_lines_for_runtime(role, cloud))
    service_lines = ["Restart=no", "TimeoutStartSec=180"] if oneshot else [
        "Restart=on-failure",
        "RestartSec=2",
        "TimeoutStartSec=180",
    ]
    if oneshot:
        service_lines.extend(("Type=oneshot", "RemainAfterExit=yes"))
    return unit_description(
        f"SecPal integration {role} ({instance})",
        dependencies,
        f"{prefix}.target",
        not oneshot,
    ) + section("Container", lines) + section("Service", service_lines)


def nginx_container(instance: str, fixture_root: Path, image: str, cloud: bool = False) -> str:
    prefix = f"secpal-int-{instance}"
    lines = common_container(instance, "api", image)
    lines.extend((
        *role_execution_spec("api").quadlet_lines(),
        f"Volume={prefix}-fpm-socket.volume:/run/secpal-fpm:ro,z",
        *tmpfs_mounts("api"), *network_lines(instance, "api"),
        "NetworkAlias=api", *health_lines_for_runtime("api", cloud),
    ))
    return unit_description(f"SecPal integration API HTTP ({instance})", [f"{prefix}-php-fpm.service"], f"{prefix}.target {prefix}-php-fpm.service", True) + section("Container", lines) + service()


def build_units(
    instance: str,
    port: int,
    fixture_root: Path,
    failure_case: str | None = None,
    cloud_gateway_digest: str | None = None,
    *,
    synthetic_identity: bool = True,
) -> dict[str, str]:
    if failure_case is not None and failure_case not in FAILURE_CASES:
        raise ContractError("unsupported failure profile")
    prefix = f"secpal-int-{instance}"
    cloud = cloud_gateway_digest is not None
    if cloud and DIGEST_PATTERN.fullmatch(cloud_gateway_digest) is None:
        raise ContractError("cloud gateway digest is outside the closed contract")
    api_image = cloud_image_reference("api", API_DIGEST) if cloud else API_IMAGE
    php_image = cloud_image_reference("php-fpm", PHP_FPM_DIGEST) if cloud else PHP_FPM_IMAGE
    frontend_image = (
        cloud_image_reference("frontend", FRONTEND_DIGEST)
        if cloud
        else FRONTEND_IMAGE
    )
    postgres_image = (
        cloud_image_reference("postgres", POSTGRES_FIXTURE.image.rsplit("@", 1)[1])
        if cloud
        else POSTGRES_FIXTURE.image
    )
    labels = [
        "Label=org.secpal.integration=true",
        f"Label=org.secpal.integration.instance={instance}",
    ]
    units: dict[str, str] = {}

    for name in INTERNAL_NETWORKS:
        network_section = [f"NetworkName={prefix}-{name}", *labels]
        network_section.append("Internal=true")
        units[f"{prefix}-{name}.network"] = unit_description(
            f"SecPal integration {name} network ({instance})",
            part_of=f"{prefix}.target",
        ) + section("Network", network_section)

    for name in VOLUME_NAMES:
        if name == IDENTITY_ROOT_VOLUME and not synthetic_identity:
            continue
        units[f"{prefix}-{name}.volume"] = unit_description(
            f"SecPal integration {name} volume ({instance})",
            part_of=f"{prefix}.target",
        ) + section("Volume", [f"VolumeName={prefix}-{name}", *labels])

    secret_dependencies: list[str] = []
    secret_lines = common_container(instance, "secrets-init", php_image)
    secret_execution = role_execution_spec("secrets-init")
    if secret_execution is None:
        raise ContractError("secret initialization execution contract is missing")
    secret_lines.extend(
        (
            "AddCapability=CHOWN FOWNER",
            *(
                cloud_oneshot_execution_lines("secrets-init")
                if cloud
                else secret_execution.quadlet_lines()
            ),
            "Environment=SECPAL_API_UID=10001",
            "Environment=SECPAL_API_GID=10001",
            "Environment=SECPAL_POSTGRES_UID=999",
            "Environment=SECPAL_SECRET_DIR=/run/secpal-secrets",
            f"Environment=SECPAL_POSTGRES_DATA_DIR={POSTGRES_FIXTURE.data_directory}",
            "Environment=SECPAL_PRIVATE_STORAGE_DIR=/mnt/secpal-private-storage",
            f"Mount=type=bind,source={fixture_root}/assets/init-local-secrets.sh,target=/run/secpal/init-local-secrets.sh,ro=true",
            f"Mount=type=bind,source={fixture_root}/assets/quadlet-oneshot-entrypoint.sh,target=/run/secpal/quadlet-oneshot-entrypoint.sh,ro=true",
            f"Volume={prefix}-secrets.volume:/run/secpal-secrets",
            f"Volume={prefix}-postgres.volume:{POSTGRES_FIXTURE.volume_target}",
            f"Volume={prefix}-private-storage.volume:/mnt/secpal-private-storage",
            *((
                f"Environment=SECPAL_FIXTURE_IDENTITY_ROOTS={IDENTITY_ROOT_DIRECTORY}",
                f"Volume={prefix}-{IDENTITY_ROOT_VOLUME}.volume:{IDENTITY_ROOT_DIRECTORY}",
            ) if synthetic_identity else ()),
            *tmpfs_mounts("secrets-init"),
            *network_lines(instance, "secrets-init"),
        )
    )
    if cloud:
        secret_lines.append("PodmanArgs=--rm=false")
    units[f"{prefix}-secrets-init.container"] = (
        unit_description(
            f"SecPal integration secret initialization ({instance})",
            secret_dependencies,
            f"{prefix}.target",
        )
        + section("Container", secret_lines)
        + section("Service", ["Type=oneshot", "RemainAfterExit=yes", "Restart=no", "TimeoutStartSec=60"])
    )

    postgres_lines = common_container(instance, "postgres", postgres_image)
    postgres_lines.extend(
        (
            "Environment=POSTGRES_DB=secpal",
            "Environment=POSTGRES_USER=secpal_local",
            "Environment=POSTGRES_PASSWORD_FILE=/run/secpal-secrets/postgres-password",
            f"Volume={prefix}-secrets.volume:/run/secpal-secrets:ro",
            f"Volume={prefix}-postgres.volume:{POSTGRES_FIXTURE.volume_target}",
            *tmpfs_mounts("postgres"),
            *network_lines(instance, "postgres"),
            "NetworkAlias=postgres",
            "NetworkAlias=db.secpal.internal",
            "Exec=postgres -c ssl=on -c ssl_cert_file=/run/secpal-secrets/postgresql/server.crt -c ssl_key_file=/run/secpal-secrets/postgresql/server.key -c password_encryption=scram-sha-256 -c hba_file=/run/secpal-secrets/postgresql/pg_hba.conf",
            *health_lines("postgres"),
        )
    )
    if failure_case == "dependency":
        dependency_execution = role_execution_spec("postgres", failure_case)
        if dependency_execution is None:
            raise ContractError("dependency failure execution contract is missing")
        postgres_lines.extend(dependency_execution.quadlet_lines())
    units[f"{prefix}-postgres.container"] = (
        unit_description(
            f"SecPal integration PostgreSQL ({instance})",
            [f"{prefix}-secrets-init.service"],
            f"{prefix}.target",
            True,
        )
        + section("Container", postgres_lines)
        + service("no" if failure_case == "dependency" else "on-failure")
    )

    units[f"{prefix}-migrate.container"] = api_container(
        instance,
        port,
        fixture_root,
        "migrate",
        failure_case,
        image=php_image,
        cloud=cloud,
        synthetic_identity=synthetic_identity,
    )
    units[f"{prefix}-php-fpm.container"] = api_container(
        instance, port, fixture_root, "php-fpm", image=php_image, cloud=cloud,
        synthetic_identity=synthetic_identity,
    )
    units[f"{prefix}-api.container"] = nginx_container(instance, fixture_root, api_image, cloud)
    units[f"{prefix}-worker-general.container"] = api_container(
        instance,
        port,
        fixture_root,
        "worker-general",
        image=php_image,
        cloud=cloud,
        synthetic_identity=synthetic_identity,
    )
    units[f"{prefix}-worker-hash-chain.container"] = api_container(
        instance,
        port,
        fixture_root,
        "worker-hash-chain",
        image=php_image,
        cloud=cloud,
    )
    units[f"{prefix}-scheduler.container"] = api_container(
        instance,
        port,
        fixture_root,
        "scheduler",
        image=php_image,
        cloud=cloud,
    )

    frontend_lines = common_container(instance, "frontend", frontend_image)
    frontend_lines.extend(
        (
            f"Environment=SECPAL_API_URL=https://api.secpal.example.invalid:{port}",
            *tmpfs_mounts("frontend"),
            *network_lines(instance, "frontend"),
            "NetworkAlias=frontend",
            *health_lines("frontend"),
        )
    )
    units[f"{prefix}-frontend.container"] = (
        unit_description(
            f"SecPal integration frontend ({instance})",
            part_of=f"{prefix}.target",
            start_limited=True,
        )
        + section("Container", frontend_lines)
        + service()
    )

    gateway_image = (
        cloud_image_reference(f"gateway-{instance}", cloud_gateway_digest)
        if cloud_gateway_digest is not None
        else f"localhost/secpal-integration-gateway-{instance}:2.10.2"
    )
    gateway_health = (
        GATEWAY_HEALTH_FAILURE_SPEC
        if failure_case == "health"
        else role_spec("gateway").health
    )
    if gateway_health is None:
        raise ContractError("gateway health contract is missing")
    gateway_lines = common_container(instance, "gateway", gateway_image)
    gateway_lines.extend(
        (
            "Environment=HOME=/config",
            "Environment=XDG_CONFIG_HOME=/config",
            "Environment=XDG_DATA_HOME=/data",
            f"Mount=type=bind,source={fixture_root}/assets/Caddyfile,target=/etc/caddy/Caddyfile,ro=true",
            *tmpfs_mounts("gateway"),
            *network_lines(instance, "gateway"),
            "NetworkAlias=gateway",
            f"PublishPort=127.0.0.1:{port}:8443",
            "AddHost=app.secpal.example.invalid:127.0.0.1",
            *gateway_health.quadlet_lines(),
        )
    )
    units[f"{prefix}-gateway.container"] = (
        unit_description(
            f"SecPal integration gateway fixture ({instance})",
            [f"{prefix}-api.service", f"{prefix}-frontend.service"],
            f"{prefix}.target",
            True,
        )
        + section("Container", gateway_lines)
        + service("no" if failure_case == "health" else "on-failure")
    )

    target_dependencies = [
        f"{prefix}-{role}.service" for role in TARGET_REQUIRED_ROLES
    ]
    units[f"{prefix}.target"] = unit_description(
        f"SecPal rootless Podman integration fixture ({instance})",
        target_dependencies,
    ) + section("Install", ["WantedBy=default.target"])
    validate_current_topology(instance, units, synthetic_identity=synthetic_identity)
    return units


def validate_instance(value: str) -> str:
    if not INSTANCE_PATTERN.fullmatch(value):
        raise ContractError("instance must be 8-24 lowercase ASCII letters or digits")
    return value


def validate_port(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise ContractError("port must be an integer from 1024 through 65535")
    port = int(value)
    if not 1024 <= port <= 65535:
        raise ContractError("port must be an integer from 1024 through 65535")
    return port


def validate_fixture_root(value: str) -> Path:
    if not SAFE_PATH_PATTERN.fullmatch(value):
        raise ContractError(
            "fixture root must use a safe ASCII path without whitespace or Quadlet delimiters"
        )
    path = Path(value)
    if not path.is_absolute() or not path.is_dir() or path.is_symlink():
        raise ContractError("fixture root must be an existing canonical absolute directory")
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise ContractError("fixture root must be canonical and contain no symlink component")
    return path


def validate_directory(
    path: Path,
    expected: dict[str, str],
    require_root_owned: bool,
    allow_unrelated: bool,
) -> None:
    if not path.is_absolute() or not path.is_dir() or path.is_symlink():
        raise ContractError("unit directory must be an existing absolute non-symlink directory")
    actual_paths = list(path.iterdir())
    actual_names = {item.name for item in actual_paths}
    if not set(expected) <= actual_names or (not allow_unrelated and actual_names != set(expected)):
        raise ContractError("unit directory is incomplete or contains an unreviewed entry")
    selected_paths = actual_paths if not allow_unrelated else [path / name for name in expected]
    for item in selected_paths:
        metadata = item.lstat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o644:
            raise ContractError(f"unsafe unit file metadata: {item.name}")
        if require_root_owned and (metadata.st_uid != 0 or metadata.st_gid != 0):
            raise ContractError(f"active unit is not root-owned: {item.name}")
        if item.read_text(encoding="utf-8") != expected[item.name]:
            raise ContractError(f"unit content differs from the reviewed contract: {item.name}")


def render(output: Path, fixture_root: Path, expected: dict[str, str]) -> None:
    if (
        not output.is_absolute()
        or output.exists()
        or output.resolve(strict=False) != output
        or fixture_root not in output.parents
        or not output.parent.is_dir()
        or output.parent.is_symlink()
        or output.parent.resolve(strict=True) != output.parent
    ):
        raise ContractError("output must be a canonical new directory inside the fixture root")
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    try:
        os.chmod(staging, 0o700)
        for name, content in expected.items():
            destination = staging / name
            destination.write_text(content, encoding="utf-8")
            destination.chmod(0o644)
        staging.rename(output)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    subparsers = root.add_subparsers(dest="action", required=True)
    for action in ("render", "validate"):
        command = subparsers.add_parser(action)
        command.add_argument("--instance", required=True)
        command.add_argument("--port", required=True)
        command.add_argument("--fixture-root", required=True)
        command.add_argument("--failure-case", choices=FAILURE_CASES)
        command.add_argument("--cloud-gateway-digest")
        if action == "render":
            command.add_argument("--output", required=True)
        else:
            command.add_argument("--input", required=True)
            command.add_argument("--require-root-owned", action="store_true")
            command.add_argument("--allow-unrelated", action="store_true")
    return root


def main() -> int:
    arguments = parser().parse_args()
    try:
        instance = validate_instance(arguments.instance)
        port = validate_port(arguments.port)
        fixture_root = validate_fixture_root(arguments.fixture_root)
        expected = build_units(
            instance,
            port,
            fixture_root,
            arguments.failure_case,
            arguments.cloud_gateway_digest,
        )
        if arguments.action == "render":
            render(Path(arguments.output), fixture_root, expected)
        else:
            validate_directory(
                Path(arguments.input),
                expected,
                arguments.require_root_owned,
                arguments.allow_unrelated,
            )
    except (ContractError, OSError, UnicodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
