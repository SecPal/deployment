#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

"""Immutable product images and role contracts shared by production and integration."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import shlex
from types import MappingProxyType
from typing import Mapping


API_DIGEST = "sha256:d801509d2c7cb4d5ab78314484560b19261548395c71361cf1d7f3edcaf6ec69"
API_IMAGE = "ghcr.io/secpal/api@" + API_DIGEST
API_SOURCE_COMMIT = "73bc8d6f46170a772e533ee615075b4f16574045"
PHP_FPM_DIGEST = "sha256:631d86bd421103b6e2ab82fe71a5372b4ce849fb04ab58f26768e1d17cf4061e"
PHP_FPM_IMAGE = "ghcr.io/secpal/api@" + PHP_FPM_DIGEST
API_PAIR_DIGEST = "sha256:e278d615aecdbc37e03af74fe6f7ca862989403fe075edea1edbcdc2e8316ef6"
API_PAIR_IMAGE = "ghcr.io/secpal/api@" + API_PAIR_DIGEST
API_VEX_EXPIRES_AT = "2026-12-02T12:00:00Z"
FPM_SOCKET_VOLUME = "secpal-fpm"
FPM_SOCKET_DIRECTORY = "/run/secpal-fpm"
FPM_START_COMMAND = "chmod 0700 /run/secpal-fpm && exec php-fpm --nodaemonize"
FRONTEND_DIGEST = "sha256:6954ee63a157b15d36c64ba6e6b679ae5afed476c9f4325e8430338c049234b9"
FRONTEND_IMAGE = "ghcr.io/secpal/frontend@" + FRONTEND_DIGEST
FRONTEND_SOURCE_COMMIT = "f120d994fd2546486f9bee16557f752c2c841b0b"
LAB_FRONTEND_DIGEST = "sha256:6954ee63a157b15d36c64ba6e6b679ae5afed476c9f4325e8430338c049234b9"
LAB_FRONTEND_SOURCE_COMMIT = "f120d994fd2546486f9bee16557f752c2c841b0b"
LAB_FRONTEND_TRANSPORT = "oci-archive-v1"


@dataclass(frozen=True)
class PostgresFixtureIdentity:
    """One immutable authority for the active disposable PostgreSQL fixture."""

    major: int
    version: str
    image: str
    platform_digests: Mapping[str, str]
    source: str
    data_directory: str
    volume_target: str

    def __post_init__(self) -> None:
        digest = r"sha256:[0-9a-f]{64}"
        if (
            self.major != 18
            or re.fullmatch(rf"{self.major}\.[1-9][0-9]*", self.version) is None
            or re.fullmatch(rf"docker\.io/library/postgres@{digest}", self.image)
            is None
            or set(self.platform_digests) != {"linux/amd64", "linux/arm64"}
            or any(
                re.fullmatch(digest, value) is None
                for value in self.platform_digests.values()
            )
            or re.fullmatch(
                rf"https://github\.com/docker-library/postgres\.git#[0-9a-f]{{40}}:"
                rf"{self.major}/bookworm",
                self.source,
            )
            is None
            or self.data_directory != f"/var/lib/postgresql/{self.major}/docker"
            or self.volume_target != "/var/lib/postgresql"
        ):
            raise ValueError("invalid canonical PostgreSQL integration fixture")


POSTGRES_FIXTURE = PostgresFixtureIdentity(
    major=18,
    version="18.6",
    image="docker.io/library/postgres@sha256:1c59e2c3c818eaa0f0628f695b36e7c9e362d6b219b36a54a32df645cbd7e1af",
    platform_digests=MappingProxyType(
        {
            "linux/amd64": "sha256:a10c981235b4f635e65df0cfb66a5598064628128505dbc6a3ed4ca303717521",
            "linux/arm64": "sha256:4d155aa3f2c2cc1838bb70e81396f76373ec7275ec9ce9cf32873cd677c9a992",
        }
    ),
    source=(
        "https://github.com/docker-library/postgres.git#"
        "e00e1bd34ec5c8a8e7ad89b273b3d42efaf6d5bc:18/bookworm"
    ),
    data_directory="/var/lib/postgresql/18/docker",
    volume_target="/var/lib/postgresql",
)
INTERNAL_NETWORKS = ("application", "edge")
IDENTITY_ROOT_VOLUME = "global-identity-roots"
IDENTITY_ROOT_DIRECTORY = "/run/secpal/global-identity-roots"
IDENTITY_ROOT_ROLES = ("migrate", "php-fpm", "worker-general")
IDENTITY_FIXTURE_MIGRATION = (
    "php artisan migrate --force && exec php artisan identity:bootstrap integration-fixture 1 --force"
)
VOLUME_NAMES = ("secrets", "private-storage", "postgres", "fpm-socket", IDENTITY_ROOT_VOLUME)
PRIVATE_STORAGE_MODE = 0o640
CONTAINER_PIDS_LIMIT = 512
CONTAINER_STOP_TIMEOUT = 30
CONTAINER_LOG_DRIVER = "journald"
CONTAINER_PODMAN_ARGS = (
    "--http-proxy=false",
    "--pid=private",
    "--ipc=private",
    "--uts=private",
)
PROXY_ENVIRONMENT_NAMES = frozenset(
    {
        "ALL_PROXY",
        "FTP_PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "all_proxy",
        "ftp_proxy",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    }
)


@dataclass(frozen=True)
class PodmanVersion:
    """Normalized Podman release with SemVer-compatible prerelease ordering."""

    release: tuple[int, int, int]
    prerelease: tuple[tuple[int, int | str], ...] | None

    def ordering_key(
        self,
    ) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
        return (
            *self.release,
            1 if self.prerelease is None else 0,
            self.prerelease or (),
        )


def parse_podman_version(value: object) -> PodmanVersion:
    """Parse release/prerelease identity while ignoring build metadata."""

    match = re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
        r"(?:(?:-|~)([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?"
        r"(?:\+([0-9A-Za-z]+(?:[.+-][0-9A-Za-z]+)*))?",
        str(value),
    )
    if match is None:
        raise ValueError("malformed Podman version")
    prerelease_text = match.group(4)
    prerelease = None
    if prerelease_text is not None:
        fragments = re.findall(r"[A-Za-z]+|[0-9]+", prerelease_text)
        if (
            not fragments
            or "".join(fragments) != re.sub(r"[.-]", "", prerelease_text)
        ):
            raise ValueError("malformed Podman prerelease")
        prerelease = tuple(
            (0, int(fragment)) if fragment.isdecimal() else (1, fragment.lower())
            for fragment in fragments
        )
    return PodmanVersion(
        tuple(int(match.group(index)) for index in (1, 2, 3)),
        prerelease,
    )


MINIMUM_PODMAN_VERSION = PodmanVersion((5, 4, 2), None)
MAXIMUM_PODMAN_VERSION = PodmanVersion((6, 0, 0), None)


def podman_version_supported(value: object) -> bool:
    try:
        version = parse_podman_version(value)
    except ValueError:
        return False
    return (
        MINIMUM_PODMAN_VERSION.ordering_key()
        <= version.ordering_key()
        < MAXIMUM_PODMAN_VERSION.ordering_key()
    )


def podman_versions_compatible(left: object, right: object) -> bool:
    try:
        return parse_podman_version(left) == parse_podman_version(right)
    except ValueError:
        return False


@dataclass(frozen=True)
class TmpfsSpec:
    """Effective tmpfs semantics that must survive Quadlet generation."""

    size: int
    mode: int
    noexec: bool = True

    def __post_init__(self) -> None:
        if self.size <= 0 or self.mode < 0 or self.mode > 0o7777:
            raise ValueError("invalid immutable tmpfs contract")

    def quadlet_mount(self, destination: str) -> str:
        if self.size % (1024 * 1024):
            raise ValueError("Quadlet tmpfs size must use whole mebibytes")
        options = (
            f"Mount=type=tmpfs,destination={destination},"
            f"tmpfs-size={self.size // (1024 * 1024)}m,"
            f"tmpfs-mode={self.mode:04o},U=true,nosuid=true,nodev=true"
        )
        return options + (",noexec=true" if self.noexec else "")


@dataclass(frozen=True)
class HealthSpec:
    """Closed health and systemd-readiness contract for one runtime role."""

    command: str
    interval_seconds: int
    timeout_seconds: int
    retries: int
    start_period_seconds: int

    def __post_init__(self) -> None:
        if (
            not self.command
            or min(
                self.interval_seconds,
                self.timeout_seconds,
                self.retries,
                self.start_period_seconds,
            )
            <= 0
        ):
            raise ValueError("invalid immutable health contract")

    def quadlet_lines(self) -> tuple[str, ...]:
        return (
            f"HealthCmd={self.command}",
            f"HealthInterval={self.interval_seconds}s",
            f"HealthTimeout={self.timeout_seconds}s",
            f"HealthRetries={self.retries}",
            f"HealthStartPeriod={self.start_period_seconds}s",
            "HealthOnFailure=kill",
            "Notify=healthy",
        )


HAPROXY_IMAGE = "docker.io/library/haproxy@sha256:5ddf08c89c95a311f4bfb761d74016597fdca76ecfcdf169ed1bab117f3da1ea"
HAPROXY_CONFIG = "/usr/local/etc/haproxy/haproxy.cfg"
GATEWAY_MOUNTS = (
    ("haproxy.cfg", HAPROXY_CONFIG),
    ("viewer.pem", "/run/secpal-viewer/viewer.pem"),
    ("integration-gateway-health.sh", "/run/secpal/gateway-health.sh"),
)
GATEWAY_HEALTH_FAILURE_SPEC = HealthSpec("/bin/false", 1, 5, 1, 5)


@dataclass(frozen=True)
class ExecutionSpec:
    """Exact process override; omitted fields retain the verified image default."""

    entrypoint: tuple[str, ...] | None
    command: tuple[str, ...] | None

    def __post_init__(self) -> None:
        tokens = (*(self.entrypoint or ()), *(self.command or ()))
        if (
            not tokens
            or any(
                not isinstance(token, str)
                or (re.fullmatch(r"[A-Za-z0-9_./,:=-]+", token) is None and token not in {FPM_START_COMMAND, IDENTITY_FIXTURE_MIGRATION, "daemon off;"})
                for token in tokens
            )
        ):
            raise ValueError("invalid immutable execution contract")

    def quadlet_lines(self) -> tuple[str, ...]:
        lines: list[str] = []
        if self.entrypoint is not None:
            encoded = json.dumps(self.entrypoint, separators=(",", ":"))
            lines.append(f"Entrypoint={encoded}")
        if self.command is not None:
            lines.append(f"Exec={shlex.join(self.command)}")
        return tuple(lines)


_api_entrypoint = ("docker-php-entrypoint",)
ROLE_EXECUTION_SPECS: Mapping[str, ExecutionSpec] = MappingProxyType(
    {
        "secrets-init": ExecutionSpec(
            ("/bin/sh", "/run/secpal/quadlet-oneshot-entrypoint.sh"),
            ("/bin/sh", "/run/secpal/init-local-secrets.sh"),
        ),
        "migrate": ExecutionSpec(
            ("/bin/sh", "/run/secpal/quadlet-oneshot-entrypoint.sh"),
            (
                "php",
                "artisan",
                "migrate",
                "--force",
            ),
        ),
        "gateway": ExecutionSpec(
            ("/usr/local/sbin/haproxy",), ("-W", "-db", "-f", HAPROXY_CONFIG),
        ),
        "api": ExecutionSpec(("nginx",), ("-g", "daemon off;")),
        "php-fpm": ExecutionSpec(("/bin/sh", "-c"), (FPM_START_COMMAND,)),
        "worker-general": ExecutionSpec(
            _api_entrypoint,
            (
                "php",
                "artisan",
                "queue:work",
                "--queue=merkle,opentimestamp,default",
                "--sleep=1",
                "--tries=3",
                "--timeout=90",
            ),
        ),
        "worker-hash-chain": ExecutionSpec(
            _api_entrypoint,
            (
                "php",
                "artisan",
                "queue:work",
                "--queue=activity-hash-chain",
                "--sleep=1",
                "--tries=3",
                "--timeout=90",
            ),
        ),
        "scheduler": ExecutionSpec(
            _api_entrypoint,
            ("php", "artisan", "schedule:work"),
        ),
    }
)
MIGRATION_FAILURE_EXECUTION_SPEC = ExecutionSpec(
    ("/bin/sh", "/run/secpal/quadlet-oneshot-entrypoint.sh"),
    ("/bin/false",),
)
DEPENDENCY_FAILURE_EXECUTION_SPEC = ExecutionSpec(None, ("/bin/false",))


ROLE_STOP_SIGNALS = MappingProxyType({
    "api": "SIGQUIT", "php-fpm": "SIGQUIT", "migrate": "SIGTERM",
    "worker-general": "SIGTERM", "worker-hash-chain": "SIGTERM", "scheduler": "SIGTERM",
})


@dataclass(frozen=True)
class RoleSpec:
    uid: int
    gid: int
    networks: tuple[str, ...]
    tmpfs: Mapping[str, TmpfsSpec]
    health: HealthSpec | None = None


def _tmpfs(
    *entries: tuple[str, int, int, bool],
) -> Mapping[str, TmpfsSpec]:
    return MappingProxyType(
        {
            destination: TmpfsSpec(size_mib * 1024 * 1024, mode, noexec)
            for destination, size_mib, mode, noexec in entries
        }
    )


_api_tmpfs = _tmpfs(
    ("/tmp", 32, 0o700, True),
    ("/app/storage/app/public", 32, 0o750, False),
    ("/app/storage/framework/cache/data", 32, 0o750, True),
    ("/app/storage/framework/sessions", 32, 0o750, True),
    ("/app/storage/framework/views", 32, 0o750, True),
    ("/app/storage/logs", 32, 0o750, True),
    ("/app/bootstrap/cache", 16, 0o750, True),
)

ROLE_SPECS: Mapping[str, RoleSpec] = MappingProxyType(
    {
        "secrets-init": RoleSpec(
            0, 0, ("none",), _tmpfs(("/tmp", 16, 0o700, True))
        ),
        "postgres": RoleSpec(
            999,
            999,
            ("application",),
            _tmpfs(
                ("/tmp", 32, 0o700, True),
                ("/run/postgresql", 16, 0o750, True),
            ),
            HealthSpec(
                "pg_isready -U secpal_local -d secpal", 5, 3, 20, 10
            ),
        ),
        "migrate": RoleSpec(10001, 10001, ("application",), _api_tmpfs),
        "api": RoleSpec(
            10001,
            10001,
            ("edge",),
            _tmpfs(("/tmp", 32, 0o700, True)),
            HealthSpec("/usr/local/bin/secpal-http-live", 10, 5, 12, 15),
        ),
        "php-fpm": RoleSpec(
            10001, 10001, ("application",), _api_tmpfs,
            HealthSpec("php /usr/local/bin/secpal-fpm-live.php", 10, 5, 12, 15),
        ),
        "worker-general": RoleSpec(10001, 10001, ("application",), _api_tmpfs),
        "worker-hash-chain": RoleSpec(
            10001, 10001, ("application",), _api_tmpfs
        ),
        "scheduler": RoleSpec(10001, 10001, ("application",), _api_tmpfs),
        "frontend": RoleSpec(
            101,
            101,
            ("edge",),
            _tmpfs(("/tmp", 32, 0o700, True)),
            HealthSpec(
                "curl --fail --silent --show-error --max-time 3 "
                "http://127.0.0.1:8080/health/live",
                10,
                5,
                12,
                5,
            ),
        ),
        "gateway": RoleSpec(
            99,
            99,
            ("edge",),
            _tmpfs(("/tmp", 16, 0o700, True)),
            HealthSpec("/bin/bash /run/secpal/gateway-health.sh", 10, 5, 12, 5),
        ),
    }
)

CONTAINER_ROLES = (
    "secrets-init",
    "postgres",
    "migrate",
    "api",
    "php-fpm",
    "worker-general",
    "worker-hash-chain",
    "scheduler",
    "frontend",
    "gateway",
)
if tuple(ROLE_SPECS) != CONTAINER_ROLES:
    raise ValueError("active integration role inventory differs from its closed contract")
TARGET_REQUIRED_ROLES = (
    "gateway",
    "worker-general",
    "worker-hash-chain",
    "scheduler",
)
REQUIRED_CONTAINER_UIDS = frozenset(spec.uid for spec in ROLE_SPECS.values())
REQUIRED_CONTAINER_GIDS = frozenset(spec.gid for spec in ROLE_SPECS.values())


def role_spec(role: str) -> RoleSpec:
    try:
        return ROLE_SPECS[role]
    except KeyError as error:
        raise ValueError(f"unknown integration role: {role}") from error


def role_execution_spec(
    role: str, failure_case: str | None = None
) -> ExecutionSpec | None:
    """Return only repository-defined overrides, never copied image defaults."""

    if role == "migrate" and failure_case == "migration":
        return MIGRATION_FAILURE_EXECUTION_SPEC
    if role == "postgres" and failure_case == "dependency":
        return DEPENDENCY_FAILURE_EXECUTION_SPEC
    return ROLE_EXECUTION_SPECS.get(role)


def integration_execution_spec(
    role: str, failure_case: str | None = None, *, cloud: bool = False
) -> ExecutionSpec | None:
    if role == "migrate" and failure_case != "migration":
        entrypoint = ("/bin/sh", "-c") if cloud else (
            "/bin/sh", "/run/secpal/quadlet-oneshot-entrypoint.sh", "/bin/sh", "-c"
        )
        return ExecutionSpec(entrypoint, (IDENTITY_FIXTURE_MIGRATION,))
    return role_execution_spec(role, failure_case)


def tmpfs_mounts(role: str) -> list[str]:
    return [
        spec.quadlet_mount(destination)
        for destination, spec in role_spec(role).tmpfs.items()
    ]


def health_lines(role: str) -> tuple[str, ...]:
    health = role_spec(role).health
    if health is None:
        raise ValueError(f"role has no health contract: {role}")
    return health.quadlet_lines()
LAB_API_SOURCE_COMMIT = "eedacc0fc66a4bd59ded0fc8b71b8e9490c2c946"
LAB_API_DIGEST = "sha256:9bb6663c82674aac2bcebfc3a1ab22add7e99d58e9acd548a28a20f20e7143ba"
LAB_PHP_FPM_DIGEST = "sha256:1f65a65d07831d44cbf777edc21189cde04c61a62cbbe9037c62bf965bbdc6a5"
LAB_API_PAIR_DIGEST = "sha256:ea2c5becb61b6381d113a45abe92c7ff5309b92ca930811d1161c70c67c9e73a"
LAB_API_VEX_EXPIRES_AT = "2026-12-03T07:01:58Z"
LAB_API_TRANSPORT = "oci-archive-v1"
