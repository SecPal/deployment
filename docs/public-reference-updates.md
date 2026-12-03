<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Public reference updates

This service is limited to the operator-enrolled synthetic data on the two
SecPal-owned public reference endpoints. It performs a verified image switch
and can apply a qualified compatible API migration. It has no restore,
initialization, or storage migration operation. A customer installation, any target with real customer data,
or a change to PostgreSQL, private objects, or key generations requires its
own recovery authority, including the verified Recovery Set required by
[Deployment #109](https://github.com/SecPal/deployment/issues/109).

The [one-time synthetic address cutover](synthetic-address-contract-cutover.md)
defines a separate attended procedure for the exact #3114 and #2280 candidates.

`secpal-reference-update.timer` runs the root-owned reference transaction
every ten minutes. The service takes its candidate pins and their
comparison evidence from the existing protected deployment source. It
acts on the frontend and API separately under the existing reference
deployment lock. A matching installed digest reports `already current`.

Install the adapter and its runtime modules below
`/usr/local/libexec/secpal/reference-update` in a root-owned directory
with no developer write access. Install the pinned GitHub CLI, canonical
governance checkout, its dependencies, and the official Node runtime
under the same directory. Use the exact governance revision from the
[Lab controller setup](fcos-lab-rollout.md#controller-setup-and-qualification).
The reference and Lab adapters share the same revision and clean-checkout
verification. The pinned GitHub CLI performs bounded read-only
metadata and exact OCI ZIP requests as the existing unprivileged artifact
account using its existing GitHub authentication. Root validates protected
refs, verifies the observed ZIP digest and signed publisher evidence, and
makes the activation decision. An unchanged release with its signed API
qualification already retained needs one current protected Deployment head
read per timer run. The service retains the original signed API qualification
in its root-owned state directory and verifies it again when it needs the
installed predecessor. GitHub Actions artifact expiry does not extend an
admission or erase the retained proof.
The service keeps temporary downloads private. It stages only the verified OCI
archive in its systemd runtime directory so the existing rootless Podman mount
namespace can open it. systemd removes the directory when the service stops.
An interrupted switch therefore leaves no archive in persistent storage.

The operator enrolls the previously accepted deployment revision and
the live exposure fingerprint in the root-owned
`/etc/secpal/reference-update.json`, with `data_class` explicitly set to
`secpal-owned-synthetic`. Confirm the target's data classification and the
applicable cross-host logical restore before enrollment. Use the existing
[logical restore procedure](fcos-application-poc.md#cross-host-logical-restore)
with the reference database, including any data or file dependencies relevant
to that target. A successful restore exercise is scoped to the data exercised. The root-only
`/etc/secpal/reference-update-witness` holds the enrolled synthetic account
credential for the existing public API tests. Before replacing pins, the service
rechecks the installed runtime, the actual public route and loopback
listeners, both protected source heads, and the exact comparison report.
The API also requires the enrolled PostgreSQL schema and migration
ledger and native forward and reverse evidence. For the enrolled synthetic
reference the protected [version 2 compatibility record](fcos-lab-rollout.md)
may bind a separately qualified resulting schema and ledger. Use the same
private restore qualification on the reference database and require the
predecessor to support the resulting schema and data. The existing deployment
lock covers the one-shot migration against the exact staged PHP-FPM image.
The migration role is enabled only for that operation. Its login and temporary
credentials are retired before the application starts. Automatic image
rollback requires a qualified database state and leaves an applied migration
in place. If the predecessor's recorded deadline has elapsed, the protected
component comparison must still revalidate its scanner evidence for the
same signed manifests and SPDX subjects. Actionable, new, or materially
changed predecessor findings outside an applicable VEX decision block
routine rollback. The comparison uses the original policy results authenticated
by the signed pair receipt. The original deadline and signed evidence remain
intact. An unrecognized partial schema
change requires recovery.
The browser-facing check uses the
reference's same origin, verifies host-only cookies, and exercises login,
organization access, and logout. Enroll the existing read-only frontend mount
from `/var/lib/secpal-reference/config/source-offer.json` to the image's
`/usr/share/nginx/html/source-offer.json` serving boundary. Enroll the existing
FPM configuration bind for API release metadata. Each lane writes and verifies
its source metadata from the qualified commit. The corresponding Contracts
archive is the OpenAPI revision adopted in [Frontend #1788][contracts-source].
The transaction stages
and checks the Quadlets before switching, then verifies the public
service and the unchanged database. A failed switch restores the
previous configuration when its authenticated rollback remains valid.
A failed rollback leaves the backups and reports a failed system
service for the existing Zabbix systemd alarm.

[contracts-source]: https://github.com/SecPal/frontend/pull/1788
