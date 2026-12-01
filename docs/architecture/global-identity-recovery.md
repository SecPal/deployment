<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: CC0-1.0
-->

# Global Identity custody and recovery

The deployment operator owns root-key custody, backup metadata and the
independently retained terminal journal. The API owns the working-key registry,
the committed terminal-event
source and restore reconciliation. [ADR-015][adr]

## Custody and initial provisioning

Record each exact root identifier and version with its approved custodian,
independent escrow and authorized consumers. Keep root material and journal
signing authority in separate custody from each other, from APP_KEY and Tenant
KEK material, and from PostgreSQL backup storage. A custodian and a separate
approver verify initial delivery, rotation, restoration and retirement.

The root directory and immutable files must be owned by the executing UID in the
consumer namespace as required by the API file provider. A runtime consumer
receives only a read-only mount of the approved versions.
The root custodian publishes a new immutable version
through a separate authorized operation. Keep every version required by
retained registry envelopes and backups. Never promote a root by changing a
filename or replacing the contents of an existing version.
[API root file contract][root-provider]

Keep the API and delivery worker stopped while preparing an isolated first
installation. Apply the PostgreSQL migrations with their owning role.
Provision the initial root through the approved custody path and run
`php artisan identity:bootstrap ROOT_ID ROOT_VERSION --force` as an explicit
operation. The command verifies an existing registry against the requested
root. Any failure stops the procedure. Verify the approved API and worker
images with the exact read-only delivery before admitting their startup.

## Backup and terminal journal

Create a backup epoch under recovery authority. Read the committed terminal
sequence from `global_identity_terminal_event_head` and export the snapshot
from the same read-only repeatable-read PostgreSQL transaction. Keep that
transaction open through successful `pg_dump --snapshot`. Store the epoch and
sequence with the verified backup digest. Discard a failed backup and its
unpromoted metadata.

Use the privileged terminal-event export to ingest each complete interval.
Keep the same `through` bound while paging. Verify the page order and
exact contiguous sequences before publishing or acknowledging the next
cursor. A failed transfer can be repeated from the last acknowledged cursor
for the same bounded interval. A gap or a conflicting event stops advancement.
Keep journal checkpoints and their latest committed sequence available outside
the application database and its backups. [API terminal-event export][source]

The independent journal authority authenticates each restore checkpoint
using the API interval's canonical encoding. Verify the backup identity,
sequence and digest separately. Obtain the latest expected sequence directly
from the journal authority. Never derive it from either the restored database
or the candidate interval. Include only the API's qualified terminal-event
fields, including the exact delivery key and incident references when present.
Retain source events and independently held journal intervals for the complete
period in which a corresponding backup could be restored.

## Restore, abort and retirement

Restore into a private PostgreSQL instance with product routes, identity
workers, scheduler and outbound mail disabled. Attach the exact root versions
referenced by the backup registry. Have the recovery operator invoke
`GlobalIdentityOperationRestore::reconcile` through the approved isolated
recovery entry point, using a verifier for the independently authenticated
checkpoint. The API quarantines restored operations before inspecting the
interval. A complete terminal interval can tombstone a restored operation.
An operation with uncertain dispatch remains quarantined for independent
provider or journal reconciliation.

Reject recovery on missing roots, mismatched key material, failed authentication,
a gap or sequence mismatch, or an inaccessible independent latest checkpoint.
Keep the restored instance isolated. Preserve the last authenticated
checkpoint, the approved root versions and the original backup. Resume from
those preserved inputs after investigation. Never reissue a backed-up token.
An authorized recovery can terminalize an unresolved operation and issue a
new operation when the business action is still required.

For permanent root loss, consult the independent escrow and verify the exact
version and the backup under dual control. If no approved copy exists, declare
affected encrypted identity data unrecoverable and use the accepted identity
recovery process. A replacement root cannot restore ciphertext from a lost
version. Before retirement, verify the registry and the inventory of retained
backups and escrows. Require evidence that every affected restoration window
and terminal anti-replay obligation has ended. Record the retirement approval
and action without disclosing keys or identity payloads.

## Qualification evidence

Exercise a fresh provision and restart in an authorized isolated environment.
Take and restore separate backups before rotation, while the registry contains
both root versions, and after the new root is write-active. For each restore,
verify the expected sequence against the independent journal and prove that a
terminal operation cannot be delivered again. Exercise a missing historical
root, incorrect material under the right name, a stale signed checkpoint and
a gapped interval. Capture exact image and source revisions, restore boundaries,
sanitized results and the isolation evidence. Keep keys, journal signing
material and PostgreSQL backup data out of shared qualification artifacts.

The isolated synthetic rehearsal used protected API
`908b22b371318352c15b6eda4d2e4a375c6b90bb`, PostgreSQL 18.6 and PHP
8.4.27. It exercised an actual bootstrap, partial rotation, pause,
process restart, resume and completion. Separate database backups
before, during and after rotation restored in 2.56 s, 2.74 s and 1.87 s.
The independent journal signer held its private key outside the API
mounts and the database backups. The exercise verified the incident
reference of the actual terminal transition even when the operation
carried an older incident reference. All three restored registries
matched the expected versions and denied terminal replay. The evidence
also records denial of wrong and missing historical roots and missing,
stale, discontinuous or tampered checkpoints. [Rehearsal record][rehearsal]

[adr]: https://github.com/SecPal/.github/blob/76c2a50b4a8232ae3fbbfa81d48c0ee0e0a7d01d/docs/adr/20260720-global-identity-key-security-adr015.md
[root-provider]: https://github.com/SecPal/api/blob/a1b35a34fc494f870a3b4ee313fae8cfdb565e30/app/Services/GlobalIdentity/FileGlobalIdentityRootProvider.php
[source]: https://github.com/SecPal/api/blob/a1b35a34fc494f870a3b4ee313fae8cfdb565e30/docs/deployment.md#global-identity-terminal-event-source
[rehearsal]: https://github.com/SecPal/deployment/issues/527#issuecomment-7310521760
