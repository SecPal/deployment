<?php
// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: MIT

declare(strict_types=1);

use App\Contracts\GlobalIdentityKeyWrapper;
use App\Models\GlobalIdentityRotation;
use App\Models\GlobalIdentityWorkingKey;
use App\Services\GlobalIdentity\GlobalIdentityKeyReference;
use App\Services\GlobalIdentity\GlobalIdentityRotationKind;
use App\Services\GlobalIdentity\GlobalIdentityWorkingKeyContext;
use App\Services\GlobalIdentity\GlobalIdentityWorkingKeyPurpose;
use App\Services\GlobalIdentity\GlobalIdentityWorkingKeyRegistry;
use App\Services\GlobalIdentity\WrappedGlobalIdentityKey;
use Illuminate\Contracts\Console\Kernel;

/**
 * Admit exactly the installed root material against the application registry
 * under its read lease. The API owns envelope interpretation and authentication.
 */
function verifyGlobalIdentityRootDelivery(string $directory): void
{
    $uid = posix_geteuid();
    $gid = posix_getegid();
    $metadata = @lstat($directory);
    if (@realpath($directory) !== $directory
        || $metadata === false
        || $metadata['mode'] !== 0040500
        || $metadata['uid'] !== $uid
        || $metadata['gid'] !== $gid) {
        throw new RuntimeException('Invalid Global Identity root directory metadata.');
    }

    $delivered = [];
    foreach (new FilesystemIterator($directory) as $entry) {
        $metadata = @lstat($entry->getPathname());
        $reference = explode('.', $entry->getFilename());
        if (count($reference) !== 3 || $reference[2] !== 'key'
            || (string) (int) $reference[1] !== $reference[1]
            || $metadata === false
            || $metadata['mode'] !== 0100400
            || $metadata['uid'] !== $uid
            || $metadata['gid'] !== $gid
            || $metadata['nlink'] !== 1
            || $metadata['size'] !== 32) {
            throw new RuntimeException('Invalid Global Identity root file metadata.');
        }
        new GlobalIdentityKeyReference($reference[0], (int) $reference[1]);
        $delivered[$entry->getFilename()] = true;
    }

    $registry = app(GlobalIdentityWorkingKeyRegistry::class);
    $wrapper = app(GlobalIdentityKeyWrapper::class);
    $registry->withReadLease(static function () use ($wrapper, $delivered): void {
        $active = [];
        $approved = [];
        $envelopes = GlobalIdentityWorkingKey::envelopeQuery()
            ->addSelect('purpose')
            ->where('state', '!=', GlobalIdentityWorkingKey::RETIRED)->cursor();
        foreach ($envelopes as $row) {
            $purpose = GlobalIdentityWorkingKeyPurpose::from($row->purpose);
            $nonce = hex2bin($row->nonce_hex);
            $ciphertext = hex2bin($row->key_hex);
            if ($row->algorithm !== $purpose->algorithm() || $nonce === false || $ciphertext === false) {
                throw new RuntimeException('Invalid Global Identity working-key envelope.');
            }
            $approved["{$row->root_id}.{$row->root_version}.key"] = true;
            $workingKey = $wrapper->unwrap(new WrappedGlobalIdentityKey(
                $row->wrapping_format_version,
                $row->wrapping_algorithm,
                new GlobalIdentityKeyReference($row->root_id, $row->root_version),
                $nonce,
                $ciphertext,
            ), new GlobalIdentityWorkingKeyContext(
                $purpose,
                new GlobalIdentityKeyReference($row->key_id, $row->key_version),
            ));
            sodium_memzero($workingKey);
            if ($row->state === GlobalIdentityWorkingKey::WRITE_ACTIVE) {
                $active[] = $purpose;
            }
        }
        if (count($active) !== count(GlobalIdentityWorkingKeyPurpose::cases())
            || array_diff(
                array_column(GlobalIdentityWorkingKeyPurpose::cases(), 'value'),
                array_column($active, 'value'),
            ) !== []) {
            throw new RuntimeException('Global Identity working-key registry is incomplete.');
        }

        // A custody operator can stage the target before the first rewrap.
        // Only a checkpoint created by the approved rotation operation adds
        // that target to the runtime delivery set.
        $staged = GlobalIdentityRotation::query()
            ->where('scope->kind', GlobalIdentityRotationKind::Root->value)
            ->where(static fn ($query) => $query->where('phase', 'rewrap')
                ->orWhere(static fn ($query) => $query->where('phase', 'paused')
                    ->where('resume_phase', 'rewrap')))
            ->get();
        foreach ($staged as $rotation) {
            $target = new GlobalIdentityKeyReference($rotation->scope['to_id'], $rotation->scope['to_version']);
            $approved["{$target->id}.{$target->version}.key"] = true;
        }
        if (array_diff_key($delivered, $approved) !== []) {
            throw new RuntimeException('Global Identity root delivery contains an unapproved version.');
        }
    });
}

try {
    require '/app/vendor/autoload.php';
    $app = require '/app/bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();
    $directory = '/run/secpal/global-identity-roots';
    if (config('global_identity.root_directory') !== $directory) {
        throw new RuntimeException('Invalid Global Identity root directory configuration.');
    }
    verifyGlobalIdentityRootDelivery($directory);
} catch (Throwable) {
    fwrite(STDERR, "ERROR: Global Identity root delivery could not be authenticated.\n");
    exit(78);
}
