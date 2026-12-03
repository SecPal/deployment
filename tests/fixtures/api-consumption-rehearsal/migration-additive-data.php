<?php

// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: MIT

declare(strict_types=1);

require '/run/secpal/bootstrap/production-secret-bootstrap.php';
require '/app/vendor/autoload.php';
$app = require '/app/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

if (!$app->environment('local') || config('database.connections.pgsql.username') !== 'secpal_poc_runtime') {
    exit(64);
}
$db = Illuminate\Support\Facades\DB::connection();
if (trim(stream_get_contents(STDIN, 32)) === 'write') {
    $db->transaction(function () use ($db): void {
        $endpoint = 'afcdb0ef-52c3-478e-9fd8-4528ab923893';
        $db->insert("INSERT INTO work_endpoint_proof_challenges (nonce_hash, binding_hash, expires_at)
            VALUES (repeat('1', 64), repeat('2', 64), now() + interval '30 minutes')");
        $db->insert("INSERT INTO work_endpoint_keys (id, key_digest, public_key, certificate_serials, attested_until)
            VALUES (?, repeat('3', 64), 'disposable-fixture', '[\"fixture\"]', now() + interval '30 minutes')",
            [$endpoint]);
        $db->insert("INSERT INTO work_endpoint_approvals (endpoint_id, tenant_id, action, scope_key, approved_at)
            SELECT ?, id, 'fixture', 'disposable', now() FROM tenants ORDER BY id LIMIT 1", [$endpoint]);
        $db->insert("INSERT INTO native_credential_adoptions (credential_id, revision)
            SELECT id, '65e041fd-61a5-4970-91d1-7fa017dd8efe' FROM personal_access_tokens
            WHERE name = 'Disposable migration replay' ORDER BY id DESC LIMIT 1");
    });
}
$outcome = $db->selectOne("SELECT
    (SELECT count(*) FROM work_endpoint_proof_challenges WHERE nonce_hash=repeat('1',64)) AS challenge,
    (SELECT count(*) FROM work_endpoint_keys WHERE key_digest=repeat('3',64)) AS endpoint,
    (SELECT count(*) FROM work_endpoint_approvals WHERE scope_key='disposable') AS approval,
    (SELECT count(*) FROM native_credential_adoptions WHERE revision='65e041fd-61a5-4970-91d1-7fa017dd8efe') AS credential");
foreach ((array) $outcome as $value) {
    if ((int) $value !== 1) {
        exit(1);
    }
}
echo json_encode($outcome, JSON_THROW_ON_ERROR), "\n";
