<?php

// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: MIT

declare(strict_types=1);

function checkStatus(string $path, int $expected, string $method = 'GET', array $body = [], string $token = ''): array
{
    $client = curl_init('http://api.secpal.test:8080'.$path);
    $headers = ['Accept: application/json'];
    if ($method !== 'GET') {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($client, CURLOPT_POSTFIELDS, json_encode($body, JSON_THROW_ON_ERROR));
    }
    if ($token !== '') {
        $headers[] = 'Authorization: Bearer '.$token;
    }
    curl_setopt_array($client, [
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT => 15,
    ]);
    $result = curl_exec($client);
    $status = curl_getinfo($client, CURLINFO_RESPONSE_CODE);
    if ($status !== $expected) {
        fwrite(STDERR, "$method $path returned $status, expected $expected\n");
        exit(1);
    }
    return $result !== '' && $status !== 204 ? json_decode($result, true, flags: JSON_THROW_ON_ERROR) : [];
}

[$mode, $credential] = explode("\n", trim(stream_get_contents(STDIN, 2048)), 2);
checkStatus('/v1/me', 401);
if ($mode === 'login') {
    $login = checkStatus('/v1/auth/token', 201, 'POST', [
        'email' => 'test@example.com', 'password' => $credential, 'device_name' => 'Disposable migration replay',
    ]);
    $token = $login['token'];
} else {
    $token = $credential;
}
$me = checkStatus('/v1/me', 200, token: $token);
if ($me['email'] !== 'test@example.com' || !$me['emailVerified']) {
    exit(2);
}
if ($mode === 'login') {
    echo $token, "\n";
} else {
    echo json_encode(['id' => $me['id'], 'verified' => true], JSON_THROW_ON_ERROR), "\n";
}
