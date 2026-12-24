<?php
// Signs a tenant-guard v1 token. $key is the content of the key file, as bytes,
// without surrounding whitespace.
function tenant_token(string $tenant, string $key, int $ttl = 3600, string $actor = ''): string
{
    $b64 = fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    $payload = implode('.', ['v1', $b64($tenant), $b64($actor), time() + $ttl, $b64(random_bytes(12))]);
    return $payload . '.' . $b64(hash_hmac('sha256', $payload, $key, true));
}

// php sign.php <tenant> <key file> [actor]
if (PHP_SAPI === 'cli' && realpath($argv[0]) === __FILE__) {
    $key = trim(file_get_contents($argv[2]));
    echo tenant_token($argv[1], $key, 3600, $argv[3] ?? ''), "\n";
}
