<?php
// Shared by mysqli.php and pdo.php: run a check, print ok / not ok.
$failures = 0;
function check(string $name, callable $f): void {
    global $failures;
    try {
        $why = $f();
        if ($why === true || $why === null) { echo "ok - $name\n"; return; }
        echo "not ok - $name: $why\n";
    } catch (Throwable $e) {
        echo "not ok - $name: ", get_class($e), ": ", $e->getMessage(), "\n";
    }
    $failures++;
}
function eq($got, $want) { return $got == $want ? true : "got " . var_export($got, true) . ", want " . var_export($want, true); }
function refused(callable $f, string $code) {
    try { $f(); return "not refused"; }
    catch (Throwable $e) { return str_contains($e->getMessage(), "tenant-guard: $code") ? true : "wrong error: " . $e->getMessage(); }
}
function env(string $k): string { $v = getenv($k); if ($v === false) { fwrite(STDERR, "$k not set\n"); exit(2); } return $v; }
