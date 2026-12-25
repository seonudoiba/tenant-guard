# Laravel

## Connection

In `.env`, point the `mysql` connection at the proxy:

```ini
DB_HOST=127.0.0.1
DB_PORT=3307
DB_USERNAME=app
DB_PASSWORD=...
```

Laravel's PDO options already turn off emulated prepares, so prepared
statements run on the server. The proxy handles them either way.

## Binding

A middleware binds the tenant of the authenticated user on every request.
Register it in the `web` and `api` groups, after authentication:

```php
// app/Http/Middleware/BindTenant.php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class BindTenant
{
    public function handle(Request $request, Closure $next)
    {
        $tenantId = $request->user()?->tenant_id;   // from your own auth, never from input
        if ($tenantId !== null) {
            $token = tenant_token((string) $tenantId, config('tenant_guard.key'), 300, 'user:' . $request->user()->id);
            // A token is base64url and dots: safe to inline. unprepared() sends it as plain text.
            DB::unprepared("SET @__tenant = '$token'");
        }
        return $next($request);
    }
}
```

`tenant_token` is the PHP signer from [Token format](token-format.md#signers).
Put it in a helper file and load the key in `config/tenant_guard.php`:
`'key' => trim(file_get_contents(env('TENANT_GUARD_KEY_FILE')))`.

Users log in before a tenant is bound, so the login query runs unbound. Either
keep `users` out of tenant scope (make it `shared` and look the user up by
email), or look it up in a `*:ro` session with a platform token, as the sample
app does.

## Queues, scheduler and Octane

- **Jobs:** use a job middleware that does the same `DB::unprepared` with the
  job's tenant. Store the tenant ID on the job, never a token, since tokens expire.
- **Octane and long-running workers:** connections outlive requests, which is
  why the middleware binds on every request. For a request with no tenant,
  call `DB::reconnect()` first, so it can't inherit the previous request's binding.

## Migrations

Give migrations their own connection with a login pinned to `*`:

```php
// config/database.php, 'connections'
'migrations' => array_merge(config('database.connections.mysql'), [
    'username' => env('DB_MIGRATE_USERNAME', 'migrate'),
    'password' => env('DB_MIGRATE_PASSWORD'),
]),
```

```toml
[[frontend.users]]
name = "migrate"
caching_sha2_hash = "..."
tenant = "*"
actor = "migrate"
```

Then run `php artisan migrate --database=migrations`, or run migrations
directly against the database with a DDL-capable user.
