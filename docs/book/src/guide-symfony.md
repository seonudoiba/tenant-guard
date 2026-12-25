# Symfony

## Connection

Point Doctrine's `DATABASE_URL` at the proxy:

```ini
DATABASE_URL="mysql://app:...@127.0.0.1:3307/app?serverVersion=8.0.36&charset=utf8mb4"
```

## Binding

Bind in a `kernel.request` listener that runs after the firewall, which has
priority 8:

```php
// src/EventListener/BindTenantListener.php
namespace App\EventListener;

use Doctrine\DBAL\Connection;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\RequestEvent;

#[AsEventListener(event: 'kernel.request', priority: 4)]
final class BindTenantListener
{
    public function __construct(private Connection $db, private Security $security, private string $tenantGuardKey) {}

    public function __invoke(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || !($user = $this->security->getUser())) {
            return;
        }
        $token = tenant_token((string) $user->getTenantId(), $this->tenantGuardKey, 300, 'user:' . $user->getUserIdentifier());
        $this->db->executeStatement("SET @__tenant = '$token'");   // base64url and dots: safe to inline
    }
}
```

Bind `$tenantGuardKey` in `services.yaml` from a secret, for example
`'%env(trim:file:TENANT_GUARD_KEY_FILE)%'`.

The security user provider runs before a tenant is bound. Load users from a
`shared` table, or with a separate DBAL connection whose login is pinned to
`*:ro`.

## Messenger

Add a middleware that binds the tenant stored on the message's stamp before the
handler runs. Workers keep their connection between messages, so every message
must bind.

## Migrations

Use a second DBAL connection with a login pinned to `*` (see the
[Laravel guide](guide-laravel.md#migrations) for the config), and run
`bin/console doctrine:migrations:migrate --conn=migrations`.
