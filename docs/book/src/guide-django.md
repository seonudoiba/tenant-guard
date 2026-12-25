# Django

## Connection

```python
# settings.py
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "HOST": "127.0.0.1",
        "PORT": "3307",
        "NAME": "app",
        "USER": "app",
        "PASSWORD": os.environ["DB_PASSWORD"],
        "CONN_MAX_AGE": 60,
    },
    # Migrations and admin jobs: a login pinned to "*" in the proxy config.
    "platform": {
        "ENGINE": "django.db.backends.mysql",
        "HOST": "127.0.0.1",
        "PORT": "3307",
        "NAME": "app",
        "USER": "migrate",
        "PASSWORD": os.environ["DB_MIGRATE_PASSWORD"],
    },
}
```

Django's connection setup (`SET SESSION TRANSACTION ISOLATION LEVEL`, its
`sql_mode` check, `init_command`) runs before any tenant is bound. The proxy
lets it through.

## Binding

Bind in a middleware placed after `AuthenticationMiddleware`:

```python
# app/middleware.py
from django.conf import settings
from django.db import connection

from .tenant_token import tenant_token   # the Python signer from the Token format page


class BindTenant:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if user.is_authenticated:
            token = tenant_token(str(user.tenant_id), settings.TENANT_GUARD_KEY, 300, f"user:{user.pk}")
            with connection.cursor() as cur:
                cur.execute("SET @__tenant = %s", [token])
        return self.get_response(request)
```

mysqlclient puts the parameters into the SQL text, so the proxy sees a plain
`SET @__tenant = '...'`.

With `CONN_MAX_AGE`, a connection serves many requests, so the middleware
binds on every one. Django's own session and auth tables are read before
the middleware binds. Make them `shared` in the registry (`django_session`), or
keep `auth_user` global and put the tenant on a profile table.

## Celery

Bind in a `task_prerun` signal, from a tenant ID passed as a task argument:

```python
from celery.signals import task_prerun

@task_prerun.connect
def bind(task=None, kwargs=None, **_):
    if (tenant := (kwargs or {}).get("tenant_id")) is not None:
        with connection.cursor() as cur:
            cur.execute("SET @__tenant = %s", [tenant_token(str(tenant), settings.TENANT_GUARD_KEY, 600, f"job:{task.name}")])
```

## Migrations

```bash
python manage.py migrate --database=platform
```
