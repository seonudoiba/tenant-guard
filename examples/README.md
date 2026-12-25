# Examples

- [`sample-saas/`](sample-saas): a small multi-tenant project tracker (Node.js,
  mysql2) whose queries never mention `tenant_id`. It shows:
  - binding per request on a pooled connection;
  - a tenant table (`projects`), a derived one (`tasks`, through `project_id`),
    a global one (`plans`) and the root (`tenants`);
  - platform (`*:ro`) jobs with actors that `[policy] platform_actors` expects.
- [`docker-compose/`](docker-compose): MySQL, tenant-guard and the sample app in
  one `compose.yaml`. `setup.sh` writes the secrets and the config; `test.sh`
  runs it all and checks that each tenant sees only its own rows.

```bash
examples/docker-compose/setup.sh
docker compose -f examples/docker-compose/compose.yaml up -d
curl -H 'X-User: ada@acme.test' 127.0.0.1:8080/projects     # Acme's projects
curl -H 'X-User: cy@globex.test' 127.0.0.1:8080/projects    # Globex's
docker compose -f examples/docker-compose/compose.yaml down -v
```

The framework guides in the book (Laravel, Symfony, Django, Rails, Spring Boot,
Express/NestJS, Go) show the same binding in each framework.
