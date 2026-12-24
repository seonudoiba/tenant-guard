#!/usr/bin/env bash
# The quick start, as one script. The book shows it in parts (the ANCHOR lines),
# and tests/e2e/docs.sh runs it. Demo-only passwords.
set -euo pipefail

# ANCHOR: build
docker build -f deploy/docker/Dockerfile -t tenant-guard .
# ANCHOR_END: build

# ANCHOR: database
docker network create tg-demo
docker run -d --name tg-demo-mysql --network tg-demo \
  -e MYSQL_ROOT_PASSWORD=root-demo-pw mysql:8.4
# Wait for the real server (the image first runs a temporary one without TCP).
until docker exec tg-demo-mysql mysql -h127.0.0.1 -uroot -proot-demo-pw -e 'SELECT 1' >/dev/null 2>&1; do
  sleep 2
done
# ANCHOR_END: database

# ANCHOR: schema
docker exec -i tg-demo-mysql mysql -h127.0.0.1 -uroot -proot-demo-pw <<'SQL'
CREATE DATABASE app;
CREATE TABLE app.tenants (id INT PRIMARY KEY, name VARCHAR(50));
CREATE TABLE app.orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  tenant_id INT NOT NULL,
  item VARCHAR(50),
  KEY (tenant_id)
);
INSERT INTO app.tenants VALUES (1, 'Acme'), (2, 'Globex');
INSERT INTO app.orders (tenant_id, item) VALUES (1, 'anvil'), (1, 'rocket'), (2, 'laser');
-- The proxy's own login: data rights only, on the application's database.
CREATE USER 'tenant_guard'@'%' IDENTIFIED BY 'tg-demo-pw';
GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'tenant_guard'@'%';
SQL
# ANCHOR_END: schema

# ANCHOR: secrets
mkdir -p demo/secrets
head -c 32 /dev/urandom | base64 > demo/secrets/token.key
head -c 32 /dev/urandom | base64 > demo/secrets/platform.key
printf 'tg-demo-pw' > demo/secrets/backend.pass
chmod -R a+rX demo
# The hash of the password the application will log in to the proxy with.
HASH=$(echo app-demo-pw | docker run --rm -i tenant-guard hash-password |
  sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
# ANCHOR_END: secrets

# ANCHOR: config
cat > demo/tenant-guard.toml <<EOF
[listen]
addr = "0.0.0.0:3307"

[backend]
addr = "tg-demo-mysql:3306"
user = "tenant_guard"
password_file = "secrets/backend.pass"
database = "app"

[[frontend.users]]
name = "app"
caching_sha2_hash = "$HASH"

[token]
secret_file = "secrets/token.key"
platform_secret_file = "secrets/platform.key"

[policy]
mode = "enforce"

[tenancy]
default_column = "tenant_id"
databases = ["app"]

[tables]
tenant = ["orders"]

[tables.root]
table = "tenants"
EOF
# ANCHOR_END: config

# ANCHOR: run
docker run -d --name tg-demo-proxy --network tg-demo \
  -v "$PWD/demo:/etc/tenant-guard:ro" tenant-guard
docker run --rm -v "$PWD/demo:/etc/tenant-guard:ro" tenant-guard check-config
# ANCHOR_END: run

# ANCHOR: query
# A token for tenant 1, signed with token.key (an application signs its own).
TOKEN=$(docker exec tg-demo-proxy tenant-guard token sign --tenant 1)
proxy() {
  docker exec -i tg-demo-mysql mysql -h tg-demo-proxy -P 3307 -uapp -papp-demo-pw \
    --get-server-public-key app
}
echo "SET @__tenant = '$TOKEN'; SELECT id, item FROM orders;" | proxy
# ANCHOR_END: query

# ANCHOR: refuse
echo "SET @__tenant = '$TOKEN'; SELECT * FROM orders WHERE tenant_id = 2;" | proxy
echo "SET @__tenant = '$TOKEN'; DELETE FROM tenants;" | proxy || true
docker logs tg-demo-proxy | tail -n 3
# ANCHOR_END: refuse

# ANCHOR: cleanup
docker rm -f tg-demo-proxy tg-demo-mysql
docker network rm tg-demo
rm -rf demo
# ANCHOR_END: cleanup
