# The test database for the e2e scripts, sourced by them.
#   TG_BACKEND=mysql    (default) MySQL 8.0 in container tg-test-mysql, port 33306
#   TG_BACKEND=mysql84  MySQL 8.4 LTS in container tg-test-mysql84, port 33384
#   TG_BACKEND=mariadb  MariaDB 11.4 in container tg-test-mariadb, port 33316, with
#                       TLS from a test CA (MariaDB's own certificate is generated
#                       at startup with no CA to verify it against)
# Test-only containers and credentials.
TG_BACKEND="${TG_BACKEND:-mysql}"
case "$TG_BACKEND" in
  mysql) DB_CONTAINER=tg-test-mysql; DB_PORT=33306; DB_CLIENT=mysql; DB_IMAGE=mysql:8.0 ;;
  mysql84) DB_CONTAINER=tg-test-mysql84; DB_PORT=33384; DB_CLIENT=mysql; DB_IMAGE=mysql:8.4 ;;
  mariadb) DB_CONTAINER=tg-test-mariadb; DB_PORT=33316; DB_CLIENT=mariadb; DB_IMAGE=mariadb:11.4 ;;
  *) echo "TG_BACKEND must be mysql, mysql84 or mariadb, not $TG_BACKEND" >&2; exit 2 ;;
esac
# The kind of server, for what differs between MySQL and MariaDB: mysql or mariadb.
DB_KIND=$([ "$TG_BACKEND" = mariadb ] && echo mariadb || echo mysql)

# A path as a Windows program (docker) wants it under Git Bash.
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

# Runs the database's own client as root inside its container.
db() { docker exec -i "$DB_CONTAINER" "$DB_CLIENT" "$@"; }

# Docker Desktop gives containers host.docker.internal; on Linux, map it to the host.
ADD_HOST=$([ "$(uname -s)" = Linux ] && echo --add-host=host.docker.internal:host-gateway || true)

# Starts the container unless it is running, and waits until it serves queries.
start_db() {
  docker ps --format '{{.Names}}' | grep -qx "$DB_CONTAINER" && return 0
  case "$DB_KIND" in
    mysql)
      docker run -d --name "$DB_CONTAINER" $ADD_HOST -p "127.0.0.1:$DB_PORT:3306" -e MYSQL_ALLOW_EMPTY_PASSWORD=1 "$DB_IMAGE" >/dev/null ;;
    mariadb)
      local tls="$ROOT/target/e2e/mariadb-tls"
      mkdir -p "$tls"
      if [ ! -f "$tls/server-cert.pem" ]; then
        (cd "$tls" && export MSYS_NO_PATHCONV=1 \
          && openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=tg-test-mariadb CA" \
               -keyout ca-key.pem -out ca.pem 2>/dev/null \
          && openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server-key.pem -out server.csr 2>/dev/null \
          && printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > server.ext \
          && openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 365 \
               -extfile server.ext -out server-cert.pem 2>/dev/null \
          && chmod 644 ./*.pem)
      fi
      MSYS_NO_PATHCONV=1 docker run -d --name tg-test-mariadb $ADD_HOST -p 127.0.0.1:33316:3306 \
        -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 -v "$(winpath "$tls"):/etc/mysql/tls:ro" "$DB_IMAGE" \
        --ssl-ca=/etc/mysql/tls/ca.pem --ssl-cert=/etc/mysql/tls/server-cert.pem \
        --ssl-key=/etc/mysql/tls/server-key.pem >/dev/null ;;
  esac
  # The image first runs a temporary server, without networking, to initialize;
  # only the real one answers over TCP.
  until db --protocol=tcp -h 127.0.0.1 -N -e "SELECT 1" >/dev/null 2>&1; do sleep 2; done
}

# The CA certificate that signed the database's TLS certificate.
backend_ca() {
  case "$DB_KIND" in
    mysql) docker exec "$DB_CONTAINER" cat /var/lib/mysql/ca.pem ;;
    mariadb) docker exec tg-test-mariadb cat /etc/mysql/tls/ca.pem ;;
  esac
}
