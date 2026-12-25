#!/usr/bin/env bash
# Tests the documentation site (docs/book):
#   - it builds with mdBook (in Docker), and every internal link and anchor in
#     the built pages resolves;
#   - the reason codes on the error-codes page are exactly the ones in the code,
#     and every metric on the metrics page is one the code exports;
#   - the token signers (PHP, Python, Node.js, Go, Java, Ruby, each if installed) and the test
#     vectors on the token-format page verify with `tenant-guard token verify`;
#   - the quick start runs as written, against MySQL 8.4 in Docker, and shows
#     what the page says it shows.
# Uses the image tenant-guard:test (tests/e2e/docker.sh builds it) in place of the
# quick start's own `docker build`. Demo-only passwords.
# Usage: [TG_IMAGE=tenant-guard:test] [TG_SKIP_QUICKSTART=1] tests/e2e/docs.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMAGE="${TG_IMAGE:-tenant-guard:test}"
MDBOOK_IMAGE=peaceiris/mdbook:v0.5.0
BOOK="$ROOT/docs/book"
OUT="$ROOT/target/book"
WORK="$(mktemp -d)"
export MSYS_NO_PATHCONV=1
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
pyrun() { python3 -I "$@" 2>/dev/null || python -I "$@"; }

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "no image $IMAGE: run tests/e2e/docker.sh first" >&2; exit 2; }
cleanup() {
  docker rm -f tg-demo-proxy tg-demo-mysql >/dev/null 2>&1
  docker network rm tg-demo >/dev/null 2>&1
  rm -rf "$WORK"
}

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
has() { if printf '%s' "$3" | grep -Eq "$2"; then ok "$1"; else bad "$1" "expected /$2/ in: $3"; fi; }

echo "Build:"
o=$(docker run --rm -v "$(winpath "$ROOT"):/repo" -w /repo/docs/book --entrypoint mdbook "$MDBOOK_IMAGE" build 2>&1); code=$?
check "mdbook build succeeds" 0 "$code"
check "  ...with no warnings or errors" 0 "$(printf '%s\n' "$o" | grep -cE 'WARN|ERROR')"
pages=$(sed -n 's/.*(\([a-z-]*\)\.md).*/\1/p' "$BOOK/src/SUMMARY.md")
missing=""; for p in $pages; do [ -f "$OUT/$p.html" ] || missing="$missing $p"; done
check "every page in SUMMARY.md was built ($(echo $pages | wc -w) pages)" "" "$missing"
check "the includes were expanded (no {{#include}} left)" 0 "$(grep -l '{{#include' "$OUT"/*.html 2>/dev/null | wc -l | tr -d ' ')"
has "the quick start shows the script's commands" 'docker network create tg-demo' "$(cat "$OUT/quick-start.html")"
has "the token page shows the signers" 'function tenant_token' "$(cat "$OUT/token-format.html")"
cat > "$WORK/links.py" <<'EOF'
import html.parser, os, sys, urllib.parse
root = sys.argv[1]
class P(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(); self.ids = set(); self.links = []
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a: self.ids.add(a["id"])
        if tag == "a" and a.get("href"): self.links.append(a["href"])
pages = {}
for f in os.listdir(root):
    if f.endswith(".html"):
        p = P(); p.feed(open(os.path.join(root, f), encoding="utf-8").read()); pages[f] = p
broken = []
for f, p in pages.items():
    for href in p.links:
        u = urllib.parse.urlparse(href)
        if u.scheme or href.startswith("//") or href.startswith("mailto:"):
            continue
        target = os.path.normpath(os.path.join(os.path.dirname(f), urllib.parse.unquote(u.path))) if u.path else f
        if not os.path.exists(os.path.join(root, target)):
            broken.append(f"{f}: {href} (no file)")
        elif u.fragment and target in pages and u.fragment not in pages[target].ids:
            broken.append(f"{f}: {href} (no anchor)")
print(len(pages))
for b in broken: print(b)
EOF
o=$(pyrun "$(winpath "$WORK/links.py")" "$(winpath "$OUT")")
check "every internal link and anchor resolves" "" "$(printf '%s\n' "$o" | tail -n +2)"

echo "Reference pages against the code:"
code_reasons=$(sed -n 's/.*Reason::[A-Za-z]* => "\([a-z_]*\)".*/\1/p' "$ROOT/crates/tg-sql/src/refusal.rs" | sort -u)
doc_reasons=$(sed -n '/^## Statement refusals/,/^### /p' "$BOOK/src/error-codes.md" | sed -n 's/^| `\([a-z_]*\)` |.*/\1/p' | sort -u)
check "the error-codes page lists exactly the code's reason codes ($(echo $code_reasons | wc -w))" "$code_reasons" "$doc_reasons"
unknown=""
for m in $(sed -n 's/^| `\(tg_[a-z_]*\)` |.*/\1/p' "$BOOK/src/metrics.md"); do
  grep -rq "$m" "$ROOT/crates" --include=*.rs || unknown="$unknown $m"
done
check "every metric on the metrics page is exported by the code" "" "$unknown"

echo "Tokens:"
mkdir -p "$WORK/cfg/s"
printf '0123456789abcdef0123456789abcdef\n' > "$WORK/cfg/s/token.key"
printf 'platform-key-0123456789abcdef-0123' > "$WORK/cfg/s/platform.key"
printf 'unused' > "$WORK/cfg/s/backend.pass"
cat > "$WORK/cfg/tenant-guard.toml" <<'EOF'
[backend]
user = "unused"
password_file = "s/backend.pass"
[token]
secret_file = "s/token.key"
platform_secret_file = "s/platform.key"
[tenancy]
databases = ["app"]
EOF
verify() { docker run --rm -v "$(winpath "$WORK/cfg"):/etc/tenant-guard:ro" "$IMAGE" token verify "$1" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
for v in $(sed -n 's/.*| `\(v1\.[A-Za-z0-9._-]*\)` |$/\1/p' "$BOOK/src/token-format.md"); do
  case "$v" in
    v1.NDI.*) want="tenant: 42 actor: user:381 expires: 4102444800" ;;
    *) want="tenant: *:ro actor: job:report expires: 4102444800" ;;
  esac
  check "test vector ${v:0:24}… verifies" "$want" "$(verify "$v")"
done
KEY="$(winpath "$WORK/cfg/s/token.key")"
S="$BOOK/src/signers"
if command -v php >/dev/null; then
  has "the PHP signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(php "$(winpath "$S/sign.php")" 7 "$KEY" user:1)")"
else echo "  skip  PHP signer (no php)"; fi
if command -v python3 >/dev/null || command -v python >/dev/null; then
  has "the Python signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(pyrun "$(winpath "$S/sign.py")" 7 "$KEY" user:1)")"
else echo "  skip  Python signer (no python)"; fi
if command -v node >/dev/null; then
  has "the Node.js signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(node "$(winpath "$S/sign.mjs")" 7 "$KEY" user:1)")"
else echo "  skip  Node.js signer (no node)"; fi
if command -v go >/dev/null; then
  has "the Go signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(go run "$(winpath "$S/sign.go")" 7 "$KEY" user:1)")"
else echo "  skip  Go signer (no go)"; fi
if command -v java >/dev/null; then
  has "the Java signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(java "$(winpath "$S/TenantToken.java")" 7 "$KEY" user:1)")"
else echo "  skip  Java signer (no java)"; fi
if command -v ruby >/dev/null; then
  has "the Ruby signer's token verifies" '^tenant: 7 actor: user:1 ' "$(verify "$(ruby "$(winpath "$S/sign.rb")" 7 "$KEY" user:1)")"
else echo "  skip  Ruby signer (no ruby)"; fi
has "a platform token signed with the ordinary key is refused" 'platform tokens need the platform key' \
  "$(verify "$(pyrun "$(winpath "$S/sign.py")" '*' "$KEY")")"

if [ -z "${TG_SKIP_QUICKSTART:-}" ]; then
  echo "Quick start:"
  if docker ps -a --format '{{.Names}}' | grep -qxE 'tg-demo-(proxy|mysql)'; then
    bad "containers tg-demo-proxy or tg-demo-mysql already exist; remove them first"
  else
    trap cleanup EXIT
    # The page's commands, as written, except that `docker build` is skipped and
    # the image is the test image; on Windows, volume paths are converted.
    docker() {
      if [ "$1" = build ]; then return 0; fi
      local args=() swapped=0 a
      for a in "$@"; do
        if [ "$1" = run ] && [ $swapped = 0 ] && [ "$a" = tenant-guard ]; then a="$TG_QS_IMAGE"; swapped=1; fi
        case "$a" in /*:/etc/tenant-guard:ro) a="$(winpath "${a%%:/etc/tenant-guard:ro}"):/etc/tenant-guard:ro" ;; esac
        args+=("$a")
      done
      command docker "${args[@]}"
    }
    export -f docker winpath
    export TG_QS_IMAGE="$IMAGE"
    o=$(cd "$WORK" && bash "$BOOK/src/quick-start.sh" 2>&1); code=$?
    check "the quick start runs to the end" 0 "$code"
    rows=$(printf '%s\n' "$o" | grep -E '^[0-9]+	' | tr '\t' ' ')
    check "tenant 1 sees only its own orders, with no WHERE" "1 anvil 2 rocket" "$(printf '%s\n' "$rows" | head -2 | tr '\n' ' ' | sed 's/ $//')"
    check "  ...and asking for tenant 2's rows returns none" 2 "$(printf '%s\n' "$rows" | grep -c .)"
    has "DELETE FROM tenants is refused as the page says" 'ERROR 1142 \(42000\).*tenant-guard: root_insert_delete' "$o"
    has "the audit lines are in docker logs" '"decision":"refuse".*"reason":"root_insert_delete"' "$o"
    has "check-config prints configuration OK" 'configuration OK' "$o"
    check "the quick start cleans up after itself" "" "$(command docker ps -a --format '{{.Names}}' | grep -E '^tg-demo-')"
  fi
fi

echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
