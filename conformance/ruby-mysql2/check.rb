# Conformance checks (README.md) for the Ruby mysql2 gem (libmysqlclient);
# Client#prepare prepares on the server.
require "mysql2"

$failures = 0
def check(name)
  why = begin
    yield
  rescue StandardError => e
    "#{e.class}: #{e.message}"
  end
  if why.nil? || why == true
    puts "ok - #{name}"
  else
    puts "not ok - #{name}: #{why}"
    $failures += 1
  end
end

def eq(got, want) = got == want ? nil : "got #{got.inspect}, want #{want.inspect}"

def refused(code)
  yield
  "not refused"
rescue StandardError => e
  e.message.include?("tenant-guard: #{code}") ? nil : "wrong error: #{e.message}"
end

def env(k) = ENV.fetch(k) { warn "#{k} not set"; exit 2 }

db = nil
one = ->(sql) { db.query(sql, as: :array).first.first }
st = nil
count = ->(id) { st.execute(id, as: :array).first.first }

check("connect") do
  db = Mysql2::Client.new(host: env("TG_HOST"), port: env("TG_PORT").to_i, username: env("TG_USER"), password: env("TG_PASSWORD"),
                          database: "app", sslca: env("TG_CA"), ssl_mode: :verify_ca)
  eq(one.("SELECT 1"), 1)
end
exit 1 if db.nil?
check("unbound") { refused("bad_bind") { one.("SELECT COUNT(*) FROM orders") } }
check("bind") { db.query("SET @__tenant = '#{env("TG_T1")}'"); eq(one.("SELECT COUNT(*) FROM orders"), 2) }
check("prepared") do
  st = db.prepare("SELECT COUNT(*) FROM orders WHERE id = ?")
  eq([count.(200), count.(100)], [0, 1])
end
check("insert") do
  db.prepare("INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)").execute(10, "12.34", "NG")
  n = one.("SELECT COUNT(*) FROM orders")
  next "count #{n} after insert" unless n == 3
  db.query("DELETE FROM orders WHERE total = 12.34")
  eq(db.affected_rows, 1)
end
check("refused") { refused("deny_table") { db.query("SELECT * FROM platform_users") } }
check("after_error") { eq(one.("SELECT 1"), 1) }
check("switch") do
  db.query("SET @__tenant = '#{env("TG_T2")}'")
  n = one.("SELECT COUNT(*) FROM orders")
  next "count #{n}" unless n == 1
  eq(count.(200), 1)
end
check("transaction") do
  db.query("START TRANSACTION")
  db.query("UPDATE orders SET paid = 1 WHERE id = 100")
  n = db.affected_rows
  db.query("ROLLBACK")
  eq(n, 0)
end
exit($failures.positive? ? 1 : 0)
