"""Conformance checks (README.md) for the Python DB-API drivers. Both
interpolate parameters on the client: the proxy sees the values in the text."""
import os
import sys

env = os.environ.__getitem__
driver = sys.argv[1]
failures = 0


def check(name, f):
    global failures
    try:
        why = f()
    except Exception as e:  # noqa: BLE001
        why = f"{type(e).__name__}: {e}"
    if why is True or why is None:
        print(f"ok - {name}")
    else:
        print(f"not ok - {name}: {why}")
        failures += 1


def eq(got, want):
    return True if got == want else f"got {got!r}, want {want!r}"


def refused(f, code):
    try:
        f()
    except Exception as e:  # noqa: BLE001
        return True if f"tenant-guard: {code}" in str(e) else f"wrong error: {e}"
    return "not refused"


def connect():
    kw = dict(host=env("TG_HOST"), port=int(env("TG_PORT")), user=env("TG_USER"), database="app", autocommit=True)
    if driver == "pymysql":
        import pymysql
        return pymysql.connect(password=env("TG_PASSWORD"), ssl={"ca": env("TG_CA")}, ssl_verify_cert=True, **kw)
    import MySQLdb
    return MySQLdb.connect(password=env("TG_PASSWORD"), ssl_mode="VERIFY_CA", ssl={"ca": env("TG_CA")}, **kw)


db = None


def one(sql, args=None):
    with db.cursor() as c:
        c.execute(sql, args)
        return c.fetchone()[0]


def execute(sql, args=None):
    with db.cursor() as c:
        return c.execute(sql, args)


def do_connect():
    global db
    db = connect()
    return eq(one("SELECT 1"), 1)


check("connect", do_connect)
check("unbound", lambda: refused(lambda: one("SELECT COUNT(*) FROM orders"), "bad_bind"))
check("bind", lambda: (execute("SET @__tenant = %s", (env("TG_T1"),)), eq(one("SELECT COUNT(*) FROM orders"), 2))[1])
q = "SELECT COUNT(*) FROM orders WHERE id = %s"
check("prepared", lambda: eq((one(q, (200,)), one(q, (100,))), (0, 1)))


def insert():
    execute("INSERT INTO orders (customer_id, total, country) VALUES (%s, %s, %s)", (10, "12.34", "NG"))
    n = one("SELECT COUNT(*) FROM orders")
    if n != 3:
        return f"count {n} after insert"
    return eq(execute("DELETE FROM orders WHERE total = 12.34"), 1)


check("insert", insert)
check("refused", lambda: refused(lambda: one("SELECT * FROM platform_users"), "deny_table"))
check("after_error", lambda: eq(one("SELECT 1"), 1))
check("switch", lambda: (execute("SET @__tenant = %s", (env("TG_T2"),)), eq((one("SELECT COUNT(*) FROM orders"), one(q, (200,))), (1, 1)))[1])


def transaction():
    execute("START TRANSACTION")
    n = execute("UPDATE orders SET paid = 1 WHERE id = 100")
    db.rollback()
    return eq(n, 0)


check("transaction", transaction)
sys.exit(1 if failures else 0)
