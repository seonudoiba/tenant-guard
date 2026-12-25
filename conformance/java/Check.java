// Conformance checks (README.md) for JDBC: MySQL Connector/J and MariaDB
// Connector/J, both with server-side prepared statements. One Connection for
// every check, as a pool would give one to a request.
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.sql.*;
import java.util.Objects;

public class Check {
    static int failures = 0;

    interface Body { Object run() throws Exception; }

    static void check(String name, Body f) {
        Object why;
        try { why = f.run(); } catch (Exception e) { why = e.getClass().getSimpleName() + ": " + e.getMessage(); }
        if (why == null || Boolean.TRUE.equals(why)) System.out.println("ok - " + name);
        else { System.out.println("not ok - " + name + ": " + why); failures++; }
    }

    static Object eq(Object got, Object want) { return Objects.equals(got, want) ? null : "got " + got + ", want " + want; }

    static Object refused(Body f, String code) {
        try { f.run(); return "not refused"; }
        catch (Exception e) { return String.valueOf(e.getMessage()).contains("tenant-guard: " + code) ? null : "wrong error: " + e.getMessage(); }
    }

    static String env(String k) {
        String v = System.getenv(k);
        if (v == null) { System.err.println(k + " not set"); System.exit(2); }
        return v;
    }

    static Connection db;
    static PreparedStatement st;

    static long one(String sql) throws SQLException {
        try (Statement s = db.createStatement(); ResultSet r = s.executeQuery(sql)) { r.next(); return r.getLong(1); }
    }

    static long count(int id) throws SQLException {
        st.setInt(1, id);
        try (ResultSet r = st.executeQuery()) { r.next(); return r.getLong(1); }
    }

    static void exec(String sql) throws SQLException { try (Statement s = db.createStatement()) { s.execute(sql); } }

    static String url(String kind) throws Exception {
        String base = "//" + env("TG_HOST") + ":" + env("TG_PORT") + "/app?useServerPrepStmts=true";
        if (kind.equals("mariadb")) return "jdbc:mariadb:" + base + "&sslMode=verify-ca&serverSslCert=" + env("TG_CA");
        // Connector/J reads the CA from a trust store.
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        try (var in = Files.newInputStream(Path.of(env("TG_CA")))) {
            ks.setCertificateEntry("tg", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        Path store = Files.createTempFile("tg", ".p12");
        try (var out = Files.newOutputStream(store)) { ks.store(out, "changeit".toCharArray()); }
        return "jdbc:mysql:" + base + "&sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:" + store
            + "&trustCertificateKeyStorePassword=changeit&trustCertificateKeyStoreType=PKCS12";
    }

    public static void main(String[] args) throws Exception {
        String kind = args[0];
        String url = url(kind);
        check("connect", () -> { db = DriverManager.getConnection(url, env("TG_USER"), env("TG_PASSWORD")); return eq(one("SELECT 1"), 1L); });
        if (db == null) System.exit(1);
        check("unbound", () -> refused(() -> one("SELECT COUNT(*) FROM orders"), "bad_bind"));
        check("bind", () -> { exec("SET @__tenant = '" + env("TG_T1") + "'"); return eq(one("SELECT COUNT(*) FROM orders"), 2L); });
        check("prepared", () -> {
            st = db.prepareStatement("SELECT COUNT(*) FROM orders WHERE id = ?");
            long a = count(200), b = count(100);
            return eq(a + "," + b, "0,1");
        });
        check("insert", () -> {
            try (PreparedStatement ins = db.prepareStatement("INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)")) {
                ins.setInt(1, 10); ins.setBigDecimal(2, new java.math.BigDecimal("12.34")); ins.setString(3, "NG");
                ins.executeUpdate();
            }
            long n = one("SELECT COUNT(*) FROM orders");
            if (n != 3) return "count " + n + " after insert";
            try (Statement s = db.createStatement()) { return eq(s.executeUpdate("DELETE FROM orders WHERE total = 12.34"), 1); }
        });
        check("refused", () -> refused(() -> one("SELECT * FROM platform_users"), "deny_table"));
        check("after_error", () -> eq(one("SELECT 1"), 1L));
        check("switch", () -> {
            exec("SET @__tenant = '" + env("TG_T2") + "'");
            long n = one("SELECT COUNT(*) FROM orders");
            if (n != 1) return "count " + n;
            return eq(count(200), 1L);
        });
        check("transaction", () -> {
            db.setAutoCommit(false);
            try (Statement s = db.createStatement()) {
                return eq(s.executeUpdate("UPDATE orders SET paid = 1 WHERE id = 100"), 0);
            } finally { db.rollback(); db.setAutoCommit(true); }
        });
        db.close();
        System.exit(failures > 0 ? 1 : 0);
    }
}
