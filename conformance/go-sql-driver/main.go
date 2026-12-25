// Conformance checks (README.md) for Go database/sql with go-sql-driver/mysql.
// database/sql pools connections, so binding needs one connection for the
// session: db.Conn takes it, and every check runs on it.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"os"
	"strings"

	"github.com/go-sql-driver/mysql"
)

var failures int

func check(name string, f func() error) {
	if err := f(); err != nil {
		fmt.Printf("not ok - %s: %v\n", name, err)
		failures++
		return
	}
	fmt.Printf("ok - %s\n", name)
}

func eq[T comparable](got, want T) error {
	if got != want {
		return fmt.Errorf("got %v, want %v", got, want)
	}
	return nil
}

func refused(err error, code string) error {
	if err == nil {
		return fmt.Errorf("not refused")
	}
	if !strings.Contains(err.Error(), "tenant-guard: "+code) {
		return fmt.Errorf("wrong error: %v", err)
	}
	return nil
}

func env(k string) string {
	v, ok := os.LookupEnv(k)
	if !ok {
		fmt.Fprintf(os.Stderr, "%s not set\n", k)
		os.Exit(2)
	}
	return v
}

func main() {
	ctx := context.Background()
	pem, err := os.ReadFile(env("TG_CA"))
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	if err := mysql.RegisterTLSConfig("tg", &tls.Config{RootCAs: pool, ServerName: env("TG_HOST")}); err != nil {
		panic(err)
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.DBName, cfg.TLSConfig = env("TG_USER"), env("TG_PASSWORD"), "tcp", "app", "tg"
	cfg.Addr = env("TG_HOST") + ":" + env("TG_PORT")
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		panic(err)
	}
	defer db.Close()

	var c *sql.Conn
	one := func(q string, args ...any) (n int64, err error) { err = c.QueryRowContext(ctx, q, args...).Scan(&n); return }
	var st *sql.Stmt
	count := func(id int) (n int64, err error) { err = st.QueryRowContext(ctx, id).Scan(&n); return }

	check("connect", func() error {
		if c, err = db.Conn(ctx); err != nil {
			return err
		}
		n, err := one("SELECT 1")
		if err != nil {
			return err
		}
		return eq(n, 1)
	})
	if c == nil {
		os.Exit(1)
	}
	check("unbound", func() error { _, err := one("SELECT COUNT(*) FROM orders"); return refused(err, "bad_bind") })
	check("bind", func() error {
		if _, err := c.ExecContext(ctx, "SET @__tenant = '"+env("TG_T1")+"'"); err != nil {
			return err
		}
		n, err := one("SELECT COUNT(*) FROM orders")
		if err != nil {
			return err
		}
		return eq(n, 2)
	})
	check("prepared", func() error {
		if st, err = c.PrepareContext(ctx, "SELECT COUNT(*) FROM orders WHERE id = ?"); err != nil {
			return err
		}
		a, err := count(200)
		if err != nil {
			return err
		}
		b, err := count(100)
		if err != nil {
			return err
		}
		return eq([2]int64{a, b}, [2]int64{0, 1})
	})
	check("insert", func() error {
		if _, err := c.ExecContext(ctx, "INSERT INTO orders (customer_id, total, country) VALUES (?, ?, ?)", 10, "12.34", "NG"); err != nil {
			return err
		}
		if n, err := one("SELECT COUNT(*) FROM orders"); err != nil || n != 3 {
			return fmt.Errorf("count %d after insert (%v)", n, err)
		}
		r, err := c.ExecContext(ctx, "DELETE FROM orders WHERE total = 12.34")
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		return eq(n, 1)
	})
	check("refused", func() error { _, err := c.ExecContext(ctx, "SELECT * FROM platform_users"); return refused(err, "deny_table") })
	check("after_error", func() error { n, err := one("SELECT 1"); if err != nil { return err }; return eq(n, 1) })
	check("switch", func() error {
		if _, err := c.ExecContext(ctx, "SET @__tenant = '"+env("TG_T2")+"'"); err != nil {
			return err
		}
		n, err := one("SELECT COUNT(*) FROM orders")
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("count %d", n)
		}
		if st == nil {
			return fmt.Errorf("no statement from the prepared check")
		}
		m, err := count(200)
		if err != nil {
			return err
		}
		return eq(m, 1)
	})
	check("transaction", func() error {
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		r, err := tx.ExecContext(ctx, "UPDATE orders SET paid = 1 WHERE id = 100")
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		return eq(n, 0)
	})
	c.Close()
	if failures > 0 {
		os.Exit(1)
	}
}
