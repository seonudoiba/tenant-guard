//! One client connection: handshake, tenant binding, the command loop and
//! result relaying.
//!
//! Each client connection owns one backend connection for its whole life, because
//! transactions, variables and prepared statements belong to the connection. A
//! client that leaves between commands gives it back, reset, to the pool (pool.rs).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tg_observe::{AuditEvent, Counters, now_ms};
use tg_policy::{Binding, Mode, Tenant, TenantId, TokenError, mode::schema_of, token};
use tg_protocol::consts::{UTF8MB4_GENERAL_CI, cap, com, status};
use tg_protocol::handshake::{BackendInfo, BackendLogin, accept_client, connect_backend, finish_accept};
use tg_protocol::response::{FirstPacket, classify_first, err_packet, ok_packet, status_of, uses_eof};
use tg_protocol::stmt::{
    ParamValue, execute_types, parse_execute_params, parse_prepare_ok, set_statement_id, statement_id, with_types,
};
use tg_protocol::tls::Stream;
use tg_protocol::{Packet, PacketStream, ProtocolError};
use tg_protocol::client::quote;
use tg_sql::{Analysis, CacheResult, Context, KeyValue, Outcome, ParentCheck, Reason, Refusal, StatementKind};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::pool::{self, Backend, Io, Key};
use crate::{Conn, ExpiryMode, Live, ProxyError, Shared, expected_platform_actor};
type R<T> = Result<T, ProxyError>;

/// A tenant id no real tenant has; used to analyze statements before binding.
const UNBOUND: TenantId = TenantId::Int(i64::MIN);

struct Stmt {
    backend_id: u32,
    sql: String,
    num_params: u16,
    param_checks: Vec<usize>,
    /// Derived-table keys the statement writes, checked at each execute.
    parent_checks: Vec<ParentCheck>,
    types: Vec<(u8, bool)>,
    long_data: Vec<bool>,
    /// Raw parameter types from the last execute that sent them.
    raw_types: Option<Vec<u8>>,
    /// The backend statement has never received parameter types.
    needs_types: bool,
    /// Tenant the statement was rewritten for; a different session tenant means
    /// it must be prepared again.
    tenant: Option<Tenant>,
    /// Config generation it was rewritten under; after a reload it is
    /// prepared again under the new registry.
    generation: u64,
    /// The current database's mode when it was prepared; after a `USE` into a
    /// database with another mode it is prepared again under that one.
    db_mode: Mode,
    /// The mode it was planned under (for the checks made at execute).
    mode: Mode,
}

struct Session<'a> {
    shared: &'a Shared,
    /// The policy generation for the current command (taken afresh for each).
    live: Arc<Live>,
    conn_id: u32,
    caps: u32,
    client: Io,
    backend: Io,
    /// What the pool needs to take the backend connection back.
    backend_meta: (BackendInfo, Key, Vec<Option<String>>),
    binding: Option<Binding>,
    /// The binding made at login (a pinned user or the `tg_tenant` connection
    /// attribute), restored by COM_RESET_CONNECTION.
    login_binding: Option<Binding>,
    /// The login is pinned to this tenant: no token may bind another.
    pinned: Option<Tenant>,
    /// The login name, for messages.
    user: String,
    status: u16,
    current_db: Option<String>,
    stmts: HashMap<u32, Stmt>,
    next_stmt: u32,
    /// The plan cache result of the last analysis, for the decision-time metric.
    last_cache: std::cell::Cell<CacheResult>,
    /// The backend is MariaDB (from its handshake version), so its sequence
    /// functions are built in.
    mariadb: bool,
}

/// What to do with a statement.
enum Plan {
    /// Forward this SQL.
    Forward(String),
    /// Answer the client locally with this packet (OK or ERR).
    Reply(Vec<u8>),
}

pub async fn run(stream: Conn, conn_id: u32, shared: &Shared) -> R<()> {
    let cfg = &shared.cfg;
    let live = shared.live();
    let policy = &live.policy;
    let local = stream.is_local();
    let mut client = PacketStream::new(Stream::Plain(stream), cfg.max_packet);
    client.set_local(local);
    let offered = cap::OFFERED & (shared.backend_caps | cap::CONNECT_ATTRS);
    let accepted =
        accept_client(&mut client, &policy.users, conn_id, &shared.server_version, offered, policy.client_tls.as_ref())
            .await?;
    if accepted.tls {
        Counters::inc(&shared.counters.connections_tls);
    }
    if let Some(i) = tg_observe::LOGIN_LABELS.iter().position(|l| *l == accepted.login.as_str()) {
        Counters::inc(&shared.counters.logins[i]);
    }

    let database = accepted.handshake.database.clone().or_else(|| cfg.default_database.clone());
    if let Some(db) = &database {
        if policy.modes.for_db(Some(db)).enforces() && !policy.registry.guards_schema(db) {
            let msg = format!("tenant-guard: foreign_schema database `{db}` is not guarded");
            client.write_flush(accepted.next_seq, &err_packet(1044, "42000", &msg)).await?;
            return Ok(());
        }
    }

    let charset = if accepted.handshake.charset == 0 { UTF8MB4_GENERAL_CI } else { accepted.handshake.charset };
    let key = Key::new(accepted.capabilities, charset, database.clone());
    let backend = match acquire(shared, key, accepted.capabilities).await {
        Ok(b) => b,
        Err(e) => {
            Counters::inc(&shared.counters.backend_errors);
            let (code, msg) = match &e {
                ProxyError::Backend { .. } => (2003, "tenant-guard: backend unavailable".to_owned()),
                ProxyError::Protocol(p) => (2003, format!("tenant-guard: backend login failed: {p}")),
                other => (1105, format!("tenant-guard: {other}")),
            };
            client.write_flush(accepted.next_seq, &err_packet(code, "HY000", &msg)).await?;
            return Err(e);
        }
    };
    let Backend { io: backend, info, key, charset_vars } = backend;
    let pinned = policy.pinned.get(&accepted.handshake.username).cloned();
    let mut s = Session {
        shared,
        live: live.clone(),
        conn_id,
        // Packet formats must match on both sides.
        caps: accepted.capabilities & info.capabilities,
        client,
        backend,
        backend_meta: (info.clone(), key, charset_vars),
        binding: pinned.clone(),
        login_binding: pinned.clone(),
        pinned: pinned.map(|b| b.tenant),
        user: accepted.handshake.username.clone(),
        status: info.status,
        current_db: database,
        stmts: HashMap::new(),
        next_stmt: 1,
        last_cache: std::cell::Cell::new(CacheResult::Disabled),
        mariadb: info.server_version.to_ascii_lowercase().contains("mariadb"),
    };
    let attr = accepted.handshake.attrs.iter().find(|(k, _)| k == TENANT_ATTR).map(|(_, v)| v.clone());
    if let Err(r) = s.bind_at_login(attr.as_deref()) {
        let (code, state) = r.reason.mysql_error();
        s.client.write_flush(accepted.next_seq, &err_packet(code, state, &r.to_string())).await?;
        s.release().await;
        return Ok(());
    }
    finish_accept(&mut s.client, accepted.next_seq).await?;
    // An error leaves the backend in an unknown state (perhaps mid-result), so
    // only a session that ended between commands gives its connection back.
    s.command_loop().await?;
    s.release().await;
    Ok(())
}

/// A backend connection for `key`: an idle one from the pool if it still
/// answers, otherwise a new login.
async fn acquire(shared: &Shared, key: Key, caps: u32) -> R<Backend> {
    let pool = &shared.pool;
    loop {
        let mut expired = Vec::new();
        let found = pool.take(&key, &mut expired);
        for b in expired {
            pool::close(b).await;
        }
        let Some(mut b) = found else { break };
        // One round trip: the server may have closed it (wait_timeout, a
        // restart, KILL), and a new login would be refused if the global
        // sql_mode now changes how SQL is read, so a reused one is too.
        if still_usable(&mut b, caps).await {
            Counters::inc(&pool.stats.reused);
            return Ok(b);
        }
        Counters::inc(&pool.stats.closed_unusable);
        pool::close(b).await;
    }
    open_backend(shared, key, caps).await
}

/// Logs in to the backend for a client with these capabilities.
async fn open_backend(shared: &Shared, key: Key, caps: u32) -> R<Backend> {
    let cfg = &shared.cfg;
    let stream = TcpStream::connect(&cfg.backend_addr)
        .await
        .map_err(|source| ProxyError::Backend { addr: cfg.backend_addr.clone(), source })?;
    let _ = stream.set_nodelay(true);
    let mut io = PacketStream::new(Stream::Plain(Conn::Tcp(stream)), cfg.max_packet);
    let login = BackendLogin {
        user: &cfg.backend_user,
        password: &cfg.backend_password,
        database: key.database.as_deref(),
        capabilities: caps,
        charset: key.charset,
        attrs: vec![("_client_name".to_owned(), "tenant-guard".to_owned())],
        tls: Some(&cfg.backend_tls),
    };
    let info = connect_backend(&mut io, &login).await?;
    Counters::inc(&shared.pool.stats.opened);
    if info.status & status::NO_BACKSLASH_ESCAPES != 0 {
        return Err(ProxyError::NoBackslashEscapes);
    }
    // ANSI_QUOTES has no status flag: ask. This also covers a server whose
    // global sql_mode has it.
    let (charset_vars, _) = session_vars(&mut io, caps & info.capabilities).await?;
    Ok(Backend { io, info, key, charset_vars })
}

/// Checks the session's sql_mode, and returns its character set variables (so a
/// reset can be checked against a fresh login) and current database.
async fn session_vars(backend: &mut Io, caps: u32) -> R<(Vec<Option<String>>, Option<String>)> {
    let rows = tg_protocol::client::query(
        backend,
        caps,
        "SELECT @@SESSION.sql_mode, @@character_set_client, @@character_set_results, @@collation_connection, DATABASE()",
    )
    .await?;
    let mut row = rows.into_iter().next().unwrap_or_default();
    row.resize(5, None);
    if let Some(m) = tg_sql::lexical_sql_mode(row[0].as_deref().unwrap_or_default()) {
        return Err(ProxyError::LexicalSqlMode(m));
    }
    let database = row.pop().flatten();
    Ok((row.drain(1..).collect(), database))
}

/// COM_RESET_CONNECTION, then checks that the connection is as a new login
/// would be. Returns its current database (a USE survives the reset).
async fn reset_for_pool(b: &mut Backend, caps: u32) -> R<Option<String>> {
    b.io.write_flush(0, &[com::RESET_CONNECTION]).await?;
    let p = b.io.read().await?;
    let status = status_of(&p).filter(|_| p.is_ok()).ok_or(ProtocolError::Malformed("COM_RESET_CONNECTION reply"))?;
    if status & (status::IN_TRANS | status::NO_BACKSLASH_ESCAPES) != 0 {
        return Err(ProtocolError::Malformed("status after COM_RESET_CONNECTION").into());
    }
    let (mut charset_vars, mut database) = session_vars(&mut b.io, caps).await?;
    if charset_vars != b.charset_vars {
        // MySQL's reset sets the character set to the server's default, not to
        // the one the login asked for: set the login's again, then check.
        if let [Some(client), _, Some(collation)] = b.charset_vars.as_slice() {
            let sql = format!("SET NAMES {} COLLATE {}", quote(client), quote(collation));
            tg_protocol::client::query(&mut b.io, caps, &sql).await?;
            (charset_vars, database) = session_vars(&mut b.io, caps).await?;
        }
        if charset_vars != b.charset_vars {
            return Err(ProtocolError::Unsupported("the reset changed the character set".into()).into());
        }
    }
    // The next session starts from the reset's status (autocommit as the
    // server's default has it).
    b.info.status = status;
    Ok(database)
}

/// An idle pooled connection answers, and the server's global sql_mode would
/// still let a new login in.
async fn still_usable(b: &mut Backend, caps: u32) -> bool {
    match tg_protocol::client::query(&mut b.io, caps & b.info.capabilities, "SELECT @@GLOBAL.sql_mode").await {
        Ok(rows) => {
            let mode = rows.first().and_then(|r| r.first()).cloned().flatten().unwrap_or_default();
            tg_sql::lexical_sql_mode(&mode).is_none()
        }
        Err(_) => false,
    }
}

/// The connection attribute that carries a token (connection-attribute binding).
const TENANT_ATTR: &str = "tg_tenant";

/// Fails if the backend session's sql_mode changes how SQL is read.
async fn check_sql_mode(backend: &mut Io, caps: u32) -> R<()> {
    let rows = tg_protocol::client::query(backend, caps, "SELECT @@SESSION.sql_mode").await?;
    let mode = rows.first().and_then(|r| r.first()).cloned().flatten().unwrap_or_default();
    match tg_sql::lexical_sql_mode(&mode) {
        Some(m) => Err(ProxyError::LexicalSqlMode(m)),
        None => Ok(()),
    }
}

impl Session<'_> {
    /// The client has left between commands: resets the backend connection and
    /// gives it to the pool, or closes it if the reset does not leave it as a
    /// fresh login would be.
    async fn release(self) {
        let Session { shared, conn_id, caps, backend: io, backend_meta: (info, mut key, charset_vars), .. } = self;
        let pool = &shared.pool;
        let mut b = Backend { io, info, key: key.clone(), charset_vars };
        if !pool.enabled() {
            pool::close(b).await;
            return;
        }
        match reset_for_pool(&mut b, caps).await {
            Ok(database) => {
                key.database = database;
                b.key = key;
                for old in pool.put(b) {
                    pool::close(old).await;
                }
            }
            Err(e) => {
                debug!(conn = conn_id, error = %e, "backend connection not pooled");
                Counters::inc(&pool.stats.closed_reset_failed);
                pool::close(b).await;
            }
        }
    }

    /// The current database's mode: for binds, and the floor for statements.
    fn mode(&self) -> Mode {
        self.live.policy.modes.for_db(self.current_db.as_deref())
    }

    async fn command_loop(&mut self) -> R<()> {
        loop {
            let p = match self.client.read().await {
                Ok(p) => p,
                Err(ProtocolError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            // A reload takes effect from the next command on.
            self.live = self.shared.live();
            // Whatever set it (a SET we did not foresee, a stored routine, the
            // server's global sql_mode), from here on the rewriter's view of string
            // literals would be wrong. End the session instead.
            if self.status & status::NO_BACKSLASH_ESCAPES != 0 {
                return Err(ProxyError::NoBackslashEscapes);
            }
            let Some(cmd) = p.first() else { return Ok(()) };
            match cmd {
                // The backend connection stays open for the pool (see release).
                com::QUIT => return Ok(()),
                com::QUERY => self.on_query(p).await?,
                com::STMT_PREPARE => self.on_prepare(p).await?,
                com::STMT_EXECUTE => self.on_execute(p).await?,
                com::STMT_SEND_LONG_DATA => self.on_long_data(p).await?,
                com::STMT_CLOSE => self.on_close(p).await?,
                com::STMT_RESET => self.on_stmt_reset(p).await?,
                com::PING | com::STATISTICS => {
                    self.forward_simple(&p.payload).await?;
                }
                com::FIELD_LIST => {
                    self.backend.write_flush(0, &p.payload).await?;
                    self.relay_until_eof().await?;
                }
                com::INIT_DB => self.on_init_db(p).await?,
                com::RESET_CONNECTION => {
                    self.forward_simple(&p.payload).await?;
                    // Back to the login's own binding (a pinned user, or the
                    // connection attribute), as pools reset between uses.
                    self.binding = self.login_binding.clone();
                    self.stmts.clear();
                    // The reset restores the server's global sql_mode, which may
                    // have changed since the session began.
                    check_sql_mode(&mut self.backend, self.caps).await?;
                }
                com::SET_OPTION => {
                    // 0 = MYSQL_OPTION_MULTI_STATEMENTS_ON
                    if p.payload.get(1..3) == Some(&[0, 0]) {
                        self.reply_err(1, Reason::MultiStatement, "multi-statements are disabled").await?;
                    } else {
                        self.forward_simple(&p.payload).await?;
                    }
                }
                _ => {
                    let msg = format!("tenant-guard: command {cmd:#04x} is not supported");
                    self.client.write_flush(1, &err_packet(1047, "08S01", &msg)).await?;
                }
            }
        }
    }

    // ------------------------------------------------------------ decisions

    /// Analyzes a statement and picks the mode it runs under: the strictest of
    /// the current database's and those of the databases it names.
    fn analyze(&self, sql: &str) -> (Analysis, Mode) {
        let live = &self.live;
        let unbound = Tenant::One(UNBOUND);
        let tenant = self.binding.as_ref().map(|b| &b.tenant).unwrap_or(&unbound);
        let floor = self.mode();
        let mut ctx = Context {
            registry: &live.policy.registry,
            tenant,
            strict: floor == Mode::Strict,
            mariadb: self.mariadb,
        };
        let (mut a, mut how) = live.plan_cache.analyze(sql, &ctx);
        let target = if a.kind == StatementKind::Use { use_target(sql) } else { None };
        let named = a.tables.iter().filter_map(|t| schema_of(t)).chain(target.as_deref());
        let mode = live.policy.modes.for_statement(self.current_db.as_deref(), named);
        if mode == Mode::Strict && !ctx.strict {
            // It names a strict database: decide again with the strict checks.
            ctx.strict = true;
            (a, how) = live.plan_cache.analyze(sql, &ctx);
        }
        self.last_cache.set(how);
        if self.token_expired() && !matches!(a.outcome, Outcome::Bind { .. }) {
            a.outcome = Outcome::Refuse(Refusal::new(Reason::BadBind, EXPIRED_IN_SESSION));
        }
        if self.binding.is_none() && !matches!(a.outcome, Outcome::Bind { .. } | Outcome::Refuse(_)) {
            // Before a tenant is bound, only statements that touch no table run.
            if !a.tables.is_empty() {
                a.outcome = Outcome::Refuse(Refusal::new(Reason::BadBind, "no tenant is bound to this session"));
            }
        }
        (a, mode)
    }

    /// Applies the mode to an analysis and writes the audit line.
    fn plan(&self, sql: &str, a: &Analysis, mode: Mode, command: &str, started: Instant) -> (Plan, Vec<usize>) {
        let enforce = mode.enforces();
        let counters = &self.shared.counters;
        let (plan, decision, reason, detail, rewritten, checks) = match &a.outcome {
            Outcome::Pass => (Plan::Forward(sql.to_owned()), "pass", None, None, None, vec![]),
            Outcome::Rewrite { sql: new, param_checks, .. } if enforce => {
                (Plan::Forward(new.clone()), "rewrite", None, None, Some(new.as_str()), param_checks.clone())
            }
            Outcome::Rewrite { sql: new, param_checks, .. } => (
                Plan::Forward(sql.to_owned()),
                "would_rewrite",
                None,
                None,
                Some(new.as_str()),
                param_checks.clone(),
            ),
            Outcome::Refuse(r) => {
                if r.reason == Reason::Unparseable {
                    Counters::inc(&counters.parse_errors);
                }
                if enforce {
                    let (code, state) = r.reason.mysql_error();
                    let pkt = err_packet(code, state, &r.to_string());
                    (Plan::Reply(pkt), "refuse", Some(r.reason.code()), Some(r.detail.as_str()), None, vec![])
                } else {
                    (Plan::Forward(sql.to_owned()), "would_refuse", Some(r.reason.code()), Some(r.detail.as_str()), None, vec![])
                }
            }
            Outcome::Bind { .. } => unreachable!("binds are handled before planning"),
        };
        match decision {
            "pass" => Counters::inc(&counters.statements_pass),
            "rewrite" => Counters::inc(&counters.statements_rewrite),
            "refuse" => Counters::inc(&counters.statements_refuse),
            "would_rewrite" => Counters::inc(&counters.statements_would_rewrite),
            _ => Counters::inc(&counters.statements_would_refuse),
        }
        let platform = self.binding.as_ref().is_some_and(|b| b.tenant.is_platform());
        if platform {
            Counters::inc(&counters.platform_statements);
        }
        if decision != "pass" || platform || self.shared.audit.logs_passes() {
            self.audit(mode, decision, a.kind, command, &a.tables, reason, detail, Some(sql), rewritten, started);
        }
        let label = match self.last_cache.get() {
            CacheResult::Hit => 0,
            CacheResult::Miss => 1,
            CacheResult::Uncacheable => 2,
            CacheResult::Bypass => 3,
            CacheResult::Disabled => 4,
        };
        let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        counters.decision_time[label].observe_us(us);
        (plan, checks)
    }

    #[allow(clippy::too_many_arguments)]
    fn audit(
        &self,
        mode: Mode,
        decision: &str,
        kind: StatementKind,
        command: &str,
        tables: &[String],
        reason: Option<&str>,
        detail: Option<&str>,
        sql: Option<&str>,
        rewritten: Option<&str>,
        started: Instant,
    ) {
        let mode = mode.as_str();
        self.shared.audit.write(&AuditEvent {
            v: 1,
            ts_ms: now_ms(),
            conn: self.conn_id,
            tenant: self.binding.as_ref().map(|b| b.tenant.to_string()),
            actor: self.binding.as_ref().and_then(|b| b.actor.as_deref()),
            mode,
            decision,
            kind: kind.as_str(),
            command,
            tables,
            reason,
            detail,
            sql_original: sql,
            sql_rewritten: rewritten,
            latency_us: started.elapsed().as_micros() as u64,
        });
    }

    async fn reply_err(&mut self, seq: u8, reason: Reason, detail: &str) -> R<()> {
        let r = Refusal::new(reason, detail);
        let (code, state) = reason.mysql_error();
        self.client.write_flush(seq, &err_packet(code, state, &r.to_string())).await?;
        Ok(())
    }

    /// Verifies a token and checks that this session may switch to its tenant.
    /// `[policy] expiry_mode = "per_statement"` and the session's token has expired.
    fn token_expired(&self) -> bool {
        self.live.policy.expiry_mode == ExpiryMode::PerStatement
            && self.binding.as_ref().is_some_and(|b| b.expiry <= unix_now())
    }

    /// A platform bind by an actor not in `[policy] platform_actors`: counted,
    /// logged, and noted in the audit line. The bind still happens.
    fn platform_actor_note(&self, b: &Binding) -> Option<&'static str> {
        if !b.tenant.is_platform() || expected_platform_actor(&self.live.policy.platform_actors, b.actor.as_deref()) {
            return None;
        }
        Counters::inc(&self.shared.counters.platform_unexpected_actor);
        warn!(conn = self.conn_id, actor = b.actor.as_deref().unwrap_or("-"), tenant = %b.tenant, "platform session bound by an actor not in platform_actors");
        Some("unexpected_platform_actor")
    }

    fn verify_token(&self, token_text: &str) -> Result<Binding, Refusal> {
        let policy = &self.live.policy;
        token::verify(&policy.keys, token_text, policy.registry.id_type, unix_now())
            .map_err(|e| match e {
                TokenError::Expired => Refusal::new(Reason::BadBind, "expired_token"),
                other => Refusal::new(Reason::BadBind, format!("bad_token: {other}")),
            })
            .and_then(|b| self.check_switch(&b).map(|_| b))
    }

    /// Binds at login: a pinned user is already bound; a token in the
    /// `tg_tenant` connection attribute binds (or, for a pinned user, must name
    /// the same tenant). In enforce mode a bad token refuses the login; in observe
    /// mode it is recorded and the session starts as it would without it.
    fn bind_at_login(&mut self, token_text: Option<&str>) -> Result<(), Refusal> {
        let started = Instant::now();
        let Some(text) = token_text else {
            if self.binding.is_some() {
                self.audit(self.mode(), "bind", StatementKind::Set, "connect", &[], None, Some("pinned_user"), None, None, started);
            }
            return Ok(());
        };
        match self.verify_token(text) {
            Ok(b) => {
                let note = self.platform_actor_note(&b);
                self.binding = Some(b.clone());
                self.login_binding = Some(b);
                let detail = note.map_or("connection_attribute", |_| "connection_attribute, unexpected_platform_actor");
                self.audit(self.mode(), "bind", StatementKind::Set, "connect", &[], None, Some(detail), None, None, started);
                Ok(())
            }
            Err(r) => {
                Counters::inc(&self.shared.counters.bind_failures);
                if self.mode().enforces() {
                    self.audit(self.mode(), "bind_failed", StatementKind::Set, "connect", &[], Some(r.reason.code()), Some(&r.detail), None, None, started);
                    Err(r)
                } else {
                    self.audit(self.mode(), "would_refuse", StatementKind::Set, "connect", &[], Some(r.reason.code()), Some(&r.detail), None, None, started);
                    Ok(())
                }
            }
        }
    }

    /// `SET @__tenant = '...'`: verify and bind. Never forwarded.
    async fn on_bind(&mut self, token_text: &str, started: Instant) -> R<()> {
        let result = self.verify_token(token_text);
        match result {
            Ok(b) => {
                // A `*` session's SQL passes unchecked, sql_mode included. Before
                // its connection serves anything narrower, make sure the server
                // still reads SQL the way the rewriter does.
                let from_all = matches!(self.binding.as_ref().map(|o| &o.tenant), Some(Tenant::All));
                if from_all && b.tenant != Tenant::All {
                    if let Err(e) = check_sql_mode(&mut self.backend, self.caps).await {
                        let msg = format!("tenant-guard: {e}");
                        self.client.write_flush(1, &err_packet(1105, "HY000", &msg)).await?;
                        return Err(e);
                    }
                }
                let changed = self.binding.as_ref().map(|old| old.tenant != b.tenant).unwrap_or(true);
                let note = self.platform_actor_note(&b);
                self.binding = Some(b);
                if changed {
                    // Rewritten statements carry the old tenant; prepare them again on use.
                    for st in self.stmts.values_mut() {
                        if st.tenant.as_ref() != self.binding.as_ref().map(|b| &b.tenant) {
                            st.tenant = None;
                        }
                    }
                }
                self.audit(self.mode(), "bind", StatementKind::Set, "query", &[], None, note, None, None, started);
                self.client.write_flush(1, &ok_packet(0, 0, self.status, 0)).await?;
            }
            Err(r) => {
                Counters::inc(&self.shared.counters.bind_failures);
                if self.mode().enforces() {
                    self.audit(self.mode(), "bind_failed", StatementKind::Set, "query", &[], Some(r.reason.code()), Some(&r.detail), None, None, started);
                    self.reply_err(1, r.reason, &r.detail).await?;
                } else {
                    // Observe mode: keep the application working, record the failure.
                    self.audit(self.mode(), "would_refuse", StatementKind::Set, "query", &[], Some(r.reason.code()), Some(&r.detail), None, None, started);
                    self.client.write_flush(1, &ok_packet(0, 0, self.status, 0)).await?;
                }
            }
        }
        Ok(())
    }

    fn check_switch(&self, new: &Binding) -> Result<(), Refusal> {
        if let Some(p) = self.pinned.as_ref().filter(|p| **p != new.tenant) {
            return Err(Refusal::new(
                Reason::BadBind,
                format!("pinned_login: `{}` may only act for tenant {p}, not {}", self.user, new.tenant),
            ));
        }
        if let Some(old) = &self.binding {
            if old.tenant != new.tenant && self.status & status::IN_TRANS != 0 {
                return Err(Refusal::new(Reason::BadBind, "switch_in_transaction"));
            }
        }
        if !new.tenant.is_platform() {
            if let Some(db) = &self.current_db {
                if !self.live.policy.registry.guards_schema(db) {
                    return Err(Refusal::new(Reason::ForeignSchema, format!("current database `{db}` is not guarded")));
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ commands

    async fn on_query(&mut self, p: Packet) -> R<()> {
        let started = Instant::now();
        let sql = String::from_utf8_lossy(&p.payload[1..]).into_owned();
        let (a, mode) = self.analyze(&sql);
        if let Outcome::Bind { token } = &a.outcome {
            return self.on_bind(token, started).await;
        }
        let (plan, _) = self.plan(&sql, &a, mode, "query", started);
        match plan {
            Plan::Reply(pkt) => {
                self.client.write_flush(1, &pkt).await?;
            }
            Plan::Forward(text) => {
                let parents = parent_checks_of(&a);
                if !parents.is_empty() && !self.parents_ok(&parents, None, mode, &sql, a.kind, &a.tables, "query", started).await? {
                    return Ok(());
                }
                let mut payload = Vec::with_capacity(text.len() + 1);
                payload.push(com::QUERY);
                payload.extend_from_slice(text.as_bytes());
                self.backend.write_flush(0, &payload).await?;
                if a.kind == StatementKind::Set && self.watches_sql_mode(&sql) {
                    return self.relay_set_sql_mode().await;
                }
                let ok = self.relay_result().await?;
                if ok && a.kind == StatementKind::Use {
                    self.current_db = use_target(&sql);
                }
            }
        }
        Ok(())
    }

    /// A statement that may set sql_mode, in a session whose SQL the proxy reads
    /// (all but `*`, which checks the mode when it binds a tenant).
    fn watches_sql_mode(&self, sql: &str) -> bool {
        let all = matches!(self.binding.as_ref().map(|b| &b.tenant), Some(Tenant::All));
        !all && sql.to_ascii_lowercase().contains("sql_mode")
    }

    /// Relays the reply to a SET that may have changed sql_mode, after reading
    /// the session's mode back: an expression's value (Rails sets one at connect)
    /// is only known once it has run, and observe mode forwards even a refused
    /// SET. If the new mode changes how SQL is read, the client gets an error
    /// instead of the OK and the session ends: the proxy can no longer read its
    /// statements safely.
    async fn relay_set_sql_mode(&mut self) -> R<()> {
        let p = self.backend.read().await?;
        if let Some(s) = status_of(&p) {
            self.status = s;
        }
        if p.is_ok() {
            if let Err(e) = check_sql_mode(&mut self.backend, self.caps).await {
                let msg = format!("tenant-guard: {e}");
                self.client.write_flush(p.seq, &err_packet(1105, "HY000", &msg)).await?;
                return Err(e);
            }
        }
        self.client.write_flush(p.seq, &p.payload).await?;
        Ok(())
    }

    /// Checks, on the backend, that every derived-table key a write sets is the
    /// key of a parent row the tenant can read. `false` if the write was refused
    /// (the client has its error); in observe mode a failed check is logged as
    /// `would_refuse` and the write goes ahead.
    #[allow(clippy::too_many_arguments)]
    async fn parents_ok(
        &mut self,
        checks: &[ParentCheck],
        params: Option<&[ParamValue]>,
        mode: Mode,
        sql: &str,
        kind: StatementKind,
        tables: &[String],
        command: &str,
        started: Instant,
    ) -> R<bool> {
        let Some(detail) = self.failed_parent_check(checks, params).await? else { return Ok(true) };
        let counters = &self.shared.counters;
        if mode.enforces() {
            self.audit(mode, "refuse", kind, command, tables, Some("tenant_mismatch"), Some(&detail), Some(sql), None, started);
            Counters::inc(&counters.statements_refuse);
            self.reply_err(1, Reason::TenantMismatch, &detail).await?;
            return Ok(false);
        }
        self.audit(mode, "would_refuse", kind, command, tables, Some("tenant_mismatch"), Some(&detail), Some(sql), None, started);
        Counters::inc(&counters.statements_would_refuse);
        Ok(true)
    }

    /// `None` if every key checks out, else why not.
    async fn failed_parent_check(&mut self, checks: &[ParentCheck], params: Option<&[ParamValue]>) -> R<Option<String>> {
        // Only tenant sessions write with checks; `*` sessions pass as written.
        let Some(tenant @ Tenant::One(_)) = self.binding.as_ref().map(|b| b.tenant.clone()) else { return Ok(None) };
        let mut queries = Vec::with_capacity(checks.len());
        {
            let ctx = Context { registry: &self.live.policy.registry, tenant: &tenant, strict: false, mariadb: self.mariadb };
            for c in checks {
                let mut values = Vec::with_capacity(c.values.len());
                for v in &c.values {
                    let text = match v {
                        KeyValue::Literal(s) => s.clone(),
                        KeyValue::Param(i) => match params.and_then(|p| p.get(*i)) {
                            Some(ParamValue::Int(n)) => n.to_string(),
                            Some(ParamValue::UInt(n)) => n.to_string(),
                            Some(ParamValue::Bytes(b)) => match std::str::from_utf8(b) {
                                Ok(s) => quote(s),
                                Err(_) => return Ok(Some(format!("parameter {} is not text", i + 1))),
                            },
                            Some(ParamValue::Null) => {
                                return Ok(Some(format!("parameter {} sets a derived table's key to NULL", i + 1)));
                            }
                            _ => return Ok(Some(format!("parameter {} cannot be checked against `{}`", i + 1, c.parent))),
                        },
                    };
                    values.push(text);
                }
                match tg_sql::parent_check_sql(&ctx, &c.parent, &c.parent_key, &values) {
                    Ok(q) => queries.push((c.parent.clone(), q)),
                    Err(r) => return Ok(Some(r.detail)),
                }
            }
        }
        for (parent, q) in queries {
            let missing = match tg_protocol::client::query(&mut self.backend, self.caps, &q).await {
                Ok(rows) => rows.first().and_then(|r| r.first()).cloned().flatten(),
                Err(ProtocolError::Server { message, .. }) => {
                    return Ok(Some(format!("the check against `{parent}` failed: {message}")));
                }
                Err(e) => return Err(e.into()),
            };
            if missing.as_deref() != Some("0") {
                return Ok(Some(format!("a key is not one of this tenant's `{parent}` rows")));
            }
        }
        Ok(None)
    }

    async fn on_init_db(&mut self, p: Packet) -> R<()> {
        let db = String::from_utf8_lossy(&p.payload[1..]).into_owned();
        let tenant_session = self.binding.as_ref().is_none_or(|b| !b.tenant.is_platform());
        let mode = self.live.policy.modes.for_statement(self.current_db.as_deref(), [db.as_str()]);
        if tenant_session && !self.live.policy.registry.guards_schema(&db) && mode.enforces() {
            return self.reply_err(1, Reason::ForeignSchema, &format!("database `{db}` is not guarded")).await;
        }
        if self.forward_simple(&p.payload).await? {
            self.current_db = Some(db);
        }
        Ok(())
    }

    async fn on_prepare(&mut self, p: Packet) -> R<()> {
        let started = Instant::now();
        let sql = String::from_utf8_lossy(&p.payload[1..]).into_owned();
        let (a, mode) = self.analyze(&sql);
        if matches!(a.outcome, Outcome::Bind { .. }) {
            return self.reply_err(1, Reason::BadBind, "bind the tenant with a plain query, not a prepared statement").await;
        }
        let (plan, checks) = self.plan(&sql, &a, mode, "prepare", started);
        let text = match plan {
            Plan::Reply(pkt) => {
                self.client.write_flush(1, &pkt).await?;
                return Ok(());
            }
            Plan::Forward(t) => t,
        };
        let client_id = self.next_stmt;
        match self.prepare_backend(&text, Some(client_id)).await? {
            None => {} // backend refused; its ERR was relayed
            Some((backend_id, num_params)) => {
                self.next_stmt = self.next_stmt.wrapping_add(1).max(1);
                self.stmts.insert(
                    client_id,
                    Stmt {
                        backend_id,
                        sql,
                        num_params,
                        param_checks: checks,
                        parent_checks: parent_checks_of(&a),
                        types: Vec::new(),
                        long_data: vec![false; num_params as usize],
                        raw_types: None,
                        needs_types: false,
                        tenant: self.binding.as_ref().map(|b| b.tenant.clone()),
                        generation: self.live.generation,
                        db_mode: self.mode(),
                        mode,
                    },
                );
            }
        }
        Ok(())
    }

    /// Sends COM_STMT_PREPARE. With `relay_as`, the response is relayed to the
    /// client with the statement id replaced; otherwise it is consumed.
    async fn prepare_backend(&mut self, sql: &str, relay_as: Option<u32>) -> R<Option<(u32, u16)>> {
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.push(com::STMT_PREPARE);
        payload.extend_from_slice(sql.as_bytes());
        self.backend.write_flush(0, &payload).await?;
        let mut first = self.backend.read().await?;
        if first.is_err() {
            if relay_as.is_some() {
                self.client.write_flush(first.seq, &first.payload).await?;
            }
            return Ok(None);
        }
        let ok = parse_prepare_ok(&first.payload)?;
        if let Some(id) = relay_as {
            set_statement_id(&mut first.payload, 1, id)?;
            self.client.write(first.seq, &first.payload).await?;
        }
        let eof = uses_eof(self.caps);
        for (n, _) in [(ok.num_params, "params"), (ok.num_columns, "columns")] {
            if n == 0 {
                continue;
            }
            let extra = usize::from(eof);
            for _ in 0..(n as usize + extra) {
                let p = self.backend.read().await?;
                if relay_as.is_some() {
                    self.client.write(p.seq, &p.payload).await?;
                }
            }
        }
        if relay_as.is_some() {
            self.client.flush().await?;
        }
        Ok(Some((ok.statement_id, ok.num_params)))
    }

    async fn on_execute(&mut self, mut p: Packet) -> R<()> {
        let started = Instant::now();
        let client_id = statement_id(&p.payload, 1)?;
        let Some(st) = self.stmts.get(&client_id) else {
            let msg = format!("Unknown prepared statement handler ({client_id}) given to mysqld_stmt_execute");
            self.client.write_flush(1, &err_packet(1243, "HY000", &msg)).await?;
            return Ok(());
        };

        if self.token_expired() {
            let (mode, sql) = (st.mode, st.sql.clone());
            if mode.enforces() {
                self.audit(mode, "refuse", StatementKind::Other, "execute", &[], Some("bad_bind"), Some(EXPIRED_IN_SESSION), Some(&sql), None, started);
                Counters::inc(&self.shared.counters.statements_refuse);
                return self.reply_err(1, Reason::BadBind, EXPIRED_IN_SESSION).await;
            }
            self.audit(mode, "would_refuse", StatementKind::Other, "execute", &[], Some("bad_bind"), Some(EXPIRED_IN_SESSION), Some(&sql), None, started);
            Counters::inc(&self.shared.counters.statements_would_refuse);
        }
        let Some(st) = self.stmts.get(&client_id) else { return Ok(()) };

        // Prepared for another tenant (or before binding), under an older
        // config, or in a database with another mode: prepare again.
        let current = self.binding.as_ref().map(|b| b.tenant.clone());
        let db_mode = self.mode();
        if st.tenant != current || st.generation != self.live.generation || st.db_mode != db_mode {
            let sql = st.sql.clone();
            let (a, mode) = self.analyze(&sql);
            let (plan, checks) = self.plan(&sql, &a, mode, "reprepare", started);
            let text = match plan {
                Plan::Reply(pkt) => {
                    self.client.write_flush(1, &pkt).await?;
                    return Ok(());
                }
                Plan::Forward(t) => t,
            };
            let old_backend = st.backend_id;
            let Some((backend_id, num_params)) = self.prepare_backend(&text, None).await? else {
                return self.reply_err(1, Reason::Unsupported, "statement could not be prepared again for the new tenant or config").await;
            };
            let mut close = vec![com::STMT_CLOSE];
            close.extend_from_slice(&old_backend.to_le_bytes());
            self.backend.write_flush(0, &close).await?;
            let st = self.stmts.get_mut(&client_id).expect("present");
            if num_params != st.num_params {
                return self.reply_err(1, Reason::Unsupported, "parameter count changed after re-prepare").await;
            }
            st.backend_id = backend_id;
            st.param_checks = checks;
            st.parent_checks = parent_checks_of(&a);
            st.tenant = current;
            st.generation = self.live.generation;
            st.db_mode = db_mode;
            st.mode = mode;
            st.needs_types = true;
        }

        let st = self.stmts.get_mut(&client_id).expect("present");
        if !st.param_checks.is_empty() {
            let checks = st.param_checks.clone();
            let values = parse_execute_params(&p.payload, st.num_params as usize, &mut st.types, &st.long_data);
            let tenant = self.binding.as_ref().map(|b| b.tenant.clone());
            let bad = match (&values, &tenant) {
                (Err(e), _) => Some(format!("cannot read parameters: {e}")),
                (Ok(vals), Some(Tenant::One(id))) => checks
                    .iter()
                    .find(|&&i| !param_equals(vals.get(i), id))
                    .map(|i| format!("parameter {} must equal the session's tenant", i + 1)),
                _ => None,
            };
            if let Some(detail) = bad {
                let tables = Vec::new();
                let mode = st.mode;
                if mode.enforces() {
                    self.audit(mode, "refuse", StatementKind::Other, "execute", &tables, Some("tenant_mismatch"), Some(&detail), Some(&self.stmts[&client_id].sql), None, started);
                    Counters::inc(&self.shared.counters.statements_refuse);
                    return self.reply_err(1, Reason::TenantMismatch, &detail).await;
                }
                self.audit(mode, "would_refuse", StatementKind::Other, "execute", &tables, Some("tenant_mismatch"), Some(&detail), Some(&self.stmts[&client_id].sql), None, started);
                Counters::inc(&self.shared.counters.statements_would_refuse);
            }
        }
        if !self.stmts[&client_id].parent_checks.is_empty() {
            let st = self.stmts.get_mut(&client_id).expect("present");
            let (checks, mode, sql) = (st.parent_checks.clone(), st.mode, st.sql.clone());
            let values = parse_execute_params(&p.payload, st.num_params as usize, &mut st.types, &st.long_data).ok();
            if !self.parents_ok(&checks, values.as_deref(), mode, &sql, StatementKind::Other, &[], "execute", started).await? {
                return Ok(());
            }
        }
        let st = self.stmts.get_mut(&client_id).expect("present");
        let n = st.num_params as usize;
        if let Some(t) = execute_types(&p.payload, n)? {
            st.raw_types = Some(t);
        } else if st.needs_types {
            match &st.raw_types {
                Some(t) => p.payload = with_types(&p.payload, n, t)?,
                None => {
                    return self.reply_err(1, Reason::Unsupported, "parameter types were never sent").await;
                }
            }
        }
        st.needs_types = false;
        set_statement_id(&mut p.payload, 1, st.backend_id)?;
        st.long_data.iter_mut().for_each(|b| *b = false);
        self.backend.write_flush(0, &p.payload).await?;
        let ok = self.relay_result().await?;
        // A prepared SET is not analysed again at each execute: read the mode back.
        let sets_mode = self.stmts.get(&client_id).is_some_and(|st| self.watches_sql_mode(&st.sql));
        if ok && sets_mode {
            check_sql_mode(&mut self.backend, self.caps).await?;
        }
        Ok(())
    }

    async fn on_long_data(&mut self, mut p: Packet) -> R<()> {
        let client_id = statement_id(&p.payload, 1)?;
        let param = p.payload.get(5..7).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
        if let Some(st) = self.stmts.get_mut(&client_id) {
            if let Some(i) = param {
                if let Some(slot) = st.long_data.get_mut(i) {
                    *slot = true;
                }
            }
            set_statement_id(&mut p.payload, 1, st.backend_id)?;
            self.backend.write_flush(0, &p.payload).await?;
        }
        // No response for SEND_LONG_DATA.
        Ok(())
    }

    async fn on_close(&mut self, mut p: Packet) -> R<()> {
        let client_id = statement_id(&p.payload, 1)?;
        if let Some(st) = self.stmts.remove(&client_id) {
            set_statement_id(&mut p.payload, 1, st.backend_id)?;
            self.backend.write_flush(0, &p.payload).await?;
        }
        Ok(())
    }

    async fn on_stmt_reset(&mut self, mut p: Packet) -> R<()> {
        let client_id = statement_id(&p.payload, 1)?;
        let Some(st) = self.stmts.get_mut(&client_id) else {
            let msg = format!("Unknown prepared statement handler ({client_id}) given to mysqld_stmt_reset");
            self.client.write_flush(1, &err_packet(1243, "HY000", &msg)).await?;
            return Ok(());
        };
        st.long_data.iter_mut().for_each(|b| *b = false);
        set_statement_id(&mut p.payload, 1, st.backend_id)?;
        self.forward_simple(&p.payload).await?;
        Ok(())
    }

    // ------------------------------------------------------------ relaying

    /// Forwards a command whose response is one packet. Returns whether it was OK.
    async fn forward_simple(&mut self, payload: &[u8]) -> R<bool> {
        self.backend.write_flush(0, payload).await?;
        let p = self.backend.read().await?;
        if let Some(s) = status_of(&p) {
            self.status = s;
        }
        self.client.write_flush(p.seq, &p.payload).await?;
        Ok(!p.is_err())
    }

    async fn relay_until_eof(&mut self) -> R<()> {
        loop {
            let p = self.backend.read().await?;
            self.client.write(p.seq, &p.payload).await?;
            if p.is_err() || p.is_eof() {
                break;
            }
        }
        self.client.flush().await?;
        Ok(())
    }

    /// Relays a COM_QUERY / COM_STMT_EXECUTE response (all result sets).
    /// Returns false if it ended in an error.
    async fn relay_result(&mut self) -> R<bool> {
        let eof = uses_eof(self.caps);
        let ok = loop {
            let p = self.backend.read().await?;
            self.client.write(p.seq, &p.payload).await?;
            match classify_first(&p)? {
                FirstPacket::Err => break false,
                FirstPacket::LocalInfile => {
                    return Err(ProtocolError::Unsupported("LOCAL INFILE".into()).into());
                }
                FirstPacket::Ok => {
                    self.status = status_of(&p).unwrap_or(self.status);
                    if self.status & status::MORE_RESULTS_EXISTS == 0 {
                        break true;
                    }
                }
                FirstPacket::ResultSet(columns) => {
                    for _ in 0..columns + u64::from(eof) {
                        let c = self.backend.read().await?;
                        self.client.write(c.seq, &c.payload).await?;
                    }
                    let mut failed = false;
                    loop {
                        let r = self.backend.read().await?;
                        self.client.write(r.seq, &r.payload).await?;
                        if r.is_err() {
                            failed = true;
                            break;
                        }
                        if r.is_eof() {
                            self.status = status_of(&r).unwrap_or(self.status);
                            break;
                        }
                    }
                    if failed {
                        break false;
                    }
                    if self.status & status::MORE_RESULTS_EXISTS == 0 {
                        break true;
                    }
                }
            }
        };
        self.client.flush().await?;
        Ok(ok)
    }
}

const EXPIRED_IN_SESSION: &str = "expired_token: the session's token has expired; bind again";

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn parent_checks_of(a: &Analysis) -> Vec<ParentCheck> {
    match &a.outcome {
        Outcome::Rewrite { parent_checks, .. } => parent_checks.clone(),
        _ => Vec::new(),
    }
}

fn param_equals(v: Option<&ParamValue>, id: &TenantId) -> bool {
    match (v, id) {
        (Some(ParamValue::Int(n)), TenantId::Int(t)) => n == t,
        (Some(ParamValue::UInt(n)), TenantId::Int(t)) => i64::try_from(*n).ok() == Some(*t),
        (Some(ParamValue::Bytes(b)), TenantId::Int(t)) => std::str::from_utf8(b).ok().and_then(|s| s.parse::<i64>().ok()) == Some(*t),
        (Some(ParamValue::Bytes(b)), TenantId::Str(t)) => b == t.as_bytes(),
        _ => false,
    }
}

fn use_target(sql: &str) -> Option<String> {
    let rest = sql.trim().get(3..)?.trim().trim_end_matches(';').trim();
    Some(rest.trim_matches('`').to_owned()).filter(|s| !s.is_empty())
}
