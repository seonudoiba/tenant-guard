//! Parsing, classification and rewriting of SQL statements for tenant isolation.
//!
//! The entry point is [`analyze`]. It parses one statement and returns an
//! [`Analysis`]: pass it through, forward a rewritten version, bind the session to a
//! tenant, or refuse it.

pub mod cache;
mod compat;
mod fingerprint;
mod functions;
mod refusal;
mod rewrite;
mod sequence;
mod strict;

pub use refusal::{Reason, Refusal};
pub use cache::{CacheResult, PlanCache};
pub use fingerprint::fingerprint;
pub use rewrite::{
    Analysis, Context, KeyValue, Outcome, ParentCheck, StatementKind, analyze, lexical_sql_mode, parent_check_sql,
};
