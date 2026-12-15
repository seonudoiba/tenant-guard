//! Parsing, classification and rewriting of SQL statements for tenant isolation.
//!
//! The entry point is [`analyze`]. It parses one statement and returns an
//! [`Analysis`]: pass it through, forward a rewritten version, bind the session to a
//! tenant, or refuse it.

mod functions;
mod refusal;
mod rewrite;
mod strict;

pub use refusal::{Reason, Refusal};
pub use rewrite::{Analysis, Context, Outcome, StatementKind, analyze};
