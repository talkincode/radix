//! SQLite schema for the single-node prototype. No connection pool or worker yet.

/// Apply once to an empty SQLite 3.37+ database, outside any transaction.
/// Enable foreign keys and FULL synchronization on **each** subsequent writer.
/// A committed revocation does not prove that an active endpoint disconnected.
pub const MIGRATION_001: &str = include_str!("../migrations/001_initial.sql");
