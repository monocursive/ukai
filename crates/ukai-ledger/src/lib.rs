//! A local writer and an independent launch owner around the jail's existing protocol.
//!
//! **Status: FROZEN (Milestone 2).** Retained in the workspace for contract and
//! evidence compatibility (`cargo test --workspace`), but excluded from default
//! builds (`default-members`) and release packages. See `FROZEN.md`.
pub mod bundle;
pub mod comparison;
mod config;
pub mod daemon;
pub mod discovery;
mod faults;
mod fsx;
mod manifest;
mod paging;
mod pending;
mod projection;
pub mod protocol;
mod reader;
mod redaction;
pub mod runner;
pub mod schemas;
mod segments;
pub mod service;
pub mod store;
#[cfg(test)]
mod test_support;
