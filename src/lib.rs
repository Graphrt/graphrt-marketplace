//! plugins.graphrt.com: serves the signed Graphrt plugin marketplace (read only).
//!
//! The release workflow of Graphrt/graphrt-plugins writes signed statements and the signed head to S3; this
//! service only reads and indexes them. Clients trust the Graphrt release key, never this server.

pub mod api;
pub mod audit;
pub mod bedrock;
pub mod cache;
pub mod catalog;
pub mod clock;
pub mod identity;
pub mod model;
pub mod publish;
pub mod queue;
pub mod reconcile;
pub mod scan;
pub mod search;
pub mod store;
