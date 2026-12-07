//! The plugin scan service (design `marketplace-publish-security.md` in Graphrt/graphrt-plugins, M5).
//!
//! - [`record`]: the queue message, the feed manifest and the scan record, and where each lives in S3;
//! - [`decision`]: the rules of the design that turn a record and the publisher's standing into an outcome;
//! - [`osv`], [`typosquat`], [`diff`]: the service layers on top of `graphrt-plugin-scan`, which holds the rules
//!   that need only the archive;
//! - `engine` (feature `engine`, the container image): reading the archive, ClamAV, YARA and the pipeline.
//!
//! Nothing here runs plugin code: archives are read as bytes, files are written under generated names and only
//! scanned.

pub mod decision;
pub mod diff;
pub mod osv;
pub mod record;
pub mod rules;
pub mod typosquat;

#[cfg(feature = "engine")]
pub mod engine;
