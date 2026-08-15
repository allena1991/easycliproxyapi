//! Kiro provider credentials.
//!
//! Kiro has no setting that points it at a custom endpoint, so it cannot be configured as a
//! client of the local proxy the way Claude Code or Codex can. It can, however, be used as an
//! upstream provider: every Kiro surface (IDE and CLI) signs in through AWS SSO/OIDC and leaves
//! the resulting token in the shared AWS SSO cache, and a core build that carries the Kiro
//! provider can serve that credential. This module finds those tokens, normalizes them into the
//! auth file shape the core stores, and hands them to the core through the management API.

use super::*;

mod commands;
mod core_support;
mod credentials;
pub(crate) use commands::*;
pub(crate) use core_support::*;
pub(crate) use credentials::*;
