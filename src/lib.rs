//! headscale-selfservice: a small web panel where people sign in with OIDC
//! and manage only their own Headscale devices: rename, log out, delete.

pub mod config;
pub mod headscale;
pub mod identity;
pub mod oidc;
pub mod web;

pub use config::Config;
pub use web::{AppState, router};
