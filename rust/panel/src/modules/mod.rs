//! Реестр модулей панели.

pub mod http;
pub mod install;
pub mod registry;
pub mod state;
pub mod storage;

pub use registry::REGISTRY;
