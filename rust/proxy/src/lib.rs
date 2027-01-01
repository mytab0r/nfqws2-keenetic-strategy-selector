//! Multi-protocol proxy client (`n2s-proxy`).
//!
//! Pure-Rust implementation of VLESS (TLS + REALITY), Trojan, Shadowsocks
//! (classic AEAD) and Hysteria2 outbounds, with SOCKS5 / HTTP CONNECT /
//! TPROXY inbounds. Only `ring`/`rustls` TLS — no Go, no BoringSSL, no aws-lc.
//!
//! Protocol outbound wrappers and crypto helpers are partially stubbed;
//! `dead_code` is allowed because the stubbed items are exercised by unit tests
//! and will be wired into the full stream path in a follow-up change.

#![allow(dead_code)]

pub mod config;
pub mod inbound;
pub mod protocols;
pub mod state;
pub mod tls;
pub mod uri;
