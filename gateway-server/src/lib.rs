//! Gateway Server Library
//!
//! Exposes configuration, error types, proxy routing, and the RAG engine
//! for internal modules and integration tests.

pub mod audit;
pub mod config;
pub mod error;
pub mod proxy;
pub mod rag;
pub mod upstream;
