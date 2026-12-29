// src/bin/ingest.rs – RAG ingestion utility

use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::path::PathBuf;
use tracing::{info, warn};

use gateway_server::config::AppConfig;
use gateway_server::rag::RagEngine;
use gateway_server::upstream::build_secure_client;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialise logger (configure via RUST_LOG).
    tracing_subscriber::fmt::init();

    // Load and validate configuration.
    let config =
        AppConfig::load_for_ingestion("./config.toml").context("Failed to load configuration")?;

    let rag_cfg = &config.rag;
    if !rag_cfg.enabled {
        info!("RAG disabled – exiting ingestion");
        return Ok(());
    }

    let client = build_secure_client(&config)
        .map_err(|e| anyhow::anyhow!("Failed to build secure upstream client: {e}"))?;

    // Directory containing plain‑text documents (override with RAG_DOCS_DIR).
    let docs_dir = env::var("RAG_DOCS_DIR").unwrap_or_else(|_| "./documents".to_string());
    let docs_path = PathBuf::from(&docs_dir);
    if !docs_path.is_dir() {
        warn!(
            "Documents directory does not exist or is not a directory: {}",
            docs_dir
        );
        return Ok(());
    }

    // Load (or create) the RagEngine – this loads any existing index.
    let mut rag_engine = RagEngine::load_with_client(rag_cfg, client, &config.upstream.base_url)
        .context("Failed to load/create RagEngine")?;

    // Allocate IDs after the highest existing document ID.
    let mut next_id = gateway_server::rag::next_document_id(&rag_engine.docs);

    // Walk through all *.txt files and ingest them.
    for entry in fs::read_dir(&docs_path)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("txt") {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read file {}", path.display()))?;

        // Skip documents that have already been ingested.
        if rag_engine
            .docs
            .values()
            .any(|existing| existing == &content)
        {
            info!(path = %path.display(), "skipping duplicate document");
            continue;
        }

        // Generate embedding for the document.
        let vec = rag_engine.embed(&content).await?;

        // Allocate an ID only when another document needs to be inserted.
        let doc_id = next_id.context("Document ID space exhausted")?;

        // Insert embedding and raw text into the engine.
        rag_engine.insert(&vec, doc_id, content);
        info!(path = %path.display(), doc_id, "ingested");

        next_id = doc_id.checked_add(1);
    }

    // Persist only when documents exist.
    // hnsw_rs cannot reliably reload an empty persisted index.
    if rag_engine.docs.is_empty() {
        info!("No documents available; skipping empty index persistence");
        return Ok(());
    }

    rag_engine
        .save(&rag_cfg.index_path)
        .context("Failed to save RAG index and metadata")?;
    info!(
        "RAG ingestion complete – {} documents indexed",
        rag_engine.docs.len()
    );

    Ok(())
}
