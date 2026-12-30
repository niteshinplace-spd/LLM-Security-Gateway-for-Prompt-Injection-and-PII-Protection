use anyhow::{bail, Context, Result};
use hnsw_rs::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use url::Url;

/// Configuration for Retrieval‑Augmented Generation (RAG).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RagConfig {
    /// Enable RAG functionality. When false, the engine is not initialised.
    pub enabled: bool,
    /// Dimension of the embedding vectors (must match the embedding model).
    pub vector_dim: usize,
    /// Number of nearest neighbours to retrieve per query.
    pub top_k: usize,
    /// Filesystem path where the HNSW index and document map are persisted.
    pub index_path: PathBuf,
    /// Identifier of the Ollama embedding model to use.
    pub embedding_model: String,
}

impl Default for RagConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            vector_dim: 768,
            top_k: 5,
            index_path: PathBuf::from("./rag_index"),
            embedding_model: "nomic-embed-text".into(),
        }
    }
}

/// Return the next available document ID.
/// Returns None if the ID space is exhausted.
pub fn next_document_id(docs: &HashMap<usize, String>) -> Option<usize> {
    match docs.keys().max() {
        Some(max_id) => max_id.checked_add(1),
        None => Some(0),
    }
}

/// Result of an approximate nearest-neighbour similarity query.
#[derive(Debug, Clone)]
pub struct VectorSearchResult {
    pub id: usize,
    pub distance: f32,
}

/// Safe wrapper around an HNSW index supporting insertion, search, and persistence.
pub struct VectorIndex {
    pub(crate) hnsw: Hnsw<'static, f32, DistCosine>,
    pub dim: usize,
}

impl VectorIndex {
    /// Create a new empty index for vectors of dimensionality `dim`.
    pub fn new(dim: usize) -> Self {
        let hnsw = Hnsw::<f32, DistCosine>::new(16, 100_000, 16, 200, DistCosine {});
        Self { hnsw, dim }
    }

    /// Insert a vector with its external document identifier.
    pub fn insert(&self, vec: &[f32], id: usize) {
        self.hnsw.insert((vec, id));
    }

    /// Search for the `top_k` nearest neighbours to `vec`.
    pub fn search(&self, vec: &[f32], top_k: usize) -> Vec<VectorSearchResult> {
        if top_k == 0 {
            return Vec::new();
        }
        let ef_search = 32.max(top_k * 2);
        let neighbours = self.hnsw.search(vec, top_k, ef_search);
        neighbours
            .into_iter()
            .map(|n| VectorSearchResult {
                id: n.d_id,
                distance: n.distance,
            })
            .collect()
    }

    /// Return the number of vectors stored in the index.
    pub fn len(&self) -> usize {
        self.hnsw.get_nb_point()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return all external document IDs stored in the index.
    pub fn document_ids(&self) -> std::collections::HashSet<usize> {
        let point_indexation = self.hnsw.get_point_indexation();
        let mut document_ids = std::collections::HashSet::new();

        for layer in 0..self.hnsw.get_max_level() {
            document_ids.extend(
                point_indexation
                    .get_layer_iterator(layer)
                    .map(|point| point.get_origin_id()),
            );
        }

        document_ids
    }
    /// Persist the HNSW index to disk at the given path.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<PathBuf> {
        let path = path.as_ref();

        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        std::fs::create_dir_all(parent_dir)?;

        let file_stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rag_index");

        let saved_basename = self.hnsw.file_dump(parent_dir, file_stem)?;

        Ok(parent_dir.join(saved_basename))
    }

    /// Load a persisted HNSW index from disk.
    pub fn load<P: AsRef<Path>>(path: P, dim: usize) -> Result<Self> {
        let path = path.as_ref();
        let file_stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rag_index");
        let parent_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let reloader = Box::leak(Box::new(HnswIo::new_with_options(
            parent_dir,
            file_stem,
            ReloadOptions::new(false),
        )));
        let hnsw: Hnsw<'static, f32, DistCosine> = reloader.load_hnsw_with_dist(DistCosine {})?;
        Ok(Self { hnsw, dim })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RagManifest {
    version: u32,
    generation: String,
    model_name: String,
    vector_dim: usize,
}

fn find_manifests(parent_dir: &Path, file_stem: &str) -> Result<Vec<RagManifest>> {
    if !parent_dir.exists() {
        return Ok(Vec::new());
    }

    let prefix = format!("{file_stem}.manifest.");

    let mut paths = Vec::new();

    for entry in std::fs::read_dir(parent_dir)? {
        let path = entry?.path();

        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };

        if name.starts_with(&prefix) && name.ends_with(".json") {
            paths.push(path);
        }
    }

    // Newest manifest first.
    paths.sort_by(|a, b| b.cmp(a));

    let mut manifests = Vec::new();

    for path in paths {
        let result = (|| -> Result<RagManifest> {
            let contents = std::fs::read_to_string(&path).context("Failed to read RAG manifest")?;

            let manifest: RagManifest =
                serde_json::from_str(&contents).context("Invalid RAG manifest")?;

            if manifest.version != 1 {
                bail!("Unsupported RAG manifest version");
            }

            let generation_path = Path::new(&manifest.generation);

            if manifest.generation.is_empty()
                || generation_path.components().count() != 1
                || generation_path.file_name().and_then(|name| name.to_str())
                    != Some(manifest.generation.as_str())
                || !manifest
                    .generation
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
            {
                bail!("Invalid RAG generation identifier");
            }

            Ok(manifest)
        })();

        match result {
            Ok(manifest) => manifests.push(manifest),
            Err(error) => {
                tracing::warn!(
                    manifest = %path.display(),
                    error = %error,
                    "Skipping invalid RAG manifest"
                );
            }
        }
    }

    Ok(manifests)
}
fn load_persisted_generation(
    index_path: &Path,
    config: &RagConfig,
) -> Result<(VectorIndex, HashMap<usize, String>)> {
    let graph_path = index_path.with_extension("hnsw.graph");
    let data_path = index_path.with_extension("hnsw.data");
    let docs_path = index_path.with_extension("json");
    let metadata_path = index_path.with_extension("metadata.json");

    if !graph_path.exists() || !data_path.exists() || !docs_path.exists() || !metadata_path.exists()
    {
        bail!("Incomplete RAG generation files detected");
    }

    let metadata_data =
        std::fs::read_to_string(&metadata_path).context("Failed to read RAG metadata")?;

    let metadata: serde_json::Value =
        serde_json::from_str(&metadata_data).context("Invalid RAG metadata")?;

    if metadata["model_name"].as_str() != Some(config.embedding_model.as_str()) {
        bail!("RAG embedding model mismatch. Rebuild the index.");
    }

    if metadata["vector_dim"].as_u64() != Some(config.vector_dim as u64) {
        bail!("RAG vector dimension mismatch. Rebuild the index.");
    }

    let index = VectorIndex::load(index_path, config.vector_dim)?;

    let docs_data =
        std::fs::read_to_string(&docs_path).context("Failed to read RAG document map")?;

    let docs: HashMap<usize, String> =
        serde_json::from_str(&docs_data).context("Invalid RAG document map")?;

    let index_ids = index.document_ids();
    let document_ids: std::collections::HashSet<usize> = docs.keys().copied().collect();

    if index_ids != document_ids {
        bail!("RAG index/document ID mismatch");
    }

    if index.len() != docs.len() {
        bail!("RAG index/document map count mismatch");
    }

    Ok((index, docs))
}

#[derive(Debug, Deserialize)]
struct OllamaEmbeddingResponse {
    model: String,
    embeddings: Vec<Vec<f32>>,
}

/// Validate an embedding returned by the upstream embedding service.
fn validate_embedding(vector: Vec<f32>, expected_dim: usize) -> Result<Vec<f32>> {
    if vector.len() != expected_dim {
        bail!(
            "Invalid embedding dimension: expected {}, received {}",
            expected_dim,
            vector.len()
        );
    }

    if vector.iter().any(|value| !value.is_finite()) {
        bail!("Embedding contains non-finite values");
    }

    let norm_squared: f32 = vector.iter().map(|value| value * value).sum();

    if !norm_squared.is_finite() || norm_squared <= f32::EPSILON {
        bail!("Embedding vector has zero or invalid magnitude");
    }

    Ok(vector)
}

/// Simple RAG engine holding an ANN index and a map of document IDs to raw text.
pub struct RagEngine {
    pub index: VectorIndex,
    pub docs: HashMap<usize, String>,
    pub model_name: String,
    pub top_k: usize,
    client: Option<reqwest::Client>,
    embedding_url: Option<Url>,
    state: Arc<RwLock<()>>,
}

impl RagEngine {
    pub fn load_with_client(
        config: &RagConfig,
        client: reqwest::Client,
        upstream_base_url: &str,
    ) -> Result<Self> {
        let mut embedding_url =
            Url::parse(upstream_base_url).context("Invalid embedding upstream URL")?;

        embedding_url.set_path("/api/embed");
        embedding_url.set_query(None);
        embedding_url.set_fragment(None);

        let mut engine = Self::load(config)?;
        engine.client = Some(client);
        engine.embedding_url = Some(embedding_url);

        Ok(engine)
    }

    /// Initialise a new engine, loading an existing index if present.
    pub fn load(config: &RagConfig) -> Result<Self> {
        let index_path = &config.index_path;

        let file_stem = index_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("Invalid RAG index filename"))?;

        let parent_dir = index_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let manifests = find_manifests(parent_dir, file_stem)?;

        let (index, docs) = if !manifests.is_empty() {
            let latest = &manifests[0];

            // Never silently load an index built with different settings.
            if latest.model_name != config.embedding_model {
                bail!("RAG embedding model mismatch. Rebuild the index.");
            }

            if latest.vector_dim != config.vector_dim {
                bail!("RAG vector dimension mismatch. Rebuild the index.");
            }

            let mut recovered = None;

            for manifest in &manifests {
                // Older generations may use a different embedding configuration.
                if manifest.model_name != config.embedding_model
                    || manifest.vector_dim != config.vector_dim
                {
                    continue;
                }

                let generation_path = parent_dir.join(&manifest.generation);

                match load_persisted_generation(&generation_path, config) {
                    Ok(result) => {
                        recovered = Some(result);
                        break;
                    }
                    Err(error) => {
                        tracing::warn!(
                            generation = %manifest.generation,
                            error = %error,
                            "RAG generation invalid; trying an older generation"
                        );
                    }
                }
            }

            recovered.ok_or_else(|| {
                anyhow::anyhow!("No valid RAG generation found. Rebuild the index.")
            })?
        } else {
            // Preserve compatibility with legacy indexes without manifests.
            let graph_path = index_path.with_extension("hnsw.graph");
            let data_path = index_path.with_extension("hnsw.data");
            let docs_path = index_path.with_extension("json");
            let metadata_path = index_path.with_extension("metadata.json");

            let graph_exists = graph_path.exists();
            let data_exists = data_path.exists();
            let docs_exists = docs_path.exists();
            let metadata_exists = metadata_path.exists();

            let index = match (graph_exists, data_exists, docs_exists, metadata_exists) {
                (false, false, false, false) => VectorIndex::new(config.vector_dim),

                (true, true, true, true) => VectorIndex::load(index_path, config.vector_dim)?,

                (true, true, true, false) => {
                    bail!("RAG embedding metadata is missing. Rebuild the index.");
                }

                (false, false, true, _) => {
                    bail!("RAG document map exists but HNSW index files are missing");
                }

                _ => bail!("Incomplete RAG persistence files detected"),
            };

            if metadata_exists {
                let metadata_data = std::fs::read_to_string(&metadata_path)
                    .context("Failed to read RAG metadata")?;

                let metadata: serde_json::Value =
                    serde_json::from_str(&metadata_data).context("Invalid RAG metadata")?;

                if metadata["model_name"].as_str() != Some(config.embedding_model.as_str()) {
                    bail!("RAG embedding model mismatch. Rebuild the index.");
                }

                if metadata["vector_dim"].as_u64() != Some(config.vector_dim as u64) {
                    bail!("RAG vector dimension mismatch. Rebuild the index.");
                }
            }

            let docs = if docs_exists {
                let data = std::fs::read_to_string(&docs_path)?;
                serde_json::from_str(&data)?
            } else {
                HashMap::new()
            };

            let index_ids = index.document_ids();
            let document_ids: std::collections::HashSet<usize> = docs.keys().copied().collect();

            if index_ids != document_ids {
                bail!("RAG index/document ID mismatch");
            }

            if index.len() != docs.len() {
                bail!("RAG index/document map mismatch");
            }

            (index, docs)
        };

        Ok(Self {
            index,
            docs,
            model_name: config.embedding_model.clone(),
            top_k: config.top_k,
            client: None,
            embedding_url: None,
            state: Arc::new(RwLock::new(())),
        })
    }

    /// Save the index, documents, and embedding metadata.
    pub fn save(&self, index_path: &Path) -> Result<()> {
        let parent_dir = index_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        std::fs::create_dir_all(parent_dir)?;

        let file_stem = index_path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("Invalid RAG index filename")?;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System clock is before UNIX epoch")?
            .as_nanos();

        let unique_id = uuid::Uuid::new_v4().to_string();
        let generation = format!("{file_stem}_generation_{timestamp}-{unique_id}");

        // Save the HNSW index under a unique generation name.
        let generation_path = parent_dir.join(&generation);

        let saved_index_path = self
            .index
            .save(&generation_path)
            .context("Failed to save HNSW index")?;

        let saved_generation = saved_index_path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("Invalid saved RAG generation filename")?
            .to_string();

        // Save documents and metadata alongside this generation.
        let docs_path = saved_index_path.with_extension("json");
        let metadata_path = saved_index_path.with_extension("metadata.json");

        let docs_json =
            serde_json::to_vec_pretty(&self.docs).context("Failed to serialize document map")?;

        std::fs::write(&docs_path, docs_json).context("Failed to write document map")?;

        let metadata = RagManifest {
            version: 1,
            generation: saved_generation.clone(),
            model_name: self.model_name.clone(),
            vector_dim: self.index.dim,
        };

        let metadata_json =
            serde_json::to_vec_pretty(&metadata).context("Failed to serialize RAG metadata")?;

        std::fs::write(&metadata_path, metadata_json).context("Failed to write RAG metadata")?;

        // Flush the generation files before publishing the manifest.
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&docs_path)?
            .sync_all()?;

        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&metadata_path)?
            .sync_all()?;

        // Reload and validate the saved index before publishing it.
        let restored_index = VectorIndex::load(&saved_index_path, self.index.dim)?;

        let index_ids = restored_index.document_ids();
        let document_ids: std::collections::HashSet<usize> = self.docs.keys().copied().collect();

        if index_ids != document_ids || restored_index.len() != self.docs.len() {
            bail!(
    "Saved RAG generation failed consistency validation: index_ids={:?}, document_ids={:?}, index_len={}, docs_len={}",
    index_ids,
    document_ids,
    restored_index.len(),
    self.docs.len()
);
        }

        // Publish a uniquely named manifest only after validation succeeds.
        let manifest_name = format!("{file_stem}.manifest.{timestamp}-{unique_id}.json");

        let manifest_path = parent_dir.join(&manifest_name);
        let temp_manifest_path = parent_dir.join(format!("{manifest_name}.tmp"));

        let manifest_json =
            serde_json::to_vec_pretty(&metadata).context("Failed to serialize RAG manifest")?;

        std::fs::write(&temp_manifest_path, manifest_json)
            .context("Failed to write temporary RAG manifest")?;

        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp_manifest_path)?
            .sync_all()?;

        std::fs::rename(&temp_manifest_path, &manifest_path)
            .context("Failed to publish RAG manifest")?;

        Ok(())
    }

    /// Perform a similarity search with a raw embedding and return the top‑k document texts.
    pub async fn search(&self, query_vec: &[f32]) -> Vec<String> {
        let _guard = self.state.read().await;
        let neighbours = self.index.search(query_vec, self.top_k);
        neighbours
            .into_iter()
            .filter_map(|n| self.docs.get(&n.id).cloned())
            .collect()
    }

    /// Convenience search by text prompt: embeds the query and retrieves matching context.
    pub async fn search_text(&self, query_text: &str) -> Result<Vec<String>> {
        let query_vec = self.embed(query_text).await?;
        Ok(self.search(&query_vec).await)
    }

    /// Generate an embedding using the configured Ollama model.
    pub async fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let client = self
            .client
            .as_ref()
            .context("Embedding client is not configured")?;

        let embedding_url = self
            .embedding_url
            .as_ref()
            .context("Embedding URL is not configured")?;

        let response = client
            .post(embedding_url.clone())
            .json(&serde_json::json!({
                "model": self.model_name,
                "input": text,
            }))
            .send()
            .await
            .context("Failed to send embedding request")?
            .error_for_status()
            .context("Embedding service returned an error")?;

        const MAX_EMBEDDING_RESPONSE_BYTES: usize = 1024 * 1024;

        if response
            .content_length()
            .is_some_and(|length| length > MAX_EMBEDDING_RESPONSE_BYTES as u64)
        {
            bail!("Embedding response is too large");
        }

        let mut response = response;
        let mut bytes = Vec::new();

        while let Some(chunk) = response
            .chunk()
            .await
            .context("Failed to read embedding response")?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_EMBEDDING_RESPONSE_BYTES {
                bail!("Embedding response is too large");
            }

            bytes.extend_from_slice(&chunk);
        }

        let result: OllamaEmbeddingResponse =
            serde_json::from_slice(&bytes).context("Invalid embedding response")?;

        if result.model != self.model_name {
            bail!("Embedding model does not match configured model");
        }

        if result.embeddings.len() != 1 {
            bail!("Expected exactly one embedding");
        }

        validate_embedding(
            result.embeddings.into_iter().next().unwrap(),
            self.index.dim,
        )
    }

    /// Insert a document with vector and text content.
    pub fn insert(&mut self, vec: &[f32], id: usize, text: String) {
        self.index.insert(vec, id);
        self.docs.insert(id, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // ── helpers ──────────────────────────────────────────────────────────────

    /// Build a `RagConfig` that will never resolve to an existing path so
    /// `RagEngine::load` always creates a fresh in-memory HNSW index.
    fn fresh_config(dim: usize, top_k: usize) -> RagConfig {
        RagConfig {
            enabled: true,
            vector_dim: dim,
            top_k,
            index_path: PathBuf::from("/nonexistent/rag_test_index_xyz"),
            embedding_model: "test-model".into(),
        }
    }

    /// Create a unit vector of the requested dimension.
    fn unit_vec(dim: usize) -> Vec<f32> {
        let v = 1.0_f32 / (dim as f32).sqrt();
        vec![v; dim]
    }

    // ── RagConfig unit tests ─────────────────────────────────────────────────

    #[test]
    fn test_rag_config_defaults() {
        let cfg = RagConfig::default();
        assert!(!cfg.enabled, "RAG should be disabled by default");
        assert_eq!(
            cfg.vector_dim, 768,
            "Default vector_dim should match nomic-embed-text"
        );
        assert_eq!(cfg.embedding_model, "nomic-embed-text");
        assert_eq!(cfg.top_k, 5);
        assert_eq!(cfg.index_path, PathBuf::from("./rag_index"));
    }

    #[test]
    fn test_rag_config_custom_fields() {
        let cfg = RagConfig {
            enabled: true,
            vector_dim: 768,
            top_k: 5,
            index_path: PathBuf::from("/tmp/my_index"),
            embedding_model: "custom-model".into(),
        };
        assert!(cfg.enabled);
        assert_eq!(cfg.vector_dim, 768);
        assert_eq!(cfg.top_k, 5);
        assert_eq!(cfg.embedding_model, "custom-model");
    }

    #[test]
    fn test_rag_config_clone() {
        let original = RagConfig::default();
        let cloned = original.clone();
        assert_eq!(original.vector_dim, cloned.vector_dim);
        assert_eq!(original.top_k, cloned.top_k);
        assert_eq!(original.index_path, cloned.index_path);
        assert_eq!(original.embedding_model, cloned.embedding_model);
    }

    #[test]
    fn test_rag_config_serde_roundtrip() {
        let cfg = RagConfig {
            enabled: true,
            vector_dim: 512,
            top_k: 10,
            index_path: PathBuf::from("./custom_index"),
            embedding_model: "sentence-transformers/all-mpnet-base-v2".into(),
        };
        let json = serde_json::to_string(&cfg).expect("serialization failed");
        let deserialized: RagConfig = serde_json::from_str(&json).expect("deserialization failed");
        assert_eq!(deserialized.enabled, cfg.enabled);
        assert_eq!(deserialized.vector_dim, cfg.vector_dim);
        assert_eq!(deserialized.top_k, cfg.top_k);
        assert_eq!(deserialized.index_path, cfg.index_path);
        assert_eq!(deserialized.embedding_model, cfg.embedding_model);
    }

    // ── RagEngine unit tests ─────────────────────────────────────────────────

    #[test]
    fn test_rag_engine_load_fresh_index() {
        let cfg = fresh_config(4, 2);
        let engine =
            RagEngine::load(&cfg).expect("RagEngine::load should succeed for a fresh index");
        assert!(
            engine.docs.is_empty(),
            "Freshly loaded engine should have no docs"
        );
    }

    #[test]
    fn test_rag_engine_model_name_and_top_k_stored() {
        let cfg = fresh_config(8, 5);
        let engine = RagEngine::load(&cfg).expect("load failed");
        assert_eq!(engine.model_name, "test-model");
        assert_eq!(engine.top_k, 5);
    }

    #[test]
    fn test_rag_engine_insert_doc() {
        let cfg = fresh_config(4, 1);
        let mut engine = RagEngine::load(&cfg).expect("load failed");

        let vec = unit_vec(4);
        engine.index.insert(&vec, 0);
        engine.docs.insert(0, "Hello, world!".to_string());

        assert_eq!(engine.docs.len(), 1);
        assert_eq!(engine.docs[&0], "Hello, world!");
    }

    #[test]
    fn test_rag_engine_multiple_docs_inserted() {
        let cfg = fresh_config(4, 2);
        let mut engine = RagEngine::load(&cfg).expect("load failed");

        for i in 0..5 {
            let mut vec = [0.0_f32; 4];
            vec[i % 4] = 1.0;
            engine.index.insert(&vec, i);
            engine.docs.insert(i, format!("Document #{}", i));
        }

        assert_eq!(engine.docs.len(), 5, "All 5 documents should be stored");
    }

    #[tokio::test]
    async fn test_rag_engine_search_empty_returns_nothing() {
        let cfg = fresh_config(4, 3);
        let engine = RagEngine::load(&cfg).expect("load failed");

        let query = unit_vec(4);
        let results = engine.search(&query).await;
        assert!(
            results.is_empty(),
            "Search on empty engine must return no results"
        );
    }

    #[tokio::test]
    async fn test_rag_engine_search_finds_inserted_doc() {
        let cfg = fresh_config(4, 1);
        let mut engine = RagEngine::load(&cfg).expect("load failed");

        let vec = unit_vec(4);
        engine.index.insert(&vec, 0);
        engine.docs.insert(0, "Retrieval test document".to_string());

        let results = engine.search(&vec).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "Retrieval test document");
    }

    #[tokio::test]
    async fn test_rag_engine_search_top_k_respected() {
        let cfg = fresh_config(4, 2);
        let mut engine = RagEngine::load(&cfg).expect("load failed");

        for i in 0..5usize {
            let mut vec = [0.0_f32; 4];
            vec[i % 4] += 1.0;
            let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
            let vec: Vec<f32> = vec.iter().map(|x| x / norm).collect();
            engine.index.insert(&vec, i);
            engine.docs.insert(i, format!("doc-{}", i));
        }

        let query = unit_vec(4);
        let results = engine.search(&query).await;
        assert!(
            results.len() <= 2,
            "search should return at most top_k={} results, got {}",
            cfg.top_k,
            results.len()
        );
    }

    #[tokio::test]
    async fn test_rag_engine_search_only_returns_known_docs() {
        let cfg = fresh_config(4, 5);
        let mut engine = RagEngine::load(&cfg).expect("load failed");

        for i in 0..3usize {
            let mut vec = vec![0.0_f32; 4];
            vec[i % 4] = 1.0;
            engine.index.insert(&vec, i);
        }
        engine.docs.insert(0, "doc-zero".to_string());
        engine.docs.insert(2, "doc-two".to_string());

        let query = unit_vec(4);
        let results = engine.search(&query).await;
        for r in &results {
            assert!(
                r == "doc-zero" || r == "doc-two",
                "Unexpected result: {}",
                r
            );
        }
    }

    #[test]
    fn test_embedding_valid_vector() {
        let result = validate_embedding(vec![0.5, 0.5, 0.5], 3);
        assert!(result.is_ok());
    }

    #[test]
    fn test_embedding_rejects_wrong_dimension() {
        let result = validate_embedding(vec![0.5, 0.5], 3);
        assert!(result.is_err());
    }

    #[test]
    fn test_embedding_rejects_non_finite_values() {
        assert!(validate_embedding(vec![0.5, f32::NAN], 2).is_err());
        assert!(validate_embedding(vec![0.5, f32::INFINITY], 2).is_err());
    }

    #[test]
    fn test_embedding_rejects_zero_vector() {
        let result = validate_embedding(vec![0.0, 0.0, 0.0], 3);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_embed_receives_valid_ollama_response() {
        use axum::{routing::post, Json, Router};

        let app = Router::new().route(
            "/api/embed",
            post(|| async {
                Json(serde_json::json!({
                    "model": "test-model",
                    "embeddings": [[0.1, 0.2, 0.3]]
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = fresh_config(3, 1);

        let engine = RagEngine::load_with_client(
            &config,
            reqwest::Client::new(),
            &format!("http://{}", address),
        )
        .unwrap();

        let result = engine.embed("test input").await;

        server.abort();

        let vector = result.expect("Embedding request failed");

        assert_eq!(vector.len(), 3);
        assert_eq!(vector, vec![0.1, 0.2, 0.3]);
    }

    #[tokio::test]
    async fn test_embed_rejects_wrong_model() {
        use axum::{routing::post, Json, Router};

        let app = Router::new().route(
            "/api/embed",
            post(|| async {
                Json(serde_json::json!({
                    "model": "wrong-model",
                    "embeddings": [[0.1, 0.2, 0.3]]
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = fresh_config(3, 1);

        let engine = RagEngine::load_with_client(
            &config,
            reqwest::Client::new(),
            &format!("http://{}", address),
        )
        .unwrap();

        let result = engine.embed("test input").await;

        server.abort();

        assert!(result.is_err(), "Wrong embedding model should be rejected");
    }

    #[tokio::test]
    async fn test_embed_rejects_oversized_response() {
        use axum::{routing::post, Router};

        let app = Router::new().route(
            "/api/embed",
            post(|| async {
                let body = format!(
                    r#"{{"model":"test-model","embeddings":[[0.1,0.2,0.3]]}}{}"#,
                    " ".repeat(1024 * 1024)
                );

                axum::http::Response::builder()
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = fresh_config(3, 1);

        let engine = RagEngine::load_with_client(
            &config,
            reqwest::Client::new(),
            &format!("http://{}", address),
        )
        .unwrap();

        let result = engine.embed("test input").await;

        server.abort();

        assert!(
            result.is_err(),
            "Oversized embedding response should be rejected"
        );
    }

    #[tokio::test]
    async fn test_embed_rejects_upstream_error() {
        use axum::{routing::post, Router};

        let app = Router::new().route(
            "/api/embed",
            post(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = fresh_config(3, 1);

        let engine = RagEngine::load_with_client(
            &config,
            reqwest::Client::new(),
            &format!("http://{}", address),
        )
        .unwrap();

        let result = engine.embed("test input").await;

        server.abort();

        assert!(result.is_err(), "Upstream HTTP error should be rejected");
    }

    #[test]
    fn test_rag_load_rejects_different_embedding_model() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rustguard-rag-model-mismatch-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp directory");

        let cfg = RagConfig {
            enabled: true,
            vector_dim: 8,
            top_k: 2,
            index_path: temp_dir.join("test_index"),
            embedding_model: "model-A".into(),
        };

        let mut engine = RagEngine::load(&cfg).expect("initial load failed");
        let vector: Vec<f32> = (1..=8).map(|n| n as f32).collect();
        engine.insert(&vector, 0, "Test document".to_string());

        engine.save(&cfg.index_path).expect("save RAG index");

        let different_model_cfg = RagConfig {
            embedding_model: "model-B".into(),
            ..cfg
        };

        assert!(
            RagEngine::load(&different_model_cfg).is_err(),
            "Loading an index with a different embedding model must be rejected"
        );

        std::fs::remove_dir_all(&temp_dir).expect("cleanup temp directory");
    }

    #[test]
    fn test_rag_load_rejects_different_vector_dimension() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rustguard-rag-dimension-mismatch-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp directory");

        let cfg = RagConfig {
            enabled: true,
            vector_dim: 8,
            top_k: 2,
            index_path: temp_dir.join("test_index"),
            embedding_model: "integration-test-model".into(),
        };

        let mut engine = RagEngine::load(&cfg).expect("initial load failed");
        let vector: Vec<f32> = (1..=8).map(|n| n as f32).collect();
        engine.insert(&vector, 0, "Test document".to_string());

        engine.save(&cfg.index_path).expect("save RAG index");

        let different_dimension_cfg = RagConfig {
            vector_dim: 16,
            ..cfg
        };

        assert!(
            RagEngine::load(&different_dimension_cfg).is_err(),
            "Loading an index with a different vector dimension must be rejected"
        );

        std::fs::remove_dir_all(&temp_dir).expect("cleanup temp directory");
    }
}
