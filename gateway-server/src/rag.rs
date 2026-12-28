use anyhow::Result;
use hnsw_rs::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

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
    /// Identifier of the embedding model to use (e.g. "all-MiniLM-L6-v2").
    pub embedding_model: String,
}

impl Default for RagConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            vector_dim: 384, // default for MiniLM-L6-v2
            top_k: 3,
            index_path: PathBuf::from("./rag_index"),
            embedding_model: "all-MiniLM-L6-v2".into(),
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

    /// Return all external document IDs stored in the index.
    pub fn document_ids(&self) -> std::collections::HashSet<usize> {
        let point_indexation = self.hnsw.get_point_indexation();

        if point_indexation.get_layer_nb_point(0) == 0 {
            return std::collections::HashSet::new();
        }

        point_indexation
            .get_layer_iterator(0)
            .map(|point| point.get_origin_id())
            .collect()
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

/// Compute a fast, deterministic pseudo-embedding from text into a normalised f32 vector.
pub fn embed_text(text: &str, dim: usize) -> Vec<f32> {
    if dim == 0 {
        return Vec::new();
    }
    let mut vec = vec![0.0f32; dim];
    for (i, &b) in text.as_bytes().iter().enumerate() {
        let idx = (i * 31 + b as usize) % dim;
        vec[idx] += ((b as f32) / 128.0) - 1.0;
    }
    let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-6 {
        for x in vec.iter_mut() {
            *x /= norm;
        }
    }
    vec
}

/// Simple RAG engine holding an ANN index and a map of document IDs to raw text.
pub struct RagEngine {
    /// HNSW index for fast vector similarity search.
    pub index: VectorIndex,
    /// Mapping from internal document IDs to their text content.
    pub docs: HashMap<usize, String>,
    /// Embedding model name – used when generating query embeddings.
    pub model_name: String,
    /// Number of neighbours to return.
    pub top_k: usize,
    /// Shared, async‑safe state wrapper for potential concurrent queries.
    state: Arc<RwLock<()>>,
}

impl RagEngine {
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

        let graph_path = parent_dir.join(format!("{file_stem}.hnsw.graph"));
        let data_path = parent_dir.join(format!("{file_stem}.hnsw.data"));
        let docs_path = index_path.with_extension("json");

        let graph_exists = graph_path.exists();
        let data_exists = data_path.exists();
        let docs_exist = docs_path.exists();

        let index = match (graph_exists, data_exists, docs_exist) {
            (false, false, false) => VectorIndex::new(config.vector_dim),

            (true, true, true) => VectorIndex::load(index_path, config.vector_dim)?,

            (false, false, true) => {
                anyhow::bail!("RAG document map exists but HNSW index files are missing");
            }

            _ => {
                anyhow::bail!("Incomplete RAG persistence files detected");
            }
        };

        let docs = if docs_exist {
            let data = std::fs::read_to_string(&docs_path)?;
            serde_json::from_str(&data)?
        } else {
            HashMap::new()
        };

        let index_count = index.len();

        let index_ids = index.document_ids();
        let document_ids: std::collections::HashSet<usize> = docs.keys().copied().collect();

        if index_ids != document_ids {
            anyhow::bail!("RAG index/document ID mismatch");
        }

        if index_count != docs.len() {
            anyhow::bail!(
        "RAG index/document map mismatch: index contains {} vectors but document map contains {} documents",
        index_count,
        docs.len()
    );
        }

        Ok(Self {
            index,
            docs,
            model_name: config.embedding_model.clone(),
            top_k: config.top_k,
            state: Arc::new(RwLock::new(())),
        })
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
    pub async fn search_text(&self, query_text: &str) -> Vec<String> {
        let query_vec = self.embed(query_text);
        self.search(&query_vec).await
    }

    /// Generate an embedding vector matching this engine's dimensionality.
    pub fn embed(&self, text: &str) -> Vec<f32> {
        embed_text(text, self.index.dim)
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
            cfg.vector_dim, 384,
            "Default vector_dim should match MiniLM-L6-v2"
        );
        assert_eq!(cfg.top_k, 3);
        assert_eq!(cfg.index_path, PathBuf::from("./rag_index"));
        assert_eq!(cfg.embedding_model, "all-MiniLM-L6-v2");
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
            let mut vec = vec![0.0_f32; 4];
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
            let mut vec = vec![0.0_f32; 4];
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
}
