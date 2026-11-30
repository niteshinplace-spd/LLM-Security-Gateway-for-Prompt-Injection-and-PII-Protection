//! Phase 6 - Buffered Secure Streaming Tests
//!
//! Verifies that safe responses are forwarded only after complete inspection,
//! secrets are blocked, and upstream errors never release partial responses.

use axum::body::Bytes;
use futures_util::stream::{self, StreamExt};
use gateway_server::proxy::create_secure_sse_stream;

type StreamItem = Result<Bytes, std::io::Error>;

#[tokio::test]
async fn test_secure_stream_safe_tokens_flow_through() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\" world!\"}}]}\n\n",
        )),
        Ok(Bytes::from("data: [DONE]\n\n")),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected
            .push(String::from_utf8_lossy(&item.expect("Safe stream should succeed")).to_string());
    }

    assert_eq!(
        collected.len(),
        1,
        "Buffered response should be sent as one chunk"
    );

    let response = collected.join("");

    assert!(response.contains("Hello"));
    assert!(response.contains("world!"));
    assert!(response.contains("[DONE]"));
    assert!(!response.contains("security_violation"));
}

#[tokio::test]
async fn test_secure_stream_midstream_secret_leak_kills_stream() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Sure, here is your key: \"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"sk-live-51aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789\"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\" This confidential token should never be seen!\"}}]}\n\n",
        )),
        Ok(Bytes::from("data: [DONE]\n\n")),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected.push(
            String::from_utf8_lossy(&item.expect("Security error frame should succeed"))
                .to_string(),
        );
    }

    let response = collected.join("");

    assert!(response.contains("event: error"));
    assert!(response.contains("security_violation"));
    assert!(response.contains("403"));

    assert!(!response.contains("Sure, here is your key:"));
    assert!(!response.contains("sk-live-"));
    assert!(!response.contains("This confidential token should never be seen!"));
}

#[tokio::test]
async fn test_secure_stream_cross_chunk_split_secret() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"API token: sk-\"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"live-51aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789\"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\" post-leak text\"}}]}\n\n",
        )),
        Ok(Bytes::from("data: [DONE]\n\n")),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected.push(
            String::from_utf8_lossy(&item.expect("Security error frame should succeed"))
                .to_string(),
        );
    }

    let response = collected.join("");

    assert!(response.contains("event: error"));
    assert!(!response.contains("API token: sk-"));
    assert!(!response.contains("post-leak text"));
}

#[tokio::test]
async fn test_secure_stream_upstream_transport_error() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n",
        )),
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "Upstream connection dropped",
        )),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let first = secure_stream.next().await.unwrap();

    assert!(first.is_err());

    // Partial upstream content must never be released.
    assert!(secure_stream.next().await.is_none());
}
#[tokio::test]
async fn test_secure_stream_rejects_response_over_1mb() {
    let oversized_chunk = Bytes::from(vec![b'A'; 1024 * 1024 + 1]);

    let chunks: Vec<StreamItem> = vec![Ok(oversized_chunk)];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected
            .push(String::from_utf8_lossy(&item.expect("Error frame should succeed")).to_string());
    }

    let response = collected.join("");

    assert!(response.contains("response_too_large"));
    assert!(response.contains("413"));
    assert!(!response.contains("AAAA"));
}

#[tokio::test]
async fn test_secure_stream_redacts_email_address() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Contact john.doe@example.com for details.\"}}]}\n\n",
        )),
        Ok(Bytes::from("data: [DONE]\n\n")),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected.push(String::from_utf8_lossy(&item.expect("Stream should succeed")).to_string());
    }

    let response = collected.join("");

    assert!(response.contains("[REDACTED_EMAIL]"));
    assert!(!response.contains("john.doe@example.com"));
}

#[tokio::test]
async fn test_secure_stream_redacts_email_split_across_events() {
    let chunks: Vec<StreamItem> = vec![
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Contact john.doe@\"}}]}\n\n",
        )),
        Ok(Bytes::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"example.com for details.\"}}]}\n\n",
        )),
        Ok(Bytes::from("data: [DONE]\n\n")),
    ];

    let upstream = stream::iter(chunks);
    let mut secure_stream = create_secure_sse_stream(upstream);

    let mut collected = Vec::new();

    while let Some(item) = secure_stream.next().await {
        collected.push(String::from_utf8_lossy(&item.expect("Stream should succeed")).to_string());
    }

    let response = collected.join("");

    assert!(response.contains("[REDACTED_EMAIL]"));
    assert!(!response.contains("john.doe@example.com"));
    assert!(!response.contains("john.doe@"));
}
