//! Error types and HTTP response mappings for the gateway server.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Request body too large")]
    PayloadTooLarge,

    #[error("Too many requests")]
    RateLimited,

    #[error("Upstream gateway timeout: {0}")]
    UpstreamTimeout(String),

    #[error("Upstream connection failure: {0}")]
    UpstreamConnectionFailed(String),

    #[error("Security policy violation: {reason}")]
    SecurityBlocked { reason: String, category: String },

    #[error("Internal gateway error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    message: String,
    #[serde(rename = "type")]
    error_type: String,
    code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<String>,
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let (status, error_type, message, category) = match self {
            GatewayError::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error".to_string(),
                msg,
                None,
            ),
            GatewayError::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request_error".to_string(),
                "Request body exceeds the maximum allowed size.".to_string(),
                None,
            ),
            GatewayError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error".to_string(),
                "Too many requests. Please try again later.".to_string(),
                None,
            ),
            GatewayError::UpstreamTimeout(_) => (
                StatusCode::GATEWAY_TIMEOUT,
                "gateway_timeout".to_string(),
                "Upstream service timed out.".to_string(),
                None,
            ),
            GatewayError::UpstreamConnectionFailed(_) => (
                StatusCode::BAD_GATEWAY,
                "bad_gateway".to_string(),
                "Upstream service is unavailable.".to_string(),
                None,
            ),
            GatewayError::SecurityBlocked { category, .. } => (
                StatusCode::FORBIDDEN,
                "security_violation".to_string(),
                "Request blocked by security policy.".to_string(),
                Some(category),
            ),
            GatewayError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_gateway_error".to_string(),
                "An internal server error occurred.".to_string(),
                None,
            ),
        };

        let body = ErrorEnvelope {
            error: ErrorDetail {
                message,
                error_type,
                code: status.as_u16(),
                category,
            },
        };

        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_upstream_timeout_hides_internal_details() {
        let error =
            GatewayError::UpstreamTimeout("sensitive-internal-hostname.example.com".to_string());

        let response = error.into_response();

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        let body = String::from_utf8(body.to_vec()).unwrap();

        assert!(body.contains("Upstream service timed out."));
        assert!(!body.contains("sensitive-internal-hostname.example.com"));
    }

    #[tokio::test]
    async fn test_upstream_connection_failure_hides_internal_details() {
        let error = GatewayError::UpstreamConnectionFailed(
            "sensitive-internal-hostname.example.com".to_string(),
        );

        let response = error.into_response();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        let body = String::from_utf8(body.to_vec()).unwrap();

        assert!(body.contains("Upstream service is unavailable."));
        assert!(!body.contains("sensitive-internal-hostname.example.com"));
    }

    #[tokio::test]
    async fn test_internal_error_hides_sensitive_details() {
        let error = GatewayError::Internal("sensitive-internal-hostname.example.com".to_string());

        let response = error.into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        let body = String::from_utf8(body.to_vec()).unwrap();

        assert!(body.contains("An internal server error occurred."));
        assert!(!body.contains("sensitive-internal-hostname.example.com"));
    }

    #[tokio::test]
    async fn test_security_block_hides_internal_reason() {
        let error = GatewayError::SecurityBlocked {
            reason: "Blocked request to sensitive.internal.server".to_string(),
            category: "NetworkAccess".to_string(),
        };

        let response = error.into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        let body = String::from_utf8(body.to_vec()).unwrap();

        assert!(body.contains("Request blocked by security policy."));
        assert!(body.contains("NetworkAccess"));
        assert!(!body.contains("sensitive.internal.server"));
    }
}
