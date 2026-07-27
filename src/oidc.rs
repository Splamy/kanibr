//! OIDC service state: per-service client constructed from discovered provider
//! metadata.  Discovery is performed at startup; failure is fatal.

use std::sync::Arc;

use anyhow::{Context, Result};
#[allow(unused_imports)]
use openidconnect::DiscoveryError;
use openidconnect::core::{CoreClient, CoreProviderMetadata};
use openidconnect::reqwest::async_http_client;
use openidconnect::{ClientId, ClientSecret, IssuerUrl, RedirectUrl};
use tracing::info;

use crate::config::ServiceConfig;
use crate::crypto::CryptoKeys;

/// Everything a request handler needs to serve one service.
pub struct ServiceState {
    pub config: ServiceConfig,
    pub oidc_client: CoreClient,
    pub crypto: Arc<CryptoKeys>,
}

impl ServiceState {
    /// Perform OIDC discovery and build the service state.  Returns an error if
    /// discovery or metadata validation fails so that startup aborts early.
    pub async fn discover(config: ServiceConfig, crypto: Arc<CryptoKeys>) -> Result<Arc<Self>> {
        let issuer =
            IssuerUrl::new(config.issuer_url.to_string()).context("constructing IssuerUrl")?;

        info!(
            service = %config.service_name,
            issuer = %config.issuer_url,
            "performing OIDC discovery"
        );

        let provider_metadata = CoreProviderMetadata::discover_async(issuer, async_http_client)
            .await
            .with_context(|| {
                format!(
                    "OIDC discovery failed for service {:?}",
                    config.service_name
                )
            })?;

        let redirect_url = RedirectUrl::new(config.callback_url.to_string())
            .context("constructing RedirectUrl")?;

        let oidc_client = CoreClient::from_provider_metadata(
            provider_metadata,
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(config.client_secret.clone())),
        )
        .set_redirect_uri(redirect_url);

        info!(
            service = %config.service_name,
            "OIDC discovery succeeded"
        );

        Ok(Arc::new(ServiceState {
            config,
            oidc_client,
            crypto,
        }))
    }

    /// Build a [`ServiceState`] from a pre-constructed mock OIDC client for use
    /// in tests that do not need real discovery or network access.
    #[cfg(test)]
    pub fn new_for_test(
        config: crate::config::ServiceConfig,
        crypto: Arc<crate::crypto::CryptoKeys>,
    ) -> Arc<Self> {
        // Construct a CoreClient from inline provider metadata so no network
        // call is required.  The auth endpoint matches what tests assert on.
        let metadata: CoreProviderMetadata = serde_json::from_str(
            r#"{
                "issuer": "https://test.example.com/",
                "authorization_endpoint": "https://test.example.com/authorize",
                "token_endpoint": "https://test.example.com/token",
                "jwks_uri": "https://test.example.com/.well-known/jwks.json",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"]
            }"#,
        )
        .expect("static test metadata is valid JSON");

        let redirect_url =
            RedirectUrl::new(config.callback_url.to_string()).expect("test callback URL is valid");

        let oidc_client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(config.client_secret.clone())),
        )
        .set_redirect_uri(redirect_url);

        Arc::new(ServiceState {
            config,
            oidc_client,
            crypto,
        })
    }
}
