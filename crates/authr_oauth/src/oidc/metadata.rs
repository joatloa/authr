use openidconnect::{EndSessionUrl, IssuerUrl, ProviderMetadataWithLogout};

use crate::OidcError;

/// Discovered OIDC provider metadata.
#[derive(Debug, Clone)]
pub struct OidcMetadata {
    issuer: IssuerUrl,
    end_session_endpoint: Option<EndSessionUrl>,
}

impl OidcMetadata {
    /// Discovers the provider's metadata and signing keys.
    pub(crate) async fn discover(
        issuer: &str,
        http: &reqwest::Client,
    ) -> Result<(Self, ProviderMetadataWithLogout), OidcError> {
        let issuer_url = IssuerUrl::new(issuer.to_owned())
            .map_err(|error| OidcError::InvalidConfiguration(error.to_string()))?;

        let metadata = ProviderMetadataWithLogout::discover_async(issuer_url.clone(), http)
            .await
            .map_err(|error| OidcError::Discovery(error.to_string()))?;

        // Discovery metadata must identify the issuer we requested.
        if metadata.issuer() != &issuer_url {
            return Err(OidcError::InvalidConfiguration(
                "Discovered issuer does not match configured issuer".to_owned(),
            ));
        }

        let result = Self {
            issuer: metadata.issuer().clone(),
            end_session_endpoint: metadata.additional_metadata().end_session_endpoint.clone(),
        };

        Ok((result, metadata))
    }

    /// Returns the discovered issuer.
    pub fn issuer(&self) -> &IssuerUrl {
        &self.issuer
    }

    /// Returns the discovered end-session endpoint, if supported.
    pub fn end_session_endpoint(&self) -> Option<&EndSessionUrl> {
        self.end_session_endpoint.as_ref()
    }
}
