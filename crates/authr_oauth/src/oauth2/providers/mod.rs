//! Built-in OAuth 2.0 provider integrations.
//!
//! This module contains the provider implementations maintained by Authr
//! and the collection used to register providers with an application.
//!
//! # Custom Providers
//!
//! Applications can integrate additional providers by implementing
//! [`OAuthProvider`](crate::oauth2::OAuthProvider).

mod google;

pub use google::GoogleProvider;

use std::{collections::HashMap, fmt, sync::Arc};

use crate::OAuthProvider;

// -------------------- Social Providers --------------------

/// Collection of OAuth providers configured for social authentication.
///
/// Providers are stored by their unique [`OAuthProvider::id`] and can be
/// retrieved by that identifier.
#[derive(Clone, Default)]
pub struct SocialProviders(HashMap<String, Arc<dyn OAuthProvider>>);

impl SocialProviders {
    /// Creates a provider collection.
    ///
    /// Each provider is registered using the identifier returned by
    /// [`OAuthProvider::id`].
    ///
    /// If multiple providers have the same identifier, the last one
    /// supplied takes precedence.
    pub fn new(providers: impl IntoIterator<Item = Arc<dyn OAuthProvider>>) -> Self {
        Self(
            providers
                .into_iter()
                .map(|provider| (provider.id().to_owned(), provider))
                .collect(),
        )
    }

    /// Returns a provider by its unique identifier.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn OAuthProvider>> {
        self.0.get(id)
    }

    /// Returns an iterator over the registered provider IDs and instances.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Arc<dyn OAuthProvider>)> {
        self.0.iter()
    }
}

impl fmt::Debug for SocialProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialProviders")
            .field("providers", &self.0.keys().collect::<Vec<_>>())
            .finish()
    }
}
