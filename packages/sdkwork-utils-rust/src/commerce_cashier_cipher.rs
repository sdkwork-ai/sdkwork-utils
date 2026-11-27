//! Host-installed cipher for the database-stored anonymous-cashier signing secret.
//!
//! The payment center generates per-tenant signing secrets; they are stored
//! encrypted in `commerce_payment_cashier_token_setting`. The key that wraps
//! them (the KEK) must live outside the database, otherwise a database dump
//! could forge cashier tokens.
//!
//! This module is the extension point for that root key. A host installs one
//! [`CashierSigningKeyCipher`] at startup:
//!
//! - [`LocalFileCashierSigningKeyCipher`] wraps a deployment secret supplied by
//!   the container entrypoint / host installer (the current default);
//! - a Vault Transit or cloud KMS implementation can be installed later without
//!   touching the payment/order/IAM business crates.
//!
//! Business crates never read the deployment secret directly: they call the
//! installed cipher through [`cashier_signing_key_cipher`].

use std::sync::{Arc, OnceLock};

use crate::commerce_cashier_token::{
    cashier_token_secret_key_id, open_cashier_token_secret, seal_cashier_token_secret,
    CashierTokenError, SealedCashierTokenSecret, CASHIER_TOKEN_SECRET_ENV,
    CASHIER_TOKEN_SECRET_RETIRED_ENV,
};

/// Minimum accepted KEK length, matching the token master-key requirement.
const MIN_KEK_LEN: usize = 32;

/// Wraps and unwraps database-stored cashier signing secrets.
pub trait CashierSigningKeyCipher: Send + Sync {
    /// Stable provider identifier shown by the admin surface (no key material).
    fn provider_id(&self) -> &'static str;

    /// Seals a generated signing secret for one tenant scope.
    fn seal(
        &self,
        tenant_id: &str,
        secret: &[u8],
    ) -> Result<SealedCashierTokenSecret, CashierTokenError>;

    /// Opens a stored signing secret for one tenant scope.
    fn open(
        &self,
        tenant_id: &str,
        ciphertext: &str,
        encryption_key_id: &str,
        encryption_algorithm: &str,
    ) -> Result<Vec<u8>, CashierTokenError>;
}

/// Default provider: the deployment secret is the key-encryption key.
///
/// The secret is supplied by the container entrypoint (`commerce-cashier-token.secret`
/// in the gateway-secrets volume) or by the host-native installer's
/// EnvironmentFile. Operators never edit it by hand.
#[derive(Clone)]
pub struct LocalFileCashierSigningKeyCipher {
    kek: Vec<u8>,
    /// Previously active keys. Reads try them after the active key so a rotation
    /// does not make existing sealed secrets unopenable; writes never use them.
    retired_keks: Vec<Vec<u8>>,
}

impl LocalFileCashierSigningKeyCipher {
    /// Loads the KEK from [`CASHIER_TOKEN_SECRET_ENV`].
    pub fn from_env() -> Result<Self, String> {
        let value = std::env::var(CASHIER_TOKEN_SECRET_ENV)
            .map_err(|_| format!("{CASHIER_TOKEN_SECRET_ENV} is not configured"))?;
        let retired = std::env::var(CASHIER_TOKEN_SECRET_RETIRED_ENV)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        Self::from_keyring(value, retired)
    }

    /// Builds a provider from explicit key material (tests / alternate hosts).
    pub fn from_key_material(kek: impl Into<Vec<u8>>) -> Result<Self, String> {
        Self::from_keyring(kek, Vec::new())
    }

    /// Builds a provider that accepts the active key plus retired ones.
    ///
    /// `SECURITY_SPEC.md` requires tenant signing material to be rotated with an
    /// overlapping validation window, and `IAM_SPEC.md` requires rotated-out keys
    /// to keep validating (but never sign) during that window. Without a keyring
    /// a rotation makes every sealed secret unopenable at once.
    pub fn from_keyring(kek: impl Into<Vec<u8>>, retired: Vec<String>) -> Result<Self, String> {
        let kek = kek.into();
        if kek.len() < MIN_KEK_LEN {
            return Err("cashier signing-key KEK is too short".to_owned());
        }
        let mut retired_keks = Vec::with_capacity(retired.len());
        for key in retired {
            let key = key.into_bytes();
            if key.len() < MIN_KEK_LEN {
                return Err("cashier signing-key retired KEK is too short".to_owned());
            }
            // The active key wins even if it was also listed as retired.
            if key != kek {
                retired_keks.push(key);
            }
        }
        Ok(Self { kek, retired_keks })
    }

    /// Key id recorded with sealed secrets (also used for diagnostics).
    #[must_use]
    pub fn key_id(&self) -> String {
        cashier_token_secret_key_id(&self.kek)
    }

    /// Ids of every key this provider can open, active first.
    #[must_use]
    pub fn readable_key_ids(&self) -> Vec<String> {
        let mut ids = Vec::with_capacity(1 + self.retired_keks.len());
        ids.push(self.key_id());
        for retired in &self.retired_keks {
            ids.push(cashier_token_secret_key_id(retired));
        }
        ids
    }

    /// The KEK whose id matches `encryption_key_id`, active first then retired.
    fn readable_kek<'a>(&'a self, encryption_key_id: &str) -> Option<&'a [u8]> {
        if cashier_token_secret_key_id(&self.kek) == encryption_key_id {
            return Some(&self.kek);
        }
        self.retired_keks
            .iter()
            .find(|retired| cashier_token_secret_key_id(retired) == encryption_key_id)
            .map(Vec::as_slice)
    }
}

impl CashierSigningKeyCipher for LocalFileCashierSigningKeyCipher {
    fn provider_id(&self) -> &'static str {
        "local-file"
    }

    fn seal(
        &self,
        tenant_id: &str,
        secret: &[u8],
    ) -> Result<SealedCashierTokenSecret, CashierTokenError> {
        seal_cashier_token_secret(&self.kek, tenant_id, secret)
    }

    fn open(
        &self,
        tenant_id: &str,
        ciphertext: &str,
        encryption_key_id: &str,
        encryption_algorithm: &str,
    ) -> Result<Vec<u8>, CashierTokenError> {
        // A sealed secret may predate a rotation: open it with the key that
        // actually sealed it instead of failing the whole checkout.
        let Some(kek) = self.readable_kek(encryption_key_id) else {
            return Err(CashierTokenError::SecretUnavailable);
        };
        open_cashier_token_secret(
            kek,
            tenant_id,
            ciphertext,
            encryption_key_id,
            encryption_algorithm,
        )
    }
}

/// Provider installed when no KEK is available.
///
/// Minting then fails closed (`Ok(None)` at the caller) and verification rejects
/// every token, instead of silently falling back to another key.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableCashierSigningKeyCipher;

impl CashierSigningKeyCipher for UnavailableCashierSigningKeyCipher {
    fn provider_id(&self) -> &'static str {
        "unavailable"
    }

    fn seal(
        &self,
        _tenant_id: &str,
        _secret: &[u8],
    ) -> Result<SealedCashierTokenSecret, CashierTokenError> {
        Err(CashierTokenError::SecretUnavailable)
    }

    fn open(
        &self,
        _tenant_id: &str,
        _ciphertext: &str,
        _encryption_key_id: &str,
        _encryption_algorithm: &str,
    ) -> Result<Vec<u8>, CashierTokenError> {
        Err(CashierTokenError::SecretUnavailable)
    }
}

static CASHIER_SIGNING_KEY_CIPHER: OnceLock<Arc<dyn CashierSigningKeyCipher>> = OnceLock::new();

/// Installs the process-wide cipher. Idempotent across embedded assemblies.
pub fn install_cashier_signing_key_cipher(
    cipher: Arc<dyn CashierSigningKeyCipher>,
) -> Result<(), String> {
    if CASHIER_SIGNING_KEY_CIPHER.get().is_some() {
        return Ok(());
    }
    CASHIER_SIGNING_KEY_CIPHER
        .set(cipher)
        .map_err(|_| "cashier signing-key cipher is already initialized".to_owned())
}

/// Installs the deployment-secret provider, or an unavailable provider when no
/// KEK is configured.
///
/// Every host that can open cashier signing secrets (the composed gateway, the
/// payment/payment-standalone host, and standalone order/IAM hosts) calls this
/// once at startup.
pub fn install_local_file_cashier_signing_key_cipher_from_env() -> Result<(), String> {
    if cashier_signing_key_cipher_is_installed() {
        return Ok(());
    }
    let cipher: Arc<dyn CashierSigningKeyCipher> =
        match LocalFileCashierSigningKeyCipher::from_env() {
            Ok(cipher) => Arc::new(cipher),
            Err(_) => Arc::new(UnavailableCashierSigningKeyCipher),
        };
    install_cashier_signing_key_cipher(cipher)
}

/// True when a host installed a cipher (including the unavailable provider).
#[must_use]
pub fn cashier_signing_key_cipher_is_installed() -> bool {
    CASHIER_SIGNING_KEY_CIPHER.get().is_some()
}

/// Returns the installed cipher, or an error when the host never installed one.
pub fn cashier_signing_key_cipher() -> Result<Arc<dyn CashierSigningKeyCipher>, String> {
    CASHIER_SIGNING_KEY_CIPHER
        .get()
        .cloned()
        .ok_or_else(|| "cashier signing-key cipher is not installed by the host".to_owned())
}

/// Provider id for the admin read model (`unavailable` when not installed).
#[must_use]
pub fn cashier_signing_key_provider_id() -> &'static str {
    CASHIER_SIGNING_KEY_CIPHER
        .get()
        .map(|cipher| cipher.provider_id())
        .unwrap_or("unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_provider_round_trips_and_reports_its_id() {
        let cipher =
            LocalFileCashierSigningKeyCipher::from_key_material(vec![7_u8; 64]).expect("cipher");
        assert_eq!(cipher.provider_id(), "local-file");
        let sealed = cipher
            .seal("100001", b"generated-signing-secret")
            .expect("seal");
        let opened = cipher
            .open(
                "100001",
                &sealed.ciphertext,
                &sealed.encryption_key_id,
                &sealed.encryption_algorithm,
            )
            .expect("open");
        assert_eq!(opened, b"generated-signing-secret");
    }

    #[test]
    fn a_retired_key_keeps_opening_what_it_sealed_and_never_seals_again() {
        let old_key = vec![7_u8; 64];
        let new_key = vec![9_u8; 64];
        let old_cipher =
            LocalFileCashierSigningKeyCipher::from_key_material(old_key.clone()).expect("old key");
        let sealed = old_cipher.seal("100001", b"secret").expect("seal");
        // Rotate: the new key is active, the old one stays readable.
        let rotated = LocalFileCashierSigningKeyCipher::from_keyring(
            new_key.clone(),
            vec![String::from_utf8(old_key).expect("utf8")],
        )
        .expect("keyring");
        assert_eq!(
            rotated
                .open(
                    "100001",
                    &sealed.ciphertext,
                    &sealed.encryption_key_id,
                    &sealed.encryption_algorithm
                )
                .expect("a rotated-out key must keep opening its own ciphertext"),
            b"secret"
        );
        // New secrets are sealed with the active key only.
        let fresh = rotated.seal("100001", b"secret-2").expect("seal");
        assert_eq!(fresh.encryption_key_id, rotated.key_id());
        assert_ne!(fresh.encryption_key_id, sealed.encryption_key_id);
        // An unknown key id still fails closed.
        assert_eq!(
            rotated.open(
                "100001",
                &sealed.ciphertext,
                "cashier-0000000000000000",
                &sealed.encryption_algorithm
            ),
            Err(CashierTokenError::SecretUnavailable)
        );
        assert_eq!(rotated.readable_key_ids().len(), 2);
    }

    #[test]
    fn a_short_retired_key_is_rejected() {
        assert!(LocalFileCashierSigningKeyCipher::from_keyring(
            vec![7_u8; 64],
            vec![String::from_utf8(vec![1_u8; 8]).expect("utf8")]
        )
        .is_err());
    }
    #[test]
    fn a_short_kek_is_rejected_and_the_unavailable_provider_fails_closed() {
        assert!(LocalFileCashierSigningKeyCipher::from_key_material(vec![1_u8; 8]).is_err());
        let unavailable = UnavailableCashierSigningKeyCipher;
        assert_eq!(unavailable.provider_id(), "unavailable");
        assert_eq!(
            unavailable.seal("100001", b"secret"),
            Err(CashierTokenError::SecretUnavailable)
        );
        assert_eq!(
            unavailable.open("100001", "ciphertext", "key", "alg"),
            Err(CashierTokenError::SecretUnavailable)
        );
    }
}
