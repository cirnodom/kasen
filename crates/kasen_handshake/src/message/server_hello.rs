//! ServerHello and HelloRetryRequest (RFC 9846 §4.2.3, §4.2.4).
//!
//! Both are server_hello messages; a HelloRetryRequest is the one whose
//! random is [`HELLO_RETRY_REQUEST_RANDOM`]. [`codec::read_server_hello_message`]
//! tells them apart and reads the extensions each may carry.

use crate::extension::{OpaqueData, extension_subset};
use crate::{
    cipher_suite::CipherSuite,
    extension::{
        BlockEntry, ExtensionType, InvalidExtensionBlockError, UnknownExtension, check_block,
        cookie::Cookie, key_share::KeyShareEntry, pre_shared_key::PskIndex,
    },
    message::{HelloRandom, LegacySessionId},
    version::ProtocolVersion,
    width::Width,
};
use alloc::vec::Vec;
use nitori_crypto::NamedGroup;
use snafu::{ResultExt, Snafu};

/// The random of every HelloRetryRequest: SHA-256 of "HelloRetryRequest"
/// (RFC 9846 §4.2.3).
pub const HELLO_RETRY_REQUEST_RANDOM: HelloRandom = HelloRandom([
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

/// The lengths an extension block of either message may have.
const BLOCK: core::ops::RangeInclusive<usize> = 6..=Width::U16.max();

/// A ServerHello.
///
/// `legacy_compression_method` is always 0, so the value does not hold it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerHello<C> {
    legacy_version: ProtocolVersion,
    random: HelloRandom,
    legacy_session_id_echo: LegacySessionId,
    cipher_suite: CipherSuite,
    extensions: Vec<ServerHelloExtension<C>>,
}

/// An extension of a ServerHello.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServerHelloExtension<C> {
    /// `key_share`: the server's share.
    KeyShare(KeyShareEntry<C>),
    /// `pre_shared_key`: the index of the selected identity.
    PreSharedKey(PskIndex),
    /// `supported_versions`: the selected version.
    SupportedVersions(ProtocolVersion),
    /// An extension the readers do not recognize.
    Unknown(UnknownExtension<C>),
}

impl<C: AsRef<[u8]>> BlockEntry for ServerHelloExtension<C> {
    fn extension_type(&self) -> ExtensionType {
        match self {
            Self::KeyShare(_) => ExtensionType::KEY_SHARE,
            Self::PreSharedKey(_) => ExtensionType::PRE_SHARED_KEY,
            Self::SupportedVersions(_) => ExtensionType::SUPPORTED_VERSIONS,
            Self::Unknown(extension) => extension.extension_type(),
        }
    }

    fn data_len(&self) -> usize {
        match self {
            Self::KeyShare(entry) => entry.encoded_len(),
            Self::PreSharedKey(_) | Self::SupportedVersions(_) => 2,
            Self::Unknown(extension) => extension.data().as_ref().len(),
        }
    }
}

impl<C: AsRef<[u8]>> ServerHello<C> {
    /// The ServerHello with these fields.
    ///
    /// A `legacy_version` other than TLS 1.2 is kept, though the reader of
    /// this message rejects it (RFC 9846 §4.2.2, §4.2.3).
    ///
    /// # Errors
    ///
    /// [`InvalidServerHelloError::RetryRandom`] for the random of a
    /// HelloRetryRequest, and [`InvalidServerHelloError::Extensions`] for an
    /// extension type that appears twice or
    /// a block outside 6 to 65535 bytes.
    pub fn new(
        legacy_version: ProtocolVersion,
        random: HelloRandom,
        legacy_session_id_echo: LegacySessionId,
        cipher_suite: CipherSuite,
        extensions: Vec<ServerHelloExtension<C>>,
    ) -> Result<Self, InvalidServerHelloError> {
        if random == HELLO_RETRY_REQUEST_RANDOM {
            return invalid_server_hello::RetryRandomSnafu.fail();
        }
        check_block(&extensions, BLOCK).context(invalid_server_hello::ExtensionsSnafu)?;
        Ok(Self {
            legacy_version,
            random,
            legacy_session_id_echo,
            cipher_suite,
            extensions,
        })
    }

    fn block_len(&self) -> usize {
        block_len(&self.extensions)
    }

    fn body_len(&self) -> usize {
        body_len(&self.legacy_session_id_echo, self.block_len())
    }

    /// The number of bytes [`codec::write_server_hello`] writes, the
    /// message header included.
    pub fn encoded_len(&self) -> usize {
        4 + self.body_len()
    }
}

impl<C> ServerHello<C> {
    /// The legacy_version field.
    pub fn legacy_version(&self) -> ProtocolVersion {
        self.legacy_version
    }

    /// The random field.
    pub fn random(&self) -> &HelloRandom {
        &self.random
    }

    /// The legacy_session_id_echo field.
    pub fn legacy_session_id_echo(&self) -> &LegacySessionId {
        &self.legacy_session_id_echo
    }

    /// The selected cipher suite.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// The extensions, in the order of the wire.
    pub fn extensions(&self) -> &[ServerHelloExtension<C>] {
        &self.extensions
    }

    /// The server's share, if present.
    pub fn key_share(&self) -> Option<&KeyShareEntry<C>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ServerHelloExtension::KeyShare(entry) => Some(entry),
                _ => None,
            })
    }

    /// The index of the selected PSK, if present.
    pub fn pre_shared_key(&self) -> Option<PskIndex> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ServerHelloExtension::PreSharedKey(index) => Some(*index),
                _ => None,
            })
    }

    /// The selected version, if present.
    pub fn supported_versions(&self) -> Option<ProtocolVersion> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ServerHelloExtension::SupportedVersions(version) => Some(*version),
                _ => None,
            })
    }
}

/// Failures of [`ServerHello::new`].
#[derive(Debug, Snafu)]
#[snafu(module(invalid_server_hello), visibility(pub(crate)))]
pub enum InvalidServerHelloError {
    /// The random is that of a HelloRetryRequest.
    #[snafu(display("ServerHello random is that of a HelloRetryRequest"))]
    RetryRandom,
    /// The extension block is invalid.
    #[snafu(display("ServerHello extensions invalid"))]
    Extensions {
        /// Why.
        source: InvalidExtensionBlockError,
    },
}

/// A HelloRetryRequest. Its random is [`HELLO_RETRY_REQUEST_RANDOM`], and
/// `legacy_compression_method` is always 0.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HelloRetryRequest<C> {
    legacy_version: ProtocolVersion,
    legacy_session_id_echo: LegacySessionId,
    cipher_suite: CipherSuite,
    extensions: Vec<HelloRetryRequestExtension<C>>,
}

/// An extension of a HelloRetryRequest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HelloRetryRequestExtension<C> {
    /// `key_share`: the group the server selected.
    KeyShare(NamedGroup),
    /// `cookie`.
    Cookie(Cookie<C>),
    /// `supported_versions`: the selected version.
    SupportedVersions(ProtocolVersion),
    /// `encrypted_client_hello`, as opaque bytes.
    EncryptedClientHello(OpaqueData<C>),
    /// An extension the readers do not recognize.
    Unknown(UnknownExtension<C>),
}

impl<C: AsRef<[u8]>> BlockEntry for HelloRetryRequestExtension<C> {
    fn extension_type(&self) -> ExtensionType {
        match self {
            Self::KeyShare(_) => ExtensionType::KEY_SHARE,
            Self::Cookie(_) => ExtensionType::COOKIE,
            Self::SupportedVersions(_) => ExtensionType::SUPPORTED_VERSIONS,
            Self::EncryptedClientHello(_) => ExtensionType::ENCRYPTED_CLIENT_HELLO,
            Self::Unknown(extension) => extension.extension_type(),
        }
    }

    fn data_len(&self) -> usize {
        match self {
            Self::KeyShare(_) | Self::SupportedVersions(_) => 2,
            Self::Cookie(cookie) => cookie.encoded_len(),
            Self::EncryptedClientHello(data) => data.data().as_ref().len(),
            Self::Unknown(extension) => extension.data().as_ref().len(),
        }
    }
}

impl<C: AsRef<[u8]>> HelloRetryRequest<C> {
    /// The HelloRetryRequest with these fields.
    ///
    /// A `legacy_version` other than TLS 1.2 is kept, though the reader of
    /// this message rejects it (RFC 9846 §4.2.2, §4.2.3).
    ///
    /// # Errors
    ///
    /// [`InvalidExtensionBlockError`] for an extension type that appears twice or a block outside 6 to 65535 bytes.
    pub fn new(
        legacy_version: ProtocolVersion,
        legacy_session_id_echo: LegacySessionId,
        cipher_suite: CipherSuite,
        extensions: Vec<HelloRetryRequestExtension<C>>,
    ) -> Result<Self, InvalidExtensionBlockError> {
        check_block(&extensions, BLOCK)?;
        Ok(Self {
            legacy_version,
            legacy_session_id_echo,
            cipher_suite,
            extensions,
        })
    }

    fn block_len(&self) -> usize {
        block_len(&self.extensions)
    }

    fn body_len(&self) -> usize {
        body_len(&self.legacy_session_id_echo, self.block_len())
    }

    /// The number of bytes [`codec::write_hello_retry_request`] writes, the
    /// message header included.
    pub fn encoded_len(&self) -> usize {
        4 + self.body_len()
    }
}

impl<C> HelloRetryRequest<C> {
    /// The legacy_version field.
    pub fn legacy_version(&self) -> ProtocolVersion {
        self.legacy_version
    }

    /// The legacy_session_id_echo field.
    pub fn legacy_session_id_echo(&self) -> &LegacySessionId {
        &self.legacy_session_id_echo
    }

    /// The selected cipher suite.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// The extensions, in the order of the wire.
    pub fn extensions(&self) -> &[HelloRetryRequestExtension<C>] {
        &self.extensions
    }

    /// The selected group, if present.
    pub fn key_share(&self) -> Option<NamedGroup> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                HelloRetryRequestExtension::KeyShare(group) => Some(*group),
                _ => None,
            })
    }

    /// The cookie, if present.
    pub fn cookie(&self) -> Option<&Cookie<C>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                HelloRetryRequestExtension::Cookie(cookie) => Some(cookie),
                _ => None,
            })
    }
}

/// A server_hello message: a ServerHello or a HelloRetryRequest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServerHelloMessage<C> {
    /// A ServerHello.
    ServerHello(ServerHello<C>),
    /// A HelloRetryRequest.
    HelloRetryRequest(HelloRetryRequest<C>),
}

fn block_len<X: BlockEntry>(extensions: &[X]) -> usize {
    extensions
        .iter()
        .map(|extension| 4 + extension.data_len())
        .sum()
}

fn body_len(session_id: &LegacySessionId, block_len: usize) -> usize {
    2 + 32 + session_id.encoded_len() + 2 + 1 + 2 + block_len
}

extension_subset! {
    /// A recognized extension that a ServerHello may not carry: every one but `key_share`,
    /// `pre_shared_key` and `supported_versions`.
    ServerHelloDisallowedExtension {
        ServerName,
        SupportedGroups,
        SignatureAlgorithms,
        ApplicationLayerProtocolNegotiation,
        SignedCertificateTimestamp,
        ClientCertificateType,
        ServerCertificateType,
        EarlyData,
        Cookie,
        PskKeyExchangeModes,
        SignatureAlgorithmsCert,
        QuicTransportParameters,
        EncryptedClientHello,
    }
}

extension_subset! {
    /// A recognized extension that a HelloRetryRequest may not carry: every one but `key_share`,
    /// `cookie`, `supported_versions` and `encrypted_client_hello`.
    HelloRetryRequestDisallowedExtension {
        ServerName,
        SupportedGroups,
        SignatureAlgorithms,
        ApplicationLayerProtocolNegotiation,
        SignedCertificateTimestamp,
        ClientCertificateType,
        ServerCertificateType,
        PreSharedKey,
        EarlyData,
        PskKeyExchangeModes,
        SignatureAlgorithmsCert,
        QuicTransportParameters,
    }
}

extension_subset! {
    /// An extension a ServerHello may carry whose data has a structure, so that bytes can follow
    /// it: every extension it may carry.
    ServerHelloStructuredExtension {
        PreSharedKey,
        SupportedVersions,
        KeyShare,
    }
}

extension_subset! {
    /// An extension a HelloRetryRequest may carry whose data has a structure, so that bytes can
    /// follow it: every extension it may carry but `encrypted_client_hello`, whose data is kept
    /// whole.
    HelloRetryRequestStructuredExtension {
        SupportedVersions,
        Cookie,
        KeyShare,
    }
}

pub mod codec;

#[cfg(test)]
mod tests;
