//! Reading and writing server_hello messages.

use super::{
    BLOCK, HELLO_RETRY_REQUEST_RANDOM, HelloRetryRequest, HelloRetryRequestDisallowedExtension,
    HelloRetryRequestExtension, ServerHello, ServerHelloDisallowedExtension, ServerHelloExtension,
    ServerHelloMessage,
};
use crate::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    extension::{
        BlockEntry as _, BlockReader, ExtensionNotAllowedError, ExtensionType,
        ReadExtensionBlockError, RestrictedExtension, UnknownExtension,
        cookie::codec::read_cookie,
        excess,
        key_share::codec::{ReadKeyShareEntryError, read_key_share_entry},
        not_allowed,
        pre_shared_key::PskIndex,
        read_extension_block,
    },
    message::{HandshakeType, HelloRandom, ReadHeaderError, read_body, read_session_id},
    source::{read_array, read_u8, read_u16, take_rest},
    vector::{
        ExcessBytesError, LengthOutOfRangeError, ReadBoundedVectorError, write_header,
        write_length, write_vector,
    },
    version::ProtocolVersion,
    width::Width,
};
use alloc::vec::Vec;
use bytes::{Buf, BufMut};
use nitori_bytes::SplitTo;
use nitori_crypto::NamedGroup;
use nitori_io::error::IncompleteError;
use snafu::{ResultExt, Snafu};

/// Reads a server_hello message, header included: a ServerHello, or a
/// HelloRetryRequest when the random says so.
///
/// # Errors
///
/// [`ReadServerHelloMessageError`].
pub fn read_server_hello_message<S: Buf + SplitTo>(
    src: &mut S,
) -> Result<ServerHelloMessage<S>, ReadServerHelloMessageError> {
    let mut body = read_body(src, HandshakeType::SERVER_HELLO)?;
    let hello = read_server_hello_message_body(&mut body)?;
    ExcessBytesError::check(body.remaining())
        .context(read_server_hello_message_error::ExcessSnafu)?;
    Ok(hello)
}

fn read_server_hello_message_body<S: Buf + SplitTo>(
    src: &mut S,
) -> Result<ServerHelloMessage<S>, ReadServerHelloMessageError> {
    use read_server_hello_message_error::*;
    let legacy_version = ProtocolVersion::new(read_u16(src).context(LegacyVersionSnafu)?);
    if legacy_version != ProtocolVersion::TLS_1_2 {
        return LegacyVersionNotTls12Snafu {
            version: legacy_version,
        }
        .fail();
    }
    let random = HelloRandom(read_array(src).context(RandomSnafu)?);
    let legacy_session_id_echo = read_session_id(src).context(SessionIdSnafu)?;
    let cipher_suite = CipherSuite::new(read_u16(src).context(CipherSuiteSnafu)?);
    if read_u8(src).context(CompressionMethodSnafu)? != 0 {
        return CompressionMethodNotNullSnafu.fail();
    }
    let retry = random == HELLO_RETRY_REQUEST_RANDOM;
    // The version is settled before the rules of TLS 1.3 apply (RFC 9846
    // §4.2.3). A ServerHello of an earlier version may end here, or have a
    // block too short to hold supported_versions. A HelloRetryRequest exists
    // only in TLS 1.3.
    if !retry && !src.has_remaining() {
        return SupportedVersionsAbsentSnafu.fail();
    }
    let block = read_extension_block(src).context(ExtensionsSnafu)?;
    if !retry && block.remaining() < *BLOCK.start() {
        return SupportedVersionsAbsentSnafu.fail();
    }
    LengthOutOfRangeError::check(block.remaining(), BLOCK).context(ExtensionsLengthSnafu)?;
    let mut block = BlockReader::new(block);
    let mut server = Vec::new();
    let mut retry_extensions = Vec::new();
    while let Some((extension_type, mut data)) = block.next().context(ExtensionsSnafu)? {
        let Some(restricted) = extension_type.restricted() else {
            let extension = UnknownExtension::read(extension_type, data);
            match retry {
                false => server.push(ServerHelloExtension::Unknown(extension)),
                true => retry_extensions.push(HelloRetryRequestExtension::Unknown(extension)),
            }
            continue;
        };
        match retry {
            false => {
                server.push(match read_server_extension(restricted, &mut data) {
                    Err(ReadServerHelloMessageError::ExtensionNotAllowed { source }) => {
                        return Err(refuse_server_extension(source, &server, block));
                    }
                    read => read?,
                });
                let left = data.remaining();
                let of = super::ServerHelloStructuredExtension::of;
                if let Some((extension, source)) = excess(restricted, left, of) {
                    return Err(ReadServerHelloMessageError::ExtensionExcess { extension, source });
                }
            }
            true => {
                retry_extensions.push(read_retry_extension(restricted, &mut data)?);
                let left = data.remaining();
                let of = super::HelloRetryRequestStructuredExtension::of;
                if let Some((extension, source)) = excess(restricted, left, of) {
                    return Err(ReadServerHelloMessageError::RetryExtensionExcess {
                        extension,
                        source,
                    });
                }
            }
        }
    }
    Ok(match retry {
        false => ServerHelloMessage::ServerHello(ServerHello {
            legacy_version,
            random,
            legacy_session_id_echo,
            cipher_suite,
            extensions: server,
        }),
        true => ServerHelloMessage::HelloRetryRequest(HelloRetryRequest {
            legacy_version,
            legacy_session_id_echo,
            cipher_suite,
            extensions: retry_extensions,
        }),
    })
}

/// The failure for a ServerHello with the extension `refused`, which it may
/// not carry: `refused` only for a ServerHello of TLS 1.3, one with
/// `supported_versions` among the extensions `before` it or in the `rest` of
/// the block (RFC 9846 §4.2.3).
fn refuse_server_extension<B: Buf + SplitTo>(
    refused: ExtensionNotAllowedError<ServerHelloDisallowedExtension>,
    before: &[ServerHelloExtension<B>],
    mut rest: BlockReader<B>,
) -> ReadServerHelloMessageError {
    let mut versions = before
        .iter()
        .any(|extension| matches!(extension, ServerHelloExtension::SupportedVersions(_)));
    loop {
        match rest.next() {
            Ok(Some((extension_type, _))) => {
                versions |= extension_type == ExtensionType::SUPPORTED_VERSIONS;
            }
            Ok(None) => break,
            Err(source) => return ReadServerHelloMessageError::Extensions { source },
        }
    }
    if versions {
        refused.into()
    } else {
        ReadServerHelloMessageError::SupportedVersionsAbsent
    }
}

/// Reads the data of a recognized extension of a ServerHello.
fn read_server_extension<B>(
    extension: RestrictedExtension,
    data: &mut B,
) -> Result<ServerHelloExtension<B>, ReadServerHelloMessageError>
where
    B: Buf + SplitTo,
{
    use RestrictedExtension as R;
    use read_server_hello_message_error::*;
    Ok(match extension {
        R::KeyShare => {
            ServerHelloExtension::KeyShare(read_key_share_entry(data).context(KeyShareSnafu)?)
        }
        R::PreSharedKey => ServerHelloExtension::PreSharedKey(PskIndex::new(
            read_u16(data).context(SelectedIdentitySnafu)?,
        )),
        R::SupportedVersions => ServerHelloExtension::SupportedVersions(ProtocolVersion::new(
            read_u16(data).context(SelectedVersionSnafu)?,
        )),
        other => return Err(not_allowed(other, ServerHelloDisallowedExtension::of).into()),
    })
}

/// Reads the data of a recognized extension of a HelloRetryRequest.
fn read_retry_extension<B>(
    extension: RestrictedExtension,
    data: &mut B,
) -> Result<HelloRetryRequestExtension<B>, ReadServerHelloMessageError>
where
    B: Buf + SplitTo,
{
    use RestrictedExtension as R;
    use read_server_hello_message_error::*;
    Ok(match extension {
        R::KeyShare => HelloRetryRequestExtension::KeyShare(NamedGroup::new(
            read_u16(data).context(SelectedGroupSnafu)?,
        )),
        R::Cookie => HelloRetryRequestExtension::Cookie(read_cookie(data).context(CookieSnafu)?),
        R::SupportedVersions => HelloRetryRequestExtension::SupportedVersions(
            ProtocolVersion::new(read_u16(data).context(SelectedVersionSnafu)?),
        ),
        R::EncryptedClientHello => HelloRetryRequestExtension::EncryptedClientHello(
            crate::extension::OpaqueData::read(take_rest(data)),
        ),
        other => {
            return Err(not_allowed(other, HelloRetryRequestDisallowedExtension::of).into());
        }
    })
}

/// Failures that [`read_server_hello_message`] can produce.
#[derive(Debug, Snafu)]
#[snafu(module(read_server_hello_message_error), visibility(pub(crate)))]
pub enum ReadServerHelloMessageError {
    /// The header could not be read, or the message is of another type.
    #[snafu(transparent)]
    Header {
        /// The failure.
        source: ReadHeaderError,
    },
    /// The body is longer than its fields.
    #[snafu(display("ServerHello body has excess bytes"))]
    Excess {
        /// The excess.
        source: ExcessBytesError,
    },
    /// legacy_version could not be read.
    #[snafu(display("ServerHello legacy_version read failed"))]
    LegacyVersion {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_version is not TLS 1.2 (RFC 9846 §4.2.3).
    #[snafu(display("ServerHello legacy_version is {version:?}, not TLS 1.2"))]
    LegacyVersionNotTls12 {
        /// The version.
        version: ProtocolVersion,
    },
    /// random could not be read.
    #[snafu(display("ServerHello random read failed"))]
    Random {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_session_id_echo could not be read or is longer than 32
    /// bytes.
    #[snafu(display("ServerHello legacy_session_id_echo read failed"))]
    SessionId {
        /// The failure of reading the field.
        source: ReadBoundedVectorError,
    },
    /// cipher_suite could not be read.
    #[snafu(display("ServerHello cipher_suite read failed"))]
    CipherSuite {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_compression_method could not be read.
    #[snafu(display("ServerHello legacy_compression_method read failed"))]
    CompressionMethod {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_compression_method is not 0 (RFC 9846 §4.2.3).
    #[snafu(display("ServerHello legacy_compression_method is not 0"))]
    CompressionMethodNotNull,
    /// The extension block could not be read, or a type appears twice.
    #[snafu(display("ServerHello extensions read failed"))]
    Extensions {
        /// The failure.
        source: ReadExtensionBlockError,
    },
    /// A ServerHello without `supported_versions` that has no extension
    /// block, one shorter than 6 bytes, or a recognized extension that a
    /// ServerHello of TLS 1.3 may not carry: it is of TLS 1.2 or earlier
    /// (RFC 9846 §4.2.3).
    #[snafu(display("ServerHello has no supported_versions"))]
    SupportedVersionsAbsent,
    /// The extension block of a HelloRetryRequest is shorter than 6 bytes.
    #[snafu(display("HelloRetryRequest extension block length out of range"))]
    ExtensionsLength {
        /// The broken range.
        source: LengthOutOfRangeError,
    },
    /// A recognized extension that a ServerHello may not carry.
    #[snafu(transparent)]
    ExtensionNotAllowed {
        /// The extension.
        source: ExtensionNotAllowedError<ServerHelloDisallowedExtension>,
    },
    /// A recognized extension that a HelloRetryRequest may not carry.
    #[snafu(transparent)]
    RetryExtensionNotAllowed {
        /// The extension.
        source: ExtensionNotAllowedError<HelloRetryRequestDisallowedExtension>,
    },
    /// The data of an extension of a ServerHello is longer than its
    /// fields.
    #[snafu(display("{extension:?} data has excess bytes"))]
    ExtensionExcess {
        /// The extension.
        extension: crate::message::server_hello::ServerHelloStructuredExtension,
        /// The excess.
        source: ExcessBytesError,
    },
    /// The data of an extension of a HelloRetryRequest is longer than its
    /// fields.
    #[snafu(display("{extension:?} data has excess bytes"))]
    RetryExtensionExcess {
        /// The extension.
        extension: crate::message::server_hello::HelloRetryRequestStructuredExtension,
        /// The excess.
        source: ExcessBytesError,
    },
    /// `key_share` of a ServerHello could not be read.
    #[snafu(display("key_share read failed"))]
    KeyShare {
        /// The failure.
        source: ReadKeyShareEntryError,
    },
    /// `key_share` of a HelloRetryRequest could not be read.
    #[snafu(display("key_share selected_group read failed"))]
    SelectedGroup {
        /// The shortfall.
        source: IncompleteError,
    },
    /// `pre_shared_key` could not be read.
    #[snafu(display("pre_shared_key selected_identity read failed"))]
    SelectedIdentity {
        /// The shortfall.
        source: IncompleteError,
    },
    /// `supported_versions` could not be read.
    #[snafu(display("supported_versions selected_version read failed"))]
    SelectedVersion {
        /// The shortfall.
        source: IncompleteError,
    },
    /// `cookie` could not be read.
    #[snafu(display("cookie read failed"))]
    Cookie {
        /// The failure.
        source: ReadBoundedVectorError,
    },
}

impl ReadServerHelloMessageError {
    /// The alert the failure calls for.
    ///
    /// protocol_version for a legacy_version other than TLS 1.2 and for a
    /// ServerHello of an earlier version without `supported_versions`
    /// (RFC 9846 §4.2.3); illegal_parameter for a compression method
    /// other than 0, for a type that appears twice and for a recognized
    /// extension this message may not carry (§4.3); decode_error for
    /// every failure to decode.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Header { source } => source.alert(),
            Self::LegacyVersionNotTls12 { .. } | Self::SupportedVersionsAbsent => {
                AlertDescription::PROTOCOL_VERSION
            }
            Self::CompressionMethodNotNull => AlertDescription::ILLEGAL_PARAMETER,
            Self::Extensions { source } => source.alert(),
            Self::ExtensionNotAllowed { source } => source.alert(),
            Self::RetryExtensionNotAllowed { source } => source.alert(),
            Self::Excess { .. }
            | Self::LegacyVersion { .. }
            | Self::Random { .. }
            | Self::SessionId { .. }
            | Self::CipherSuite { .. }
            | Self::CompressionMethod { .. }
            | Self::ExtensionsLength { .. }
            | Self::ExtensionExcess { .. }
            | Self::RetryExtensionExcess { .. }
            | Self::KeyShare { .. }
            | Self::SelectedGroup { .. }
            | Self::SelectedIdentity { .. }
            | Self::SelectedVersion { .. }
            | Self::Cookie { .. } => AlertDescription::DECODE_ERROR,
        }
    }
}

/// Writes `hello`, header included.
///
/// # Panics
///
/// If `dst` has no room for what it writes, as [`BufMut`] does.
pub fn write_server_hello<C: AsRef<[u8]>>(dst: &mut impl BufMut, hello: &ServerHello<C>) {
    write_fields(
        dst,
        hello.body_len(),
        hello.legacy_version,
        &hello.random,
        hello.legacy_session_id_echo.as_bytes(),
        hello.cipher_suite,
        hello.block_len(),
    );
    for extension in &hello.extensions {
        dst.put_u16(extension.extension_type().get());
        write_length(dst, Width::U16, extension.data_len());
        match extension {
            ServerHelloExtension::KeyShare(entry) => entry.encode(dst),
            ServerHelloExtension::PreSharedKey(index) => dst.put_u16(index.get()),
            ServerHelloExtension::SupportedVersions(version) => dst.put_u16(version.get()),
            ServerHelloExtension::Unknown(extension) => dst.put_slice(extension.data().as_ref()),
        }
    }
}

/// Writes `retry`, header included.
///
/// # Panics
///
/// If `dst` has no room for what it writes, as [`BufMut`] does.
pub fn write_hello_retry_request<C: AsRef<[u8]>>(
    dst: &mut impl BufMut,
    retry: &HelloRetryRequest<C>,
) {
    write_fields(
        dst,
        retry.body_len(),
        retry.legacy_version,
        &HELLO_RETRY_REQUEST_RANDOM,
        retry.legacy_session_id_echo.as_bytes(),
        retry.cipher_suite,
        retry.block_len(),
    );
    for extension in &retry.extensions {
        dst.put_u16(extension.extension_type().get());
        write_length(dst, Width::U16, extension.data_len());
        match extension {
            HelloRetryRequestExtension::KeyShare(group) => dst.put_u16(group.get()),
            HelloRetryRequestExtension::Cookie(cookie) => cookie.encode(dst),
            HelloRetryRequestExtension::SupportedVersions(version) => dst.put_u16(version.get()),
            HelloRetryRequestExtension::EncryptedClientHello(data) => {
                dst.put_slice(data.data().as_ref())
            }
            HelloRetryRequestExtension::Unknown(extension) => {
                dst.put_slice(extension.data().as_ref())
            }
        }
    }
}

/// Writes the header and the fields before the extensions, and the
/// length of the extension block.
fn write_fields(
    dst: &mut impl BufMut,
    body_len: usize,
    legacy_version: ProtocolVersion,
    random: &HelloRandom,
    session_id: &[u8],
    cipher_suite: CipherSuite,
    block_len: usize,
) {
    write_header(dst, HandshakeType::SERVER_HELLO, body_len);
    dst.put_u16(legacy_version.get());
    dst.put_slice(&random.0[..]);
    write_vector(dst, Width::U8, session_id);
    dst.put_u16(cipher_suite.get());
    dst.put_u8(0);
    write_length(dst, Width::U16, block_len)
}
