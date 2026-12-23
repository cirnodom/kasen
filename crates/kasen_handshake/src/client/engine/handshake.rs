use super::{
    ClientAlertError, ClientHandshakeCapability, ClientHandshakeSettings, ClientHandshakeSteps,
    ClientTransport,
};
use crate::{
    cipher_suite::SupportedSuite,
    client::{
        ServerTarget,
        checks::{
            client_hello::SentClientHello,
            encrypted_extensions::EncryptedExtensionsParts,
            server_hello::{CheckedHelloRetryRequest, CheckedServerHello, SentRetryClientHello},
        },
    },
    crypto::TlsCrypto,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _, split_write},
    extension::alpn::{ProtocolName, ProtocolNameList},
    handshake::HandshakeError,
    message::{
        HandshakeMessage, HelloRandom, MessageLimits, ReceivedMessageType,
        codec::read_expected_handshake_message,
    },
    resumption::ResumptionScope,
    role::Client,
    schedule::{MainSecret, ResumptionSecret},
    verify::SubjectPublicKey,
};
use bytes::Bytes;
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::{HashAlgorithm, NamedGroup, Supported};
use nitori_io::calls::WriteAllExt as _;

mod finished;
mod steps;

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

/// How a step fails with the verifier's failure `V` on the family `W`.
type Failed<V, W> = HandshakeError<ClientAlertError<V>, <W as ClientTransport>::Error>;

/// Collects one handshake message of a type in `expected` from `host`.
async fn read_message<W: ClientHandshakeCapability, V>(
    host: &mut impl ReceiverAccess<Family = W>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: &[ReceivedMessageType],
) -> Result<HandshakeMessage, Failed<V, W>> {
    read_expected_handshake_message(host, limits, hash, expected)
        .await
        .map_err(|error| match error.split_host_error() {
            Ok(source) => alert(ClientAlertError::Message { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_read_error(error),
            },
        })
}

/// Writes the bytes of one message to `host`.
async fn write_message<W: ClientHandshakeCapability, V>(
    host: &mut impl ReceiverAccess<Family = W>,
    message: &[u8],
) -> Result<(), Failed<V, W>> {
    host.write_all(message, ())
        .await
        .map_err(|error| match split_write(error) {
            Ok(source) => alert(ClientAlertError::OutputStopped { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_write_error(error),
            },
        })
}

/// Moves both streams of `host` to `level`.
fn move_to<W: ClientHandshakeCapability, V>(
    host: &mut impl LentAccess<Family = W>,
    level: CryptoLevel,
) -> Result<(), Failed<V, W>> {
    host.move_output_to(level);
    host.move_input_to(level)
        .map_err(|error| HandshakeError::Transport {
            source: W::convert_level_error(error),
        })
}

/// The start state of a client's handshake: the backend, the client's
/// capabilities and the target, which [`ClientHandshakeSteps`] runs.
///
/// Currently [`ClientHandshakeSteps`] requires `P:
/// ClientCertificateSelection<Presented = !>`, so when the server sends a
/// `CertificateRequest`, the client always replies with an empty `Certificate`
/// list and does not send a client `CertificateVerify`.
pub struct ClientHandshake<B, F, K, V, P, Z, G> {
    backend: B,
    offering: F,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    settings: ClientHandshakeSettings,
}

impl<B, F, K, V, P, Z, G> ClientHandshake<B, F, K, V, P, Z, G> {
    /// A client's handshake to `target` with `backend`, `offering`,
    /// `tickets`, `verifier`, `certificates`, `clock`, `key_log` and
    /// `settings`, offering
    /// the `application_protocols`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: B,
        offering: F,
        tickets: K,
        verifier: V,
        certificates: P,
        clock: Z,
        key_log: G,
        target: ServerTarget,
        application_protocols: Option<ProtocolNameList<Bytes>>,
        settings: ClientHandshakeSettings,
    ) -> Self {
        Self {
            backend,
            offering,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            settings,
        }
    }
}

/// The state of a client's handshake after its first ClientHello is
/// written: what reading the ServerHello or HelloRetryRequest needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct ClientHelloWrittenState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    attempt: A,
    sent: SentClientHello<B>,
}

/// The state of a client's handshake after a HelloRetryRequest is read: what
/// writing the second ClientHello needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct HelloRetryRequestReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    retry: CheckedHelloRetryRequest<B>,
}

/// The state of a client's handshake after the second ClientHello is written:
/// what reading the retried ServerHello needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct RetriedClientHelloWrittenState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    sent: SentRetryClientHello<B>,
}

/// The state of a client's handshake after the ServerHello is read: what
/// reading EncryptedExtensions needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct ServerHelloReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    server_hello: CheckedServerHello<B>,
}

/// The state of a client's handshake after EncryptedExtensions is read: what
/// authenticating the server and verifying its Finished need.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct EncryptedExtensionsReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    store_scope: ResumptionScope,
    suite: SupportedSuite<B>,
    random: HelloRandom,
    target: ServerTarget,
    extensions: EncryptedExtensionsParts<B>,
}

/// The state of a client's handshake after the server's Finished is verified:
/// what writing the client's Finished needs.
pub struct ServerFinishedReadState<B: TlsCrypto, K, Z> {
    tickets: K,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    suite: SupportedSuite<B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
    ticket_identity: SubjectPublicKey,
    authenticated_at: time::UtcDateTime,
    certificate_requested: bool,
    master: MainSecret<Client, B>,
}

/// The state of a client's handshake once it is complete: what keeping the
/// server's tickets needs.
pub struct ClientHandshakeCompletedState<B: TlsCrypto, K, Z> {
    tickets: K,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    suite: SupportedSuite<B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
    ticket_identity: SubjectPublicKey,
    authenticated_at: time::UtcDateTime,
    resumption: ResumptionSecret<Client, B>,
}
