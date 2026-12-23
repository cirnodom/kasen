use super::{
    Negotiated, ServerAlertError, ServerHandshakeCapability, ServerHandshakeSettings,
    ServerHandshakeSteps, ServerHelloWritten, ServerTransport, alert,
};
use crate::{
    alert::CallsForAlert,
    cipher_suite::SupportedSuite,
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _, split_write},
    extension::{OpaqueData, key_share::KeyShareEntry},
    handshake::HandshakeError,
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HelloRandom, MessageLimits, ReceivedMessageType,
        codec::read_expected_handshake_message,
        encode,
        server_hello::{ServerHello, ServerHelloExtension, codec::write_server_hello},
    },
    resumption::ResumptionScope,
    role::Server,
    schedule::{HandshakeSecret, MainSecret, ResumptionSecret},
    server::{
        handshake::ServerTransportExt as _,
        hello::CheckedClientHello,
        identity::CertificateSelection,
        layers::HelloLayers,
        resumption::{ResumptionDecision, VerifiedResumption},
        selection::{RetryRequest, Selection, ServerHelloSecrets},
        targets::{SelectedTarget, TargetSelection},
        ticket::TicketPolicy,
    },
    version::ProtocolVersion,
};
use alloc::vec;
use bytes::Bytes;
use core::time::Duration;
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::{HashAlgorithm, Random, SigningKey};
use nitori_io::calls::WriteAllExt as _;
use time::UtcDateTime;

mod steps;

/// The alert failures of [`ServerHandshake`] with the capabilities `L`, `S`
/// and `P`.
type AlertOf<L, S, P> = ServerAlertError<
    <L as HelloLayers>::Error,
    <S as TargetSelection>::Error,
    <<P as CertificateSelection<<S as TargetSelection>::Target>>::Key as SigningKey>::Error,
>;

/// How a step fails with the alert failure `F` on the family `W` of the
/// target `T`.
type Failed<F, W, T> = HandshakeError<F, <W as ServerTransport<T>>::Error>;

/// Collects one handshake message of a type in `expected` from `host`.
async fn read_message<T, W, L, S, G>(
    host: &mut impl ReceiverAccess<Family = W>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: &[ReceivedMessageType],
) -> Result<HandshakeMessage, Failed<ServerAlertError<L, S, G>, W, T>>
where
    W: ServerHandshakeCapability<T>,
{
    read_expected_handshake_message(host, limits, hash, expected)
        .await
        .map_err(|error| match error.split_host_error() {
            Ok(source) => alert(ServerAlertError::Message { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_read_error(error),
            },
        })
}

/// Writes the bytes of one message to `host`.
async fn write_message<T, W, L, S, G>(
    host: &mut impl ReceiverAccess<Family = W>,
    message: &[u8],
) -> Result<(), Failed<ServerAlertError<L, S, G>, W, T>>
where
    W: ServerHandshakeCapability<T>,
{
    host.write_all(message, ())
        .await
        .map_err(|error| match split_write(error) {
            Ok(source) => alert(ServerAlertError::OutputStopped { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_write_error(error),
            },
        })
}

/// Moves both streams of `host` to `level`.
fn move_to<T, W, F>(
    host: &mut impl LentAccess<Family = W>,
    level: CryptoLevel,
) -> Result<(), Failed<F, W, T>>
where
    W: ServerHandshakeCapability<T>,
{
    host.move_output_to(level);
    host.move_input_to(level)
        .map_err(|error| HandshakeError::Transport {
            source: W::convert_level_error(error),
        })
}

/// The start state of a server's handshake: the backend and the server's
/// capabilities, which [`ServerHandshakeSteps`] runs.
pub struct ServerHandshake<B, N, K, L, S, P, Q, Z, G> {
    backend: B,
    choice: N,
    tickets: K,
    layers: L,
    targets: S,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    settings: ServerHandshakeSettings,
}

impl<B, N, K, L, S, P, Q, Z, G> ServerHandshake<B, N, K, L, S, P, Q, Z, G> {
    /// A server's handshake with `backend`, `choice`, `tickets`, `layers`,
    /// `targets`, `identity`, `peer`, `clock`, `key_log` and `settings`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: B,
        choice: N,
        tickets: K,
        layers: L,
        targets: S,
        identity: P,
        peer: Q,
        clock: Z,
        key_log: G,
        settings: ServerHandshakeSettings,
    ) -> Self {
        Self {
            backend,
            choice,
            tickets,
            layers,
            targets,
            identity,
            peer,
            clock,
            key_log,
            settings,
        }
    }
}

/// The state of a server's handshake after a HelloRetryRequest is written:
/// what reading the second ClientHello needs.
///
/// `A` is the state of the layers, `T` the type of the selected target
/// and `G` the key log.
pub struct HelloRetryRequestWrittenState<B: TlsCrypto, K, L, P, Q, Z, A, T, G> {
    backend: B,
    tickets: K,
    layers: L,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    settings: ServerHandshakeSettings,
    retry: RetryRequest<B, T, A>,
    /// The HelloRetryRequest as it was written.
    retry_message: Bytes,
}

/// The state of a server's handshake after the second ClientHello is read:
/// what writing the retried ServerHello needs.
///
/// `A` is the state of the layers, `T` the type of the selected target
/// and `G` the key log.
pub struct RetriedClientHelloReadState<B: TlsCrypto, K, P, Q, Z, A, T, G> {
    backend: B,
    tickets: K,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    settings: ServerHandshakeSettings,
    selection: Selection<B, T, A>,
}

/// Shared ServerHello completion for both `write_server_hello` (without
/// HelloRetryRequest) and `write_retried_server_hello`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn finish_server_hello<B, K, L, S, P, Q, Z, G, W>(
    host: &mut impl LentAccess<Family = W>,
    backend: B,
    tickets: K,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    settings: ServerHandshakeSettings,
    selection: Selection<B, S::Target, L::State>,
) -> Result<
    (
        ServerHelloWritten<S::Target>,
        ServerHelloWrittenState<B, K, P, Q, Z, L::State, S::Target, G>,
    ),
    Failed<AlertOf<L, S, P>, W, S::Target>,
>
where
    B: TlsCrypto + Clone,
    K: TicketPolicy<S::Target>,
    L: HelloLayers,
    L::Error: CallsForAlert,
    S: TargetSelection,
    S::Error: CallsForAlert,
    S::Target: Clone + PartialEq,
    P: CertificateSelection<S::Target>,
    G: KeyLog,
    Z: Clock,
    W: ServerHandshakeCapability<S::Target>,
{
    let hello = selection.hello();
    // Whether the client resumes with psk_dhe_ke, the one mode the server
    // takes: it restricts both the offered tickets and the issued ones.
    let psk_dhe = hello.psk_dhe();

    // An offered ticket, checked with its binder. A failure ends the
    // handshake: the check takes the selection.
    let opened = match hello.offered_psks() {
        Some(offered) => tickets.open(offered).await,
        None => None,
    };
    let decision = VerifiedResumption::verify(
        &backend,
        selection,
        opened,
        &host.resumption_scope(),
        settings.max_resumption_lifetime,
        &clock,
    )
    .map_err(|source| alert(source.into()))?;
    let resumed_authenticated_at = decision
        .ticket_state()
        .map(|state| state.resumable.authenticated_at);

    // The host parameters, and 0-RTT by all three.
    let negotiated = host
        .negotiate(
            decision.selection().hello().transport_parameters(),
            decision.selection().selected(),
            decision.ticket_state(),
        )
        .map_err(|error| HandshakeError::Transport { source: error })?;
    let (early, zero_rtt) = match decision {
        ResumptionDecision::Verified(resumption) => {
            let admission = resumption
                .admit_early_data(&negotiated, &clock, settings.ticket_age_tolerance)
                .await;
            (admission.secret, admission.zero_rtt)
        }
        ResumptionDecision::Declined { selection, .. } => (selection.without_psk(), None),
    };
    let early_data = zero_rtt.is_some();

    // The ServerHello and the Handshake secrets.
    let agreement = early
        .agree_key(&backend)
        .map_err(|source| alert(ServerAlertError::KeyExchange { source }))?;
    let random: [u8; 32] =
        Random::random(&backend).map_err(|source| alert(ServerAlertError::Random { source }))?;
    let mut extensions = vec![
        ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
        ServerHelloExtension::KeyShare(
            KeyShareEntry::new(
                early.selection().group().algorithm(),
                Bytes::copy_from_slice(agreement.server_share().as_bytes()),
            )
            // invariant: a backend's share is the size of its group's share.
            .expect("a key share of the group"),
        ),
    ];
    let resumed = early.psk_index().is_some();
    if let Some(index) = early.psk_index() {
        extensions.push(ServerHelloExtension::PreSharedKey(index));
    }
    let server_hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom(random),
        *early.selection().hello().client_hello().legacy_session_id(),
        early.selection().suite().suite(),
        extensions,
    )
    // invariant: three short extensions fit the block, and a random equal to
    // that of a HelloRetryRequest is a broken backend.
    .expect("a ServerHello of three extensions");
    let encoded_hello = encode(server_hello.encoded_len(), |sink| {
        write_server_hello(sink, &server_hello)
    });
    write_message::<S::Target, W, _, _, _>(host, &encoded_hello).await?;
    let ServerHelloSecrets {
        handshake,
        traffic: secrets,
        hello,
        selected,
        suite,
    } = early.server_hello(agreement, &encoded_hello);
    let client_random = hello.client_hello().random();
    if let Some(early) = &zero_rtt {
        key_log.log(
            KeyLogLabel::ClientEarlyTrafficSecret,
            client_random,
            early.0.as_bytes(),
        );
    }
    key_log.log(
        KeyLogLabel::ClientHandshakeTrafficSecret,
        client_random,
        secrets.receive.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerHandshakeTrafficSecret,
        client_random,
        secrets.send.as_bytes(),
    );
    let written = ServerHelloWritten {
        aead: suite.aead(),
        secrets,
        selected: selected.clone(),
        zero_rtt,
    };
    let state = ServerHelloWrittenState {
        backend,
        tickets,
        identity,
        peer,
        clock,
        key_log,
        limits: settings.limits,
        max_resumption_lifetime: settings.max_resumption_lifetime,
        hello,
        selected,
        suite,
        negotiated,
        early_data,
        resumed,
        resumed_authenticated_at,
        psk_dhe,
        handshake,
    };
    Ok((written, state))
}

/// The state of a server's handshake after its ServerHello is written: what
/// the rest of its flight needs.
///
/// `A` is the state of the layers, `T` the type of the selected target and
/// `G` the key log.
pub struct ServerHelloWrittenState<B: TlsCrypto, K, P, Q, Z, A, T, G> {
    backend: B,
    tickets: K,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    limits: MessageLimits,
    max_resumption_lifetime: Option<Duration>,
    hello: CheckedClientHello<A>,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<B>,
    negotiated: Negotiated,
    early_data: bool,
    resumed: bool,
    resumed_authenticated_at: Option<UtcDateTime>,
    psk_dhe: bool,
    handshake: HandshakeSecret<Server, B>,
}

/// The state of a server's handshake after its Finished is written: what
/// verifying the client's Finished and issuing tickets need.
pub struct ServerFinishedWrittenState<B: TlsCrypto, K, Z, T> {
    backend: B,
    tickets: K,
    clock: Z,
    limits: MessageLimits,
    max_resumption_lifetime: Option<Duration>,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<B>,
    local: OpaqueData<Bytes>,
    resumption_scope: ResumptionScope,
    resumed: bool,
    resumed_authenticated_at: Option<UtcDateTime>,
    psk_dhe: bool,
    main: MainSecret<Server, B>,
}

/// The state of a server's handshake once it is complete: what issuing
/// tickets needs.
pub struct ServerHandshakeCompletedState<B: TlsCrypto, I, Z> {
    backend: B,
    clock: Z,
    max_resumption_lifetime: Option<Duration>,
    authenticated_at: UtcDateTime,
    moved_to_one_rtt: bool,
    /// The ticket issuing stream, `None` when the client cannot resume with
    /// tickets.
    issuing: Option<I>,
    count: u64,
    resumption: ResumptionSecret<Server, B>,
}
