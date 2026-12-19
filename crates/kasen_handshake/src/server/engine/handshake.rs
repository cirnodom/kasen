use super::{
    Negotiated, RequiredExtension, ServerAlertError, ServerHandshakeCapability,
    ServerHandshakeSettings, ServerHandshakeSteps, ServerHelloWritten, ServerTransport,
    ServerTransportExt as _, alert,
};
use crate::{
    alert::CallsForAlert,
    cipher_suite::SupportedSuite,
    clock::{Clock, elapsed},
    crypto::TlsCrypto,
    engine::{
        CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _, HandshakeError, ResumptionScope,
        encode, split_read, split_write,
    },
    extension::{
        OpaqueData,
        key_share::KeyShareEntry,
        pre_shared_key::{OfferedPsks, PskIndex},
        psk_key_exchange_modes::PskKeyExchangeMode,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HelloRandom, MessageLimits, ReceivedMessageType,
        client_hello::{ClientHello, ClientHelloExtension},
        codec::read_expected_handshake_message,
        server_hello::{ServerHello, ServerHelloExtension, codec::write_server_hello},
    },
    role::Server,
    schedule::{
        EarlySecret, HandshakeSecret, MainSecret, PskEarlySecret, ResumptionPsk, ResumptionSecret,
        Transcript,
    },
    server::{
        identity::CertificateSelection,
        layers::{AcceptedHello, HelloLayers},
        targets::{SelectedTarget, TargetSelection},
        ticket::{ClientHelloKey, Opened, TicketPolicy, TicketState},
    },
    version::ProtocolVersion,
};
use alloc::vec;
use bytes::Bytes;
use core::time::Duration;
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::{
    Hash, HashAlgorithm, KeyExchange, NamedGroup, Random, RunningHash, Secret, SigningKey,
    Supported,
};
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
        .map_err(|error| match split_read(error) {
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

/// The `quic_transport_parameters` of a ClientHello.
fn transport_parameters(hello: &ClientHello<Bytes>) -> Option<&Bytes> {
    hello
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            ClientHelloExtension::QuicTransportParameters(data) => Some(data.data()),
            _ => None,
        })
}

/// The `psk_key_exchange_modes` of a ClientHello.
fn psk_modes(hello: &ClientHello<Bytes>) -> Option<&[PskKeyExchangeMode]> {
    hello
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            ClientHelloExtension::PskKeyExchangeModes(modes) => Some(modes.as_slice()),
            _ => None,
        })
}

/// Checks what every ClientHello the server continues with must have:
/// TLS 1.3, (EC)DHE groups and shares, and transport parameters.
fn check_hello<L, S, G>(hello: &ClientHello<Bytes>) -> Result<(), ServerAlertError<L, S, G>> {
    let tls13 = hello.extensions().iter().any(|extension| {
        matches!(extension, ClientHelloExtension::SupportedVersions(versions)
            if versions.as_slice().contains(&ProtocolVersion::TLS_1_3))
    });
    if !tls13 {
        return Err(ServerAlertError::UnsupportedVersion);
    }
    let missing = |extension| ServerAlertError::MissingExtension { extension };
    if hello.supported_groups().is_none() {
        return Err(missing(RequiredExtension::SupportedGroups));
    }
    if hello.key_share().is_none() {
        return Err(missing(RequiredExtension::KeyShare));
    }
    if hello.pre_shared_key().is_some() && psk_modes(hello).is_none() {
        return Err(missing(RequiredExtension::PskKeyExchangeModes));
    }
    if transport_parameters(hello).is_none() {
        return Err(missing(RequiredExtension::QuicTransportParameters));
    }
    Ok(())
}

/// A copy of the PSK of an opened ticket, which the chain consumes.
fn copy_psk(psk: &ResumptionPsk) -> ResumptionPsk {
    // invariant: the bytes come from a `Secret`.
    ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
}

/// The Early Secret the server continues with.
enum Early<C: TlsCrypto> {
    /// Without a PSK.
    Plain(EarlySecret<Server, C>),
    /// With the PSK of the identity at the index, and the length of the
    /// ClientHello prefix covered by its binder.
    Psk(PskEarlySecret<Server, C>, PskIndex, usize),
}

/// Whether the client's age of its ticket is within `tolerance` of the
/// age the server measures (RFC 9846 §4.3.11.1, §8.3).
fn ticket_age_fits<T>(
    state: &TicketState<T>,
    obfuscated_age: u32,
    now: UtcDateTime,
    tolerance: Duration,
) -> bool {
    let stated =
        Duration::from_millis(u64::from(obfuscated_age.wrapping_sub(state.ticket_age_add)));
    let Some(measured) = elapsed(state.issued_at, now) else {
        return false;
    };
    stated.abs_diff(measured) <= tolerance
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
/// `A` is the accepted first ClientHello, `T` the type of the selected target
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
    first_accepted: A,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<B>,
    group: Supported<B, NamedGroup>,
    transcript: Transcript<Server, B>,
}

/// The state of a server's handshake after the second ClientHello is read:
/// what writing the retried ServerHello needs.
///
/// `A` is the accepted second ClientHello, `T` the type of the selected target
/// and `G` the key log.
pub struct RetriedClientHelloReadState<B: TlsCrypto, K, P, Q, Z, A, T, G> {
    backend: B,
    tickets: K,
    identity: P,
    peer: Q,
    clock: Z,
    key_log: G,
    settings: ServerHandshakeSettings,
    accepted: A,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<B>,
    group: Supported<B, NamedGroup>,
    transcript: Transcript<Server, B>,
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
    accepted: AcceptedHello<L::State>,
    selected: SelectedTarget<S::Target>,
    suite: SupportedSuite<B>,
    group: Supported<B, NamedGroup>,
    transcript: Transcript<Server, B>,
    retried: bool,
) -> Result<
    (
        ServerHelloWritten<S::Target>,
        ServerHelloWrittenState<B, K, P, Q, Z, AcceptedHello<L::State>, S::Target, G>,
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
    let hello = accepted.client_hello();
    let encoded = accepted.encoded().encoded().clone();
    let client_share = hello
        .key_share()
        .and_then(|shares| shares.get(group.algorithm()))
        // invariant: without a share of the group, the server asked for one,
        // and the second ClientHello was checked to carry it.
        .expect("a share of the chosen group");
    let peer_parameters = transport_parameters(hello)
        // invariant: `check_hello` requires the extension.
        .expect("host parameters")
        .clone();

    // Whether the client resumes with psk_dhe_ke, the one mode the server
    // takes: it restricts both the offered tickets and the issued ones
    // (RFC 9846 §4.3.9).
    let psk_dhe =
        psk_modes(hello).is_some_and(|modes| modes.contains(&PskKeyExchangeMode::PSK_DHE_KE));

    // An offered ticket, with its binder.
    let offered: Option<&OfferedPsks<Bytes>> = hello.pre_shared_key().filter(|_| psk_dhe);
    let opened = match offered {
        Some(offered) => match tickets.open(offered).await {
            Some((index, opened)) => {
                if usize::from(index.get()) >= offered.identities().len() {
                    return Err(alert(ServerAlertError::TicketIndex { index }));
                }
                let open_scope = host.resumption_scope();
                let state = opened.state();
                let within_max_resumption = settings.max_resumption_lifetime.is_none_or(|limit| {
                    elapsed(state.resumable.authenticated_at, clock.now()).unwrap_or_default()
                        < limit
                });
                let fits = within_max_resumption
                    && state.resumable.suite.hash() == Some(suite.hash().algorithm())
                    && state.resumable.target == selected.target
                    && state.resumable.scope == open_scope;
                fits.then_some((index, opened))
            }
            None => None,
        },
        None => None,
    };
    let resumed_authenticated_at = opened
        .as_ref()
        .map(|(_, opened)| opened.state().resumable.authenticated_at);
    let early = match &opened {
        Some((index, opened)) => {
            // invariant: `AcceptedHello` decoded `hello` from `encoded`, and
            // a ClientHello with `pre_shared_key` has binders within `encoded`.
            let covered = encoded
                .len()
                .checked_sub(hello.binders_len().expect("binders"))
                .expect("binders within ClientHello");
            let early = transcript
                .add(&encoded[..covered])
                .early_secret_with_psk(copy_psk(opened.psk()));
            // invariant: the index was checked against the identities, and
            // there is one binder for each.
            let binder = &offered.expect("an offer").binders()[usize::from(index.get())];
            early
                .verify_binder(binder.binder().as_ref())
                .map_err(|source| alert(ServerAlertError::Binder { source }))?;
            Early::Psk(early.add(&encoded[covered..]), *index, covered)
        }
        None => Early::Plain(transcript.add(&encoded).early_secret()),
    };

    // The host parameters, and 0-RTT by all three.
    let negotiated = host
        .negotiate(
            &peer_parameters,
            &selected,
            opened.as_ref().map(|(_, opened)| opened.state()),
        )
        .map_err(|error| HandshakeError::Transport { source: error })?;
    let zero_rtt = match (opened, &early) {
        (Some((index, opened)), Early::Psk(early, _, covered)) => {
            let state = opened.state();
            let offered_age = offered.expect("an offer").identities()[usize::from(index.get())]
                .obfuscated_ticket_age();
            let handshake_allows = !retried
                && index == PskIndex::new(0)
                && hello
                    .extensions()
                    .iter()
                    .any(|extension| matches!(extension, ClientHelloExtension::EarlyData))
                && state.early_data
                && state.resumable.suite == suite.suite()
                && state.resumable.application_protocol == selected.application_protocol
                && ticket_age_fits(
                    state,
                    offered_age,
                    clock.now(),
                    settings.ticket_age_tolerance,
                );
            if handshake_allows && negotiated.early_data {
                let covered = *covered;
                opened
                    .admit_early_data(|| {
                        let mut digest = Hash::start(&backend, suite.hash());
                        digest.update(&encoded[..covered]);
                        ClientHelloKey::new(digest.finish())
                    })
                    .await
                    .then(|| early.early_receive())
            } else {
                None
            }
        }
        _ => None,
    };
    let early_data = zero_rtt.is_some();

    // The ServerHello and the Handshake secrets.
    let (server_share, shared) =
        KeyExchange::server_share(&backend, group, client_share.key_exchange().as_ref())
            .map_err(|source| alert(ServerAlertError::KeyExchange { source }))?;
    let random: [u8; 32] =
        Random::random(&backend).map_err(|source| alert(ServerAlertError::Random { source }))?;
    let mut extensions = vec![
        ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
        ServerHelloExtension::KeyShare(
            KeyShareEntry::new(
                group.algorithm(),
                Bytes::copy_from_slice(server_share.as_bytes()),
            )
            // invariant: a backend's share is the size of its group's share.
            .expect("a key share of the group"),
        ),
    ];
    let resumed = matches!(early, Early::Psk(..));
    if let Early::Psk(_, index, _) = &early {
        extensions.push(ServerHelloExtension::PreSharedKey(*index));
    }
    let server_hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom(random),
        *hello.legacy_session_id(),
        suite.suite(),
        extensions,
    )
    // invariant: three short extensions fit the block, and a random equal to
    // that of a HelloRetryRequest is a broken backend.
    .expect("a ServerHello of three extensions");
    let encoded_hello = encode(server_hello.encoded_len(), |sink| {
        write_server_hello(sink, &server_hello)
    });
    write_message::<S::Target, W, _, _, _>(host, &encoded_hello).await?;
    let (handshake, secrets) = match early {
        Early::Plain(early) => early.server_hello(shared, &encoded_hello),
        Early::Psk(early, _, _) => early.server_hello(shared, &encoded_hello),
    };
    let client_random = accepted.client_hello().random();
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
        accepted,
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
/// `A` is the accepted ClientHello, `T` the type of the selected target and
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
    accepted: A,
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
