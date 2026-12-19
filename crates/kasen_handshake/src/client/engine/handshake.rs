use super::{
    ClientAlertError, ClientHandshakeCapability, ClientHandshakeSettings, ClientHandshakeSteps,
    ClientTransport, ServerHelloRead, copy_psk,
};
use crate::{
    alert::CallsForAlert,
    cipher_suite::{CipherSuite, SupportedSuite},
    client::{ServerTarget, offering::Offer, ticket::StoredTicket},
    clock::Clock,
    code_point::{ByteCodePointList, CodePointList},
    crypto::TlsCrypto,
    engine::{
        CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _, HandshakeError, ResumptionScope,
        encode, split_read, split_write,
    },
    extension::{
        BlockEntry, ExtensionType, OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
        cookie::Cookie,
        key_share::{ClientShares, KeyShareEntry},
        pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity, PskIndex},
        psk_key_exchange_modes::PskKeyExchangeMode,
        server_name::ServerName,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HelloRandom, LegacySessionId, MessageLimits, ReceivedMessageType,
        client_hello::{ClientHello, ClientHelloExtension, codec::write_client_hello},
        codec::read_expected_handshake_message,
    },
    role::Client,
    schedule::{HandshakeSecret, MainSecret, PskEarlySecret, ResumptionSecret, Transcript},
    verify::{CertificateVerifier, SubjectPublicKey},
    version::ProtocolVersion,
};
use alloc::{collections::BTreeSet, vec, vec::Vec};
use bytes::Bytes;
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::{HashAlgorithm, KeyExchange, NamedGroup, StartedExchange, Supported};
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
        .map_err(|error| match split_read(error) {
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

/// Checks that the server selected TLS 1.3.
fn check_version<V, W: ClientHandshakeCapability>(
    version: Option<ProtocolVersion>,
) -> Result<(), Failed<V, W>> {
    if version == Some(ProtocolVersion::TLS_1_3) {
        Ok(())
    } else {
        Err(alert(ClientAlertError::Version { version }))
    }
}

/// The suite of `offer` the server selected.
fn offered_suite<C, V, W: ClientHandshakeCapability>(
    offer: &Offer<C>,
    suite: CipherSuite,
) -> Result<SupportedSuite<C>, Failed<V, W>> {
    offer
        .suites()
        .iter()
        .find(|offered| offered.suite() == suite)
        .copied()
        .ok_or(alert(ClientAlertError::UnofferedSuite { suite }))
}

/// The age of the ticket of `offered`, as the ClientHello states it now.
fn ticket_age<C>(offered: &OfferedTicket<C>, clock: &impl Clock) -> u32 {
    offered.ticket.obfuscated_ticket_age(clock.now())
}

/// The extension types that `hello` offered on the wire.
fn client_hello_extensions(hello: &ClientHello<Bytes>) -> BTreeSet<ExtensionType> {
    hello
        .extensions()
        .iter()
        .map(ClientHelloExtension::extension_type)
        .collect()
}

/// Checks that every extension in `extensions` was offered in the
/// corresponding ClientHello, or equals `allowed_extra`.
fn check_extensions<V, W: ClientHandshakeCapability>(
    extensions: impl IntoIterator<Item = ExtensionType>,
    offered: &BTreeSet<ExtensionType>,
    allowed_extra: Option<ExtensionType>,
) -> Result<(), Failed<V, W>> {
    for extension in extensions {
        if !offered.contains(&extension) && allowed_extra != Some(extension) {
            return Err(alert(ClientAlertError::Unsolicited { extension }));
        }
    }
    Ok(())
}

/// The ticket a ClientHello offers, with the hash of its suite.
struct OfferedTicket<C> {
    ticket: StoredTicket,
    hash: Supported<C, HashAlgorithm>,
}

/// What does not change between the two ClientHellos.
struct HelloParts<'a, C> {
    target: &'a ServerTarget,
    offer: &'a Offer<C>,
    transport_parameters: &'a OpaqueData<Bytes>,
    application_protocols: Option<&'a ProtocolNameList<Bytes>>,
    random: HelloRandom,
}

impl<C> HelloParts<'_, C> {
    /// The ClientHello with the key shares of `exchanges`, the `cookie` of a
    /// HelloRetryRequest, 0-RTT when `early_data`, and the identity of
    /// `ticket` with a binder of zeros, as long as its hash, for the caller
    /// to fill in.
    fn hello<S: StartedExchange, V>(
        &self,
        exchanges: &[S],
        cookie: Option<&Cookie<Bytes>>,
        early_data: bool,
        ticket: Option<(&StoredTicket, HashAlgorithm, u32)>,
    ) -> Result<ClientHello<Bytes>, ClientAlertError<V>> {
        use ClientHelloExtension as X;
        let list = |source| ClientAlertError::OfferList { source };
        let suites = CodePointList::new(
            self.offer
                .suites()
                .iter()
                .map(SupportedSuite::suite)
                .collect(),
        )
        .map_err(list)?;
        let groups = CodePointList::new(
            self.offer
                .groups()
                .iter()
                .map(Supported::algorithm)
                .collect(),
        )
        .map_err(list)?;
        let schemes = CodePointList::new(
            self.offer
                .signature_schemes()
                .iter()
                .map(Supported::algorithm)
                .collect(),
        )
        .map_err(list)?;
        let shares = exchanges
            .iter()
            .map(|exchange| {
                // invariant: a backend's share is the size of its group's share.
                KeyShareEntry::new(
                    exchange.group(),
                    Bytes::copy_from_slice(exchange.share().as_bytes()),
                )
                .expect("a key share of the group")
            })
            .collect();
        // invariant: the offer has one share at most of each group.
        let shares = ClientShares::new(shares).expect("one share of each group");
        let mut extensions = vec![
            // invariant: a DNS name is at most 253 bytes.
            X::ServerName(
                ServerName::new(Bytes::copy_from_slice(self.target.host_name().as_bytes()))
                    .expect("a DNS name"),
            ),
            X::SupportedVersions(
                // invariant: one version fits.
                CodePointList::new(vec![ProtocolVersion::TLS_1_3]).expect("one version"),
            ),
            X::SupportedGroups(groups),
            X::SignatureAlgorithms(schemes),
        ];
        if let Some(protocols) = self.application_protocols {
            extensions.push(X::ApplicationLayerProtocolNegotiation(protocols.clone()));
        }
        if self.offer.signed_certificate_timestamps() {
            extensions.push(X::SignedCertificateTimestamp);
        }
        extensions.push(X::KeyShare(shares));
        extensions.push(X::QuicTransportParameters(
            self.transport_parameters.clone(),
        ));
        if let Some(cookie) = cookie {
            extensions.push(X::Cookie(cookie.clone()));
        }
        // Every hello names psk_dhe_ke: the mode restricts the tickets the
        // server sends too, and a server may send none without it (RFC 9846
        // §4.3.9).
        extensions.push(X::PskKeyExchangeModes(
            // invariant: one mode fits.
            ByteCodePointList::new(vec![PskKeyExchangeMode::PSK_DHE_KE]).expect("one mode"),
        ));
        if let Some((ticket, hash, age)) = ticket {
            if early_data {
                extensions.push(X::EarlyData);
            }
            let identity = PskIdentity::new(ticket.ticket.clone(), age)
                .map_err(|source| ClientAlertError::TicketIdentity { source })?;
            let binder = PskBinderEntry::new(Bytes::from(vec![0; hash.output_len()]))
                // invariant: a hash is 32 to 255 bytes.
                .expect("a binder as long as a hash");
            let offered = OfferedPsks::new(vec![identity], vec![binder])
                .map_err(|source| ClientAlertError::OfferedPsks { source })?;
            extensions.push(X::PreSharedKey(offered));
        }
        ClientHello::new(
            ProtocolVersion::TLS_1_2,
            self.random,
            LegacySessionId::EMPTY,
            suites,
            extensions,
        )
        .map_err(|source| ClientAlertError::ClientHello { source })
    }
}

/// Encodes `hello` and adds it to `transcript`. With `ticket`, it first
/// fills in the binder, over the transcript with the hello up to its
/// binders, and continues with the Early Secret of the ticket's PSK.
fn bind<C: TlsCrypto + Clone>(
    hello: &ClientHello<Bytes>,
    transcript: Transcript<Client, C>,
    ticket: Option<&OfferedTicket<C>>,
) -> (Bytes, HelloChain<C>) {
    let encoded = encode(hello.encoded_len(), |sink| write_client_hello(sink, hello));
    let Some(ticket) = ticket else {
        let transcript = transcript.add(&encoded);
        return (encoded, HelloChain::Plain(transcript));
    };
    let mut encoded = encoded.to_vec();
    // invariant: a hello with a ticket has binders.
    let covered = encoded.len() - hello.binders_len().expect("binders");
    let early = transcript
        .add(&encoded[..covered])
        .early_secret_with_psk(copy_psk(&ticket.ticket.psk));
    let binder = early.binder();
    let end = encoded.len();
    encoded[end - binder.as_bytes().len()..].copy_from_slice(binder.as_bytes());
    let early = early.add(&encoded[covered..]);
    (Bytes::from(encoded), HelloChain::Psk(early))
}

/// The chain after a ClientHello: the Early Secret of the offered PSK, or,
/// without one, the transcript.
enum HelloChain<C: TlsCrypto> {
    /// With the PSK.
    Psk(PskEarlySecret<Client, C>),
    /// Without a PSK.
    Plain(Transcript<Client, C>),
}

/// How the client's transcript/early-secret chain feeds into finishing
/// `ServerHello` processing.
enum ServerHelloChain<'a, B: TlsCrypto> {
    /// From the first ClientHello.
    First {
        backend: &'a B,
        hello: Bytes,
        psk: Option<PskEarlySecret<Client, B>>,
    },
    /// From the second ClientHello after a HelloRetryRequest.
    Second(HelloChain<B>),
}

/// Shared `ServerHello` validation and Handshake traffic-secret derivation
/// for both `read_server_hello` and `read_retried_server_hello`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn finish_read_server_hello<B, K, V, P, Z, A, G, W>(
    server_hello: crate::message::server_hello::ServerHello<Bytes>,
    encoded_server_hello: Bytes,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    mut exchanges: Vec<<B as KeyExchange>::Started>,
    offered_extensions: BTreeSet<ExtensionType>,
    expected_retry_suite: Option<CipherSuite>,
    early: EarlyOffer,
    chain_source: ServerHelloChain<'_, B>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
) -> Result<(ServerHelloRead, ServerHelloReadState<B, K, V, P, Z, A, G>), Failed<V::Error, W>>
where
    B: TlsCrypto + Clone,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    G: KeyLog,
    W: ClientHandshakeCapability,
{
    check_version::<V::Error, W>(server_hello.supported_versions())?;
    check_extensions::<V::Error, W>(
        server_hello
            .extensions()
            .iter()
            .map(BlockEntry::extension_type),
        &offered_extensions,
        None,
    )?;
    if server_hello.legacy_session_id_echo() != &LegacySessionId::EMPTY {
        return Err(alert(ClientAlertError::SessionIdEcho));
    }
    let suite = offered_suite::<_, V::Error, W>(&offer, server_hello.cipher_suite())?;
    if let Some(retried) = expected_retry_suite
        && retried != suite.suite()
    {
        return Err(alert(ClientAlertError::RetrySuite {
            suite: suite.suite(),
        }));
    }
    let server_share = server_hello
        .key_share()
        .ok_or(alert(ClientAlertError::MissingServerShare))?;
    let position = exchanges
        .iter()
        .position(|exchange| exchange.group() == server_share.group())
        .ok_or(alert(ClientAlertError::UnsharedGroup {
            group: server_share.group(),
        }))?;
    let shared = exchanges
        .swap_remove(position)
        .complete(server_share.key_exchange().as_ref())
        .map_err(|source| alert(ClientAlertError::KeyExchange { source }))?;
    drop(exchanges);
    let selected_psk = server_hello.pre_shared_key();
    let psk_error = |source| alert(ClientAlertError::Psk { source });
    let (handshake, secrets) = match chain_source {
        ServerHelloChain::First {
            backend,
            hello,
            psk,
        } => match psk {
            Some(early)
                if ticket.as_ref().map(|offered| offered.hash.algorithm())
                    == Some(suite.hash().algorithm()) =>
            {
                early.server_hello(shared, &encoded_server_hello, selected_psk)
            }
            Some(_) if selected_psk.is_some() => return Err(alert(ClientAlertError::PskHash)),
            _ => Transcript::<Client, B>::new(backend, suite.hash())
                .add(&hello)
                .early_secret()
                .server_hello(shared, &encoded_server_hello, selected_psk),
        },
        ServerHelloChain::Second(chain) => match chain {
            HelloChain::Psk(early) => {
                early.server_hello(shared, &encoded_server_hello, selected_psk)
            }
            HelloChain::Plain(transcript) => {
                transcript
                    .early_secret()
                    .server_hello(shared, &encoded_server_hello, selected_psk)
            }
        },
    }
    .map_err(psk_error)?;
    key_log.log(
        KeyLogLabel::ClientHandshakeTrafficSecret,
        &random,
        secrets.send.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerHandshakeTrafficSecret,
        &random,
        secrets.receive.as_bytes(),
    );
    let read = ServerHelloRead {
        aead: suite.aead(),
        secrets,
    };
    let state = ServerHelloReadState {
        tickets,
        verifier,
        certificates,
        clock,
        key_log,
        random,
        target,
        application_protocols,
        limits,
        offer,
        ticket,
        suite,
        selected_psk,
        early,
        offered_extensions,
        retried_group,
        handshake,
    };
    Ok((read, state))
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
    backend: B,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    attempt: A,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    transport_parameters: OpaqueData<Bytes>,
    random: HelloRandom,
    first_hello: Bytes,
    psk: Option<PskEarlySecret<Client, B>>,
    offered_extensions: BTreeSet<ExtensionType>,
    early_offered: bool,
}

/// The state of a client's handshake after a HelloRetryRequest is read: what
/// writing the second ClientHello needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct HelloRetryRequestReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    backend: B,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    transport_parameters: OpaqueData<Bytes>,
    random: HelloRandom,
    suite: SupportedSuite<B>,
    cookie: Option<Cookie<Bytes>>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    transcript: Transcript<Client, B>,
    early_offered: bool,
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
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    offered_extensions: BTreeSet<ExtensionType>,
    retry_suite: CipherSuite,
    chain: HelloChain<B>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    early_offered: bool,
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
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    suite: SupportedSuite<B>,
    selected_psk: Option<PskIndex>,
    early: EarlyOffer,
    offered_extensions: BTreeSet<ExtensionType>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    handshake: HandshakeSecret<Client, B>,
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
    random: HelloRandom,
    target: ServerTarget,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    suite: SupportedSuite<B>,
    offered_extensions: BTreeSet<ExtensionType>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    handshake: HandshakeSecret<Client, B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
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
    requested: Option<Bytes>,
    master: MainSecret<Client, B>,
}

/// Whether the ClientHello the server answered offers 0-RTT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EarlyOffer {
    /// No ClientHello offered it.
    NotOffered,
    /// The ClientHello the server answered carries `early_data`.
    Offered,
    /// The first ClientHello offered it, and the second one, after a
    /// HelloRetryRequest, does not (RFC 9846 §4.3.10): the server rejected
    /// it, and an `early_data` in its EncryptedExtensions is unsolicited.
    Withdrawn,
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
