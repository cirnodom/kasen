//! The server's and the client's handshake engines run against each other,
//! over CRYPTO streams in memory.
//!
//! Each side has a byte buffer per level for what it receives and for what
//! it sends; between polls, what one side sent moves to the other side's
//! buffers of the same level, where a test may change it on the way. The
//! server presents an Ed25519 certificate for example.com, issued by an
//! Ed25519 root that the client's verifier alone trusts; both are built
//! here and signed with nitori_crypto_aws_lc.
#![feature(impl_trait_in_assoc_type, yield_expr)]

mod common;

use bytes::Bytes;
use common::{
    now,
    pki::{self, leaf_key, verifier},
    ready,
    steps::{self, ClientSteps, ServerSteps, ServerStepsFrom},
    streams::{
        ClientParameters, ClientSide, Fault, Incoming, LEVELS, Outgoing, ServerParameters,
        ServerSide, index,
    },
};
use core::{
    ops::ControlFlow,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        checks::{
            certificate::{
                CheckCertificateRequestError, ServerSignatureError, VerifyServerCertificateError,
            },
            encrypted_extensions::CheckEncryptedExtensionsError,
            server_hello::{
                CheckReplyError, CheckRetriedServerHelloError, HelloFieldError, RetryRequestError,
                ServerHelloError,
            },
        },
        engine::{
            ClientAlertError, ClientHandshake, ClientHandshakeSettings, EarlyDataOffered,
            EarlyDataOutcome, EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead,
            ServerIdentity, WriteClientHelloStep,
        },
        identity::NoClientCertificate,
        offering::{Offering, PreferenceOffering},
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    engine::{CryptoLevel, HandshakeError, ProtocolViolationError, ResumptionScope},
    extension::{
        ExtensionType,
        alpn::{ProtocolName, ProtocolNameList},
    },
    message::{HandshakeType, new_session_ticket::TicketLifetime},
    schedule::{CertificateVerifyError, ExporterLabel, FinishedError},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{
            ReadFirstClientHello, ServerAlertError, ServerHandshake, ServerHandshakeCompleted,
            ServerHandshakeSettings, ServerHelloWriteOutcome, ServerHelloWritten,
            WriteServerHelloStep,
        },
        hello::{ClientHelloRequirementError, MissingSignatureAlgorithmsError},
        identity::CertifiedKey,
        layers::{AcceptedHello, HelloLayers, PassThroughLayers, PreopenedLayers},
        peer::NoCertificateRequest,
        resumption::ResumptionError,
        selection::{RetryError, SelectionError},
        targets::{PreselectedTarget, SniTargets, TargetSelection as _},
        ticket::ZeroRttOnceTicketTable,
    },
};
use kasen_handshake::{
    code_point::{ByteCodePointList, CodePointList},
    extension::{
        OpaqueData,
        key_share::{ClientShares, KeyShareEntry},
        psk_key_exchange_modes::PskKeyExchangeMode,
        server_name::ServerName,
    },
    message::{
        HandshakeMessage, HelloRandom, LegacySessionId, MessageLimits,
        client_hello::{ClientHello, ClientHelloExtension, codec::write_client_hello},
        codec::ReadHandshakeMessageHostExt as _,
        server_hello::{ServerHelloMessage, codec::read_server_hello_message},
    },
    role::Client,
    schedule::{Authentication, HandshakeSecret, Transcript},
    version::ProtocolVersion,
};
use nitori_call::{LentCall, Receiver};
use nitori_crypto::{ExpandLength, NamedGroup};
use nitori_crypto::{Hash as _, HashAlgorithm, KeyExchange, SignatureScheme, StartedExchange as _};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::{
    collections::VecDeque,
    hash::RandomState,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Who sent bytes on their way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sender {
    Server,
    Client,
}

/// The receivers of both sides.
struct Wire {
    server: ServerSide,
    client: ClientSide,
    /// The messages that went past, by sender and level.
    seen: Vec<(Sender, CryptoLevel, HandshakeType)>,
}

impl Wire {
    fn new() -> Self {
        Self {
            server: ServerSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ServerParameters {
                    local: Bytes::from_static(b"server parameters"),
                    peer: None,
                    early_data: true,
                    refuse: false,
                    ..Default::default()
                },
            },
            client: ClientSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ClientParameters {
                    local: Bytes::from_static(b"client parameters"),
                    peer: None,
                    ..Default::default()
                },
            },
            seen: Vec::new(),
        }
    }

    /// Moves what each side sent to the other, through `change`; whether
    /// anything moved.
    fn deliver(&mut self, change: &mut impl FnMut(Sender, CryptoLevel, &mut Vec<u8>)) -> bool {
        let mut moved = false;
        for (from, out, into) in [
            (
                Sender::Server,
                &mut self.server.output,
                &mut self.client.input,
            ),
            (
                Sender::Client,
                &mut self.client.output,
                &mut self.server.input,
            ),
        ] {
            for level in LEVELS {
                let mut bytes = core::mem::take(&mut out.levels[index(level)]);
                if bytes.is_empty() {
                    continue;
                }
                for (message_type, _) in messages(&bytes) {
                    self.seen.push((from, level, message_type));
                }
                change(from, level, &mut bytes);
                into.levels[index(level)].extend(bytes);
                moved = true;
            }
        }
        moved
    }

    fn seen(&self, from: Sender, message_type: HandshakeType) -> usize {
        self.seen
            .iter()
            .filter(|&&(sender, _, seen)| sender == from && seen == message_type)
            .count()
    }
}

/// The whole messages in `bytes`, with their ranges.
fn messages(bytes: &[u8]) -> Vec<(HandshakeType, core::ops::Range<usize>)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let len = u32::from_be_bytes([0, bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        let end = (at + 4 + len).min(bytes.len());
        found.push((HandshakeType::new(bytes[at]), at..end));
        at = end;
    }
    found
}

/// Flips the last byte of each message of `message_type` in `bytes`.
fn flip_last(bytes: &mut [u8], message_type: HandshakeType) {
    for (found, range) in messages(bytes) {
        if found == message_type {
            bytes[range.end - 1] ^= 1;
        }
    }
}

/// What a run of both sides left.
struct Run<SE, SF, CE, CF> {
    server_events: Vec<SE>,
    server_end: Option<SF>,
    client_events: Vec<CE>,
    client_end: Option<CF>,
}

/// Polls `server` and `client` in turns, delivering what they send through
/// `change`, until neither moves.
fn run<SE, SF, CE, CF>(
    wire: &mut Wire,
    mut server: impl FnMut(&mut Wire) -> Poll<ControlFlow<SF, SE>>,
    mut client: impl FnMut(&mut Wire) -> Poll<ControlFlow<CF, CE>>,
    mut change: impl FnMut(Sender, CryptoLevel, &mut Vec<u8>),
) -> Run<SE, SF, CE, CF> {
    let mut result = Run {
        server_events: Vec::new(),
        server_end: None,
        client_events: Vec::new(),
        client_end: None,
    };
    for _ in 0..64 {
        let mut progress = false;
        while result.client_end.is_none() {
            match client(wire) {
                Poll::Ready(ControlFlow::Continue(event)) => result.client_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => result.client_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut change);
        while result.server_end.is_none() {
            match server(wire) {
                Poll::Ready(ControlFlow::Continue(event)) => result.server_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => result.server_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut change);
        if !progress {
            return result;
        }
    }
    panic!("the handshake does not settle");
}

/// What both sides keep across connections.
struct Endpoints {
    clock: Arc<ManualClock<MutexSynchronization>>,
    server_tickets: ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        Arc<ManualClock<MutexSynchronization>>,
        MutexSynchronization,
        RandomState,
    >,
    client_tickets: Arc<
        TakeOnceTicketMap<
            Arc<ManualClock<MutexSynchronization>>,
            MutexSynchronization,
            RandomState,
        >,
    >,
    offering: PreferenceOffering<MutexSynchronization, RandomState>,
    server_protocols: Vec<ProtocolName<Bytes>>,
    group_preference: GroupPreference,
    server_groups: Vec<NamedGroup>,
    /// Whether the server serves its one target to every name.
    fallback: bool,
}

impl Endpoints {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::new(now()));
        Self {
            server_tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                Arc::clone(&clock),
                2,
                TicketLifetime::new(3600).unwrap(),
                true,
                16,
            ),
            client_tickets: Arc::new(TakeOnceTicketMap::new(
                Arc::clone(&clock),
                Duration::from_secs(86_400),
                4,
            )),
            offering: offering(&[NamedGroup::X25519]),
            server_protocols: vec![h3()],
            group_preference: GroupPreference::KeyShareFirst,
            server_groups: vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            fallback: false,
            clock,
        }
    }
}

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

fn offering(key_shares: &[NamedGroup]) -> PreferenceOffering<MutexSynchronization, RandomState> {
    PreferenceOffering::new(
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
        ],
        vec![NamedGroup::X25519, NamedGroup::SECP256R1],
        key_shares.to_vec(),
    )
    .unwrap()
}

type ServerEvent = steps::ServerEvent<AwsLcBackend, &'static str>;
type ClientEvent = steps::ClientEvent<AwsLcBackend>;

/// The events and final values of one connection between the endpoints.
struct Connection<SF, CF> {
    wire: Wire,
    server_events: Vec<ServerEvent>,
    server_end: Option<SF>,
    client_events: Vec<ClientEvent>,
    client_end: Option<CF>,
}

/// The targets of `endpoints`: example.com, and every name when
/// `fallback` is set.
fn sni_targets(endpoints: &Endpoints) -> SniTargets<&'static str> {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", endpoints.server_protocols.clone());
    if endpoints.fallback {
        targets.set_fallback("web", endpoints.server_protocols.clone());
    }
    targets
}

/// The server's handshake of `endpoints`, which serves example.com, with
/// `layers` and `targets` when they are given.
macro_rules! server_handshake {
    ($endpoints:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        server_handshake!(endpoints, PassThroughLayers, sni_targets(endpoints))
    }};
    ($endpoints:expr, $layers:expr, $targets:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
        ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    CipherSuite::TLS_AES_256_GCM_SHA384,
                ],
                endpoints.server_groups.clone(),
                endpoints.group_preference,
            ),
            endpoints.server_tickets.clone(),
            $layers,
            $targets,
            identity,
            NoCertificateRequest,
            Arc::clone(&endpoints.clock),
            (),
            ServerHandshakeSettings::default(),
        )
    }};
}

/// The client's handshake of `endpoints` to `host`.
macro_rules! client_handshake {
    ($endpoints:expr, $host:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        ClientHandshake::new(
            AwsLcBackend,
            endpoints.offering.clone(),
            Arc::clone(&endpoints.client_tickets),
            verifier(&endpoints.clock),
            NoClientCertificate,
            Arc::clone(&endpoints.clock),
            (),
            ServerTarget::from_host_name($host).unwrap(),
            Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            ClientHandshakeSettings::default(),
        )
    }};
}

/// Polls `server`, a pinned call of [`server_handshake!`], on the server's
/// receivers of `wire`.
macro_rules! poll_server {
    ($server:expr, $wire:expr) => {{
        let wire: &mut Wire = $wire;
        let mut side = pin!(Pin::new(&mut wire.server).view());
        $server
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    }};
}

/// Runs one connection to `host` with the server's parameters as `wire`
/// has them, through `change`.
macro_rules! connect {
    ($endpoints:expr, $wire:expr, $host:expr, $change:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        let mut wire: Wire = $wire;
        let server = server_handshake!(endpoints);
        let client = client_handshake!(endpoints, $host);
        let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
            server,
            MessageLimits::default()
        )));
        let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| {
                let mut side = pin!(Pin::new(&mut wire.client).view());
                client
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            },
            $change,
        );
        Connection {
            wire,
            server_events: run.server_events,
            server_end: run.server_end,
            client_events: run.client_events,
            client_end: run.client_end,
        }
    }};
}

fn unchanged(_: Sender, _: CryptoLevel, _: &mut Vec<u8>) {}

/// The secrets and facts of a completed connection, checked to agree on
/// both sides.
struct Agreed {
    resumed: bool,
    zero_rtt: bool,
    identity: ServerIdentity,
    early_data: EarlyDataOutcome,
}

fn agreed(server_events: &[ServerEvent], client_events: &[ClientEvent]) -> Agreed {
    let mut server = server_events.iter();
    let mut client = client_events.iter();
    let label = ExporterLabel::new(b"EXPORTER-test").unwrap();
    let len = ExpandLength::new(32).unwrap();

    let Some(ServerEvent::ServerHelloWritten(ServerHelloWritten {
        aead: server_aead,
        secrets: server_secrets,
        selected: selected_at_hello,
        zero_rtt,
    })) = server.next()
    else {
        panic!("no Handshake secrets from the server")
    };
    let mut client_event = client.next();
    let zero_rtt_sent = match client_event {
        Some(ClientEvent::EarlyDataOffered(EarlyDataOffered { aead, secret, .. })) => {
            if let Some(received) = zero_rtt {
                assert_eq!(received.0.as_bytes(), secret.0.as_bytes());
                assert_eq!(aead, server_aead);
            }
            client_event = client.next();
            true
        }
        _ => false,
    };
    let Some(ClientEvent::ServerHelloRead(ServerHelloRead {
        aead: client_aead,
        secrets: client_secrets,
    })) = client_event
    else {
        panic!("no Handshake secrets for the client")
    };
    assert_eq!(server_aead, client_aead);
    assert_eq!(
        server_secrets.send.as_bytes(),
        client_secrets.receive.as_bytes()
    );
    assert_eq!(
        server_secrets.receive.as_bytes(),
        client_secrets.send.as_bytes()
    );
    assert_ne!(
        server_secrets.send.as_bytes(),
        server_secrets.receive.as_bytes()
    );

    let Some(ServerEvent::ServerFinishedWritten(server_send)) = server.next() else {
        panic!("no 1-RTT secret from the server")
    };
    let Some(ServerEvent::Completed(ServerHandshakeCompleted {
        one_rtt_receive,
        exporter: server_exporter,
        selected,
        resumed,
    })) = server.next()
    else {
        panic!("the server did not complete")
    };
    let Some(ClientEvent::EncryptedExtensionsRead(EncryptedExtensionsRead {
        application_protocol,
        early_data,
    })) = client.next()
    else {
        panic!("the client did not read EncryptedExtensions")
    };
    let Some(ClientEvent::ServerFinishedRead(ServerFinishedRead {
        secrets,
        exporter: client_exporter,
        identity,
    })) = client.next()
    else {
        panic!("the client did not read ServerFinished")
    };
    assert!(server.next().is_none() && client.next().is_none());
    assert_eq!(server_send.0.as_bytes(), secrets.receive.as_bytes());
    assert_eq!(one_rtt_receive.0.as_bytes(), secrets.send.as_bytes());
    assert_ne!(secrets.send.as_bytes(), client_secrets.send.as_bytes());
    assert_eq!(
        server_exporter.export(&label, b"context", len).as_bytes(),
        client_exporter.export(&label, b"context", len).as_bytes()
    );
    assert_ne!(
        server_exporter.export(&label, b"context", len).as_bytes(),
        client_exporter.export(&label, b"other", len).as_bytes()
    );
    assert_eq!(selected.target, "web");
    assert_eq!(selected.application_protocol, Some(h3()));
    assert_eq!(selected_at_hello, selected);
    assert_eq!(application_protocol, &Some(h3()));
    assert_eq!(
        zero_rtt.is_some(),
        *early_data == EarlyDataOutcome::Accepted
    );
    if !zero_rtt_sent {
        assert_eq!(*early_data, EarlyDataOutcome::NotOffered);
    }
    Agreed {
        resumed: *resumed,
        zero_rtt: zero_rtt.is_some(),
        identity: identity.clone(),
        early_data: *early_data,
    }
}

/// The alert a side ended with.
fn alert_of<T, F: kasen_handshake::alert::CallsForAlert, E: core::fmt::Debug>(
    end: Option<Result<T, HandshakeError<F, E>>>,
) -> AlertDescription {
    match end {
        Some(Err(error)) => error.alert().expect("an alert"),
        Some(Ok(_)) => panic!("the side succeeded"),
        None => panic!("the side did not end"),
    }
}

/// The extension of a server message that `error` rejects as unsolicited.
fn unsolicited<V>(error: &ClientAlertError<V>) -> Option<ExtensionType> {
    let source = match error {
        ClientAlertError::Reply {
            source:
                CheckReplyError::ServerHello {
                    source: ServerHelloError::Field { source },
                }
                | CheckReplyError::HelloRetryRequest {
                    source: RetryRequestError::Field { source },
                },
        }
        | ClientAlertError::RetriedReply {
            source:
                CheckRetriedServerHelloError::ServerHello {
                    source: ServerHelloError::Field { source },
                },
        } => match source {
            HelloFieldError::Unsolicited { source } => source,
            _ => return None,
        },
        ClientAlertError::EncryptedExtensions {
            source: CheckEncryptedExtensionsError::Unsolicited { source },
        }
        | ClientAlertError::Certificate {
            source: VerifyServerCertificateError::Unsolicited { source },
        } => source,
        _ => return None,
    };
    Some(source.extension())
}

/// Replaces the first occurrence of `pattern` in `bytes` with `replacement`
/// of the same length.
fn replace(bytes: &mut [u8], pattern: &[u8], replacement: &[u8]) {
    let at = bytes
        .windows(pattern.len())
        .position(|window| window == pattern)
        .expect("the pattern");
    bytes[at..at + pattern.len()].copy_from_slice(replacement);
}

/// Takes `N` whole messages from what `incoming` holds at `level`, or
/// nothing while fewer have arrived.
fn take_messages<const N: usize>(
    incoming: &mut Incoming,
    level: CryptoLevel,
) -> Option<[Vec<u8>; N]> {
    let buffer = &mut incoming.levels[index(level)];
    let bytes: Vec<u8> = buffer.iter().copied().collect();
    let mut taken = Vec::new();
    let mut end = 0;
    for (_, range) in messages(&bytes).into_iter().take(N) {
        let len = u32::from_be_bytes([
            0,
            bytes[range.start + 1],
            bytes[range.start + 2],
            bytes[range.start + 3],
        ]);
        if range.len() != 4 + len as usize {
            return None;
        }
        end = range.end;
        taken.push(bytes[range].to_vec());
    }
    let taken = taken.try_into().ok()?;
    buffer.drain(..end);
    Some(taken)
}

/// `bytes`, one whole message of the suite's hash, SHA-256.
fn whole(mut bytes: &[u8]) -> HandshakeMessage {
    bytes
        .sync_read_handshake_message_unpin(MessageLimits::default(), Some(HashAlgorithm::Sha256))
        .unwrap()
}

// After the macros above, which the modules use.
#[path = "handshake_engines/admit_key.rs"]
mod admit_key;
#[path = "handshake_engines/certificate_context.rs"]
mod certificate_context;
#[path = "handshake_engines/early_data_parameters.rs"]
mod early_data_parameters;
#[path = "handshake_engines/failures.rs"]
mod failures;
#[path = "handshake_engines/full_handshake.rs"]
mod full_handshake;
#[path = "handshake_engines/handshake_steps.rs"]
mod handshake_steps;
#[path = "handshake_engines/hostile_client.rs"]
mod hostile_client;
#[path = "handshake_engines/layers_state.rs"]
mod layers_state;
#[path = "handshake_engines/post_handshake.rs"]
mod post_handshake;
#[path = "handshake_engines/protocol_offer.rs"]
mod protocol_offer;
#[path = "handshake_engines/resumption.rs"]
mod resumption;
#[path = "handshake_engines/resumption_lifetime.rs"]
mod resumption_lifetime;
#[path = "handshake_engines/resumption_scope.rs"]
mod resumption_scope;
#[path = "handshake_engines/retry_early_data.rs"]
mod retry_early_data;
#[path = "handshake_engines/retry_preference.rs"]
mod retry_preference;
#[path = "handshake_engines/scripted_client.rs"]
mod scripted_client;
#[path = "handshake_engines/server_checks.rs"]
mod server_checks;
#[path = "handshake_engines/ticket_full.rs"]
mod ticket_full;
#[path = "handshake_engines/ticket_isolation.rs"]
mod ticket_isolation;
#[path = "handshake_engines/unsolicited_extensions.rs"]
mod unsolicited_extensions;
