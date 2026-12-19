use super::*;

/// With the family of mutexes, the ready-made capabilities that connections
/// share can be shared between threads.
#[test]
fn the_shared_capabilities_of_the_mutex_family_are_send_and_sync() {
    use kasen_handshake::verify::{AnchorStore, SpkiDistrustList, transparency::EmbeddedSctPolicy};
    type Clock = Arc<ManualClock<MutexSynchronization>>;
    fn shared<T: Send + Sync>() {}
    shared::<ManualClock<MutexSynchronization>>();
    shared::<TakeOnceTicketMap<Clock, MutexSynchronization, RandomState>>();
    shared::<PreferenceOffering<MutexSynchronization, RandomState>>();
    shared::<
        ZeroRttOnceTicketTable<
            &'static str,
            AwsLcBackend,
            Clock,
            MutexSynchronization,
            RandomState,
        >,
    >();
    shared::<PreopenedLayers<PassThroughLayers, MutexSynchronization>>();
    shared::<AnchorStore<MutexSynchronization>>();
    shared::<SpkiDistrustList<MutexSynchronization>>();
    shared::<EmbeddedSctPolicy<MutexSynchronization>>();
}

#[test]
fn the_calls_of_both_engines_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let endpoints = Endpoints::new();
    let server = LentCall::<ServerSide, _>::new(ServerSteps::new(
        server_handshake!(&endpoints),
        MessageLimits::default(),
    ));
    assert_send(&server);
    let client = LentCall::<ClientSide, _>::new(ClientSteps::new(client_handshake!(
        &endpoints,
        "example.com"
    )));
    assert_send(&client);
}

#[test]
fn a_step_runs_alone_as_an_operation() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let mut side = pin!(Pin::new(&mut wire.client).view());
    let Poll::Ready(ControlFlow::Break(Ok((offered, _)))) = client
        .as_mut()
        .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    else {
        panic!("the ClientHello is not written")
    };
    assert!(offered.is_none());
    assert!(wire.deliver(&mut unchanged));

    // The first ClientHello is read without the engine.
    let mut read = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let mut side = pin!(Pin::new(&mut wire.server).view());
    let Poll::Ready(ControlFlow::Break(Ok(first))) = read
        .as_mut()
        .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    else {
        panic!("the ClientHello is not read")
    };
    assert!(first.client_hello().pre_shared_key().is_none());
    assert_eq!(wire.server.output.current, CryptoLevel::Initial);

    let mut server = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
        server_handshake!(&endpoints),
        first
    )));
    let mut side = pin!(Pin::new(&mut wire.server).view());
    let Poll::Ready(ControlFlow::Break(Ok(ServerHelloWriteOutcome::ServerHello(written, _)))) =
        server
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    else {
        panic!("the ServerHello is not written")
    };
    assert!(written.zero_rtt.is_none());
    // The step ends after the ServerHello, before moving to Handshake.
    assert_eq!(wire.server.output.current, CryptoLevel::Initial);
    assert!(wire.deliver(&mut unchanged));
    assert_eq!(
        wire.seen,
        [
            (
                Sender::Client,
                CryptoLevel::Initial,
                HandshakeType::CLIENT_HELLO
            ),
            (
                Sender::Server,
                CryptoLevel::Initial,
                HandshakeType::SERVER_HELLO
            ),
        ]
    );
}

#[test]
fn a_full_handshake_agrees_on_every_secret() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(connection.server_end, Some(Ok(()))));
    // The client keeps reading tickets.
    assert!(connection.client_end.is_none());
    let agreed = agreed(&connection.server_events, &connection.client_events);
    assert!(!agreed.resumed && !agreed.zero_rtt);
    assert_eq!(agreed.identity, ServerIdentity::Verified(leaf_key()));
    assert_eq!(agreed.early_data, EarlyDataOutcome::NotOffered);
    let wire = &connection.wire;
    assert_eq!(
        wire.server.parameters.peer.as_deref(),
        Some(&b"client parameters"[..])
    );
    assert_eq!(
        wire.client.parameters.peer.as_deref(),
        Some(&b"server parameters"[..])
    );
    assert_eq!(wire.seen(Sender::Server, HandshakeType::SERVER_HELLO), 1);
    assert_eq!(wire.seen(Sender::Server, HandshakeType::CERTIFICATE), 1);
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::CERTIFICATE_VERIFY),
        1
    );
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        2
    );
    assert!(wire.seen.contains(&(
        Sender::Client,
        CryptoLevel::Handshake,
        HandshakeType::FINISHED
    )));
    assert!(wire.seen.contains(&(
        Sender::Server,
        CryptoLevel::OneRtt,
        HandshakeType::NEW_SESSION_TICKET
    )));
    // Every byte was read at its level.
    for side in [&wire.server.input, &wire.client.input] {
        assert!(side.levels.iter().all(VecDeque::is_empty));
        assert_eq!(side.current, CryptoLevel::OneRtt);
    }
}

#[test]
fn a_hello_retry_request_moves_the_key_share() {
    let mut endpoints = Endpoints::new();
    endpoints.offering = offering(&[NamedGroup::SECP256R1]);
    endpoints.group_preference = GroupPreference::TableOrder;
    let connection = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(connection.server_end, Some(Ok(()))));
    let agreed = agreed(&connection.server_events, &connection.client_events);
    assert!(!agreed.resumed);
    let wire = &connection.wire;
    // The HelloRetryRequest and the ServerHello, after two ClientHellos.
    assert_eq!(wire.seen(Sender::Server, HandshakeType::SERVER_HELLO), 2);
    assert_eq!(wire.seen(Sender::Client, HandshakeType::CLIENT_HELLO), 2);
    // The offering remembers the group the server asked for.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let support = verifier(&endpoints.clock).support();
    let (offer, _) =
        Offering::<AwsLcBackend>::offer(&endpoints.offering, &AwsLcBackend, &target, &support)
            .unwrap();
    let shared: Vec<_> = offer
        .key_share_groups()
        .iter()
        .map(|group| group.algorithm())
        .collect();
    assert_eq!(shared, [NamedGroup::X25519]);
    let again = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert_eq!(
        again.wire.seen(Sender::Server, HandshakeType::SERVER_HELLO),
        1
    );
}

use kasen_handshake::verify::CertificateVerifier as _;

/// Layers that pass the hello through and record the encoding of each
/// `first` they are given.
struct RecordingLayers(Arc<Mutex<Vec<Option<Vec<u8>>>>>);

impl HelloLayers for RecordingLayers {
    type State = ();
    type Error = !;
    type Opening<'a> = core::future::Ready<Result<AcceptedHello, !>>;

    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello>,
    ) -> Self::Opening<'a> {
        self.0
            .lock()
            .unwrap()
            .push(first.map(|first| first.encoded().encoded().to_vec()));
        PassThroughLayers.open(hello, None)
    }
}

#[test]
fn a_deciding_server_hands_its_openings_to_the_engine_across_a_retry() {
    let mut endpoints = Endpoints::new();
    endpoints.offering = offering(&[NamedGroup::SECP256R1]);
    endpoints.group_preference = GroupPreference::TableOrder;
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let mut poll_client = |wire: &mut Wire| {
        let mut side = pin!(Pin::new(&mut wire.client).view());
        client
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    };
    assert!(poll_client(&mut wire).is_pending());
    assert!(wire.deliver(&mut unchanged));

    // The server reads the first ClientHello, opens it and selects its
    // target before it builds the engine.
    let mut read = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
        MessageLimits::default()
    )));
    let Poll::Ready(ControlFlow::Break(Ok(first))) = poll_server!(read, &mut wire) else {
        panic!("the ClientHello is not read")
    };
    let Ok(opened) =
        ready(PassThroughLayers.open(AcceptedHello::from_first(first.clone(), ()), None));
    let selected = ready(sni_targets(&endpoints).select(opened.client_hello())).unwrap();

    let firsts = Arc::new(Mutex::new(Vec::new()));
    let server = server_handshake!(
        &endpoints,
        PreopenedLayers::<_, MutexSynchronization>::new(
            opened,
            RecordingLayers(Arc::clone(&firsts))
        ),
        PreselectedTarget::new(selected)
    );
    fn assert_send<T: Send>(_: &T) {}
    let server = LentCall::<ServerSide, _>::new(ServerStepsFrom::new(server, first.clone()));
    // The layers are shared across the engine's waits, and stay `Send`.
    assert_send(&server);
    let mut server = pin!(server);
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        poll_client,
        unchanged,
    );
    assert!(matches!(run.server_end, Some(Ok(()))));
    assert_eq!(wire.seen(Sender::Server, HandshakeType::SERVER_HELLO), 2);
    // The wrapped layers opened the second ClientHello alone, with the
    // opening of the first.
    assert_eq!(
        *firsts.lock().unwrap(),
        [Some(first.encoded().encoded().to_vec())]
    );
}
