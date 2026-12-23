//! The server's empty server_name in EncryptedExtensions (RFC 6066 §3).

use super::{scripted_client::ScriptedClient, *};
use kasen_handshake::message::encrypted_extensions::{
    EncryptedExtensionsExtension, codec::read_encrypted_extensions,
};

/// Changes nothing, and records whether each EncryptedExtensions that passes
/// has server_name.
fn record_server_names(answers: &mut Vec<bool>) -> impl FnMut(Sender, CryptoLevel, &mut Vec<u8>) {
    |from, level, bytes| {
        if from != Sender::Server || level != CryptoLevel::Handshake {
            return;
        }
        for (message_type, range) in messages(bytes) {
            if message_type != HandshakeType::ENCRYPTED_EXTENSIONS {
                continue;
            }
            let message = read_encrypted_extensions(&mut &bytes[range]).unwrap();
            answers.push(
                message
                    .extensions()
                    .iter()
                    .any(|extension| matches!(extension, EncryptedExtensionsExtension::ServerName)),
            );
        }
    }
}

#[test]
fn a_full_handshake_answers_server_name_and_a_resumed_one_does_not() {
    let endpoints = Endpoints::new();
    for (resumed, answered) in [(false, true), (true, false)] {
        let mut answers = Vec::new();
        let connection = connect!(
            &endpoints,
            Wire::new(),
            "example.com",
            record_server_names(&mut answers)
        );
        let agreed = agreed(&connection.server_events, &connection.client_events);
        assert_eq!(agreed.resumed, resumed);
        assert_eq!(answers, [answered], "resumed {resumed}");
    }
}

/// The server looked at the name to find that it serves no such target.
#[test]
fn a_name_that_the_fallback_serves_is_answered() {
    let mut endpoints = Endpoints::new();
    endpoints.fallback = true;
    let mut answers = Vec::new();
    // The client refuses the certificate, which is not for this name.
    connect!(
        &endpoints,
        Wire::new(),
        "example.org",
        record_server_names(&mut answers)
    );
    assert_eq!(answers, [true]);
}

#[test]
fn a_client_hello_without_server_name_gets_no_answer_to_it() {
    let mut endpoints = Endpoints::new();
    endpoints.fallback = true;
    let mut wire = Wire::new();
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server_handshake!(&endpoints),
        MessageLimits::default()
    )));
    let mut client = ScriptedClient::without_server_name();
    let mut answers = Vec::new();
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| client.poll(wire),
        record_server_names(&mut answers),
    );
    assert!(matches!(run.server_end, Some(Ok(()))));
    assert_eq!(answers, [false]);
}
