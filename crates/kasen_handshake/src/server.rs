//! The capabilities a server's handshake consults, with implementations
//! for plain Web connections, and the server's handshake engine.
//!
//! Each capability is a trait the server's handshake takes as a parameter:
//!
//! - [`layers`]: the encrypted layers of a ClientHello, opened before the
//!   handshake handles it.
//! - [`choice`]: which cipher suite and key exchange group to use, from what
//!   the ClientHello offers.
//! - [`targets`]: which target the ClientHello asks for, and its
//!   application protocol.
//! - [`identity`]: the certificate chain a server presents, and its
//!   signature.
//! - [`peer`]: whether to ask the client for a certificate.
//! - [`ticket`]: which session tickets to issue, and which offered ones to
//!   accept.
//!
//! The handshake checks what a capability returns against the protocol, so
//! an implementation decides within the rules and does not enforce them.
//!
//! [`engine`] is the server's handshake engine, which takes these
//! capabilities.
//!
//! The checks the engine makes are also public, for a handshake written
//! outside the crate: [`hello`], [`selection`] and [`resumption`], most of
//! them giving a value the next step requires, and
//! [`RemainingResumption`](ticket::RemainingResumption) for the lifetime of
//! new tickets. None of them reads or writes, or keeps where a handshake is.

pub mod choice;
pub mod engine;
pub mod hello;
pub mod identity;
pub mod layers;
pub mod peer;
pub mod resumption;
pub mod selection;
pub mod targets;
pub mod ticket;

/// Programs that must not compile: the ways a server's handshake written
/// outside the crate could leave a check out.
///
/// The Handshake Secret of a
/// [`ServerEarlySecret`](selection::ServerEarlySecret) takes a key exchange
/// of its own making, not a shared secret:
///
/// ```compile_fail,E0308
/// use kasen_handshake::{crypto::TlsCrypto, server::selection::ServerEarlySecret};
///
/// fn unchecked<C: TlsCrypto + Clone>(early: ServerEarlySecret<C, ()>, shared: nitori_crypto::Secret) {
///     let _ = early.server_hello(shared, &[]);
/// }
/// ```
///
/// and neither does the Early Secret of the schedule:
///
/// ```compile_fail,E0308
/// use kasen_handshake::{crypto::TlsCrypto, role::Server, schedule::EarlySecret};
///
/// fn unchecked<C: TlsCrypto + Clone>(early: EarlySecret<Server, C>, shared: nitori_crypto::Secret) {
///     let _ = early.server_hello(shared, &[]);
/// }
/// ```
///
/// No other code makes a key exchange of that type:
///
/// ```compile_fail,E0451
/// use kasen_handshake::server::selection::ServerKeyAgreement;
///
/// fn forge(share: nitori_crypto::KeyShare, shared: nitori_crypto::Secret) {
///     let _ = ServerKeyAgreement { share, shared };
/// }
/// ```
///
/// A [`Selection`](selection::Selection) takes a checked ClientHello:
///
/// ```compile_fail,E0308
/// use kasen_handshake::{
///     crypto::TlsCrypto,
///     server::{choice::ParameterChoice, layers::AcceptedHello, selection::Selection, targets::SelectedTarget},
/// };
///
/// fn unchecked_hello<C: TlsCrypto + Clone, N: ParameterChoice<C, ()>>(
///     backend: &C,
///     hello: AcceptedHello,
///     selected: SelectedTarget<()>,
///     choice: &N,
/// ) {
///     let _ = Selection::check(backend, hello, selected, choice);
/// }
/// ```
///
/// Before the client has shared a key of the chosen group there is no
/// selection to go on with:
///
/// ```compile_fail,E0308
/// use kasen_handshake::{
///     clock::Clock,
///     crypto::TlsCrypto,
///     engine::ResumptionScope,
///     extension::pre_shared_key::PskIndex,
///     server::{resumption::VerifiedResumption, selection::RetryRequest, ticket::Opened},
/// };
///
/// fn skip_the_retry<C: TlsCrypto + Clone, O: Opened<()>>(
///     backend: &C,
///     request: RetryRequest<C, ()>,
///     ticket: (PskIndex, O),
///     clock: &impl Clock,
/// ) {
///     let _ = VerifiedResumption::verify(
///         backend,
///         request,
///         Some(ticket),
///         &ResumptionScope::empty(),
///         None,
///         clock,
///     );
/// }
/// ```
///
/// and the second ClientHello is checked together with the
/// HelloRetryRequest, which goes into the transcript:
///
/// ```compile_fail,E0061
/// use kasen_handshake::{
///     crypto::TlsCrypto,
///     server::{hello::CheckedClientHello, selection::RetryRequest},
/// };
///
/// fn without_the_retry_message<C: TlsCrypto + Clone>(
///     request: RetryRequest<C, ()>,
///     second: CheckedClientHello,
/// ) {
///     let _ = request.check_retried(second);
/// }
/// ```
///
/// [`VerifiedResumption::verify`](resumption::VerifiedResumption::verify)
/// takes the selection, so a caller that discards a failed binder has nothing
/// to finish the handshake with:
///
/// ```compile_fail,E0382
/// use kasen_handshake::{
///     clock::Clock,
///     crypto::TlsCrypto,
///     engine::ResumptionScope,
///     extension::pre_shared_key::PskIndex,
///     server::{resumption::VerifiedResumption, selection::Selection, ticket::Opened},
/// };
///
/// fn ignore_the_binder<C: TlsCrypto + Clone, O: Opened<()>>(
///     backend: &C,
///     selection: Selection<C, ()>,
///     ticket: (PskIndex, O),
///     clock: &impl Clock,
/// ) {
///     let _ = VerifiedResumption::verify(
///         backend,
///         selection,
///         Some(ticket),
///         &ResumptionScope::empty(),
///         None,
///         clock,
///     );
///     let _ = selection.without_psk();
/// }
/// ```
///
/// A PSK leads to a Handshake Secret or a 0-RTT secret only through
/// [`VerifiedResumption`](resumption::VerifiedResumption), not through the
/// schedule, even with a binder that verified:
///
/// ```compile_fail,E0624
/// use kasen_handshake::{crypto::TlsCrypto, role::Server, schedule::PskEarlySecret};
///
/// fn unverified<C: TlsCrypto + Clone>(early: PskEarlySecret<Server, C>, shared: nitori_crypto::Secret) {
///     let _ = early.server_hello(shared, &[]);
/// }
/// ```
///
/// ```compile_fail,E0624
/// use kasen_handshake::{crypto::TlsCrypto, role::Server, schedule::PskEarlySecret};
///
/// fn unadmitted<C: TlsCrypto + Clone>(early: PskEarlySecret<Server, C>) {
///     let _ = early.early_receive();
/// }
/// ```
///
/// A resumption admits 0-RTT once:
///
/// ```compile_fail,E0382
/// use core::time::Duration;
/// use kasen_handshake::{
///     clock::Clock,
///     crypto::TlsCrypto,
///     server::{engine::Negotiated, resumption::VerifiedResumption, ticket::Opened},
/// };
///
/// fn twice<C: TlsCrypto + Clone, O: Opened<()>>(
///     resumption: VerifiedResumption<C, (), (), O>,
///     negotiated: &Negotiated,
///     clock: &impl Clock,
/// ) {
///     let _ = resumption.admit_early_data(negotiated, clock, Duration::ZERO);
///     let _ = resumption.admit_early_data(negotiated, clock, Duration::ZERO);
/// }
/// ```
///
/// The Main Secret does not give out the client's 1-RTT secret it holds. A
/// key log receives it through
/// [`log_client_traffic_secret`](crate::schedule::MainSecret::log_client_traffic_secret),
/// so this does not keep it from code that brings its own key log:
///
/// ```compile_fail,E0616
/// use kasen_handshake::{crypto::TlsCrypto, role::Server, schedule::MainSecret};
///
/// fn early_keys<C: TlsCrypto + Clone>(main: MainSecret<Server, C>) {
///     let _ = main.withheld;
/// }
/// ```
///
/// The checks in the order of the protocol compile:
///
/// ```
/// use core::time::Duration;
/// use kasen_handshake::{
///     clock::Clock,
///     crypto::TlsCrypto,
///     engine::ResumptionScope,
///     extension::pre_shared_key::PskIndex,
///     server::{
///         choice::ParameterChoice,
///         engine::Negotiated,
///         hello::CheckedClientHello,
///         layers::AcceptedHello,
///         resumption::{ResumptionDecision, VerifiedResumption},
///         selection::{Selection, SelectionOutcome},
///         targets::SelectedTarget,
///         ticket::Opened,
///     },
/// };
///
/// async fn server<C: TlsCrypto + Clone, N: ParameterChoice<C, ()>, O: Opened<()>>(
///     backend: &C,
///     first: AcceptedHello,
///     second: AcceptedHello,
///     selected: SelectedTarget<()>,
///     choice: &N,
///     retry: &[u8],
///     ticket: Option<(PskIndex, O)>,
///     negotiated: &Negotiated,
///     clock: &impl Clock,
/// ) -> Option<()> {
///     let hello = CheckedClientHello::check(first).ok()?;
///     let selection = match Selection::check(backend, hello, selected, choice).ok()? {
///         SelectionOutcome::Selected(selection) => selection,
///         SelectionOutcome::Retry(request) => {
///             let second = CheckedClientHello::check(second).ok()?;
///             request.check_retried(retry, second).ok()?
///         }
///     };
///     let decision = VerifiedResumption::verify(
///         backend,
///         selection,
///         ticket,
///         &ResumptionScope::empty(),
///         None,
///         clock,
///     )
///     .ok()?;
///     let early = match decision {
///         ResumptionDecision::Verified(resumption) => {
///             resumption
///                 .admit_early_data(negotiated, clock, Duration::from_secs(10))
///                 .await
///                 .secret
///         }
///         ResumptionDecision::Declined { selection, .. } => selection.without_psk(),
///     };
///     let agreement = early.agree_key(backend).ok()?;
///     let _ = early.server_hello(agreement, &[]);
///     Some(())
/// }
/// ```
#[cfg(doctest)]
pub struct CompileFail;
