//! What partitions the session tickets of both sides.

use bytes::Bytes;

/// An opaque tag partitioning session resumption tickets into mutually
/// incompatible domains (for example, distinct transport protocol versions
/// or configurations).
///
/// Tickets issued under one [`ResumptionScope`] are only valid for
/// resumption within an equal [`ResumptionScope`].
#[derive(Clone, Default, Debug, PartialEq, Eq, Hash)]
pub struct ResumptionScope(Bytes);

impl ResumptionScope {
    /// An empty resumption scope.
    pub const fn empty() -> Self {
        Self(Bytes::new())
    }

    /// Creates a resumption scope from a static byte slice without copying.
    pub const fn from_static(bytes: &'static [u8]) -> Self {
        Self(Bytes::from_static(bytes))
    }

    /// Creates a resumption scope from `bytes`.
    pub fn new(bytes: Bytes) -> Self {
        Self(bytes)
    }

    /// Returns the scope's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the scope and returns its underlying bytes.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl AsRef<[u8]> for ResumptionScope {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Bytes> for ResumptionScope {
    fn from(bytes: Bytes) -> Self {
        Self::new(bytes)
    }
}

impl From<&'static [u8]> for ResumptionScope {
    fn from(bytes: &'static [u8]) -> Self {
        Self::from_static(bytes)
    }
}
