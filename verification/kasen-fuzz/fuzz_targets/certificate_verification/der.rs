//! A reference reading of the DER (ITU-T X.690 §10) that the certificate
//! target compares with: keys, the fields of an anchor, the precertificate and
//! the signature algorithm.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    P256,
    P384,
    P521,
    Ed25519,
    Rsa,
}

/// One element: its tag, its contents and its whole encoding.
#[derive(Clone, Copy)]
struct Element<'a> {
    tag: u8,
    contents: &'a [u8],
    encoded: &'a [u8],
}

/// Reads the element at the start of `input`: one-octet tags and definite
/// lengths in their shortest form.
fn element<'a>(input: &mut &'a [u8]) -> Option<Element<'a>> {
    let start = *input;
    let [tag, first, rest @ ..] = start else {
        return None;
    };
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, rest) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let octets = usize::from(first & 0x7f);
        if octets == 0 || octets > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(octets)?;
        let len = digits
            .iter()
            .fold(0usize, |len, &digit| len << 8 | usize::from(digit));
        if digits[0] == 0 || len < 0x80 {
            return None;
        }
        (len, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(Element {
        tag: *tag,
        contents,
        encoded: &start[..start.len() - rest.len()],
    })
}

fn elements(mut input: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut all = Vec::new();
    while !input.is_empty() {
        all.push(element(&mut input)?);
    }
    Some(all)
}

/// The elements of the one element of `tag` that is all of `input`.
fn single(input: &[u8], tag: u8) -> Option<Vec<Element<'_>>> {
    match elements(input)?.as_slice() {
        [one] if one.tag == tag => elements(one.contents),
        _ => None,
    }
}

const SEQUENCE: u8 = 0x30;
const OID: u8 = 0x06;

/// The algorithm and key of a DER SubjectPublicKeyInfo.
pub fn public_key(spki: &[u8]) -> Option<(Algorithm, &[u8])> {
    let fields = single(spki, SEQUENCE)?;
    let [identifier, key] = fields.as_slice() else {
        return None;
    };
    // The subjectPublicKey is a whole number of octets.
    let (0x03, [0, key @ ..]) = (key.tag, key.contents) else {
        return None;
    };
    if identifier.tag != SEQUENCE {
        return None;
    }
    let identifier = elements(identifier.contents)?;
    let [algorithm, parameters @ ..] = identifier.as_slice() else {
        return None;
    };
    if algorithm.tag != OID {
        return None;
    }
    let parameters: Vec<&[u8]> = parameters.iter().map(|p| p.encoded).collect();
    let algorithm = match (algorithm.contents, parameters.as_slice()) {
        // id-ecPublicKey with a namedCurve.
        ([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01], [curve]) => match *curve {
            [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => Algorithm::P256,
            [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => Algorithm::P384,
            [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23] => Algorithm::P521,
            _ => return None,
        },
        // id-Ed25519: the parameters are absent.
        ([0x2b, 0x65, 0x70], []) => Algorithm::Ed25519,
        // rsaEncryption: the parameters are NULL.
        ([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01], [[0x05, 0x00]]) => Algorithm::Rsa,
        _ => return None,
    };
    Some((algorithm, key))
}

/// The fields of the TBSCertificate of a certificate. What follows it is not
/// read: [`signature_algorithm`] does.
fn tbs(mut certificate: &[u8]) -> Option<Vec<Element<'_>>> {
    let outer = element(&mut certificate).filter(|outer| outer.tag == SEQUENCE)?;
    let mut parts = outer.contents;
    let first = element(&mut parts).filter(|first| first.tag == SEQUENCE)?;
    elements(first.contents)
}

/// The algorithm that follows the TBSCertificate, when that, the algorithm
/// and a signature of whole octets are all of `certificate`.
pub fn signature_algorithm(certificate: &[u8]) -> Option<&[u8]> {
    let parts = single(certificate, SEQUENCE)?;
    let [_, algorithm, signature] = parts.as_slice() else {
        return None;
    };
    let (0x03, [0, ..]) = (signature.tag, signature.contents) else {
        return None;
    };
    Some(algorithm.encoded)
}

/// The subject of a certificate and its whole SubjectPublicKeyInfo.
pub fn subject_and_key(certificate: &[u8]) -> Option<(&[u8], &[u8])> {
    let fields = tbs(certificate)?;
    let skip = usize::from(fields.first()?.tag == 0xa0);
    Some((
        fields.get(skip + 4)?.contents,
        fields.get(skip + 5)?.encoded,
    ))
}

/// What a log signs of a certificate (RFC 6962 §3.2): every field of the
/// TBSCertificate, and every extension but the SCT list.
pub fn precertificate(certificate: &[u8]) -> Option<Vec<&[u8]>> {
    // 1.3.6.1.4.1.11129.2.4.2
    const SCT_LIST: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
    let mut signed = Vec::new();
    for field in tbs(certificate)? {
        if field.tag != 0xa3 {
            signed.push(field.encoded);
            continue;
        }
        for extension in single(field.contents, SEQUENCE)? {
            let identifier = elements(extension.contents)?;
            if identifier
                .first()
                .is_none_or(|first| first.contents != SCT_LIST)
            {
                signed.push(extension.encoded);
            }
        }
    }
    Some(signed)
}
