//! Minimal DER reader for SubjectPublicKeyInfo, plus CNG public-key blob builders.

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
    BCRYPT_RSAPUBLIC_MAGIC,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// Size in bytes of one affine coordinate (and of r / s in a P1363 signature).
    pub fn coord_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    pub fn bits(self) -> u32 {
        match self {
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    fn oid(self) -> &'static [u8] {
        match self {
            Curve::P256 => OID_P256,
            Curve::P384 => OID_P384,
            Curve::P521 => OID_P521,
        }
    }

    fn magic(self) -> u32 {
        match self {
            Curve::P256 => BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
            Curve::P384 => BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
            Curve::P521 => BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// Big-endian, no leading zero bytes.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec {
        curve: Curve,
        x: Vec<u8>,
        y: Vec<u8>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid DER: {}", self.0)
    }
}

impl std::error::Error for DerError {}

const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Reads one TLV, returning (tag, content, rest).
fn tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), DerError> {
    let (&tag, rest) = buf.split_first().ok_or(DerError("truncated tag"))?;
    let (&l0, rest) = rest.split_first().ok_or(DerError("truncated length"))?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let n = (l0 & 0x7F) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return Err(DerError("bad length"));
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(DerError("content shorter than length"));
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn strip_leading_zeros(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

pub fn parse_spki(der: &[u8]) -> Result<PublicKey, DerError> {
    let (tag, spki, rest) = tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(DerError("SPKI is not a single SEQUENCE"));
    }
    let (tag, algid, after) = tlv(spki)?;
    if tag != 0x30 {
        return Err(DerError("AlgorithmIdentifier is not a SEQUENCE"));
    }
    let (tag, bitstr, _) = tlv(after)?;
    if tag != 0x03 || bitstr.first() != Some(&0) {
        return Err(DerError("subjectPublicKey is not a whole-byte BIT STRING"));
    }
    let key = &bitstr[1..];
    let (tag, oid, params) = tlv(algid)?;
    if tag != 0x06 {
        return Err(DerError("algorithm OID missing"));
    }

    if oid == OID_RSA {
        let (tag, seq, _) = tlv(key)?;
        if tag != 0x30 {
            return Err(DerError("RSAPublicKey is not a SEQUENCE"));
        }
        let (t1, n, rest) = tlv(seq)?;
        let (t2, e, _) = tlv(rest)?;
        if t1 != 0x02 || t2 != 0x02 {
            return Err(DerError("RSAPublicKey fields are not INTEGERs"));
        }
        Ok(PublicKey::Rsa {
            modulus: strip_leading_zeros(n),
            exponent: strip_leading_zeros(e),
        })
    } else if oid == OID_EC {
        let (tag, curve_oid, _) = tlv(params)?;
        if tag != 0x06 {
            return Err(DerError("EC curve parameters missing"));
        }
        let curve = match curve_oid {
            c if c == OID_P256 => Curve::P256,
            c if c == OID_P384 => Curve::P384,
            c if c == OID_P521 => Curve::P521,
            _ => return Err(DerError("unsupported EC curve")),
        };
        let n = curve.coord_len();
        if key.len() != 1 + 2 * n || key[0] != 0x04 {
            return Err(DerError("EC point is not uncompressed"));
        }
        Ok(PublicKey::Ec {
            curve,
            x: key[1..1 + n].to_vec(),
            y: key[1 + n..].to_vec(),
        })
    } else {
        Err(DerError("unsupported public key algorithm"))
    }
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n <= 0xFF {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// DER INTEGER from unsigned big-endian bytes.
fn der_uint(be: &[u8]) -> Vec<u8> {
    let be = strip_leading_zeros(be);
    let mut c = Vec::with_capacity(be.len() + 1);
    if be.first().is_none_or(|b| b & 0x80 != 0) {
        c.push(0);
    }
    c.extend_from_slice(&be);
    der_tlv(0x02, &c)
}

fn spki(algid: Vec<u8>, key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8]; // no unused bits
    bits.extend_from_slice(key);
    let mut body = der_tlv(0x30, &algid);
    body.extend(der_tlv(0x03, &bits));
    der_tlv(0x30, &body)
}

/// SubjectPublicKeyInfo for an RSA key given as JWK-style big-endian `n` and `e`.
pub fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut alg = der_tlv(0x06, OID_RSA);
    alg.extend([0x05, 0x00]); // NULL parameters
    let mut seq = der_uint(modulus);
    seq.extend(der_uint(exponent));
    spki(alg, &der_tlv(0x30, &seq))
}

/// SubjectPublicKeyInfo for an EC key given as JWK-style big-endian `x` and `y`.
pub fn ec_spki(curve: Curve, x: &[u8], y: &[u8]) -> Result<Vec<u8>, DerError> {
    let n = curve.coord_len();
    if x.len() > n || y.len() > n {
        return Err(DerError("EC coordinate longer than the curve allows"));
    }
    let mut alg = der_tlv(0x06, OID_EC);
    alg.extend(der_tlv(0x06, curve.oid()));
    let mut point = vec![0x04];
    for c in [x, y] {
        point.resize(point.len() + n - c.len(), 0);
        point.extend_from_slice(c);
    }
    Ok(spki(alg, &point))
}

pub fn bit_length(be: &[u8]) -> u32 {
    match be.first() {
        None => 0,
        Some(&b) => ((be.len() - 1) * 8) as u32 + (8 - b.leading_zeros()),
    }
}

/// BCRYPT_RSAKEY_BLOB header followed by exponent and modulus (big-endian).
pub fn rsa_public_blob(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(24 + exponent.len() + modulus.len());
    for w in [
        BCRYPT_RSAPUBLIC_MAGIC,
        bit_length(modulus),
        exponent.len() as u32,
        modulus.len() as u32,
        0, // cbPrime1
        0, // cbPrime2
    ] {
        v.extend_from_slice(&w.to_le_bytes());
    }
    v.extend_from_slice(exponent);
    v.extend_from_slice(modulus);
    v
}

/// BCRYPT_ECCKEY_BLOB header followed by X || Y.
pub fn ecc_public_blob(curve: Curve, x: &[u8], y: &[u8]) -> Vec<u8> {
    let n = curve.coord_len();
    let mut v = Vec::with_capacity(8 + 2 * n);
    v.extend_from_slice(&curve.magic().to_le_bytes());
    v.extend_from_slice(&(n as u32).to_le_bytes());
    for c in [x, y] {
        v.resize(v.len() + n - c.len(), 0);
        v.extend_from_slice(c);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &[u8] = include_bytes!("../tests/fixtures/rsa2048.spki.der");
    const P256: &[u8] = include_bytes!("../tests/fixtures/p256.spki.der");
    const P384: &[u8] = include_bytes!("../tests/fixtures/p384.spki.der");

    #[test]
    fn parses_rsa_2048() {
        let PublicKey::Rsa { modulus, exponent } = parse_spki(RSA).unwrap() else {
            panic!("expected RSA");
        };
        assert_eq!(modulus.len(), 256);
        assert_eq!(bit_length(&modulus), 2048);
        assert_eq!(exponent, [0x01, 0x00, 0x01]);
    }

    #[test]
    fn parses_p256_and_p384() {
        let PublicKey::Ec { curve, x, y } = parse_spki(P256).unwrap() else {
            panic!("expected EC");
        };
        assert_eq!((curve, x.len(), y.len()), (Curve::P256, 32, 32));
        let PublicKey::Ec { curve, x, y } = parse_spki(P384).unwrap() else {
            panic!("expected EC");
        };
        assert_eq!((curve, x.len(), y.len()), (Curve::P384, 48, 48));
    }

    #[test]
    fn rejects_garbage_and_trailing_data() {
        assert!(parse_spki(&[]).is_err());
        assert!(parse_spki(&[0x30, 0x05, 0x01]).is_err());
        let mut padded = RSA.to_vec();
        padded.push(0);
        assert!(parse_spki(&padded).is_err());
    }

    #[test]
    fn rsa_blob_layout() {
        let PublicKey::Rsa { modulus, exponent } = parse_spki(RSA).unwrap() else {
            panic!()
        };
        let b = rsa_public_blob(&modulus, &exponent);
        assert_eq!(&b[0..4], b"RSA1"); // BCRYPT_RSAPUBLIC_MAGIC
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 2048);
        assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 256);
        assert_eq!(&b[16..24], [0u8; 8]);
        assert_eq!(&b[24..27], [1, 0, 1]);
        assert_eq!(&b[27..], &modulus[..]);
    }

    #[test]
    fn ecc_blob_layout() {
        let PublicKey::Ec { curve, x, y } = parse_spki(P256).unwrap() else {
            panic!()
        };
        let b = ecc_public_blob(curve, &x, &y);
        assert_eq!(&b[0..4], b"ECS1"); // BCRYPT_ECDSA_PUBLIC_P256_MAGIC
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 32);
        assert_eq!(b.len(), 8 + 64);
        assert_eq!(&b[8..40], &x[..]);
        assert_eq!(&b[40..], &y[..]);
    }

    #[test]
    fn rebuilt_spki_is_byte_identical_to_openssl_output() {
        let PublicKey::Rsa { modulus, exponent } = parse_spki(RSA).unwrap() else {
            panic!()
        };
        assert_eq!(rsa_spki(&modulus, &exponent), RSA);
        for fixture in [P256, P384] {
            let PublicKey::Ec { curve, x, y } = parse_spki(fixture).unwrap() else {
                panic!()
            };
            assert_eq!(ec_spki(curve, &x, &y).unwrap(), fixture);
        }
    }

    #[test]
    fn spki_builders_handle_edge_values() {
        // JWK values may omit leading zeros; EC coordinates get left-padded.
        let PublicKey::Ec { curve, x, y } = parse_spki(P256).unwrap() else {
            panic!()
        };
        let short_x = strip_leading_zeros(&x);
        assert_eq!(ec_spki(curve, &short_x, &y).unwrap(), P256);
        assert!(ec_spki(curve, &[1; 33], &y).is_err());
        // High bit set needs a 0x00 sign byte; small values stay minimal.
        assert_eq!(der_uint(&[0x80]), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_uint(&[0x00, 0x7F]), [0x02, 0x01, 0x7F]);
        assert_eq!(der_uint(&[]), [0x02, 0x01, 0x00]);
        // Long-form lengths round trip through the parser (2048-bit modulus => 0x82 form).
        assert!(RSA.len() > 255);
    }

    #[test]
    fn bit_length_edges() {
        assert_eq!(bit_length(&[]), 0);
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0x80]), 8);
        assert_eq!(bit_length(&[0x01, 0x00]), 9);
    }
}
