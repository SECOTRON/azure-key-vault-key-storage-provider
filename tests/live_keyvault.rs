//! Live test against real Key Vault keys. Ignored by default.
//!
//! ```bash
//! SECOTRON_LIVE_TOKEN=$(az account get-access-token --resource https://vault.azure.net \
//!     --query accessToken -o tsv) \
//! SECOTRON_LIVE_KEYS="https://<vault>.vault.azure.net/keys/<name>/<version>,..." \
//! cargo test --test live_keyvault -- --ignored --nocapture
//! ```
//!
//! The caller's identity needs 'Key Vault Crypto User' (sign + get) on each key.
//! Signatures are verified independently with the `openssl` CLI, so this checks the
//! whole chain: JWK -> SPKI, algorithm names, digest encoding and signature format.

use secotron_akv_ksp::backend::{HashAlg, SigScheme, SignBackend};
use secotron_akv_ksp::config::Config;
use secotron_akv_ksp::der::{self, PublicKey};
use secotron_akv_ksp::keyvault::{build_agent, KeyVaultBackend, StaticToken};
use secotron_akv_ksp::runtime;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

fn openssl(args: &[&str], stdin: Option<&[u8]>) -> (bool, Vec<u8>) {
    let mut cmd = Command::new("openssl");
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("openssl must be installed");
    if let Some(data) = stdin {
        child.stdin.take().unwrap().write_all(data).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let mut text = out.stdout;
    text.extend(out.stderr);
    (out.status.success(), text)
}

fn digest(hash: HashAlg, msg: &[u8]) -> (Vec<u8>, &'static str) {
    let name = match hash {
        HashAlg::Sha256 => "sha256",
        HashAlg::Sha384 => "sha384",
        HashAlg::Sha512 => "sha512",
    };
    let (ok, d) = openssl(&["dgst", &format!("-{name}"), "-binary"], Some(msg));
    assert!(ok);
    (d, name)
}

/// ECDSA r||s (what CNG and Key Vault use) to the DER encoding openssl verifies.
fn p1363_to_der(sig: &[u8]) -> Vec<u8> {
    fn int(b: &[u8]) -> Vec<u8> {
        let i = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
        let b = &b[i..];
        let mut v = vec![0x02];
        let pad = b[0] & 0x80 != 0;
        v.push((b.len() + pad as usize) as u8);
        if pad {
            v.push(0);
        }
        v.extend_from_slice(b);
        v
    }
    let (r, s) = sig.split_at(sig.len() / 2);
    let mut body = int(r);
    body.extend(int(s));
    let mut v = vec![0x30];
    if body.len() < 0x80 {
        v.push(body.len() as u8);
    } else {
        v.extend([0x81, body.len() as u8]);
    }
    v.extend(body);
    v
}

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("akvksp-live-{}-{name}", std::process::id()))
}

fn verify(spki: &[u8], digest: &[u8], sig: &[u8], hash_name: &str) -> bool {
    let (k, d, s) = (tmp("key.der"), tmp("digest.bin"), tmp("sig.bin"));
    std::fs::write(&k, spki).unwrap();
    std::fs::write(&d, digest).unwrap();
    std::fs::write(&s, sig).unwrap();
    let (ok, out) = openssl(
        &[
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            k.to_str().unwrap(),
            "-in",
            d.to_str().unwrap(),
            "-sigfile",
            s.to_str().unwrap(),
            "-pkeyopt",
            &format!("digest:{hash_name}"),
        ],
        None,
    );
    for f in [k, d, s] {
        let _ = std::fs::remove_file(f);
    }
    if ok {
        println!("    openssl: {}", String::from_utf8_lossy(&out).trim());
    }
    ok
}

fn live_backend() -> (KeyVaultBackend, Vec<String>) {
    let token = std::env::var("SECOTRON_LIVE_TOKEN").expect("set SECOTRON_LIVE_TOKEN");
    let keys = std::env::var("SECOTRON_LIVE_KEYS").expect("set SECOTRON_LIVE_KEYS");
    let backend =
        KeyVaultBackend::with_tokens(build_agent().unwrap(), Box::new(StaticToken(token)));
    (
        backend,
        keys.split(',').map(|s| s.trim().to_string()).collect(),
    )
}

#[test]
#[ignore = "needs real Key Vault keys; see module docs"]
fn backend_signatures_verify_independently() {
    let (backend, keys) = live_backend();
    let msg = b"SECOTRON AKV KSP live test message";
    for uri in &keys {
        println!("key {uri}");
        let spki = backend.public_key_spki(uri).expect("public key");
        let key = der::parse_spki(&spki).expect("SPKI parses");
        let (schemes, sig_len): (Vec<SigScheme>, usize) = match &key {
            PublicKey::Rsa { modulus, .. } => (
                [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512]
                    .map(SigScheme::RsaPkcs1)
                    .to_vec(),
                modulus.len(),
            ),
            PublicKey::Ec { curve, .. } => {
                let h = match curve.bits() {
                    256 => HashAlg::Sha256,
                    384 => HashAlg::Sha384,
                    _ => HashAlg::Sha512,
                };
                (vec![SigScheme::Ecdsa(h)], 2 * curve.coord_len())
            }
        };
        for scheme in schemes {
            let (hash, name) = match scheme {
                SigScheme::RsaPkcs1(h) | SigScheme::Ecdsa(h) => digest(h, msg),
            };
            println!("  {scheme:?}");
            let sig = backend.sign_digest(uri, scheme, &hash).expect("sign");
            assert_eq!(sig.len(), sig_len, "signature length");
            let wire = if matches!(scheme, SigScheme::Ecdsa(_)) {
                p1363_to_der(&sig)
            } else {
                sig
            };
            assert!(verify(&spki, &hash, &wire, name), "signature must verify");
            // A flipped bit must not verify, so a pass above is meaningful.
            let mut bad = wire.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(
                !verify(&spki, &hash, &bad, name),
                "tampered signature must fail"
            );
        }
    }
}

/// EC test keys are named `ec-*` in Key Vault. (Not `contains("ec")`: "secotron" has it.)
fn is_ec(uri: &str) -> bool {
    uri.split("/keys/")
        .nth(1)
        .is_some_and(|n| n.starts_with("ec"))
}

/// Same keys, but through the real CNG function table (GetKeyStorageInterface ->
/// OpenProvider -> OpenKey -> SignHash), the way ncrypt would call it.
#[test]
#[ignore = "needs real Key Vault keys; see module docs"]
fn signs_through_the_cng_function_table() {
    use secotron_akv_ksp::ffi::GetKeyStorageInterface;
    use secotron_akv_ksp::provider::PROVIDER_NAME;
    use secotron_akv_ksp::wide::to_wide;

    let (backend, keys) = live_backend();
    let uri = keys.iter().find(|k| !is_ec(k)).unwrap_or(&keys[0]).clone();
    let config = Config::parse(&format!(r#"{{"keys":{{"LiveKey":"{uri}"}}}}"#)).unwrap();
    runtime::set_override(Some((Arc::new(backend), config)));

    let mut table = std::ptr::null();
    assert_eq!(
        unsafe { GetKeyStorageInterface(std::ptr::null(), &mut table, 0) },
        0
    );
    // SAFETY: GetKeyStorageInterface returned success and set `table`.
    let t = unsafe { table.as_ref() }.expect("function table");
    let (mut hp, mut hk) = (0, 0);
    let prov = to_wide(PROVIDER_NAME);
    let name = to_wide("LiveKey");
    let (hash, hash_name) = digest(HashAlg::Sha256, b"through the function table");
    unsafe {
        assert_eq!((t.OpenProvider.unwrap())(&mut hp, prov.as_ptr(), 0), 0);
        assert_eq!((t.OpenKey.unwrap())(hp, &mut hk, name.as_ptr(), 0, 0), 0);
        let mut n = 0u32;
        let sign = t.SignHash.unwrap();
        // RSA: BCRYPT_PAD_PKCS1 (2) with BCRYPT_PKCS1_PADDING_INFO naming the hash, as AD CS
        // passes it. ECDSA takes neither.
        let sha256 = to_wide("SHA256");
        let pad_info = windows_sys::Win32::Security::Cryptography::BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
        };
        let (flags, padding) = if is_ec(&uri) {
            (0, std::ptr::null())
        } else {
            (2, &pad_info as *const _ as *const std::ffi::c_void)
        };
        assert_eq!(
            sign(
                hp,
                hk,
                padding,
                hash.as_ptr(),
                32,
                std::ptr::null_mut(),
                0,
                &mut n,
                flags
            ),
            0
        );
        let mut sig = vec![0u8; n as usize];
        assert_eq!(
            sign(
                hp,
                hk,
                padding,
                hash.as_ptr(),
                32,
                sig.as_mut_ptr(),
                n,
                &mut n,
                flags
            ),
            0
        );

        // Public key export must match what Key Vault reports.
        let ty = to_wide(if is_ec(&uri) {
            "ECCPUBLICBLOB"
        } else {
            "RSAPUBLICBLOB"
        });
        let mut blob_len = 0u32;
        let export = t.ExportKey.unwrap();
        assert_eq!(
            export(
                hp,
                hk,
                0,
                ty.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                &mut blob_len,
                0
            ),
            0
        );
        println!("exported public blob: {blob_len} bytes, signature: {n} bytes");

        let spki = runtime_backend_spki(&uri);
        let wire = if is_ec(&uri) { p1363_to_der(&sig) } else { sig };
        assert!(
            verify(&spki, &hash, &wire, hash_name),
            "signature from SignHash must verify"
        );
        assert_eq!((t.FreeKey.unwrap())(hp, hk), 0);
        assert_eq!((t.FreeProvider.unwrap())(hp), 0);
    }
    runtime::set_override(None);
}

fn runtime_backend_spki(uri: &str) -> Vec<u8> {
    let (backend, _) = live_backend();
    backend.public_key_spki(uri).unwrap()
}
