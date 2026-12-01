//! Known-answer tests: the backend's seeded keygen must reproduce NIST's
//! ACVP keyGen vectors exactly. Registered roots commit to keygen output, so
//! a dependency upgrade that changes it must fail here.
//!
//! Falcon has no NIST seeded-keygen vectors yet (FIPS 206 is not final), so
//! its IDs are pinned to `fn-dsa` 0.4.0 by a regression vector instead.

use {
    pq_key_registry_interface::scheme::SchemeId,
    pq_key_registry_keygen::backend::{RustCryptoBackend, SignatureBackend},
    serde::Deserialize,
};

#[derive(Deserialize)]
struct Vector {
    scheme_id: String,
    parameter_set: String,
    tc_id: u32,
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
struct Fixture {
    vectors: Vec<Vector>,
}

#[test]
fn keygen_matches_nist_acvp() {
    let fixture: Fixture = serde_json::from_str(include_str!("kat/nist_acvp_keygen.json")).unwrap();
    let mut covered = Vec::new();
    for v in &fixture.vectors {
        let id = u16::from_str_radix(v.scheme_id.trim_start_matches("0x"), 16).unwrap();
        let scheme = SchemeId::from_u16(id).unwrap();
        let seed = hex::decode(&v.seed).unwrap();
        assert_eq!(seed.len(), scheme.keygen_seed_len(), "{}", v.parameter_set);
        let kp = RustCryptoBackend.keypair_from_seed(scheme, &seed).unwrap();
        assert_eq!(
            hex::encode(&kp.public_key),
            v.pk,
            "{} tcId {}",
            v.parameter_set,
            v.tc_id
        );
        covered.push(scheme);
    }
    // Every ML-DSA and SLH-DSA scheme ID has at least one NIST vector.
    for s in SchemeId::ALL {
        if !matches!(s, SchemeId::Falcon512 | SchemeId::Falcon1024) {
            assert!(covered.contains(&s), "no NIST vector for {s:?}");
        }
    }
}

/// `SHA-256(pk)` for seed `00 01 .. 1f`, produced by `fn-dsa` 0.4.0. If this
/// changes, existing Falcon keys can no longer be re-derived: keep the old
/// behavior for these IDs and give the new behavior a new scheme ID.
#[test]
fn falcon_keygen_regression() {
    use sha2::{Digest, Sha256};
    let seed: Vec<u8> = (0..32u8).collect();
    for (scheme, expected) in [
        (
            SchemeId::Falcon512,
            "79fbc1392b2e22a8a49c6ab0361e20d93fe5e13aa31d5883d83c6332c620f9e1",
        ),
        (
            SchemeId::Falcon1024,
            "d906bf650e43099c4b8df42ac6939ac032cef35cce726e2ca71004af994a60c4",
        ),
    ] {
        let pk = RustCryptoBackend
            .keypair_from_seed(scheme, &seed)
            .unwrap()
            .public_key;
        assert_eq!(hex::encode(Sha256::digest(&pk)), expected, "{scheme:?}");
    }
}
