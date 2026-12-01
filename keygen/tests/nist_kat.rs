//! Known-answer tests: the backend's seeded keygen must reproduce NIST's
//! ACVP keyGen vectors exactly. Registered roots commit to keygen output, so
//! a dependency upgrade that changes it must fail here.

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
