use ct_p521::crossgroup::*;

use elliptic_curve::Field;

#[test]
fn cross_value_proof() {
    let mut rng = rand::rng();
    let a1 = S1::random(&mut rng);
    let a2 = S2::random(&mut rng);
    let asset = [0x6d; 32];
    let h1 = asset_generator1(&asset) + P1::GENERATOR * a1;
    let h2 = asset_generator2(&asset) + P2::GENERATOR * a2;
    let v = 2_099_999_997_690_000u64;
    let r1 = S1::random(&mut rng);
    let r2 = S2::random(&mut rng);
    let st = CrossStatement {
        outpoint: [0x21; 36],
        h1,
        c1: h1 * S1::from(v) + P1::GENERATOR * r1,
        h2,
        c2: h2 * S2::from(v) + P2::GENERATOR * r2,
    };
    let (pf, attempts) = prove(&st, v, &r1, &r2);
    assert!(attempts >= 1);
    assert!(verify(&st, &pf));
    assert_eq!(pf.to_bytes().len(), CrossProof::BYTES);
    assert_eq!(CrossProof::BYTES, 145);
    // A P-521 commitment to v + 1 is rejected even with an honest-looking proof.
    let bad = CrossStatement {
        c2: st.h2 * S2::from(v + 1) + P2::GENERATOR * r2,
        ..st
    };
    let (pf2, _) = prove(&bad, v, &r1, &r2);
    assert!(!verify(&bad, &pf2));
    // The proof is bound to the spent outpoint.
    let other = CrossStatement {
        outpoint: [0x22; 36],
        ..st
    };
    assert!(!verify(&other, &pf));
}

#[test]
fn cross_asset_ring() {
    let mut rng = rand::rng();
    let assets: Vec<[u8; 32]> = (0..5u8).map(|i| [i; 32]).collect();
    let cand: Vec<(P1, P2)> = assets
        .iter()
        .map(|a| (asset_generator1(a), asset_generator2(a)))
        .collect();
    let t = 3;
    let a1 = S1::random(&mut rng);
    let a2 = S2::random(&mut rng);
    let st = AssetRingStatement {
        outpoint: [0x21; 36],
        ca1: cand[t].0 + P1::GENERATOR * a1,
        ca2: cand[t].1 + P2::GENERATOR * a2,
        candidates: cand.clone(),
    };
    let pf = prove_asset(&st, t, &a1, &a2);
    assert!(verify_asset(&st, &pf));
    let other = AssetRingStatement {
        outpoint: [0x22; 36],
        ..st.clone()
    };
    assert!(!verify_asset(&other, &pf));
    // Different assets on the two sides.
    let bad = AssetRingStatement {
        ca2: cand[1].1 + P2::GENERATOR * a2,
        ..st
    };
    let pf = prove_asset(&bad, t, &a1, &a2);
    assert!(!verify_asset(&bad, &pf));
}
