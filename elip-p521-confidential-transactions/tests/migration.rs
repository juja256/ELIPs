use ct_p521::migration::*;

const LBTC: [u8; 32] = [0x6d; 32];

#[test]
fn secp_into_p521() {
    let ins = [liquid_output(70_000, LBTC), liquid_output_kmac(50_000, LBTC)];
    let outs = [p521_output(100_000, LBTC), p521_output(19_000, LBTC)];
    let (cost, ok) = migrate_secp(&ins, &outs, 1_000);
    assert!(ok);
    assert!(cost.and > 0);
    assert!(!migrate_secp(&ins, &outs, 999).1, "inflation by one unit accepted");
}

#[test]
fn p521_into_p521() {
    let ins = [p521_output(1_000, LBTC)];
    let outs = [p521_output(900, LBTC)];
    assert!(migrate_p521(&ins, &outs, 100).1);
    assert!(!migrate_p521(&ins, &outs, 99).1);
}
