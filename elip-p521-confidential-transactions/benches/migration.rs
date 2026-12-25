use criterion::{Criterion, criterion_group, criterion_main};
use ct_p521::bmrp::{self, Opening};
use ct_p521::circuit::Ckt;
use ct_p521::curve::P521;
use ct_p521::genrand::Kind;
use ct_p521::migration::*;
use ct_p521::reenc;
use std::hint::black_box;

const LBTC: [u8; 32] = [0x6d; 32];

fn witness(c: &mut Criterion) {
    let mut g = c.benchmark_group("reenc_witness");
    g.sample_size(10);
    for (name, st, nonce, v) in [
        ("secp256k1_rfc6979", {
            let o = liquid_output(123_456, LBTC);
            (o.statement(), o.nonce, o.v())
        }),
        ("secp256k1_kmac", {
            let o = liquid_output_kmac(123_456, LBTC);
            (o.statement(), o.nonce, o.v())
        }),
        ("p521_kmac", {
            let o = p521_output(123_456, LBTC);
            (o.statement(), o.nonce, o.v())
        }),
    ]
    .map(|(n, (s, k, v))| (n, s, k, v))
    {
        g.bench_function(name, |b| {
            b.iter(|| {
                let mut ck = Ckt::new();
                reenc::reenc_circuit(&mut ck, &st, &nonce, v);
                black_box(ck.ok())
            })
        });
    }
    g.finish();
}

fn rangeproof(c: &mut Criterion) {
    let mut g = c.benchmark_group("rangeproof_p521");
    g.sample_size(10);
    let o = p521_output(123_456, LBTC);
    let msg = [LBTC.to_vec(), o.sigma.to_vec()];
    let op = Opening::<P521> {
        value: o.value,
        min_value: 1,
        min_bits: 52,
        blind: o.blind,
        nonce: o.nonce,
        message: &msg,
        extra: &SCRIPT,
    };
    g.bench_function("sign", |b| {
        b.iter(|| bmrp::sign::<P521>(Kind::Kmac128, &op, &o.commitment, &o.gen_h))
    });
    g.bench_function("verify", |b| {
        b.iter(|| bmrp::verify::<P521>(&o.proof, &o.commitment, &o.gen_h, &SCRIPT))
    });
    g.bench_function("rewind", |b| {
        b.iter(|| bmrp::rewind::<P521>(Kind::Kmac128, &o.proof, &o.commitment, &o.gen_h, &o.nonce, &SCRIPT))
    });
    g.finish();
}

criterion_group!(benches, witness, rangeproof);
criterion_main!(benches);
