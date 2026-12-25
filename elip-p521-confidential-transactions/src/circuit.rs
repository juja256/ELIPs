//! A tracing Boolean circuit builder.
//!
//! The builder evaluates the circuit while it is being built and counts the gates that a
//! proof system for Boolean circuits pays for.  It never stores the circuit: what we need
//! is the cost of the migration relation and a check that the gadgets compute the right
//! values, and both come out of a single traced evaluation.
//!
//! Every wire is either *public* (known to the verifier, e.g. data on chain) or *secret*
//! (part of the witness).  Gates whose inputs are all public are evaluated for free, and
//! XOR, NOT, and AND with a public input are linear, so they are free as well in
//! VOLE-in-the-head and in every other system that commits to the witness linearly.  The
//! only cost is an AND of two secret wires, which is what [`Ckt::and`] counts.

/// A wire with its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bit {
    /// Public value, known to the verifier.
    Pub(bool),
    /// Secret value, part of the witness.
    Sec(bool),
}

impl Bit {
    #[inline(always)]
    pub fn val(self) -> bool {
        match self {
            Bit::Pub(b) | Bit::Sec(b) => b,
        }
    }
    #[inline(always)]
    pub fn is_pub(self) -> bool {
        matches!(self, Bit::Pub(_))
    }
    pub const ZERO: Bit = Bit::Pub(false);
    pub const ONE: Bit = Bit::Pub(true);
}

/// Gate counters of a traced evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    /// AND gates with two secret inputs: the multiplicative complexity.
    pub and: u64,
    /// XOR gates with two secret inputs (free in most systems, reported for completeness).
    pub xor: u64,
    /// SHA-256 compressions that touched at least one secret wire.
    pub sha256: u64,
    /// AES S-boxes with a secret input.  Each one is also counted in `and`; a VOLE-in-the-head
    /// prover in the FAEST style instead proves it with one GF(2^8) inversion constraint and
    /// 8 committed witness bits.
    pub sbox: u64,
    /// AND gates spent inside those S-boxes.
    pub sbox_and: u64,
    /// Degree-2 assertions `a & b == 0` on secret wires.  They need no committed output
    /// wire, so they add no witness bits (QuickSilver checks them with the AND gates).
    pub checks: u64,
}

impl Cost {
    /// Witness bits of a VOLE-in-the-head proof over GF(2): one per secret AND.
    pub fn witness_bits_boolean(&self) -> u64 {
        self.and
    }
    /// Witness bits when every S-box is proven as one GF(2^8) inversion (FAEST style).
    pub fn witness_bits_faest(&self) -> u64 {
        self.and - self.sbox_and + 8 * self.sbox
    }
    pub fn sub(&self, o: &Cost) -> Cost {
        Cost {
            and: self.and - o.and,
            xor: self.xor - o.xor,
            sha256: self.sha256 - o.sha256,
            sbox: self.sbox - o.sbox,
            sbox_and: self.sbox_and - o.sbox_and,
            checks: self.checks - o.checks,
        }
    }
}

/// The builder.
#[derive(Debug, Default)]
pub struct Ckt {
    pub cost: Cost,
    /// Set to false as soon as an assertion fails; the relation holds iff it stays true.
    ok: bool,
    failures: Vec<&'static str>,
}

impl Ckt {
    pub fn new() -> Self {
        Ckt {
            cost: Cost::default(),
            ok: true,
            failures: Vec::new(),
        }
    }

    pub fn ok(&self) -> bool {
        self.ok
    }

    pub fn failures(&self) -> &[&'static str] {
        &self.failures
    }

    #[inline(always)]
    pub fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Bit::Pub(x), Bit::Pub(y)) => Bit::Pub(x ^ y),
            (Bit::Pub(x), Bit::Sec(y)) | (Bit::Sec(y), Bit::Pub(x)) => Bit::Sec(x ^ y),
            (Bit::Sec(x), Bit::Sec(y)) => {
                self.cost.xor += 1;
                Bit::Sec(x ^ y)
            }
        }
    }

    #[inline(always)]
    pub fn and(&mut self, a: Bit, b: Bit) -> Bit {
        match (a, b) {
            (Bit::Pub(x), Bit::Pub(y)) => Bit::Pub(x & y),
            (Bit::Pub(false), _) | (_, Bit::Pub(false)) => Bit::Pub(false),
            (Bit::Pub(true), s) | (s, Bit::Pub(true)) => s,
            (Bit::Sec(x), Bit::Sec(y)) => {
                self.cost.and += 1;
                Bit::Sec(x & y)
            }
        }
    }

    #[inline(always)]
    pub fn not(&mut self, a: Bit) -> Bit {
        match a {
            Bit::Pub(x) => Bit::Pub(!x),
            Bit::Sec(x) => Bit::Sec(!x),
        }
    }

    #[inline(always)]
    pub fn or(&mut self, a: Bit, b: Bit) -> Bit {
        let na = self.not(a);
        let nb = self.not(b);
        let t = self.and(na, nb);
        self.not(t)
    }

    /// `if s { a } else { b }` with one AND (free when `s` is public, or when `a` and `b`
    /// are public: then it is linear in `s`).
    #[inline(always)]
    pub fn mux(&mut self, s: Bit, a: Bit, b: Bit) -> Bit {
        let d = self.xor(a, b);
        let t = self.and(s, d);
        self.xor(b, t)
    }

    /// Asserts `a == b`.  This is a linear constraint, so it is free.
    pub fn assert_eq(&mut self, a: Bit, b: Bit, what: &'static str) {
        if a.val() != b.val() {
            self.fail(what);
        }
    }

    /// Asserts `a & b == 0`: free unless both are secret, and then a degree-2 check without a
    /// committed output.
    pub fn assert_and_zero(&mut self, a: Bit, b: Bit, what: &'static str) {
        if !a.is_pub() && !b.is_pub() {
            self.cost.checks += 1;
        }
        if a.val() && b.val() {
            self.fail(what);
        }
    }

    pub fn assert_zero(&mut self, a: Bit, what: &'static str) {
        if a.val() {
            self.fail(what);
        }
    }

    pub fn fail(&mut self, what: &'static str) {
        if self.ok || !self.failures.contains(&what) {
            self.failures.push(what);
        }
        self.ok = false;
    }

    /// Witness input.
    pub fn secret_bits(&mut self, bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| Byte::secret(b)).collect()
    }

    /// Public input.
    pub fn public_bits(&mut self, bytes: &[u8]) -> Vec<Byte> {
        bytes.iter().map(|&b| Byte::public(b)).collect()
    }

    /// OR of all bits (`n - 1` ANDs on secret inputs).
    pub fn any(&mut self, bits: &[Bit]) -> Bit {
        let mut acc = Bit::ZERO;
        for &b in bits {
            acc = self.or(acc, b);
        }
        acc
    }
}

/// A byte, bit 0 is the least significant bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Byte(pub [Bit; 8]);

impl Byte {
    pub fn public(v: u8) -> Byte {
        Byte(std::array::from_fn(|i| Bit::Pub((v >> i) & 1 == 1)))
    }
    pub fn secret(v: u8) -> Byte {
        Byte(std::array::from_fn(|i| Bit::Sec((v >> i) & 1 == 1)))
    }
    pub fn val(&self) -> u8 {
        self.0
            .iter()
            .enumerate()
            .fold(0u8, |acc, (i, b)| acc | ((b.val() as u8) << i))
    }
    pub fn xor(c: &mut Ckt, a: Byte, b: Byte) -> Byte {
        Byte(std::array::from_fn(|i| c.xor(a.0[i], b.0[i])))
    }
}

pub fn bytes_val(v: &[Byte]) -> Vec<u8> {
    v.iter().map(|b| b.val()).collect()
}

pub fn xor_bytes(c: &mut Ckt, a: &[Byte], b: &[Byte]) -> Vec<Byte> {
    a.iter().zip(b).map(|(x, y)| Byte::xor(c, *x, *y)).collect()
}

/// Asserts equality of two byte strings (free).
pub fn assert_bytes_eq(c: &mut Ckt, a: &[Byte], b: &[Byte], what: &'static str) {
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(b) {
        for i in 0..8 {
            c.assert_eq(x.0[i], y.0[i], what);
        }
    }
}

/// Bits of `bytes` as one flat vector (little-endian within each byte).
pub fn flatten(bytes: &[Byte]) -> Vec<Bit> {
    bytes.iter().flat_map(|b| b.0).collect()
}
