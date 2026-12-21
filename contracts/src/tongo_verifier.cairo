use core::ec::{EcPoint, EcPointTrait, EcStateTrait, NonZeroEcPoint, stark_curve};
use core::poseidon::poseidon_hash_span;
use super::interfaces::PubKey;
use super::schnorr::STARK_CURVE_ORDER;
use super::tongo_types::{
    Audit, BitProof, CipherBalance, InputsAudit, InputsFund, InputsRagequit, InputsRollOver,
    InputsTransfer, InputsWithdraw, ProofOfFund, ProofOfRagequit, ProofOfRollOver, ProofOfTransfer,
    ProofOfWithdraw, Range, StarkPoint,
};

pub const SECONDARY_GEN_X: felt252 =
    627088272801405713560985229077786158610581355215145837257248988047835443922;
pub const SECONDARY_GEN_Y: felt252 =
    962306405833205337611861169387935900858447421343428280515103558221889311122;

pub fn gen_point() -> NonZeroEcPoint {
    EcPointTrait::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).expect('gen')
}

pub fn secondary_gen_point() -> NonZeroEcPoint {
    EcPointTrait::new_nz(SECONDARY_GEN_X, SECONDARY_GEN_Y).expect('gen2')
}

pub fn to_nz_point(p: StarkPoint) -> NonZeroEcPoint {
    EcPointTrait::new_nz(p.x, p.y).expect('point')
}

pub fn pubkey_to_nz(p: PubKey) -> NonZeroEcPoint {
    EcPointTrait::new_nz(p.x, p.y).expect('pubkey')
}

pub fn nz_to_stark(p: NonZeroEcPoint) -> StarkPoint {
    let (x, y) = p.coordinates();
    StarkPoint { x, y }
}

pub fn ec_eq(a: EcPoint, b: EcPoint) -> bool {
    let a_opt: Option<NonZeroEcPoint> = a.try_into();
    let b_opt: Option<NonZeroEcPoint> = b.try_into();
    match (a_opt, b_opt) {
        (Option::Some(pa), Option::Some(pb)) => pa.coordinates() == pb.coordinates(),
        (Option::None, Option::None) => true,
        _ => false,
    }
}

pub fn assert_scalar_in_order(s: felt252) {
    let v: u256 = s.into();
    assert(v < STARK_CURVE_ORDER, 'scalar');
}

pub fn reduce_mod_order(x: felt252) -> felt252 {
    let v: u256 = x.into();
    let r = v % STARK_CURVE_ORDER;
    r.try_into().expect('order')
}

pub fn sub_mod_order(lhs: felt252, rhs: felt252) -> felt252 {
    let a: u256 = lhs.into();
    let b: u256 = rhs.into();
    assert(a < STARK_CURVE_ORDER && b < STARK_CURVE_ORDER, 'scalar');
    let res = if a >= b {
        a - b
    } else {
        STARK_CURVE_ORDER - (b - a)
    };
    res.try_into().expect('order')
}

pub fn compute_challenge(prefix: felt252, commitments: Span<StarkPoint>) -> felt252 {
    let mut data: Array<felt252> = array![prefix];
    let mut i = 0;
    while i < commitments.len() {
        let p = *commitments.at(i);
        data.append(p.x);
        data.append(p.y);
        i += 1;
    };
    let c = reduce_mod_order(poseidon_hash_span(data.span()));
    assert(c != 0, 'challenge');
    c
}

pub fn create_cipher_balance(y: PubKey, amount: u128, random: felt252) -> CipherBalance {
    assert(random != 0, 'rand');
    let y_nz = pubkey_to_nz(y);
    let g = gen_point();
    let mut l_state = EcStateTrait::init();
    if amount > 0 {
        l_state.add_mul(amount.into(), g);
    }
    l_state.add_mul(random, y_nz);
    let l_nz: NonZeroEcPoint = l_state.finalize().try_into().expect('cipher');
    let mut r_state = EcStateTrait::init();
    r_state.add_mul(random, g);
    let r_nz: NonZeroEcPoint = r_state.finalize().try_into().expect('cipher');
    CipherBalance { L: nz_to_stark(l_nz), R: nz_to_stark(r_nz) }
}

pub fn cipher_add(a: CipherBalance, b: CipherBalance) -> CipherBalance {
    let mut l = EcStateTrait::init();
    l.add(to_nz_point(a.L));
    l.add(to_nz_point(b.L));
    let mut r = EcStateTrait::init();
    r.add(to_nz_point(a.R));
    r.add(to_nz_point(b.R));
    let l_nz: NonZeroEcPoint = l.finalize().try_into().expect('cipher');
    let r_nz: NonZeroEcPoint = r.finalize().try_into().expect('cipher');
    CipherBalance { L: nz_to_stark(l_nz), R: nz_to_stark(r_nz) }
}

pub fn cipher_sub(a: CipherBalance, b: CipherBalance) -> CipherBalance {
    let mut l = EcStateTrait::init();
    l.add(to_nz_point(a.L));
    l.sub(to_nz_point(b.L));
    let mut r = EcStateTrait::init();
    r.add(to_nz_point(a.R));
    r.sub(to_nz_point(b.R));
    let l_nz: NonZeroEcPoint = l.finalize().try_into().expect('cipher');
    let r_nz: NonZeroEcPoint = r.finalize().try_into().expect('cipher');
    CipherBalance { L: nz_to_stark(l_nz), R: nz_to_stark(r_nz) }
}

fn verify_poe(y: NonZeroEcPoint, g: NonZeroEcPoint, a: NonZeroEcPoint, c: felt252, s: felt252) {
    assert_scalar_in_order(c);
    assert_scalar_in_order(s);
    let mut lhs = EcStateTrait::init();
    lhs.add_mul(s, g);
    let mut rhs = EcStateTrait::init();
    rhs.add(a);
    rhs.add_mul(c, y);
    assert(ec_eq(lhs.finalize(), rhs.finalize()), 'poe');
}

fn verify_poe_ec(y: EcPoint, g: NonZeroEcPoint, a: NonZeroEcPoint, c: felt252, s: felt252) {
    assert_scalar_in_order(c);
    assert_scalar_in_order(s);
    let mut lhs = EcStateTrait::init();
    lhs.add_mul(s, g);
    let mut rhs = EcStateTrait::init();
    rhs.add(a);
    let y_opt: Option<NonZeroEcPoint> = y.try_into();
    match y_opt {
        Option::Some(ynz) => { rhs.add_mul(c, ynz); },
        Option::None => {},
    }
    assert(ec_eq(lhs.finalize(), rhs.finalize()), 'poe');
}

fn verify_poe2(
    y: EcPoint,
    g1: NonZeroEcPoint,
    g2: NonZeroEcPoint,
    a: NonZeroEcPoint,
    c: felt252,
    s1: felt252,
    s2: felt252,
) {
    assert_scalar_in_order(c);
    assert_scalar_in_order(s1);
    assert_scalar_in_order(s2);
    let mut lhs = EcStateTrait::init();
    lhs.add_mul(s1, g1);
    lhs.add_mul(s2, g2);
    let mut rhs = EcStateTrait::init();
    rhs.add(a);
    let y_opt: Option<NonZeroEcPoint> = y.try_into();
    match y_opt {
        Option::Some(ynz) => { rhs.add_mul(c, ynz); },
        Option::None => {},
    }
    assert(ec_eq(lhs.finalize(), rhs.finalize()), 'poe2');
}

fn verify_elgamal(
    l: NonZeroEcPoint,
    r: NonZeroEcPoint,
    g: NonZeroEcPoint,
    y: NonZeroEcPoint,
    al: NonZeroEcPoint,
    ar: NonZeroEcPoint,
    c: felt252,
    sb: felt252,
    sr: felt252,
) {
    verify_poe(r, g, ar, c, sr);
    verify_poe2(l.into(), g, y, al, c, sb, sr);
}

fn verify_same_encrypt_unknown_random(
    l1: EcPoint,
    r1: NonZeroEcPoint,
    l2: NonZeroEcPoint,
    r2: NonZeroEcPoint,
    g: NonZeroEcPoint,
    y1: NonZeroEcPoint,
    y2: NonZeroEcPoint,
    ax: NonZeroEcPoint,
    al1: NonZeroEcPoint,
    al2: NonZeroEcPoint,
    ar2: NonZeroEcPoint,
    c: felt252,
    sb: felt252,
    sx: felt252,
    sr2: felt252,
) {
    verify_poe(y1, g, ax, c, sx);
    verify_poe2(l1, g, r1, al1, c, sb, sx);
    verify_elgamal(l2, r2, g, y2, al2, ar2, c, sb, sr2);
}

fn verify_bit(
    v: StarkPoint, g1: NonZeroEcPoint, g2: NonZeroEcPoint, bit_proof: BitProof, prefix: felt252,
) {
    let v_nz = to_nz_point(v);
    let a0 = to_nz_point(bit_proof.A0);
    let a1 = to_nz_point(bit_proof.A1);
    let c = compute_challenge(prefix, array![v, bit_proof.A0, bit_proof.A1].span());
    let c1 = sub_mod_order(c, bit_proof.c0);
    verify_poe(v_nz, g2, a0, bit_proof.c0, bit_proof.s0);
    let mut v1_state = EcStateTrait::init();
    v1_state.add(v_nz);
    v1_state.sub(g1);
    verify_poe_ec(v1_state.finalize(), g2, a1, c1, bit_proof.s1);
}

fn verify_range(range: Range, bit_size: u32, initial_prefix: felt252) -> EcPoint {
    assert(range.commitments.len() == bit_size && range.proofs.len() == bit_size, 'range len');
    let g1 = gen_point();
    let g2 = secondary_gen_point();
    let mut total = EcStateTrait::init();
    let mut i: u32 = 0;
    let mut pow: felt252 = 1;
    while i < bit_size {
        let v = *range.commitments.at(i);
        let bp = *range.proofs.at(i);
        verify_bit(v, g1, g2, bp, initial_prefix + i.into());
        total.add_mul(pow, to_nz_point(v));
        pow = pow * 2;
        i += 1;
    };
    total.finalize()
}

fn prefix_with_tag<T, +Serde<T>>(tag: felt252, inputs: @T) -> felt252 {
    let mut data: Array<felt252> = array![tag];
    inputs.serialize(ref data);
    poseidon_hash_span(data.span())
}

#[inline(never)]
pub fn verify_fund(inputs: InputsFund, proof: ProofOfFund) {
    let prefix = prefix_with_tag('fund', @inputs);
    let c = compute_challenge(prefix, array![proof.Ax].span());
    verify_poe(pubkey_to_nz(inputs.y), gen_point(), to_nz_point(proof.Ax), c, proof.sx);
}

#[inline(never)]
pub fn verify_rollover(inputs: InputsRollOver, proof: ProofOfRollOver) {
    let prefix = prefix_with_tag('rollover', @inputs);
    let c = compute_challenge(prefix, array![proof.Ax].span());
    verify_poe(pubkey_to_nz(inputs.y), gen_point(), to_nz_point(proof.Ax), c, proof.sx);
}

#[inline(never)]
pub fn verify_audit(inputs: InputsAudit, audit: Audit) {
    let p = audit.proof;
    let prefix = prefix_with_tag('audit', @inputs);
    let c = compute_challenge(prefix, array![p.Ax, p.AL0, p.AL1, p.AR1].span());
    let l0: EcPoint = to_nz_point(inputs.storedBalance.L).into();
    verify_same_encrypt_unknown_random(
        l0,
        to_nz_point(inputs.storedBalance.R),
        to_nz_point(inputs.auditedBalance.L),
        to_nz_point(inputs.auditedBalance.R),
        gen_point(),
        pubkey_to_nz(inputs.y),
        pubkey_to_nz(inputs.auditorPubKey),
        to_nz_point(p.Ax),
        to_nz_point(p.AL0),
        to_nz_point(p.AL1),
        to_nz_point(p.AR1),
        c,
        p.sb,
        p.sx,
        p.sr,
    );
}

#[inline(never)]
pub fn verify_withdraw(inputs: InputsWithdraw, proof: ProofOfWithdraw) {
    let prefix = prefix_with_tag('withdraw', @inputs);
    let c = compute_challenge(prefix, array![proof.A_x, proof.A_r, proof.A, proof.A_v].span());
    let g = gen_point();
    let h = secondary_gen_point();
    let mut l0_state = EcStateTrait::init();
    l0_state.add(to_nz_point(inputs.currentBalance.L));
    if inputs.amount > 0 {
        let mut g_amt = EcStateTrait::init();
        g_amt.add_mul(inputs.amount.into(), g);
        let g_amt_nz: NonZeroEcPoint = g_amt.finalize().try_into().expect('amt');
        l0_state.sub(g_amt_nz);
    }
    let v_proof = verify_range(proof.range, inputs.bit_size, prefix);
    let v = to_nz_point(inputs.auxiliarCipher.L);
    assert(ec_eq(v.into(), v_proof), 'range');
    verify_same_encrypt_unknown_random(
        l0_state.finalize(),
        to_nz_point(inputs.currentBalance.R),
        v,
        to_nz_point(inputs.auxiliarCipher.R),
        g,
        pubkey_to_nz(inputs.y),
        h,
        to_nz_point(proof.A_x),
        to_nz_point(proof.A),
        to_nz_point(proof.A_v),
        to_nz_point(proof.A_r),
        c,
        proof.sb,
        proof.sx,
        proof.sr,
    );
}

#[inline(never)]
pub fn verify_ragequit(inputs: InputsRagequit, proof: ProofOfRagequit) {
    let prefix = prefix_with_tag('ragequit', @inputs);
    let c = compute_challenge(prefix, array![proof.Ax, proof.AR].span());
    let g = gen_point();
    verify_poe(pubkey_to_nz(inputs.y), g, to_nz_point(proof.Ax), c, proof.sx);
    let mut l_state = EcStateTrait::init();
    l_state.add(to_nz_point(inputs.currentBalance.L));
    if inputs.amount > 0 {
        let mut g_amt = EcStateTrait::init();
        g_amt.add_mul(inputs.amount.into(), g);
        let g_amt_nz: NonZeroEcPoint = g_amt.finalize().try_into().expect('amt');
        l_state.sub(g_amt_nz);
    }
    verify_poe_ec(
        l_state.finalize(),
        to_nz_point(inputs.currentBalance.R),
        to_nz_point(proof.AR),
        c,
        proof.sx,
    );
}

#[inline(never)]
pub fn verify_transfer(inputs: InputsTransfer, proof: ProofOfTransfer) {
    let prefix = prefix_with_tag('transfer', @inputs);
    let c = compute_challenge(
        prefix,
        array![
            proof.A_x,
            proof.A_r,
            proof.A_r2,
            proof.A_b,
            proof.A_b2,
            proof.A_v,
            proof.A_v2,
            proof.A_bar,
        ]
            .span(),
    );
    let g = gen_point();
    let h = secondary_gen_point();
    let from = pubkey_to_nz(inputs.from);
    let to = pubkey_to_nz(inputs.to);
    let a_x = to_nz_point(proof.A_x);
    let a_r = to_nz_point(proof.A_r);
    verify_poe(from, g, a_x, c, proof.s_x);
    let l_self = to_nz_point(inputs.transferBalanceSelf.L);
    let r_self = to_nz_point(inputs.transferBalanceSelf.R);
    let l_bar = to_nz_point(inputs.transferBalance.L);
    let r_bar = to_nz_point(inputs.transferBalance.R);
    verify_elgamal(l_self, r_self, g, from, to_nz_point(proof.A_b), a_r, c, proof.s_b, proof.s_r);
    verify_elgamal(l_bar, r_bar, g, to, to_nz_point(proof.A_bar), a_r, c, proof.s_b, proof.s_r);
    let v_proof = verify_range(proof.range, inputs.bit_size, prefix);
    let v = to_nz_point(inputs.auxiliarCipher.L);
    assert(ec_eq(v.into(), v_proof), 'range1');
    verify_elgamal(
        v,
        to_nz_point(inputs.auxiliarCipher.R),
        g,
        h,
        to_nz_point(proof.A_v),
        a_r,
        c,
        proof.s_b,
        proof.s_r,
    );
    let rem = cipher_sub(inputs.currentBalance, inputs.transferBalanceSelf);
    let v2_proof = verify_range(proof.range2, inputs.bit_size, prefix);
    let v2 = to_nz_point(inputs.auxiliarCipher2.L);
    assert(ec_eq(v2.into(), v2_proof), 'range2');
    verify_same_encrypt_unknown_random(
        to_nz_point(rem.L).into(),
        to_nz_point(rem.R),
        v2,
        to_nz_point(inputs.auxiliarCipher2.R),
        g,
        from,
        h,
        a_x,
        to_nz_point(proof.A_b2),
        to_nz_point(proof.A_v2),
        to_nz_point(proof.A_r2),
        c,
        proof.s_b2,
        proof.s_x,
        proof.s_r2,
    );
}
