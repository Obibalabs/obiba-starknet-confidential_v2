use core::ec::{EcPoint, EcPointTrait, EcStateTrait, NonZeroEcPoint, stark_curve};
use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;

pub const STARK_CURVE_ORDER: u256 =
    0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f;

pub fn validate_stark_point(x: felt252, y: felt252) -> NonZeroEcPoint {
    EcPointTrait::new_nz(x, y).expect('point')
}

#[inline(never)]
pub fn verify_key_possession(
    chain_id: felt252,
    gateway: ContractAddress,
    account: ContractAddress,
    nonce: u64,
    pub_x: felt252,
    pub_y: felt252,
    r_x: felt252,
    r_y: felt252,
    s: felt252,
) {
    let s_u256: u256 = s.into();
    assert(s_u256 > 0 && s_u256 < STARK_CURVE_ORDER, 'pop');
    let pk = validate_stark_point(pub_x, pub_y);
    let r_pt = validate_stark_point(r_x, r_y);
    let gen = EcPointTrait::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).expect('gen');
    let e = poseidon_hash_span(
        array![
            'OBIBA_POP_V2',
            chain_id,
            gateway.into(),
            account.into(),
            nonce.into(),
            pub_x,
            pub_y,
            r_x,
            r_y,
        ]
            .span(),
    );
    let mut lhs = EcStateTrait::init();
    lhs.add_mul(s, gen);
    let mut rhs = EcStateTrait::init();
    rhs.add(r_pt);
    rhs.add_mul(e, pk);
    let lhs_pt: EcPoint = lhs.finalize();
    let rhs_pt: EcPoint = rhs.finalize();
    let lhs_nz: NonZeroEcPoint = lhs_pt.try_into().expect('pop');
    let rhs_nz: NonZeroEcPoint = rhs_pt.try_into().expect('pop');
    assert(lhs_nz.coordinates() == rhs_nz.coordinates(), 'pop');
}
