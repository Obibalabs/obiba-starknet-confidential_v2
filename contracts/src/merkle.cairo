use core::integer::{u128_byte_reverse, u512_safe_div_rem_by_u256};
use core::keccak::keccak_u256s_be_inputs;
use core::num::traits::WideMul;

pub const ORDER: u256 =
    21888242871839275222246405745257275088548364400416034343698204186575808495617;

fn add(a: u256, b: u256) -> u256 {
    let sum = a + b;
    if sum >= ORDER {
        sum - ORDER
    } else {
        sum
    }
}

fn mul(a: u256, b: u256) -> u256 {
    u512_safe_div_rem_by_u256(a.wide_mul(b), ORDER.try_into().unwrap()).1
}

fn fifth(x: u256) -> u256 {
    let square = mul(x, x);
    mul(mul(square, square), x)
}

fn mix(c: Span<u256>, off: usize, x: u256, y: u256, z: u256) -> u256 {
    add(add(mul(*c.at(off), x), mul(*c.at(off + 1), y)), mul(*c.at(off + 2), z))
}

pub fn node(left: u256, right: u256) -> u256 {
    let c = super::params::constants();
    let mut x = 0_u256;
    let mut y = left;
    let mut z = right;
    let mut i = 0;
    while i < 65 {
        let a = fifth(add(x, *c.at(3 * i)));
        let mut b = add(y, *c.at(3 * i + 1));
        let mut d = add(z, *c.at(3 * i + 2));
        if i < 4 || i >= 61 {
            b = fifth(b);
            d = fifth(d);
        }
        x = mix(c, 195, a, b, d);
        y = mix(c, 198, a, b, d);
        z = mix(c, 201, a, b, d);
        i += 1;
    };
    x
}

pub fn digest(input: felt252) -> u256 {
    let h = keccak_u256s_be_inputs(array![input.into()].span());
    u256 { low: u128_byte_reverse(h.high), high: u128_byte_reverse(h.low) } / 256
}

#[cfg(test)]
#[test]
fn semaphore_keccak_message() {
    assert(
        digest(1) == 312829776796408387545637016147278514583116203736587368460269838669765409292,
        'wrong message',
    );
}

#[cfg(test)]
#[test]
fn semaphore_poseidon_branch() {
    assert(
        node(1, 2) == 7853200120776062878684798364095072458815029376092732009249414926327459813530,
        'wrong branch',
    );
}
