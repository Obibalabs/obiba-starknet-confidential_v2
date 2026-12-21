

use super::groth16_verifier_constants::{N_PUBLIC_INPUTS, ic, precomputed_lines, vk};

#[starknet::interface]
pub trait IGroth16VerifierBN254<TContractState> {
    fn verify_groth16_proof_bn254(
        self: @TContractState, full_proof_with_hints: Span<felt252>,
    ) -> Result<Span<u256>, felt252>;
}

#[starknet::contract]
mod Groth16VerifierBN254 {
    use garaga::definitions::{G1G2Pair, G1Point};
    use garaga::ec_ops::{G1PointTrait, ec_safe_add};
    use garaga::groth16::{
        Groth16ProofRawTrait, multi_pairing_check_bn254_3P_2F_with_extra_miller_loop_result,
    };
    use garaga::utils::calldata::deserialize_full_proof_with_hints_bn254;
    use starknet::SyscallResultTrait;
    use super::{N_PUBLIC_INPUTS, ic, precomputed_lines, vk};

    const ECIP_OPS_CLASS_HASH: felt252 =
        0x396d5915ecf475aab117bb25a0272b261e9e25ffe1c0ce05a51a3f77489c89e;

    use garaga::definitions::{G2Line, u288};
    fn unpack(ref encoded:Span<felt252>) -> u288 {
        u288 {
            limb0:(*encoded.pop_front().unwrap()).try_into().unwrap(),
            limb1:(*encoded.pop_front().unwrap()).try_into().unwrap(),
            limb2:(*encoded.pop_front().unwrap()).try_into().unwrap(),
        }
    }
    fn pairing_lines() -> Span<G2Line<u288>> {
        let mut raw=array![];
        for packed in precomputed_lines.span(){
            let v:u256=(*packed).into();
            raw.append((v % 0x1000000000000000000000000).try_into().unwrap());
            raw.append((v / 0x1000000000000000000000000).try_into().unwrap());
        };
        let mut encoded=raw.span();
        let mut lines = array![];
        while !encoded.is_empty() {
            lines.append(G2Line {
                r0a0:unpack(ref encoded), r0a1:unpack(ref encoded),
                r1a0:unpack(ref encoded), r1a1:unpack(ref encoded),
            });
        };
        assert(lines.len() == 176, 'lines');
        lines.span()
    }
    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl IGroth16VerifierBN254 of super::IGroth16VerifierBN254<ContractState> {
        fn verify_groth16_proof_bn254(
            self: @ContractState, full_proof_with_hints: Span<felt252>,
        ) -> Result<Span<u256>, felt252> {
            
            
            
            
            
            let fph = deserialize_full_proof_with_hints_bn254(full_proof_with_hints);
            let groth16_proof = fph.groth16_proof;
            let mpcheck_hint = fph.mpcheck_hint;
            let msm_hint = fph.msm_hint;

            groth16_proof.raw.check_proof_points(0);

            let ic = ic.span();

            let vk_x: G1Point = match ic.len() {
                0 => panic!("Malformed VK"),
                1 => *ic.at(0),
                _ => {
                    
                    let mut msm_calldata: Array<felt252> = array![];
                    
                    Serde::serialize(@ic.slice(1, N_PUBLIC_INPUTS), ref msm_calldata);
                    Serde::serialize(@groth16_proof.public_inputs, ref msm_calldata);
                    
                    msm_calldata.append(0);
                    
                    for x in msm_hint {
                        msm_calldata.append(*x);
                    }

                    
                    
                    let mut _vx_x_serialized = starknet::syscalls::library_call_syscall(
                        ECIP_OPS_CLASS_HASH.try_into().unwrap(),
                        selector!("msm_g1"),
                        msm_calldata.span(),
                    )
                        .unwrap_syscall();

                    ec_safe_add(
                        Serde::<G1Point>::deserialize(ref _vx_x_serialized).unwrap(), *ic.at(0), 0,
                    )
                },
            };
            
            let check = multi_pairing_check_bn254_3P_2F_with_extra_miller_loop_result(
                G1G2Pair { p: vk_x, q: vk.gamma_g2 },
                G1G2Pair { p: groth16_proof.raw.c, q: vk.delta_g2 },
                G1G2Pair { p: groth16_proof.raw.a.negate(0), q: groth16_proof.raw.b },
                vk.alpha_beta_miller_loop_result,
                pairing_lines(),
                mpcheck_hint,
            );
            match check {
                Result::Ok(_) => Result::Ok(groth16_proof.public_inputs),
                Result::Err(error) => Result::Err(error),
            }
        }
    }
}
