use core::ec::{EcStateTrait, NonZeroEcPoint};
use core::integer::{u512, u512_safe_div_rem_by_u256};
use core::num::traits::WideMul;
use core::poseidon::poseidon_hash_span;
use starknet::account::Call;
use starknet::syscalls::deploy_syscall;
use starknet::testing::{set_block_timestamp, set_chain_id, set_contract_address};
use starknet::{ContractAddress, SyscallResultTrait, VALIDATED};
use super::account_admission::{IAdmissionGatewayDispatcher, IAdmissionGatewayDispatcherTrait, ObibaAccountAdmission};
use super::business_account::ObibaBusinessAccount;
use super::compliance_registry::ObibaComplianceRegistry;
use super::gateway::ObibaPrivacyGateway;
use super::interfaces::{OutsideFund, PubKey};
use super::merkle::{digest, node};
use super::personal_account::ObibaPersonalAccount;
use super::roles::{ROLE_COMPLIANCE, ROLE_OPS_ADMIN, ROLE_SUPPORT};
use super::schnorr::STARK_CURVE_ORDER;
use super::shielded_pool::ObibaShieldedPool;
use super::tongo_ledger::ObibaTongoLedger;
use super::tongo_types::{
    AEBalance, Audit, BitProof, CipherBalance, ExternalData, ExternalTransfer, Fund,
    GeneralPrefixData, InputsAudit, InputsRagequit, InputsRollOver, InputsTransfer, InputsWithdraw,
    ProofOfAudit, ProofOfRagequit, ProofOfRollOver, ProofOfTransfer, ProofOfWithdraw, Ragequit,
    RagequitOptions, Range, RelayData, Rollover, StarkPoint, TongoAccountState, Transfer,
    TransferOptions, Withdraw, WithdrawOptions,
};
use super::tongo_vault::ObibaTongoVault;
use super::tongo_verifier::{
    cipher_sub, compute_challenge, create_cipher_balance, gen_point, nz_to_stark, pubkey_to_nz,
    secondary_gen_point, sub_mod_order, to_nz_point,
};

#[starknet::interface]
trait IUsdcMock<T> {
    fn balance_of(self: @T, account: ContractAddress) -> u256;
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn transfer(ref self: T, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
    fn decimals(self: @T) -> u8;
    fn mint(ref self: T, to: ContractAddress, amount: u256);
    fn set_decimals(ref self: T, d: u8);
    fn set_fee_bps(ref self: T, bps: u256);
    fn set_return_false(ref self: T, enabled: bool);
    fn set_reenter_vault(ref self: T, target: ContractAddress);
}

#[starknet::contract]
mod UsdcMock {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address};

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
        dec: u8,
        fee_bps: u256,
        return_false: bool,
        reenter_vault: ContractAddress,
    }

    #[external(v0)]
    fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
        self.balances.write(to, self.balances.read(to) + amount);
    }

    #[external(v0)]
    fn decimals(self: @ContractState) -> u8 {
        let d = self.dec.read();
        if d == 0 {
            6
        } else {
            d
        }
    }

    #[external(v0)]
    fn set_decimals(ref self: ContractState, d: u8) {
        self.dec.write(d);
    }

    #[external(v0)]
    fn set_fee_bps(ref self: ContractState, bps: u256) {
        self.fee_bps.write(bps);
    }

    #[external(v0)]
    fn set_return_false(ref self: ContractState, enabled: bool) {
        self.return_false.write(enabled);
    }

    #[external(v0)]
    fn set_reenter_vault(ref self: ContractState, target: ContractAddress) {
        self.reenter_vault.write(target);
    }

    #[external(v0)]
    fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
        self.balances.read(account)
    }

    #[external(v0)]
    fn allowance(self: @ContractState, owner: ContractAddress, spender: ContractAddress) -> u256 {
        self.allowances.read((owner, spender))
    }

    #[external(v0)]
    fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
        self.allowances.write((get_caller_address(), spender), amount);
        true
    }

    #[external(v0)]
    fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
        let sender = get_caller_address();
        let bal = self.balances.read(sender);
        assert(bal >= amount, 'bal');
        let fee = (amount * self.fee_bps.read()) / 10000;
        self.balances.write(sender, bal - amount);
        self.balances.write(recipient, self.balances.read(recipient) + amount - fee);
        true
    }

    #[external(v0)]
    fn transfer_from(
        ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
    ) -> bool {
        if self.return_false.read() {
            return false;
        }
        let reenter = self.reenter_vault.read();
        if reenter != 0.try_into().unwrap() {
            self.reenter_vault.write(0.try_into().unwrap());
            let mut cd: Array<felt252> = array![1000, 0];
            starknet::syscalls::call_contract_syscall(reenter, selector!("deposit"), cd.span())
                .unwrap_syscall();
        }
        let spender = get_caller_address();
        let al = self.allowances.read((from, spender));
        assert(al >= amount, 'allowance');
        let bal = self.balances.read(from);
        assert(bal >= amount, 'bal');
        self.allowances.write((from, spender), al - amount);
        let fee = (amount * self.fee_bps.read()) / 10000;
        self.balances.write(from, bal - amount);
        self.balances.write(to, self.balances.read(to) + amount - fee);
        true
    }
}

#[starknet::contract]
mod PassVerifier {
    #[storage]
    struct Storage {}

    #[external(v0)]
    fn verify_groth16_proof_bn254(
        self: @ContractState, proof: Span<felt252>,
    ) -> Result<Span<u256>, felt252> {
        if proof.len() != 8 {
            return Result::Err('bad');
        }
        let mut out: Array<u256> = array![];
        let mut i: u32 = 0;
        while i < 8 {
            out.append(
                u256 {
                    low: (*proof.at(i)).try_into().unwrap(),
                    high: (*proof.at(i + 1)).try_into().unwrap(),
                },
            );
            i += 2;
        };
        Result::Ok(out.span())
    }
}

#[starknet::interface]
trait ITongoVaultTest<T> {
    fn deploy_tongo(
        ref self: T, owner: ContractAddress, tag: felt252, auditorKey: Option<PubKey>,
    ) -> ContractAddress;
    fn deposit(ref self: T, amount: u256);
    fn withdraw(ref self: T, amount: u256);
    fn is_known_tongo(self: @T, address: ContractAddress) -> bool;
    fn get_ledger_backing(self: @T, ledger: ContractAddress) -> u256;
    fn get_total_backing(self: @T) -> u256;
}

#[starknet::interface]
trait ITongoLedgerTest<T> {
    fn lock_gateway(ref self: T, gateway: ContractAddress);
    fn set_authorized_pool(ref self: T, pool: ContractAddress, allowed: bool);
    fn fund(ref self: T, fund: Fund);
    fn outside_fund(ref self: T, outsideFund: OutsideFund);
    fn rollover(ref self: T, rollover: Rollover);
    fn transfer(ref self: T, transfer: Transfer, transfer_options: Option<TransferOptions>);
    fn withdraw(ref self: T, withdraw: Withdraw, withdraw_options: Option<WithdrawOptions>);
    fn ragequit(ref self: T, ragequit: Ragequit, ragequit_options: Option<RagequitOptions>);
    fn approveTongo(ref self: T, address: ContractAddress);
    fn receive_external_transfer(ref self: T, external: ExternalTransfer);
    fn get_owner(self: @T) -> ContractAddress;
    fn is_gateway_locked(self: @T) -> bool;
    fn is_authorized_pool(self: @T, pool: ContractAddress) -> bool;
    fn get_balance(self: @T, y: PubKey) -> CipherBalance;
    fn get_pending(self: @T, y: PubKey) -> CipherBalance;
    fn get_nonce(self: @T, y: PubKey) -> u64;
    fn get_state(self: @T, y: PubKey) -> TongoAccountState;
    fn auditor_key(self: @T) -> Option<PubKey>;
}

#[starknet::interface]
trait IGatewayP2<T> {
    fn propose_action(ref self: T, action_hash: felt252, immediate: bool);
    fn approve_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, actor: ContractAddress, new_mask: u8);
    fn execute_set_authorized_pool(ref self: T, nonce: u64, pool: ContractAddress, allowed: bool);
    fn execute_set_pool_relayer_mode(ref self: T, nonce: u64, pool: ContractAddress, enabled: bool);
    fn pause(ref self: T, mask: u8);
    fn execute_unpause(ref self: T, nonce: u64, clear_mask: u8);
    fn freeze(ref self: T, who: ContractAddress);
    fn execute_unfreeze(ref self: T, nonce: u64, who: ContractAddress);
    fn set_relayer(ref self: T, relayer: ContractAddress, allowed: bool);
    fn admit_account(
        ref self: T,
        account: ContractAddress,
        account_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    );
    fn register_confidential_key(
        ref self: T, x: felt252, y: felt252, r_x: felt252, r_y: felt252, s: felt252,
    );
    fn deposit_public_to_confidential_idempotent(
        ref self: T, op_id: felt252, to_x: felt252, to_y: felt252, tongo_units: u128,
    );
    fn execute_confidential_op_idempotent(
        ref self: T, op_id: felt252, op_kind: u8, payload: Span<felt252>,
    );
    fn public_transfer_external_idempotent(
        ref self: T, op_id: felt252, to: ContractAddress, amount: u256,
    );
    fn asset_decimals(self: @T) -> u8;
    fn verify_ledger_security(self: @T) -> bool;
    fn is_op_settled(self: @T, actor: ContractAddress, op_id: felt252) -> bool;
    fn account_owner(self: @T, x: felt252, y: felt252) -> ContractAddress;
    fn daily_exit_usage(self: @T, day: u64, account: ContractAddress) -> (u256, u256);
    fn get_caps(self: @T) -> (u256, u256, u256);
}

#[starknet::interface]
trait IAccountAdmissionP2<T> {
    fn admit_provisioned_account(self: @T, account: ContractAddress);
}

#[starknet::interface]
trait IPoolP2<T> {
    fn set_relayer_only_claims(ref self: T, enabled: bool);
    fn fund(ref self: T, e: u64, cm: u256, proof: Span<felt252>);
    fn claim(ref self: T, e: u64, x: felt252, y: felt252, proof: Span<felt252>);
    fn refund(ref self: T, e: u64, cm: u256);
    fn next_epoch(self: @T) -> u64;
    fn pool_config(self: @T) -> (ContractAddress, ContractAddress, u128, u256, u64, u64, bool);
}

#[starknet::interface]
trait IPersonalP2<T> {
    fn set_passkey_with_rp(ref self: T, x: u256, y: u256, rp_id_hash: u256);
    fn set_passkey(ref self: T, x: u256, y: u256);
    fn is_valid_signature(self: @T, hash: felt252, signature: Array<felt252>) -> felt252;
    fn initiate_recovery(ref self: T, new_public_key: felt252);
    fn finalize_recovery(ref self: T);
    fn get_public_key(self: @T) -> felt252;
    fn get_recovery_state(self: @T) -> (ContractAddress, u64, felt252, u64, u64);
    fn get_passkey_rp_id_hash(self: @T) -> u256;
}

#[starknet::interface]
trait IBusinessP2<T> {
    fn propose_policy_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, member: ContractAddress, role_mask: u8);
    fn propose_payment(
        ref self: T,
        to: ContractAddress,
        selector: felt252,
        calldata_hash: felt252,
        public_amount: u256,
        expires_at: u64,
    ) -> u64;
    fn approve_payment(ref self: T, proposal_id: u64);
    fn execute_payment(ref self: T, proposal_id: u64, call: Call) -> Span<felt252>;
}

#[starknet::interface]
trait IComplianceP2<T> {
    fn propose_action(ref self: T, action_hash: felt252, immediate: bool);
    fn approve_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, actor: ContractAddress, new_mask: u8);
    fn pause(ref self: T);
    fn grant_disclosure(
        ref self: T,
        grant_id: felt252,
        reviewer: ContractAddress,
        scope_hash: felt252,
        purpose_tag: felt252,
        expires_at: u64,
        incoming_only: bool,
    );
    fn revoke_disclosure(ref self: T, grant_id: felt252);
    fn record_scoped_access(
        ref self: T,
        owner: ContractAddress,
        grant_id: felt252,
        scope_hash: felt252,
        case_id_hash: felt252,
    ) -> u64;
}

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn mul_mod_order(a: felt252, b: felt252) -> felt252 {
    let order_nz: NonZero<u256> = STARK_CURVE_ORDER.try_into().unwrap();
    let au: u256 = a.into();
    let bu: u256 = b.into();
    let (_, rem) = u512_safe_div_rem_by_u256(
        (au % STARK_CURVE_ORDER).wide_mul(bu % STARK_CURVE_ORDER), order_nz,
    );
    rem.try_into().unwrap()
}

fn add_mod_order(a: felt252, b: felt252) -> felt252 {
    let au: u256 = a.into();
    let bu: u256 = b.into();
    let res = ((au % STARK_CURVE_ORDER) + (bu % STARK_CURVE_ORDER)) % STARK_CURVE_ORDER;
    res.try_into().unwrap()
}

fn compute_s(k: felt252, secret: felt252, c: felt252) -> felt252 {
    add_mod_order(k, mul_mod_order(secret, c))
}

fn scalar_mul_pt(s: felt252, pt: NonZeroEcPoint) -> StarkPoint {
    let mut st = EcStateTrait::init();
    st.add_mul(s, pt);
    let nz: NonZeroEcPoint = st.finalize().try_into().unwrap();
    nz_to_stark(nz)
}

fn pubkey_from_sk(sk: felt252) -> PubKey {
    let pt = scalar_mul_pt(sk, gen_point());
    PubKey { x: pt.x, y: pt.y }
}

fn dummy_ae() -> AEBalance {
    AEBalance { ciphertext: u512 { limb0: 1, limb1: 2, limb2: 3, limb3: 4 }, nonce: 9 }
}

fn sign_pop(
    gateway: ContractAddress, account: ContractAddress, nonce: u64, sk: felt252, k: felt252,
) -> (felt252, felt252, felt252, felt252, felt252) {
    let pk = pubkey_from_sk(sk);
    let r = pubkey_from_sk(k);
    let e = poseidon_hash_span(
        array![
            'OBIBA_POP_V2',
            'SN_SEPOLIA',
            gateway.into(),
            account.into(),
            nonce.into(),
            pk.x,
            pk.y,
            r.x,
            r.y,
        ]
            .span(),
    );
    let s = compute_s(k, sk, e);
    (pk.x, pk.y, r.x, r.y, s)
}

fn gw_hash(gw: ContractAddress, tag: felt252, nonce: u64, params: Array<felt252>) -> felt252 {
    let mut data: Array<felt252> = array![
        'OBIBA_GOV_V1', tag, 'SN_SEPOLIA', gw.into(), nonce.into(),
    ];
    let mut i = 0;
    while i < params.len() {
        data.append(*params.at(i));
        i += 1;
    };
    poseidon_hash_span(data.span())
}

fn prefix_tag<T, +Serde<T>>(tag: felt252, inputs: @T) -> felt252 {
    let mut data: Array<felt252> = array![tag];
    inputs.serialize(ref data);
    poseidon_hash_span(data.span())
}

fn build_audit(
    sk: felt252,
    bal: u128,
    stored: CipherBalance,
    auditor: PubKey,
    prefix_data: GeneralPrefixData,
    seed: felt252,
) -> Audit {
    let y = pubkey_from_sk(sk);
    let r = seed + 17;
    let audited = create_cipher_balance(auditor, bal, r);
    let inputs = InputsAudit {
        y, auditorPubKey: auditor, storedBalance: stored, auditedBalance: audited, prefix_data,
    };
    let prefix = prefix_tag('audit', @inputs);
    let kx = seed + 31;
    let kb = seed + 43;
    let kr = seed + 59;
    let g = gen_point();
    let ax = scalar_mul_pt(kx, g);
    let mut al0_st = EcStateTrait::init();
    al0_st.add_mul(kb, g);
    al0_st.add_mul(kx, to_nz_point(stored.R));
    let al0 = nz_to_stark(al0_st.finalize().try_into().unwrap());
    let ar1 = scalar_mul_pt(kr, g);
    let mut al1_st = EcStateTrait::init();
    al1_st.add_mul(kb, g);
    al1_st.add_mul(kr, pubkey_to_nz(auditor));
    let al1 = nz_to_stark(al1_st.finalize().try_into().unwrap());
    let c = compute_challenge(prefix, array![ax, al0, al1, ar1].span());
    Audit {
        auditedBalance: audited,
        hint: dummy_ae(),
        proof: ProofOfAudit {
            Ax: ax,
            AL0: al0,
            AL1: al1,
            AR1: ar1,
            sx: compute_s(kx, sk, c),
            sb: compute_s(kb, bal.into(), c),
            sr: compute_s(kr, r, c),
        },
    }
}

fn build_range(
    amount: u128, bit_size: u32, initial_prefix: felt252, seed: felt252,
) -> (Range, felt252) {
    let g1 = gen_point();
    let g2 = secondary_gen_point();
    let mut cms: Array<StarkPoint> = array![];
    let mut proofs: Array<BitProof> = array![];
    let mut total_r: felt252 = 0;
    let mut pow: felt252 = 1;
    let mut rem = amount;
    let mut i: u32 = 0;
    while i < bit_size {
        let bit = rem % 2;
        rem = rem / 2;
        let r_i: felt252 = seed + (i.into() * 7) + 11;
        total_r = add_mod_order(total_r, mul_mod_order(r_i, pow));
        let mut v_st = EcStateTrait::init();
        if bit == 1 {
            v_st.add(g1);
        }
        v_st.add_mul(r_i, g2);
        let v_nz: NonZeroEcPoint = v_st.finalize().try_into().unwrap();
        let v = nz_to_stark(v_nz);
        let k_real: felt252 = seed + (i.into() * 13) + 29;
        let sim_s: felt252 = seed + (i.into() * 19) + 37;
        let sim_c: felt252 = seed + (i.into() * 23) + 41;
        if bit == 0 {
            let mut v1_st = EcStateTrait::init();
            v1_st.add(v_nz);
            v1_st.sub(g1);
            let v1_opt: Option<NonZeroEcPoint> = v1_st.finalize().try_into();
            let mut a1_st = EcStateTrait::init();
            a1_st.add_mul(sim_s, g2);
            match v1_opt {
                Option::Some(v1nz) => {
                    let neg_c = sub_mod_order(0, sim_c);
                    a1_st.add_mul(neg_c, v1nz);
                },
                Option::None => {},
            }
            let a1 = nz_to_stark(a1_st.finalize().try_into().unwrap());
            let a0 = scalar_mul_pt(k_real, g2);
            let c = compute_challenge(initial_prefix + i.into(), array![v, a0, a1].span());
            let c0 = sub_mod_order(c, sim_c);
            let s0 = compute_s(k_real, r_i, c0);
            cms.append(v);
            proofs.append(BitProof { A0: a0, A1: a1, c0, s0, s1: sim_s });
        } else {
            let mut a0_st = EcStateTrait::init();
            a0_st.add_mul(sim_s, g2);
            let neg_c = sub_mod_order(0, sim_c);
            a0_st.add_mul(neg_c, v_nz);
            let a0 = nz_to_stark(a0_st.finalize().try_into().unwrap());
            let a1 = scalar_mul_pt(k_real, g2);
            let c = compute_challenge(initial_prefix + i.into(), array![v, a0, a1].span());
            let c1 = sub_mod_order(c, sim_c);
            let s1 = compute_s(k_real, r_i, c1);
            cms.append(v);
            proofs.append(BitProof { A0: a0, A1: a1, c0: sim_c, s0: sim_s, s1 });
        }
        pow = pow * 2;
        i += 1;
    };
    (Range { commitments: cms.span(), proofs: proofs.span() }, total_r)
}

fn build_rollover_payload(
    sk: felt252, nonce: u64, ledger: ContractAddress, sender: ContractAddress, k: felt252,
) -> Array<felt252> {
    let y = pubkey_from_sk(sk);
    let prefix_data = GeneralPrefixData {
        chain_id: 'SN_SEPOLIA', tongo_address: ledger, sender_address: sender,
    };
    let inputs = InputsRollOver { y, nonce, prefix_data };
    let prefix = prefix_tag('rollover', @inputs);
    let ax = scalar_mul_pt(k, gen_point());
    let c = compute_challenge(prefix, array![ax].span());
    let ro = Rollover { to: y, hint: dummy_ae(), proof: ProofOfRollOver { Ax: ax, sx: compute_s(k, sk, c) } };
    let mut out: Array<felt252> = array![];
    ro.serialize(ref out);
    out
}

fn build_transfer_payload(
    sk: felt252,
    to: PubKey,
    initial_bal: u128,
    amount: u128,
    current_cipher: CipherBalance,
    nonce: u64,
    bit_size: u32,
    ledger: ContractAddress,
    sender: ContractAddress,
    auditor: PubKey,
    options: Option<TransferOptions>,
    seed: felt252,
) -> Array<felt252> {
    let from = pubkey_from_sk(sk);
    let left = initial_bal - amount;
    let prefix_data = GeneralPrefixData {
        chain_id: 'SN_SEPOLIA', tongo_address: ledger, sender_address: sender,
    };
    let mut opt_data: Array<felt252> = array![];
    options.serialize(ref opt_data);

    let g = gen_point();
    let h = secondary_gen_point();
    let h_pub = PubKey { x: nz_to_stark(h).x, y: nz_to_stark(h).y };

    let mut total_r1: felt252 = 0;
    let mut total_r2: felt252 = 0;
    let mut pow: felt252 = 1;
    let mut i: u32 = 0;
    while i < bit_size {
        total_r1 = add_mod_order(total_r1, mul_mod_order(seed + (i.into() * 7) + 11, pow));
        total_r2 = add_mod_order(total_r2, mul_mod_order(seed + 500 + (i.into() * 7) + 11, pow));
        pow = pow * 2;
        i += 1;
    };
    let aux1 = create_cipher_balance(h_pub, amount, total_r1);
    let aux2 = create_cipher_balance(h_pub, left, total_r2);
    let tb_self = create_cipher_balance(from, amount, total_r1);
    let tb = create_cipher_balance(to, amount, total_r1);
    let inputs = InputsTransfer {
        from,
        to,
        nonce,
        currentBalance: current_cipher,
        transferBalance: tb,
        transferBalanceSelf: tb_self,
        auxiliarCipher: aux1,
        auxiliarCipher2: aux2,
        bit_size,
        prefix_data,
        data: opt_data.span(),
    };
    let prefix = prefix_tag('transfer', @inputs);
    let (range1, r1) = build_range(amount, bit_size, prefix, seed);
    let (range2, r2) = build_range(left, bit_size, prefix, seed + 500);
    assert(r1 == total_r1 && r2 == total_r2, 'r');

    let rem = cipher_sub(current_cipher, tb_self);
    let kx = seed + 901;
    let kb = seed + 907;
    let kr = seed + 911;
    let kb2 = seed + 919;
    let kr2 = seed + 929;

    let a_x = scalar_mul_pt(kx, g);
    let a_r = scalar_mul_pt(kr, g);
    let a_r2 = scalar_mul_pt(kr2, g);
    let mut ab_st = EcStateTrait::init();
    ab_st.add_mul(kb, g);
    ab_st.add_mul(kr, pubkey_to_nz(from));
    let a_b = nz_to_stark(ab_st.finalize().try_into().unwrap());
    let mut abar_st = EcStateTrait::init();
    abar_st.add_mul(kb, g);
    abar_st.add_mul(kr, pubkey_to_nz(to));
    let a_bar = nz_to_stark(abar_st.finalize().try_into().unwrap());
    let mut av_st = EcStateTrait::init();
    av_st.add_mul(kb, g);
    av_st.add_mul(kr, h);
    let a_v = nz_to_stark(av_st.finalize().try_into().unwrap());
    let mut ab2_st = EcStateTrait::init();
    ab2_st.add_mul(kb2, g);
    ab2_st.add_mul(kx, to_nz_point(rem.R));
    let a_b2 = nz_to_stark(ab2_st.finalize().try_into().unwrap());
    let mut av2_st = EcStateTrait::init();
    av2_st.add_mul(kb2, g);
    av2_st.add_mul(kr2, h);
    let a_v2 = nz_to_stark(av2_st.finalize().try_into().unwrap());

    let c = compute_challenge(prefix, array![a_x, a_r, a_r2, a_b, a_b2, a_v, a_v2, a_bar].span());
    let proof = ProofOfTransfer {
        A_x: a_x,
        A_r: a_r,
        A_r2: a_r2,
        A_b: a_b,
        A_b2: a_b2,
        A_v: a_v,
        A_v2: a_v2,
        A_bar: a_bar,
        s_x: compute_s(kx, sk, c),
        s_r: compute_s(kr, r1, c),
        s_b: compute_s(kb, amount.into(), c),
        s_b2: compute_s(kb2, left.into(), c),
        s_r2: compute_s(kr2, r2, c),
        range: range1,
        range2: range2,
    };
    let audit_bal = build_audit(sk, left, rem, auditor, prefix_data, seed + 1200);
    let audit_tx = build_audit(sk, amount, tb_self, auditor, prefix_data, seed + 1400);
    let tr = Transfer {
        from,
        to,
        transferBalance: tb,
        transferBalanceSelf: tb_self,
        hintTransfer: dummy_ae(),
        hintLeftover: dummy_ae(),
        auxiliarCipher: aux1,
        auxiliarCipher2: aux2,
        proof,
        auditPart: Option::Some(audit_bal),
        auditPartTransfer: Option::Some(audit_tx),
    };
    let mut out: Array<felt252> = array![];
    tr.serialize(ref out);
    options.serialize(ref out);
    out
}

fn build_withdraw_payload(
    sk: felt252,
    initial_bal: u128,
    amount: u128,
    to: ContractAddress,
    current_cipher: CipherBalance,
    nonce: u64,
    bit_size: u32,
    ledger: ContractAddress,
    sender: ContractAddress,
    auditor: PubKey,
    options: Option<WithdrawOptions>,
    seed: felt252,
) -> Array<felt252> {
    let y = pubkey_from_sk(sk);
    let left = initial_bal - amount;
    let prefix_data = GeneralPrefixData {
        chain_id: 'SN_SEPOLIA', tongo_address: ledger, sender_address: sender,
    };
    let mut opt_data: Array<felt252> = array![];
    options.serialize(ref opt_data);
    let g = gen_point();
    let h = secondary_gen_point();
    let h_pub = PubKey { x: nz_to_stark(h).x, y: nz_to_stark(h).y };

    let mut total_r: felt252 = 0;
    let mut pow: felt252 = 1;
    let mut i: u32 = 0;
    while i < bit_size {
        total_r = add_mod_order(total_r, mul_mod_order(seed + (i.into() * 7) + 11, pow));
        pow = pow * 2;
        i += 1;
    };
    let aux = create_cipher_balance(h_pub, left, total_r);
    let inputs = InputsWithdraw {
        y,
        nonce,
        to,
        amount,
        currentBalance: current_cipher,
        auxiliarCipher: aux,
        bit_size,
        prefix_data,
        data: opt_data.span(),
    };
    let prefix = prefix_tag('withdraw', @inputs);
    let (range, r) = build_range(left, bit_size, prefix, seed);
    assert(r == total_r, 'r');

    let kx = seed + 301;
    let kb = seed + 307;
    let kr = seed + 311;
    let a_x = scalar_mul_pt(kx, g);
    let a_r = scalar_mul_pt(kr, g);
    let mut a_st = EcStateTrait::init();
    a_st.add_mul(kb, g);
    a_st.add_mul(kx, to_nz_point(current_cipher.R));
    let a_pt = nz_to_stark(a_st.finalize().try_into().unwrap());
    let mut av_st = EcStateTrait::init();
    av_st.add_mul(kb, g);
    av_st.add_mul(kr, h);
    let a_v = nz_to_stark(av_st.finalize().try_into().unwrap());
    let c = compute_challenge(prefix, array![a_x, a_r, a_pt, a_v].span());
    let proof = ProofOfWithdraw {
        A_x: a_x,
        A_r: a_r,
        A: a_pt,
        A_v: a_v,
        sx: compute_s(kx, sk, c),
        sb: compute_s(kb, left.into(), c),
        sr: compute_s(kr, r, c),
        range,
    };
    let new_bal = cipher_sub(current_cipher, create_cipher_balance(y, amount, 'withdraw'));
    let audit = build_audit(sk, left, new_bal, auditor, prefix_data, seed + 600);
    let w = Withdraw {
        from: y,
        to,
        amount,
        hint: dummy_ae(),
        auxiliarCipher: aux,
        proof,
        auditPart: Option::Some(audit),
    };
    let mut out: Array<felt252> = array![];
    w.serialize(ref out);
    options.serialize(ref out);
    out
}

fn build_ragequit_payload(
    sk: felt252,
    full_amount: u128,
    to: ContractAddress,
    current_cipher: CipherBalance,
    nonce: u64,
    ledger: ContractAddress,
    sender: ContractAddress,
    auditor: PubKey,
    options: Option<RagequitOptions>,
    include_audit: bool,
    seed: felt252,
) -> Array<felt252> {
    let y = pubkey_from_sk(sk);
    let prefix_data = GeneralPrefixData {
        chain_id: 'SN_SEPOLIA', tongo_address: ledger, sender_address: sender,
    };
    let mut opt_data: Array<felt252> = array![];
    options.serialize(ref opt_data);
    let inputs = InputsRagequit {
        y, nonce, to, amount: full_amount, currentBalance: current_cipher, prefix_data, data: opt_data.span(),
    };
    let prefix = prefix_tag('ragequit', @inputs);
    let kx = seed + 401;
    let ax = scalar_mul_pt(kx, gen_point());
    let ar = scalar_mul_pt(kx, to_nz_point(current_cipher.R));
    let c = compute_challenge(prefix, array![ax, ar].span());
    let proof = ProofOfRagequit { Ax: ax, AR: ar, sx: compute_s(kx, sk, c) };
    let zero_bal = create_cipher_balance(y, 0, 1);
    let audit_opt = if include_audit {
        Option::Some(build_audit(sk, 0, zero_bal, auditor, prefix_data, seed + 700))
    } else {
        Option::None
    };
    let rq = Ragequit { from: y, to, amount: full_amount, hint: dummy_ae(), proof, auditPart: audit_opt };
    let mut out: Array<felt252> = array![];
    rq.serialize(ref out);
    options.serialize(ref out);
    out
}

#[derive(Copy, Drop)]
struct RealStack {
    deployer: ContractAddress,
    owner: ContractAddress,
    checker: ContractAddress,
    security: ContractAddress,
    ops: ContractAddress,
    auditor_pk: PubKey,
    usdc: IUsdcMockDispatcher,
    vault: ITongoVaultTestDispatcher,
    ledger: ITongoLedgerTestDispatcher,
    gateway: IGatewayP2Dispatcher,
    pool: IPoolP2Dispatcher,
}

fn deploy_real_usdc_stack(lock_now: bool) -> RealStack {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let deployer = addr(0xD0);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let ops = addr(0xA4);
    let auditor_pk = pubkey_from_sk(99991);

    let (usdc_addr, _) = deploy_syscall(
        UsdcMock::TEST_CLASS_HASH.try_into().unwrap(), 101, array![].span(), false,
    )
        .unwrap_syscall();
    let (ver_addr, _) = deploy_syscall(
        PassVerifier::TEST_CLASS_HASH.try_into().unwrap(), 102, array![].span(), false,
    )
        .unwrap_syscall();
    let (vault_addr, _) = deploy_syscall(
        ObibaTongoVault::TEST_CLASS_HASH.try_into().unwrap(),
        103,
        array![usdc_addr.into(), 1000, 0, 16, ObibaTongoLedger::TEST_CLASS_HASH.into(), deployer.into()]
            .span(),
        false,
    )
        .unwrap_syscall();

    let vault = ITongoVaultTestDispatcher { contract_address: vault_addr };
    set_contract_address(deployer);
    let ledger_addr = vault.deploy_tongo(deployer, 'OBIBA_USDC_V2', Option::Some(auditor_pk));

    let (gw_addr, _) = deploy_syscall(
        ObibaPrivacyGateway::TEST_CLASS_HASH.try_into().unwrap(),
        104,
        array![
            owner.into(),
            checker.into(),
            security.into(),
            ops.into(),
            usdc_addr.into(),
            6,
            ledger_addr.into(),
            vault_addr.into(),
            100,
            50000000,
            0,
            200000000,
            0,
            250000000,
            0,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();

    let ledger = ITongoLedgerTestDispatcher { contract_address: ledger_addr };
    if lock_now {
        set_contract_address(deployer);
        ledger.lock_gateway(gw_addr);
    }

    let (pool_addr, _) = deploy_syscall(
        ObibaShieldedPool::TEST_CLASS_HASH.try_into().unwrap(),
        105,
        array![gw_addr.into(), ver_addr.into(), 1000, 300, 600].span(),
        false,
    )
        .unwrap_syscall();

    RealStack {
        deployer,
        owner,
        checker,
        security,
        ops,
        auditor_pk,
        usdc: IUsdcMockDispatcher { contract_address: usdc_addr },
        vault,
        ledger,
        gateway: IGatewayP2Dispatcher { contract_address: gw_addr },
        pool: IPoolP2Dispatcher { contract_address: pool_addr },
    }
}

fn gov_exec_gw(s: RealStack, h: felt252, wait_ts: u64) {
    set_contract_address(s.owner);
    s.gateway.propose_action(h, false);
    set_contract_address(s.checker);
    s.gateway.approve_action(h);
    set_block_timestamp(wait_ts);
}

fn new_admission_fixture() -> (RealStack, IAccountAdmissionP2Dispatcher, ContractAddress, ContractAddress) {
    let s = deploy_real_usdc_stack(true);
    let sponsor = addr(0x70);
    let (admission, _) = deploy_syscall(
        ObibaAccountAdmission::TEST_CLASS_HASH.try_into().unwrap(),
        705,
        array![s.gateway.contract_address.into(), sponsor.into(), ObibaPersonalAccount::TEST_CLASS_HASH.into()].span(),
        false,
    ).unwrap_syscall();
    let (account, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        706,
        array![
            0, 0, 0, s.gateway.contract_address.into(), s.ledger.contract_address.into(), 0,
            0xa9870d8ed2a4d001a7968cb8fab26f5a, 0x872ee9dca8df2384047dfb3e44da67d0,
            0x97973dbdfc2ddae97cccb2ccceade807, 0x620c6be9235e8e700e6cc5412a2ff252,
            0x8fe4aeb9a28632c7995cf3ba831d9763, 0x49960de5880e8c687434170f6476605b,
        ].span(),
        false,
    ).unwrap_syscall();
    let h = gw_hash(s.gateway.contract_address, 'SET_ROLE', 902, array![admission.into(), ROLE_OPS_ADMIN.into()]);
    gov_exec_gw(s, h, 1150);
    set_contract_address(s.owner);
    s.gateway.execute_set_role(902, admission, ROLE_OPS_ADMIN);
    (s, IAccountAdmissionP2Dispatcher { contract_address: admission }, sponsor, account)
}

#[test]
fn test_provisioned_account_automatically_admitted_with_passkey_owner() {
    let (s, admission, sponsor, account) = new_admission_fixture();
    let gateway = IAdmissionGatewayDispatcher { contract_address: s.gateway.contract_address };
    assert(gateway.get_account_status(account) == (0, false, false, false, false, 0), 'new account');
    set_contract_address(sponsor);
    admission.admit_provisioned_account(account);
    admission.admit_provisioned_account(account);
    assert(gateway.get_account_status(account) == (1, true, true, false, false, 0), 'ready for passkey');

    set_contract_address(s.ops);
    s.gateway.admit_account(account, 1, false, false);
    set_contract_address(sponsor);
    admission.admit_provisioned_account(account);
    assert(gateway.get_account_status(account) == (1, false, false, false, false, 0), 'policy unchanged');
}

#[test]
#[should_panic(expected: ('unauthorized sponsor', 'ENTRYPOINT_FAILED'))]
fn test_provisioned_account_admission_requires_the_sponsor() {
    let (_, admission, _, account) = new_admission_fixture();
    set_contract_address(addr(0x71));
    admission.admit_provisioned_account(account);
}

#[test]
#[should_panic(expected: ('blocked account', 'ENTRYPOINT_FAILED'))]
fn test_provisioned_account_admission_preserves_freezes() {
    let (s, admission, sponsor, account) = new_admission_fixture();
    set_contract_address(s.security);
    s.gateway.freeze(account);
    set_contract_address(sponsor);
    admission.admit_provisioned_account(account);
}

#[test]
#[should_panic(expected: ('wrong account class', 'ENTRYPOINT_FAILED'))]
fn test_provisioned_account_admission_rejects_other_contract_classes() {
    let (s, admission, sponsor, _) = new_admission_fixture();
    set_contract_address(sponsor);
    admission.admit_provisioned_account(s.ledger.contract_address);
}

#[test]
fn test_p2_tongo_fork_full_usdc_lifecycle_with_real_vault_and_gateway() {
    let s = deploy_real_usdc_stack(true);
    assert(s.gateway.asset_decimals() == 6, 'usdc 6');
    assert(s.gateway.verify_ledger_security(), 'locked');
    assert(s.vault.is_known_tongo(s.ledger.contract_address), 'known');

    let alice = addr(0xC1);
    let corp = addr(0xC2);
    let ext = addr(0xC9);
    let sk_a: felt252 = 12345;
    let sk_c: felt252 = 67890;
    let pk_a = pubkey_from_sk(sk_a);
    let pk_c = pubkey_from_sk(sk_c);

    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    s.gateway.admit_account(corp, 2, true, true);

    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);

    let (cx, cy, crx, cry, csig) = sign_pop(s.gateway.contract_address, corp, 0, sk_c, 8822);
    set_contract_address(corp);
    s.gateway.register_confidential_key(cx, cy, crx, cry, csig);

    s.usdc.mint(alice, 25000000);
    set_contract_address(alice);
    s.usdc.approve(s.gateway.contract_address, 10000000);
    s.gateway.deposit_public_to_confidential_idempotent('dep1', ax, ay, 10000);
    assert(s.usdc.balance_of(alice) == 15000000, 'alice bal');
    assert(s.usdc.balance_of(s.gateway.contract_address) == 0, 'gw 0');
    assert(s.usdc.balance_of(s.ledger.contract_address) == 0, 'led 0');
    assert(s.usdc.balance_of(s.vault.contract_address) == 10000000, 'vault 10');
    assert(s.vault.get_ledger_backing(s.ledger.contract_address) == 10000000, 'backing 10');
    assert(s.gateway.is_op_settled(alice, 'dep1'), 'settled');

    let ro_payload = build_rollover_payload(
        sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 3333,
    );
    s.gateway.execute_confidential_op_idempotent('ro1', 2, ro_payload.span());
    assert(s.ledger.get_nonce(pk_a) == 1, 'nonce 1');

    let cur_a = s.ledger.get_balance(pk_a);
    let tr_payload = build_transfer_payload(
        sk_a,
        pk_c,
        10000,
        4000,
        cur_a,
        1,
        16,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        200,
    );
    s.gateway.execute_confidential_op_idempotent('tr1', 1, tr_payload.span());
    assert(s.ledger.get_nonce(pk_a) == 2, 'nonce 2');
    assert(s.usdc.balance_of(s.vault.contract_address) == 10000000, 'vault unchanged');
    assert(s.ledger.get_state(pk_a).audit.is_some(), 'audited');

    let cur_a2 = s.ledger.get_balance(pk_a);
    let wd_payload = build_withdraw_payload(
        sk_a,
        6000,
        3000,
        ext,
        cur_a2,
        2,
        16,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        300,
    );
    s.gateway.execute_confidential_op_idempotent('wd1', 3, wd_payload.span());
    assert(s.usdc.balance_of(ext) == 3000000, 'ext +3');
    assert(s.usdc.balance_of(s.vault.contract_address) == 7000000, 'vault 7');
    assert(s.vault.get_ledger_backing(s.ledger.contract_address) == 7000000, 'backing 7');

    let cur_a3 = s.ledger.get_balance(pk_a);
    let rq_payload = build_ragequit_payload(
        sk_a,
        3000,
        ext,
        cur_a3,
        3,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        true,
        400,
    );
    s.gateway.execute_confidential_op_idempotent('rq1', 4, rq_payload.span());
    assert(s.usdc.balance_of(ext) == 6000000, 'ext +6');
    assert(s.usdc.balance_of(s.vault.contract_address) == 4000000, 'vault 4');
    assert(s.vault.get_ledger_backing(s.ledger.contract_address) == 4000000, 'backing 4');
    assert(s.ledger.get_nonce(pk_a) == 4, 'nonce 4');

    set_contract_address(corp);
    let ro_c = build_rollover_payload(
        sk_c, 0, s.ledger.contract_address, s.gateway.contract_address, 4444,
    );
    s.gateway.execute_confidential_op_idempotent('roc1', 2, ro_c.span());
    let rq_c = build_ragequit_payload(
        sk_c,
        4000,
        corp,
        s.ledger.get_balance(pk_c),
        1,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        true,
        500,
    );
    s.gateway.execute_confidential_op_idempotent('rqc1', 4, rq_c.span());
    assert(s.usdc.balance_of(corp) == 4000000, 'corp +4');
    assert(s.usdc.balance_of(s.vault.contract_address) == 0, 'vault empty');
    assert(s.vault.get_total_backing() == 0, 'backing 0');
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_direct_eoa_outside_fund_bypass() {
    let s = deploy_real_usdc_stack(true);
    let attacker = addr(0xFA);
    s.usdc.mint(attacker, 5000000);
    set_contract_address(attacker);
    s.usdc.approve(s.ledger.contract_address, 5000000);
    s.ledger.outside_fund(OutsideFund { to: pubkey_from_sk(777), amount: 100 });
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_direct_eoa_rollover_bypass() {
    let s = deploy_real_usdc_stack(true);
    let attacker = addr(0xFA);
    set_contract_address(attacker);
    let pk = pubkey_from_sk(12345);
    s.ledger
        .rollover(
            Rollover {
                to: pk,
                hint: dummy_ae(),
                proof: ProofOfRollOver { Ax: StarkPoint { x: pk.x, y: pk.y }, sx: 1 },
            },
        );
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_direct_eoa_withdraw_bypass() {
    let s = deploy_real_usdc_stack(true);
    let attacker = addr(0xFA);
    set_contract_address(attacker);
    let pk = pubkey_from_sk(12345);
    let z = create_cipher_balance(pk, 0, 1);
    s.ledger
        .withdraw(
            Withdraw {
                from: pk,
                to: attacker,
                amount: 10,
                hint: dummy_ae(),
                auxiliarCipher: z,
                proof: ProofOfWithdraw {
                    A_x: z.L,
                    A_r: z.L,
                    A: z.L,
                    A_v: z.L,
                    sx: 1,
                    sb: 1,
                    sr: 1,
                    range: Range { commitments: array![].span(), proofs: array![].span() },
                },
                auditPart: Option::None,
            },
            Option::None,
        );
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_direct_eoa_ragequit_bypass() {
    let s = deploy_real_usdc_stack(true);
    let attacker = addr(0xFA);
    set_contract_address(attacker);
    let pk = pubkey_from_sk(12345);
    let z = create_cipher_balance(pk, 0, 1);
    s.ledger
        .ragequit(
            Ragequit {
                from: pk,
                to: attacker,
                amount: 10,
                hint: dummy_ae(),
                proof: ProofOfRagequit { Ax: z.L, AR: z.R, sx: 1 },
                auditPart: Option::None,
            },
            Option::None,
        );
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_deployer_after_gateway_lock() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(s.deployer);
    s.ledger.set_authorized_pool(addr(0xEE), true);
}

#[test]
#[should_panic(expected: ('locked', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_second_lock_gateway_attempt() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(s.gateway.contract_address);
    s.ledger.lock_gateway(addr(0xEE));
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_ops_before_gateway_lock() {
    let s = deploy_real_usdc_stack(false);
    set_contract_address(s.deployer);
    s.ledger.outside_fund(OutsideFund { to: pubkey_from_sk(777), amount: 100 });
}

#[test]
#[should_panic(expected: ('fee blocked', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_fee_redirection_in_withdraw_options() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let sk_a: felt252 = 12345;
    let pk_a = pubkey_from_sk(sk_a);
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.approve(s.gateway.contract_address, 5000000);
    s.gateway.deposit_public_to_confidential_idempotent('d1', ax, ay, 5000);
    let ro = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 111);
    s.gateway.execute_confidential_op_idempotent('r1', 2, ro.span());
    let opts = Option::Some(WithdrawOptions { relayData: Option::Some(RelayData { fee_to_sender: 50 }) });
    let wd = build_withdraw_payload(
        sk_a,
        5000,
        1000,
        addr(0xC9),
        s.ledger.get_balance(pk_a),
        1,
        16,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        opts,
        300,
    );
    s.gateway.execute_confidential_op_idempotent('w1', 3, wd.span());
}

#[test]
#[should_panic(expected: ('external blocked', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_external_transfer_options() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let bob = addr(0xC2);
    let sk_a: felt252 = 12345;
    let sk_b: felt252 = 67890;
    let pk_a = pubkey_from_sk(sk_a);
    let pk_b = pubkey_from_sk(sk_b);
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    s.gateway.admit_account(bob, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (bx, by, brx, bry, bsig) = sign_pop(s.gateway.contract_address, bob, 0, sk_b, 8822);
    set_contract_address(bob);
    s.gateway.register_confidential_key(bx, by, brx, bry, bsig);
    set_contract_address(alice);
    s.usdc.mint(alice, 5000000);
    s.usdc.approve(s.gateway.contract_address, 5000000);
    s.gateway.deposit_public_to_confidential_idempotent('d1', ax, ay, 5000);
    let ro = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 111);
    s.gateway.execute_confidential_op_idempotent('r1', 2, ro.span());
    let opts = Option::Some(
        TransferOptions {
            relayData: Option::None,
            externalData: Option::Some(ExternalData { toTongo: addr(0x999), auditPart: Option::None }),
        },
    );
    let tr = build_transfer_payload(
        sk_a,
        pk_b,
        5000,
        1000,
        s.ledger.get_balance(pk_a),
        1,
        16,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        opts,
        200,
    );
    s.gateway.execute_confidential_op_idempotent('t1', 1, tr.span());
}

#[test]
#[should_panic(expected: ('external disabled', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_receive_external_transfer() {
    let s = deploy_real_usdc_stack(true);
    let pk = pubkey_from_sk(12345);
    let z = create_cipher_balance(pk, 0, 1);
    set_contract_address(addr(0xEE));
    s.ledger
        .receive_external_transfer(
            ExternalTransfer {
                fromTongo: addr(0xEE),
                from: pk,
                nonce: 0,
                to: pk,
                transferBalance: z,
                hintTransfer: dummy_ae(),
            },
        );
}

#[test]
#[should_panic(expected: ('external disabled', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_approve_tongo() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(s.gateway.contract_address);
    s.ledger.approveTongo(addr(0xEE));
}

#[test]
#[should_panic(expected: ('poe', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_forged_proof_on_rollover() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let sk_a: felt252 = 12345;
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let mut forged = build_rollover_payload(
        sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 3333,
    );
    let bad_ro = Rollover {
        to: pubkey_from_sk(sk_a),
        hint: dummy_ae(),
        proof: ProofOfRollOver { Ax: StarkPoint { x: ax, y: ay }, sx: 42 },
    };
    let mut bad_payload: Array<felt252> = array![];
    bad_ro.serialize(ref bad_payload);
    let _ = forged;
    s.gateway.execute_confidential_op_idempotent('ro_bad', 2, bad_payload.span());
}

#[test]
#[should_panic(expected: ('audit required', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_missing_audit_when_auditor_active() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let sk_a: felt252 = 12345;
    let pk_a = pubkey_from_sk(sk_a);
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.approve(s.gateway.contract_address, 5000000);
    s.gateway.deposit_public_to_confidential_idempotent('d1', ax, ay, 5000);
    let ro = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 111);
    s.gateway.execute_confidential_op_idempotent('r1', 2, ro.span());
    let rq = build_ragequit_payload(
        sk_a,
        5000,
        addr(0xC9),
        s.ledger.get_balance(pk_a),
        1,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        false,
        555,
    );
    s.gateway.execute_confidential_op_idempotent('rq_no_audit', 4, rq.span());
}

#[test]
#[should_panic(expected: ('unknown tongo', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_vault_blocks_unknown_tongo_withdraw() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(addr(0xFA));
    s.vault.withdraw(1000);
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_vault_blocks_non_admin_deploy() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(addr(0xFA));
    s.vault.deploy_tongo(addr(0xFA), 'ROGUE', Option::None);
}

#[test]
fn test_p2_tongo_authorized_pool_governance_and_shielded_claim() {
    let s = deploy_real_usdc_stack(true);
    let h = gw_hash(
        s.gateway.contract_address, 'SET_POOL', 1, array![s.pool.contract_address.into(), 1],
    );
    gov_exec_gw(s, h, 1150);
    set_contract_address(s.owner);
    s.gateway.execute_set_authorized_pool(1, s.pool.contract_address, true);
    assert(s.ledger.is_authorized_pool(s.pool.contract_address), 'pool auth');

    let rec = addr(0xD9);
    set_contract_address(s.ops);
    s.gateway.admit_account(rec, 1, false, true);
    let (rx, ry, rrx, rry, rsig) = sign_pop(s.gateway.contract_address, rec, 0, 777, 888);
    set_contract_address(rec);
    s.gateway.register_confidential_key(rx, ry, rrx, rry, rsig);

    let mut cms: Array<u256> = array![];
    let mut i: u32 = 0;
    while i < 8 {
        let p = addr(0x200 + i.into());
        let cm: u256 = 2000 + i.into();
        set_contract_address(s.ops);
        s.gateway.admit_account(p, 1, true, false);
        s.usdc.mint(p, 2000000);
        set_contract_address(p);
        s.usdc.approve(s.pool.contract_address, 1000000);
        let fscope = digest(
            poseidon_hash_span(
                array![
                    'OBIBA_FUND',
                    'SN_SEPOLIA',
                    s.pool.contract_address.into(),
                    s.usdc.contract_address.into(),
                    s.ledger.contract_address.into(),
                    1,
                ]
                    .span(),
            ),
        );
        let m = digest(p.into());
        let proof = array![
            cm.low.into(),
            cm.high.into(),
            (6000 + i.into()),
            0,
            m.low.into(),
            m.high.into(),
            fscope.low.into(),
            fscope.high.into(),
        ];
        s.pool.fund(1, cm, proof.span());
        cms.append(cm);
        i += 1;
    };

    let root = node(
        node(node(*cms.at(0), *cms.at(1)), node(*cms.at(2), *cms.at(3))),
        node(node(*cms.at(4), *cms.at(5)), node(*cms.at(6), *cms.at(7))),
    );
    set_block_timestamp(1200);
    let cscope = digest(
        poseidon_hash_span(
            array![
                'OBIBA_CLAIM',
                'SN_SEPOLIA',
                s.pool.contract_address.into(),
                s.usdc.contract_address.into(),
                s.ledger.contract_address.into(),
                1,
            ]
                .span(),
        ),
    );
    let cmsg = digest(poseidon_hash_span(array![rx, ry, rec.into()].span()));
    let cproof = array![
        root.low.into(),
        root.high.into(),
        9101,
        0,
        cmsg.low.into(),
        cmsg.high.into(),
        cscope.low.into(),
        cscope.high.into(),
    ];
    s.pool.claim(1, rx, ry, cproof.span());
    assert(s.usdc.balance_of(s.vault.contract_address) == 1000000, 'claimed 1 usdc');
    assert(s.vault.get_ledger_backing(s.ledger.contract_address) == 1000000, 'backing 1 usdc');

    set_contract_address(s.security);
    s.pool.set_relayer_only_claims(true);
    let (_, _, _, _, _, _, relayer_only) = s.pool.pool_config();
    assert(relayer_only, 'enabled');

    let h2 = gw_hash(
        s.gateway.contract_address, 'POOL_RELAYER', 2, array![s.pool.contract_address.into(), 0],
    );
    gov_exec_gw(s, h2, 1400);
    set_contract_address(s.owner);
    s.gateway.execute_set_pool_relayer_mode(2, s.pool.contract_address, false);
    let (_, _, _, _, _, _, relayer_only2) = s.pool.pool_config();
    assert(!relayer_only2, 'disabled via gov');
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_p2_shielded_pool_owner_alone_cannot_disable_relayer_only_claims() {
    let s = deploy_real_usdc_stack(true);
    set_contract_address(s.security);
    s.pool.set_relayer_only_claims(true);
    set_contract_address(s.owner);
    s.pool.set_relayer_only_claims(false);
}

#[test]
#[should_panic(expected: ('decimals', 'CONSTRUCTOR_FAILED'))]
fn test_p2_gateway_rejects_wrong_token_decimals() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let deployer = addr(0xD0);
    let (usdc_addr, _) = deploy_syscall(
        UsdcMock::TEST_CLASS_HASH.try_into().unwrap(), 201, array![].span(), false,
    )
        .unwrap_syscall();
    let tok = IUsdcMockDispatcher { contract_address: usdc_addr };
    tok.set_decimals(18);
    let (vault_addr, _) = deploy_syscall(
        ObibaTongoVault::TEST_CLASS_HASH.try_into().unwrap(),
        202,
        array![usdc_addr.into(), 1000, 0, 16, ObibaTongoLedger::TEST_CLASS_HASH.into(), deployer.into()]
            .span(),
        false,
    )
        .unwrap_syscall();
    set_contract_address(deployer);
    let ledger_addr = ITongoVaultTestDispatcher { contract_address: vault_addr }
        .deploy_tongo(deployer, 'BAD_DEC', Option::None);
    let _ = deploy_syscall(
        ObibaPrivacyGateway::TEST_CLASS_HASH.try_into().unwrap(),
        203,
        array![
            addr(0xA1).into(),
            addr(0xA2).into(),
            addr(0xA3).into(),
            addr(0xA4).into(),
            usdc_addr.into(),
            6,
            ledger_addr.into(),
            vault_addr.into(),
            100,
            50000,
            0,
            200000,
            0,
            250000,
            0,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
}

#[test]
#[should_panic(expected: ('support sod', 'ENTRYPOINT_FAILED'))]
fn test_p2_roles_blocks_support_combined_with_compliance() {
    let s = deploy_real_usdc_stack(true);
    let combined = ROLE_SUPPORT | ROLE_COMPLIANCE;
    let h = gw_hash(
        s.gateway.contract_address, 'SET_ROLE', 1, array![addr(0x55).into(), combined.into()],
    );
    gov_exec_gw(s, h, 1150);
    set_contract_address(s.owner);
    s.gateway.execute_set_role(1, addr(0x55), combined);
}

#[test]
#[should_panic(expected: ('compliance sod', 'ENTRYPOINT_FAILED'))]
fn test_p2_roles_blocks_compliance_combined_with_ops_admin() {
    let s = deploy_real_usdc_stack(true);
    let combined = ROLE_COMPLIANCE | ROLE_OPS_ADMIN;
    let h = gw_hash(
        s.gateway.contract_address, 'SET_ROLE', 1, array![addr(0x56).into(), combined.into()],
    );
    gov_exec_gw(s, h, 1150);
    set_contract_address(s.owner);
    s.gateway.execute_set_role(1, addr(0x56), combined);
}

#[test]
#[should_panic(expected: ('spender', 'ENTRYPOINT_FAILED'))]
fn test_p2_business_blocks_external_erc20_approve_cap_bypass() {
    let s = deploy_real_usdc_stack(true);
    let admin = addr(0xB1);
    let maker = addr(0xB2);
    let checker = addr(0xB3);
    let attacker = addr(0xFA);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        301,
        array![
            admin.into(),
            maker.into(),
            checker.into(),
            1,
            s.usdc.contract_address.into(),
            s.gateway.contract_address.into(),
            s.ledger.contract_address.into(),
            1000000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessP2Dispatcher { contract_address: biz_addr };
    let calldata = array![attacker.into(), 999999999, 0];
    let cd_hash = poseidon_hash_span(calldata.span());
    set_contract_address(maker);
    let pid = biz.propose_payment(s.usdc.contract_address, selector!("approve"), cd_hash, 0, 2000);
    set_contract_address(checker);
    biz.approve_payment(pid);
    biz.execute_payment(
        pid, Call { to: s.usdc.contract_address, selector: selector!("approve"), calldata: calldata.span() },
    );
}

#[test]
#[should_panic(expected: ('threshold', 'ENTRYPOINT_FAILED'))]
fn test_p2_business_blocks_dropping_checkers_below_threshold() {
    let s = deploy_real_usdc_stack(true);
    let admin = addr(0xB1);
    let maker = addr(0xB2);
    let checker = addr(0xB3);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        302,
        array![
            admin.into(),
            maker.into(),
            checker.into(),
            1,
            s.usdc.contract_address.into(),
            s.gateway.contract_address.into(),
            s.ledger.contract_address.into(),
            1000000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessP2Dispatcher { contract_address: biz_addr };
    let h = poseidon_hash_span(
        array!['OBIBA_BIZ_V1', 'SET_ROLE', 'SN_SEPOLIA', biz_addr.into(), 1, checker.into(), 0]
            .span(),
    );
    set_contract_address(admin);
    biz.propose_policy_action(h);
    set_block_timestamp(1150);
    biz.execute_set_role(1, checker, 0);
}

#[test]
#[should_panic(expected: ('purpose', 'ENTRYPOINT_FAILED'))]
fn test_p2_compliance_blocks_support_using_90_day_third_party_grant() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xA5);
    let user = addr(0xC1);
    let aud = pubkey_from_sk(999);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        401,
        array![owner.into(), checker.into(), security.into(), aud.x, aud.y, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IComplianceP2Dispatcher { contract_address: reg_addr };
    let h = poseidon_hash_span(
        array![
            'OBIBA_REG_V1', 'SET_ROLE', 'SN_SEPOLIA', reg_addr.into(), 1, support.into(), ROLE_SUPPORT.into(),
        ]
            .span(),
    );
    set_contract_address(owner);
    reg.propose_action(h, false);
    set_contract_address(checker);
    reg.approve_action(h);
    set_block_timestamp(1150);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);

    set_contract_address(user);
    reg.grant_disclosure('g90', support, 'scope1', 'THIRD_PARTY', 1150 + 30 * 86400, false);

    set_contract_address(support);
    reg.record_scoped_access(user, 'g90', 'scope1', 'case1');
}

#[test]
#[should_panic(expected: ('paused', 'ENTRYPOINT_FAILED'))]
fn test_p2_compliance_blocks_grant_when_paused_while_allowing_revoke() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xA5);
    let user = addr(0xC1);
    let aud = pubkey_from_sk(999);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        402,
        array![owner.into(), checker.into(), security.into(), aud.x, aud.y, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IComplianceP2Dispatcher { contract_address: reg_addr };
    set_contract_address(user);
    reg.grant_disclosure('g1', support, 'scope1', 'SUPPORT', 5000, false);

    set_contract_address(security);
    reg.pause();

    set_contract_address(user);
    reg.revoke_disclosure('g1');
    reg.grant_disclosure('g2', support, 'scope2', 'SUPPORT', 5000, false);
}

fn real_chromium_webauthn_sig(tamper_up: bool, high_s: bool) -> Array<felt252> {
    let s_low: u128 = if high_s {
        0x7259843b3060c4c7143b5908922f6f07
    } else {
        0xd52a261a7401403475474684373e30d2
    };
    let s_high: u128 = if high_s {
        0xf73f17a06a96465be4f3cafbad391e37
    } else {
        0x8c0e855f9569b9a41b0c350452c6e1a
    };
    let flags: felt252 = if tamper_up { 0 } else { 5 };
    array![
        2,
        0xd26d83b382970464457af6b37200e83e,
        0x46c52453cfc9aae633dd640b10c7d981,
        s_low.into(),
        s_high.into(),
        1,
        23,
        37,
        73, 150, 13, 229, 136, 14, 140, 104, 116, 52, 23, 15, 100, 118, 96, 91, 143, 228, 174, 185,
        162, 134, 50, 199, 153, 92, 243, 186, 131, 29, 151, 99, flags, 0, 0, 0, 2,
        135,
        123, 34, 116, 121, 112, 101, 34, 58, 34, 119, 101, 98, 97, 117, 116, 104, 110, 46, 103,
        101, 116, 34, 44, 34, 99, 104, 97, 108, 108, 101, 110, 103, 101, 34, 58, 34, 65, 69, 112,
        98, 98, 72, 50, 79, 110, 119, 69, 83, 73, 122, 82, 70, 86, 109, 100, 52, 105, 90, 113, 114,
        118, 77, 51, 101, 55, 95, 65, 66, 69, 105, 77, 48, 82, 86, 90, 110, 101, 73, 107, 34, 44,
        34, 111, 114, 105, 103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 58, 47, 47, 108, 111, 99,
        97, 108, 104, 111, 115, 116, 58, 53, 48, 55, 54, 51, 34, 44, 34, 99, 114, 111, 115, 115,
        79, 114, 105, 103, 105, 110, 34, 58, 102, 97, 108, 115, 101, 125,
    ]
}

#[test]
fn test_p2_personal_account_verifies_real_chromium_webauthn_assertion() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let guardian = addr(0x99);
    let (pa_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        501,
        array![0x12345, guardian.into(), 300, addr(0xAA).into(), addr(0xBB).into(), 1].span(),
        false,
    )
        .unwrap_syscall();
    let pa = IPersonalP2Dispatcher { contract_address: pa_addr };

    set_contract_address(guardian);
    pa.initiate_recovery(0x99999);
    let (_, _, pending_pk, eta, _) = pa.get_recovery_state();
    assert(pending_pk == 0x99999 && eta > 0, 'rec active');

    let pk_x = u256 { low: 0xa9870d8ed2a4d001a7968cb8fab26f5a, high: 0x872ee9dca8df2384047dfb3e44da67d0 };
    let pk_y = u256 { low: 0x97973dbdfc2ddae97cccb2ccceade807, high: 0x620c6be9235e8e700e6cc5412a2ff252 };
    let rp_hash = u256 {
        low: 0x8fe4aeb9a28632c7995cf3ba831d9763, high: 0x49960de5880e8c687434170f6476605b,
    };

    set_contract_address(pa_addr);
    pa.set_passkey_with_rp(pk_x, pk_y, rp_hash);
    let (_, _, pending_after, eta_after, _) = pa.get_recovery_state();
    assert(pending_after == 0 && eta_after == 0, 'passkey clears recovery');
    assert(pa.get_passkey_rp_id_hash() == rp_hash, 'rp hash set');

    let challenge: felt252 = 0x04a5b6c7d8e9f0112233445566778899aabbccddeeff0011223344556677889;
    let valid_res = pa.is_valid_signature(challenge, real_chromium_webauthn_sig(false, false));
    assert(valid_res == VALIDATED, 'webauthn valid');

    let wrong_chal = pa.is_valid_signature(challenge + 1, real_chromium_webauthn_sig(false, false));
    assert(wrong_chal == 0, 'wrong challenge rejected');

    let no_up = pa.is_valid_signature(challenge, real_chromium_webauthn_sig(true, false));
    assert(no_up == 0, 'missing UP rejected');

    let high_s = pa.is_valid_signature(challenge, real_chromium_webauthn_sig(false, true));
    assert(high_s == 0, 'high-s rejected');

    pa.set_passkey_with_rp(pk_x, pk_y, rp_hash + 1);
    let wrong_rp = pa.is_valid_signature(challenge, real_chromium_webauthn_sig(false, false));
    assert(wrong_rp == 0, 'wrong rpIdHash rejected');
}

#[test]
fn test_sponsored_personal_account_uses_only_its_enrolled_passkey() {
    let (address, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        504,
        array![
            0, 0, 0, addr(0xAA).into(), addr(0xBB).into(), 0,
            0xa9870d8ed2a4d001a7968cb8fab26f5a, 0x872ee9dca8df2384047dfb3e44da67d0,
            0x97973dbdfc2ddae97cccb2ccceade807, 0x620c6be9235e8e700e6cc5412a2ff252,
            0x8fe4aeb9a28632c7995cf3ba831d9763, 0x49960de5880e8c687434170f6476605b,
        ].span(),
        false,
    ).unwrap_syscall();
    let account = IPersonalP2Dispatcher { contract_address: address };
    let challenge: felt252 = 0x04a5b6c7d8e9f0112233445566778899aabbccddeeff0011223344556677889;
    assert(
        account.is_valid_signature(challenge, real_chromium_webauthn_sig(false, false)) == VALIDATED,
        'webauthn required',
    );
    assert(account.is_valid_signature(challenge, array![1, 2]) == 0, 'no stark signer');
    assert(account.get_public_key() == 0, 'no stark key');
    let (guardian, delay, _, _, _) = account.get_recovery_state();
    assert(guardian == addr(0) && delay == 0, 'no sponsor recovery');
}

const P256_GX: u256 = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
const P256_GY: u256 = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;

fn passkey_only_account(class_hash: starknet::class_hash::ClassHash, salt: felt252) -> IPersonalP2Dispatcher {
    let (address, _) = deploy_syscall(
        class_hash,
        salt,
        array![
            0, 0, 0, addr(0xAA).into(), addr(0xBB).into(), 0,
            0xa9870d8ed2a4d001a7968cb8fab26f5a, 0x872ee9dca8df2384047dfb3e44da67d0,
            0x97973dbdfc2ddae97cccb2ccceade807, 0x620c6be9235e8e700e6cc5412a2ff252,
            0x8fe4aeb9a28632c7995cf3ba831d9763, 0x49960de5880e8c687434170f6476605b,
        ].span(),
        false,
    ).unwrap_syscall();
    IPersonalP2Dispatcher { contract_address: address }
}

#[test]
fn test_replacing_the_passkey_ends_the_old_one_on_both_account_versions() {
    let challenge: felt252 = 0x04a5b6c7d8e9f0112233445566778899aabbccddeeff0011223344556677889;
    let mut classes = array![
        ObibaPersonalAccount::TEST_CLASS_HASH, super::personal_account_v2::ObibaPersonalAccountV2::TEST_CLASS_HASH,
    ];
    let mut salt: felt252 = 601;
    while let Option::Some(class_hash) = classes.pop_front() {
        let account = passkey_only_account(class_hash, salt);
        assert(account.is_valid_signature(challenge, real_chromium_webauthn_sig(false, false)) == VALIDATED, 'old works');
        set_contract_address(account.contract_address);
        account.set_passkey_with_rp(P256_GX, P256_GY, account.get_passkey_rp_id_hash());
        assert(account.is_valid_signature(challenge, real_chromium_webauthn_sig(false, false)) == 0, 'old refused');
        assert(account.get_public_key() == 0, 'no other signer');
        salt += 1;
    };
}

#[test]
#[should_panic(expected: ('only self', 'ENTRYPOINT_FAILED'))]
fn test_nobody_else_can_replace_the_passkey() {
    let account = passkey_only_account(ObibaPersonalAccount::TEST_CLASS_HASH, 611);
    set_contract_address(addr(0xBAD));
    account.set_passkey_with_rp(P256_GX, P256_GY, 1);
}

#[test]
#[should_panic(expected: ('only self', 'ENTRYPOINT_FAILED'))]
fn test_nobody_else_can_replace_the_passkey_on_the_newer_account() {
    let account = passkey_only_account(super::personal_account_v2::ObibaPersonalAccountV2::TEST_CLASS_HASH, 612);
    set_contract_address(addr(0xBAD));
    account.set_passkey_with_rp(P256_GX, P256_GY, 1);
}

#[test]
fn test_p2_personal_recovery_preserves_gateway_confidential_binding() {
    let s = deploy_real_usdc_stack(true);
    let guardian = addr(0x98);
    let (pa_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        502,
        array![
            0x1111,
            guardian.into(),
            300,
            s.gateway.contract_address.into(),
            s.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let pa = IPersonalP2Dispatcher { contract_address: pa_addr };

    set_contract_address(s.ops);
    s.gateway.admit_account(pa_addr, 1, true, true);
    let sk: felt252 = 54321;
    let (kx, ky, rx, ry, sig) = sign_pop(s.gateway.contract_address, pa_addr, 0, sk, 7777);
    set_contract_address(pa_addr);
    s.gateway.register_confidential_key(kx, ky, rx, ry, sig);

    s.usdc.mint(pa_addr, 2000000);
    s.usdc.approve(s.gateway.contract_address, 2000000);
    s.gateway.deposit_public_to_confidential_idempotent('dep_pre_rec', kx, ky, 2000);

    set_contract_address(guardian);
    pa.initiate_recovery(0x2222);
    set_block_timestamp(1400);
    pa.finalize_recovery();
    assert(pa.get_public_key() == 0x2222, 'key recovered');
    assert(s.gateway.account_owner(kx, ky) == pa_addr, 'tongo binding preserved');

    set_contract_address(pa_addr);
    let ro = build_rollover_payload(sk, 0, s.ledger.contract_address, s.gateway.contract_address, 999);
    s.gateway.execute_confidential_op_idempotent('ro_post_rec', 2, ro.span());
    let rq = build_ragequit_payload(
        sk,
        2000,
        addr(0xEE),
        s.ledger.get_balance(PubKey { x: kx, y: ky }),
        1,
        s.ledger.contract_address,
        s.gateway.contract_address,
        s.auditor_pk,
        Option::None,
        true,
        888,
    );
    s.gateway.execute_confidential_op_idempotent('rq_post_rec', 4, rq.span());
    assert(s.usdc.balance_of(addr(0xEE)) == 2000000, 'balance intact after recovery');
}

#[test]
fn test_p2_stateful_invariant_fuzz_real_tongo_vault_usdc_100_steps() {
    let s = deploy_real_usdc_stack(true);
    let u1 = addr(0xE1);
    let u2 = addr(0xE2);
    let ext = addr(0xE9);
    let sk1: felt252 = 11111;
    let sk2: felt252 = 22222;
    let pk1 = pubkey_from_sk(sk1);
    let pk2 = pubkey_from_sk(sk2);

    set_contract_address(s.ops);
    s.gateway.admit_account(u1, 1, true, true);
    s.gateway.admit_account(u2, 2, true, true);

    let (x1, y1, rx1, ry1, sig1) = sign_pop(s.gateway.contract_address, u1, 0, sk1, 1001);
    set_contract_address(u1);
    s.gateway.register_confidential_key(x1, y1, rx1, ry1, sig1);
    let (x2, y2, rx2, ry2, sig2) = sign_pop(s.gateway.contract_address, u2, 0, sk2, 1002);
    set_contract_address(u2);
    s.gateway.register_confidential_key(x2, y2, rx2, ry2, sig2);

    let total_minted: u256 = 200000000;
    s.usdc.mint(u1, 100000000);
    s.usdc.mint(u2, 100000000);

    let mut u1_bal_units: u128 = 0;
    let mut u1_pend_units: u128 = 0;
    let mut u2_bal_units: u128 = 0;
    let mut u2_pend_units: u128 = 0;
    let mut expected_vault: u256 = 0;
    let mut rng: u128 = 0x5EED1234;
    let mut ts: u64 = 1000;
    let mut step: u32 = 0;
    let (p_cap, b_cap, g_cap) = s.gateway.get_caps();

    while step < 100 {
        rng = (rng * 1103515245 + 12345) % 0x80000000;
        let action = rng % 5;
        let units: u128 = ((rng / 17) % 500 + 100);
        let amount: u256 = u256 { low: units, high: 0 } * 1000;
        if step % 20 == 0 {
            ts += 86400;
            set_block_timestamp(ts);
        }
        let day = ts / 86400;
        let op_id: felt252 = (step + 10000).into();

        if action == 0 {
            if s.usdc.balance_of(u1) >= amount {
                set_contract_address(u1);
                s.usdc.approve(s.gateway.contract_address, amount);
                s.gateway.deposit_public_to_confidential_idempotent(op_id, x1, y1, units);
                u1_pend_units += units;
                expected_vault += amount;
            }
        } else if action == 1 {
            if u1_pend_units > 0 {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let ro = build_rollover_payload(
                    sk1, n, s.ledger.contract_address, s.gateway.contract_address, 2000 + step.into(),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 2, ro.span());
                u1_bal_units += u1_pend_units;
                u1_pend_units = 0;
            }
        } else if action == 2 {
            if u1_bal_units >= units && u1_bal_units <= 60000 {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let tr = build_transfer_payload(
                    sk1,
                    pk2,
                    u1_bal_units,
                    units,
                    s.ledger.get_balance(pk1),
                    n,
                    16,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    3000 + (step.into() * 17),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 1, tr.span());
                u1_bal_units -= units;
                u2_pend_units += units;
            }
        } else if action == 3 {
            let (used_u1, used_g) = s.gateway.daily_exit_usage(day, u1);
            if u1_bal_units >= units && used_u1 + amount <= p_cap && used_g + amount <= g_cap {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let wd = build_withdraw_payload(
                    sk1,
                    u1_bal_units,
                    units,
                    ext,
                    s.ledger.get_balance(pk1),
                    n,
                    16,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    6000 + (step.into() * 19),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 3, wd.span());
                u1_bal_units -= units;
                expected_vault -= amount;
            }
        } else {
            let (used_u2, used_g) = s.gateway.daily_exit_usage(day, u2);
            if s.usdc.balance_of(u2) >= amount && used_u2 + amount <= b_cap && used_g + amount <= g_cap {
                set_contract_address(u2);
                s.usdc.approve(s.gateway.contract_address, amount);
                s.gateway.public_transfer_external_idempotent(op_id, ext, amount);
            }
        }

        assert(s.usdc.balance_of(s.gateway.contract_address) == 0, 'inv gw 0');
        assert(s.usdc.allowance(s.gateway.contract_address, s.ledger.contract_address) == 0, 'inv gw al 0');
        assert(s.usdc.balance_of(s.ledger.contract_address) == 0, 'inv led 0');
        assert(s.usdc.allowance(s.ledger.contract_address, s.vault.contract_address) == 0, 'inv led al 0');
        assert(s.usdc.balance_of(s.vault.contract_address) == expected_vault, 'inv vault eq');
        assert(s.vault.get_ledger_backing(s.ledger.contract_address) == expected_vault, 'inv back eq');
        let sum = s.usdc.balance_of(u1) + s.usdc.balance_of(u2) + s.usdc.balance_of(ext) + expected_vault;
        assert(sum == total_minted, 'inv conservation');
        let (eu1, eg) = s.gateway.daily_exit_usage(day, u1);
        let (eu2, _) = s.gateway.daily_exit_usage(day, u2);
        assert(eu1 <= p_cap && eu2 <= b_cap && eg <= g_cap, 'inv caps');
        assert(s.gateway.verify_ledger_security(), 'inv lock');
        let _ = (u2_bal_units, u2_pend_units);
        step += 1;
    };
}

#[test]
#[should_panic(expected: ('duplicate', 'ENTRYPOINT_FAILED'))]
fn test_p2_gateway_blocks_idempotent_replay_on_rollover() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let sk_a: felt252 = 12345;
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 7711);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let ro0 = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 111);
    s.gateway.execute_confidential_op_idempotent('same_op', 2, ro0.span());
    let ro1 = build_rollover_payload(sk_a, 1, s.ledger.contract_address, s.gateway.contract_address, 222);
    s.gateway.execute_confidential_op_idempotent('same_op', 2, ro1.span());
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_p2_tongo_blocks_direct_eoa_transfer_bypass() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xC1);
    let bob = addr(0xC2);
    let sk_a: felt252 = 12345;
    let sk_b: felt252 = 67890;
    let pk_a = pubkey_from_sk(sk_a);
    let pk_b = pubkey_from_sk(sk_b);
    let z = create_cipher_balance(pk_a, 0, 1);
    set_contract_address(alice);
    s.ledger
        .transfer(
            Transfer {
                from: pk_a,
                to: pk_b,
                transferBalance: z,
                transferBalanceSelf: z,
                hintTransfer: dummy_ae(),
                hintLeftover: dummy_ae(),
                auxiliarCipher: z,
                auxiliarCipher2: z,
                proof: ProofOfTransfer {
                    A_x: z.L,
                    A_r: z.L,
                    A_r2: z.L,
                    A_b: z.L,
                    A_b2: z.L,
                    A_v: z.L,
                    A_v2: z.L,
                    A_bar: z.L,
                    s_x: 1,
                    s_r: 1,
                    s_b: 1,
                    s_b2: 1,
                    s_r2: 1,
                    range: Range { commitments: array![].span(), proofs: array![].span() },
                    range2: Range { commitments: array![].span(), proofs: array![].span() },
                },
                auditPart: Option::None,
                auditPartTransfer: Option::None,
            },
            Option::None,
        );
    let _ = bob;
}

#[test]
fn test_p3_stateful_fuzz_120_steps_bidirectional_personal_business_with_ragequit() {
    let s = deploy_real_usdc_stack(true);
    let u1 = addr(0xF1);
    let u2 = addr(0xF2);
    let ext = addr(0xF9);
    let sk1: felt252 = 31337;
    let sk2: felt252 = 42424;
    let pk1 = pubkey_from_sk(sk1);
    let pk2 = pubkey_from_sk(sk2);

    set_contract_address(s.ops);
    s.gateway.admit_account(u1, 1, true, true);
    s.gateway.admit_account(u2, 2, true, true);

    let (x1, y1, rx1, ry1, sig1) = sign_pop(s.gateway.contract_address, u1, 0, sk1, 9001);
    set_contract_address(u1);
    s.gateway.register_confidential_key(x1, y1, rx1, ry1, sig1);
    let (x2, y2, rx2, ry2, sig2) = sign_pop(s.gateway.contract_address, u2, 0, sk2, 9002);
    set_contract_address(u2);
    s.gateway.register_confidential_key(x2, y2, rx2, ry2, sig2);

    let total_minted: u256 = 500000000;
    s.usdc.mint(u1, 250000000);
    s.usdc.mint(u2, 250000000);

    let mut u1_bal: u128 = 0;
    let mut u1_pend: u128 = 0;
    let mut u2_bal: u128 = 0;
    let mut u2_pend: u128 = 0;
    let mut expected_vault: u256 = 0;
    let mut rng: u128 = 0xCAFEBABE;
    let mut ts: u64 = 10000;
    let mut step: u32 = 0;
    let (p_cap, b_cap, g_cap) = s.gateway.get_caps();

    while step < 120 {
        rng = (rng * 1103515245 + 12345) % 0x80000000;
        let action = rng % 8;
        let units: u128 = ((rng / 23) % 400 + 50);
        let amount: u256 = u256 { low: units, high: 0 } * 1000;
        if step % 25 == 0 {
            ts += 86400;
            set_block_timestamp(ts);
        }
        let day = ts / 86400;
        let op_id: felt252 = (step + 50000).into();

        if action == 0 {
            if s.usdc.balance_of(u1) >= amount && u1_bal + u1_pend + units <= 55000 {
                set_contract_address(u1);
                s.usdc.approve(s.gateway.contract_address, amount);
                s.gateway.deposit_public_to_confidential_idempotent(op_id, x1, y1, units);
                u1_pend += units;
                expected_vault += amount;
            }
        } else if action == 1 {
            if s.usdc.balance_of(u2) >= amount && u2_bal + u2_pend + units <= 55000 {
                set_contract_address(u2);
                s.usdc.approve(s.gateway.contract_address, amount);
                s.gateway.deposit_public_to_confidential_idempotent(op_id, x2, y2, units);
                u2_pend += units;
                expected_vault += amount;
            }
        } else if action == 2 {
            if u1_pend > 0 {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let ro = build_rollover_payload(
                    sk1, n, s.ledger.contract_address, s.gateway.contract_address, 10000 + step.into(),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 2, ro.span());
                u1_bal += u1_pend;
                u1_pend = 0;
            }
        } else if action == 3 {
            if u2_pend > 0 {
                set_contract_address(u2);
                let n = s.ledger.get_nonce(pk2);
                let ro = build_rollover_payload(
                    sk2, n, s.ledger.contract_address, s.gateway.contract_address, 20000 + step.into(),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 2, ro.span());
                u2_bal += u2_pend;
                u2_pend = 0;
            }
        } else if action == 4 {
            if u1_bal >= units && u2_bal + u2_pend + units <= 55000 {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let tr = build_transfer_payload(
                    sk1,
                    pk2,
                    u1_bal,
                    units,
                    s.ledger.get_balance(pk1),
                    n,
                    16,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    30000 + (step.into() * 13),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 1, tr.span());
                u1_bal -= units;
                u2_pend += units;
            }
        } else if action == 5 {
            if u2_bal >= units && u1_bal + u1_pend + units <= 55000 {
                set_contract_address(u2);
                let n = s.ledger.get_nonce(pk2);
                let tr = build_transfer_payload(
                    sk2,
                    pk1,
                    u2_bal,
                    units,
                    s.ledger.get_balance(pk2),
                    n,
                    16,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    40000 + (step.into() * 17),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 1, tr.span());
                u2_bal -= units;
                u1_pend += units;
            }
        } else if action == 6 {
            let (used_u1, used_g) = s.gateway.daily_exit_usage(day, u1);
            if u1_bal >= units && used_u1 + amount <= p_cap && used_g + amount <= g_cap {
                set_contract_address(u1);
                let n = s.ledger.get_nonce(pk1);
                let wd = build_withdraw_payload(
                    sk1,
                    u1_bal,
                    units,
                    ext,
                    s.ledger.get_balance(pk1),
                    n,
                    16,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    50000 + (step.into() * 19),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 3, wd.span());
                u1_bal -= units;
                expected_vault -= amount;
            }
        } else {
            let rq_amt: u256 = u256 { low: u2_bal, high: 0 } * 1000;
            let (used_u2, used_g) = s.gateway.daily_exit_usage(day, u2);
            if u2_bal > 0 && used_u2 + rq_amt <= b_cap && used_g + rq_amt <= g_cap {
                set_contract_address(u2);
                let n = s.ledger.get_nonce(pk2);
                let rq = build_ragequit_payload(
                    sk2,
                    u2_bal,
                    ext,
                    s.ledger.get_balance(pk2),
                    n,
                    s.ledger.contract_address,
                    s.gateway.contract_address,
                    s.auditor_pk,
                    Option::None,
                    true,
                    60000 + (step.into() * 23),
                );
                s.gateway.execute_confidential_op_idempotent(op_id, 4, rq.span());
                u2_bal = 0;
                expected_vault -= rq_amt;
            }
        }

        assert(s.usdc.balance_of(s.gateway.contract_address) == 0, 'p3 gw 0');
        assert(s.usdc.allowance(s.gateway.contract_address, s.ledger.contract_address) == 0, 'p3 gw al 0');
        assert(s.usdc.balance_of(s.ledger.contract_address) == 0, 'p3 led 0');
        assert(s.usdc.allowance(s.ledger.contract_address, s.vault.contract_address) == 0, 'p3 led al 0');
        assert(s.usdc.balance_of(s.vault.contract_address) == expected_vault, 'p3 vault eq');
        assert(s.vault.get_ledger_backing(s.ledger.contract_address) == expected_vault, 'p3 back eq');
        assert(s.vault.get_total_backing() == expected_vault, 'p3 tot eq');
        let sum = s.usdc.balance_of(u1) + s.usdc.balance_of(u2) + s.usdc.balance_of(ext) + expected_vault;
        assert(sum == total_minted, 'p3 cons');
        assert(s.gateway.verify_ledger_security(), 'p3 lock');
        step += 1;
    };
}

#[test]
#[should_panic(expected: ('transfer', 'ENTRYPOINT_FAILED'))]
fn test_p3_malicious_fee_on_transfer_token_blocked_on_tongo_deposit() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xE3);
    let sk: felt252 = 77771;
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk, 8111);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.set_fee_bps(100);
    s.usdc.approve(s.gateway.contract_address, 1000000);
    s.gateway.deposit_public_to_confidential_idempotent('fee_op', ax, ay, 1000);
}

#[test]
#[should_panic(expected: ('transfer', 'ENTRYPOINT_FAILED'))]
fn test_p3_malicious_false_returning_erc20_blocked_on_tongo_deposit() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xE4);
    let sk: felt252 = 77772;
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk, 8112);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.set_return_false(true);
    s.usdc.approve(s.gateway.contract_address, 1000000);
    s.gateway.deposit_public_to_confidential_idempotent('false_op', ax, ay, 1000);
}

#[test]
#[should_panic]
fn test_p3_malicious_reentrant_erc20_blocked_on_tongo_vault() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xE5);
    let sk: felt252 = 77773;
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk, 8113);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.set_reenter_vault(s.vault.contract_address);
    s.usdc.approve(s.gateway.contract_address, 1000000);
    s.gateway.deposit_public_to_confidential_idempotent('reenter_op', ax, ay, 1000);
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_p3_revoked_ops_admin_cannot_admit_or_freeze_on_gateway() {
    let s = deploy_real_usdc_stack(true);
    let victim = addr(0xE6);
    let h = gw_hash(s.gateway.contract_address, 'SET_ROLE', 901, array![s.ops.into(), 0]);
    gov_exec_gw(s, h, 1150);
    set_contract_address(s.owner);
    s.gateway.execute_set_role(901, s.ops, 0);

    set_contract_address(s.ops);
    s.gateway.admit_account(victim, 1, true, true);
}

#[test]
#[should_panic(expected: ('duplicate', 'ENTRYPOINT_FAILED'))]
fn test_p3_gateway_idempotent_replay_blocked_on_transfer() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xE7);
    let bob = addr(0xE8);
    let sk_a: felt252 = 77774;
    let sk_b: felt252 = 77775;
    let pk_a = pubkey_from_sk(sk_a);
    let pk_b = pubkey_from_sk(sk_b);
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    s.gateway.admit_account(bob, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 8114);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (bx, by, brx, bry, bsig) = sign_pop(s.gateway.contract_address, bob, 0, sk_b, 8115);
    set_contract_address(bob);
    s.gateway.register_confidential_key(bx, by, brx, bry, bsig);

    s.usdc.mint(alice, 5000000);
    set_contract_address(alice);
    s.usdc.approve(s.gateway.contract_address, 2000000);
    s.gateway.deposit_public_to_confidential_idempotent('dep_tr', ax, ay, 2000);
    let ro = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 8201);
    s.gateway.execute_confidential_op_idempotent('ro_tr', 2, ro.span());

    let tr1 = build_transfer_payload(
        sk_a, pk_b, 2000, 500, s.ledger.get_balance(pk_a), 1, 16,
        s.ledger.contract_address, s.gateway.contract_address, s.auditor_pk, Option::None, 8202,
    );
    s.gateway.execute_confidential_op_idempotent('dup_tr', 1, tr1.span());
    let tr2 = build_transfer_payload(
        sk_a, pk_b, 1500, 500, s.ledger.get_balance(pk_a), 2, 16,
        s.ledger.contract_address, s.gateway.contract_address, s.auditor_pk, Option::None, 8203,
    );
    s.gateway.execute_confidential_op_idempotent('dup_tr', 1, tr2.span());
}

#[test]
#[should_panic(expected: ('duplicate', 'ENTRYPOINT_FAILED'))]
fn test_p3_gateway_idempotent_replay_blocked_on_withdraw() {
    let s = deploy_real_usdc_stack(true);
    let alice = addr(0xEA);
    let ext = addr(0xEB);
    let sk_a: felt252 = 77776;
    let pk_a = pubkey_from_sk(sk_a);
    set_contract_address(s.ops);
    s.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop(s.gateway.contract_address, alice, 0, sk_a, 8116);
    set_contract_address(alice);
    s.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    s.usdc.mint(alice, 5000000);
    s.usdc.approve(s.gateway.contract_address, 2000000);
    s.gateway.deposit_public_to_confidential_idempotent('dep_wd', ax, ay, 2000);
    let ro = build_rollover_payload(sk_a, 0, s.ledger.contract_address, s.gateway.contract_address, 8301);
    s.gateway.execute_confidential_op_idempotent('ro_wd', 2, ro.span());

    let wd1 = build_withdraw_payload(
        sk_a, 2000, 500, ext, s.ledger.get_balance(pk_a), 1, 16,
        s.ledger.contract_address, s.gateway.contract_address, s.auditor_pk, Option::None, 8302,
    );
    s.gateway.execute_confidential_op_idempotent('dup_wd', 3, wd1.span());
    let wd2 = build_withdraw_payload(
        sk_a, 1500, 500, ext, s.ledger.get_balance(pk_a), 2, 16,
        s.ledger.contract_address, s.gateway.contract_address, s.auditor_pk, Option::None, 8303,
    );
    s.gateway.execute_confidential_op_idempotent('dup_wd', 3, wd2.span());
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_p3_shielded_pool_double_refund_blocked() {
    let s = deploy_real_usdc_stack(true);
    let payer = addr(0xEC);
    set_contract_address(s.ops);
    s.gateway.admit_account(payer, 1, true, true);
    s.usdc.mint(payer, 50000000);
    set_contract_address(payer);
    let (_, _, _, tranche, _, _, _) = s.pool.pool_config();
    s.usdc.approve(s.pool.contract_address, tranche);
    let epoch = s.pool.next_epoch();
    let cm: u256 = 0x123456_u256;
    let fscope = digest(
        poseidon_hash_span(
            array![
                'OBIBA_FUND',
                'SN_SEPOLIA',
                s.pool.contract_address.into(),
                s.usdc.contract_address.into(),
                s.ledger.contract_address.into(),
                epoch.into(),
            ]
                .span(),
        ),
    );
    let m = digest(payer.into());
    let proof = array![
        cm.low.into(),
        cm.high.into(),
        9090,
        0,
        m.low.into(),
        m.high.into(),
        fscope.low.into(),
        fscope.high.into(),
    ];
    s.pool.fund(epoch, cm, proof.span());
    set_block_timestamp(5000);
    s.pool.refund(epoch, cm);
    s.pool.refund(epoch, cm);
}
