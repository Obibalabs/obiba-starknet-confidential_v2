use core::integer::u512;
use starknet::{ClassHash, ContractAddress};
use super::interfaces::PubKey;

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct StarkPoint {
    pub x: felt252,
    pub y: felt252,
}

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct CipherBalance {
    pub L: StarkPoint,
    pub R: StarkPoint,
}

#[derive(Copy, Drop, Serde)]
pub struct AEBalance {
    pub ciphertext: u512,
    pub nonce: u256,
}

#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct StoredAEBalance {
    pub limb0: u128,
    pub limb1: u128,
    pub limb2: u128,
    pub limb3: u128,
    pub nonce: u256,
}

pub fn pack_ae(a: AEBalance) -> StoredAEBalance {
    StoredAEBalance {
        limb0: a.ciphertext.limb0,
        limb1: a.ciphertext.limb1,
        limb2: a.ciphertext.limb2,
        limb3: a.ciphertext.limb3,
        nonce: a.nonce,
    }
}

pub fn unpack_ae(s: StoredAEBalance) -> AEBalance {
    AEBalance {
        ciphertext: u512 { limb0: s.limb0, limb1: s.limb1, limb2: s.limb2, limb3: s.limb3 },
        nonce: s.nonce,
    }
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfFund {
    pub Ax: StarkPoint,
    pub sx: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfAudit {
    pub Ax: StarkPoint,
    pub AL0: StarkPoint,
    pub AL1: StarkPoint,
    pub AR1: StarkPoint,
    pub sx: felt252,
    pub sb: felt252,
    pub sr: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct Audit {
    pub auditedBalance: CipherBalance,
    pub hint: AEBalance,
    pub proof: ProofOfAudit,
}

#[derive(Copy, Drop, Serde)]
pub struct Fund {
    pub to: PubKey,
    pub amount: u128,
    pub hint: AEBalance,
    pub proof: ProofOfFund,
    pub auditPart: Option<Audit>,
}

#[derive(Copy, Drop, Serde)]
pub struct BitProof {
    pub A0: StarkPoint,
    pub A1: StarkPoint,
    pub c0: felt252,
    pub s0: felt252,
    pub s1: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct Range {
    pub commitments: Span<StarkPoint>,
    pub proofs: Span<BitProof>,
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfWithdraw {
    pub A_x: StarkPoint,
    pub A_r: StarkPoint,
    pub A: StarkPoint,
    pub A_v: StarkPoint,
    pub sx: felt252,
    pub sb: felt252,
    pub sr: felt252,
    pub range: Range,
}

#[derive(Copy, Drop, Serde)]
pub struct Withdraw {
    pub from: PubKey,
    pub to: ContractAddress,
    pub amount: u128,
    pub hint: AEBalance,
    pub auxiliarCipher: CipherBalance,
    pub proof: ProofOfWithdraw,
    pub auditPart: Option<Audit>,
}

#[derive(Copy, Drop, Serde)]
pub struct RelayData {
    pub fee_to_sender: u128,
}

#[derive(Copy, Drop, Serde)]
pub struct WithdrawOptions {
    pub relayData: Option<RelayData>,
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfRagequit {
    pub Ax: StarkPoint,
    pub AR: StarkPoint,
    pub sx: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct Ragequit {
    pub from: PubKey,
    pub to: ContractAddress,
    pub amount: u128,
    pub hint: AEBalance,
    pub proof: ProofOfRagequit,
    pub auditPart: Option<Audit>,
}

#[derive(Copy, Drop, Serde)]
pub struct RagequitOptions {
    pub relayData: Option<RelayData>,
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfTransfer {
    pub A_x: StarkPoint,
    pub A_r: StarkPoint,
    pub A_r2: StarkPoint,
    pub A_b: StarkPoint,
    pub A_b2: StarkPoint,
    pub A_v: StarkPoint,
    pub A_v2: StarkPoint,
    pub A_bar: StarkPoint,
    pub s_x: felt252,
    pub s_r: felt252,
    pub s_b: felt252,
    pub s_b2: felt252,
    pub s_r2: felt252,
    pub range: Range,
    pub range2: Range,
}

#[derive(Copy, Drop, Serde)]
pub struct Transfer {
    pub from: PubKey,
    pub to: PubKey,
    pub transferBalance: CipherBalance,
    pub transferBalanceSelf: CipherBalance,
    pub hintTransfer: AEBalance,
    pub hintLeftover: AEBalance,
    pub auxiliarCipher: CipherBalance,
    pub auxiliarCipher2: CipherBalance,
    pub proof: ProofOfTransfer,
    pub auditPart: Option<Audit>,
    pub auditPartTransfer: Option<Audit>,
}

#[derive(Copy, Drop, Serde)]
pub struct ExternalData {
    pub toTongo: ContractAddress,
    pub auditPart: Option<Audit>,
}

#[derive(Copy, Drop, Serde)]
pub struct TransferOptions {
    pub relayData: Option<RelayData>,
    pub externalData: Option<ExternalData>,
}

#[derive(Copy, Drop, Serde)]
pub struct ProofOfRollOver {
    pub Ax: StarkPoint,
    pub sx: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct Rollover {
    pub to: PubKey,
    pub hint: AEBalance,
    pub proof: ProofOfRollOver,
}

#[derive(Copy, Drop, Serde)]
pub struct ExternalTransfer {
    pub fromTongo: ContractAddress,
    pub from: PubKey,
    pub nonce: u64,
    pub to: PubKey,
    pub transferBalance: CipherBalance,
    pub hintTransfer: AEBalance,
}

#[derive(Copy, Drop, Serde)]
pub struct TongoConfig {
    pub address: ContractAddress,
    pub tag: felt252,
    pub ERC20: ContractAddress,
    pub owner: ContractAddress,
    pub vault: ContractAddress,
    pub rate: u256,
    pub bit_size: u32,
    pub auditor_key: Option<PubKey>,
}

#[derive(Copy, Drop, Serde)]
pub struct VaultConfig {
    pub vault_address: ContractAddress,
    pub tongo_class_hash: ClassHash,
    pub ERC20: ContractAddress,
    pub rate: u256,
    pub bit_size: u32,
}

#[derive(Copy, Drop, Serde)]
pub struct TongoAccountState {
    pub balance: CipherBalance,
    pub pending: CipherBalance,
    pub nonce: u64,
    pub audit: Option<CipherBalance>,
    pub ae_balance: Option<AEBalance>,
    pub ae_audit_balance: Option<AEBalance>,
}

#[derive(Copy, Drop, Serde)]
pub struct GeneralPrefixData {
    pub chain_id: felt252,
    pub tongo_address: ContractAddress,
    pub sender_address: ContractAddress,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsFund {
    pub y: PubKey,
    pub amount: u128,
    pub nonce: u64,
    pub prefix_data: GeneralPrefixData,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsRollOver {
    pub y: PubKey,
    pub nonce: u64,
    pub prefix_data: GeneralPrefixData,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsWithdraw {
    pub y: PubKey,
    pub nonce: u64,
    pub to: ContractAddress,
    pub amount: u128,
    pub currentBalance: CipherBalance,
    pub auxiliarCipher: CipherBalance,
    pub bit_size: u32,
    pub prefix_data: GeneralPrefixData,
    pub data: Span<felt252>,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsRagequit {
    pub y: PubKey,
    pub nonce: u64,
    pub to: ContractAddress,
    pub amount: u128,
    pub currentBalance: CipherBalance,
    pub prefix_data: GeneralPrefixData,
    pub data: Span<felt252>,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsTransfer {
    pub from: PubKey,
    pub to: PubKey,
    pub nonce: u64,
    pub currentBalance: CipherBalance,
    pub transferBalance: CipherBalance,
    pub transferBalanceSelf: CipherBalance,
    pub auxiliarCipher: CipherBalance,
    pub auxiliarCipher2: CipherBalance,
    pub bit_size: u32,
    pub prefix_data: GeneralPrefixData,
    pub data: Span<felt252>,
}

#[derive(Copy, Drop, Serde)]
pub struct InputsAudit {
    pub y: PubKey,
    pub auditorPubKey: PubKey,
    pub storedBalance: CipherBalance,
    pub auditedBalance: CipherBalance,
    pub prefix_data: GeneralPrefixData,
}
