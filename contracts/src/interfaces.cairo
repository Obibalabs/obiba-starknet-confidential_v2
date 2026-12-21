use starknet::ContractAddress;

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct PubKey {
    pub x: felt252,
    pub y: felt252,
}

#[derive(Copy, Drop, Serde)]
pub struct OutsideFund {
    pub to: PubKey,
    pub amount: u128,
}

#[starknet::interface]
pub trait IToken<T> {
    fn balance_of(self: @T, account: ContractAddress) -> u256;
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn transfer(ref self: T, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
}

#[starknet::interface]
pub trait ITokenMetadata<T> {
    fn decimals(self: @T) -> u8;
}

#[starknet::interface]
pub trait IVault<T> {
    fn ERC20(self: @T) -> ContractAddress;
    fn get_rate(self: @T) -> u256;
    fn get_bit_size(self: @T) -> u32;
    fn is_known_tongo(self: @T, address: ContractAddress) -> bool;
    fn deposit(ref self: T, amount: u256);
    fn withdraw(ref self: T, amount: u256);
}

#[starknet::interface]
pub trait ILedger<T> {
    fn get_vault(self: @T) -> ContractAddress;
    fn get_rate(self: @T) -> u256;
    fn get_owner(self: @T) -> ContractAddress;
    fn ERC20(self: @T) -> ContractAddress;
    fn outside_fund(ref self: T, outsideFund: OutsideFund);
    fn change_auditor_key(ref self: T, new_auditor_key: PubKey);
    fn revokeTongo(ref self: T, address: ContractAddress);
    fn set_authorized_pool(ref self: T, pool: ContractAddress, allowed: bool);
    fn is_gateway_locked(self: @T) -> bool;
}

#[starknet::interface]
pub trait IVerifier<T> {
    fn verify_groth16_proof_bn254(self: @T, proof: Span<felt252>) -> Result<Span<u256>, felt252>;
}

#[starknet::interface]
pub trait IObibaAccountClass<T> {
    fn account_class(self: @T) -> u8;
}

#[starknet::interface]
pub trait IObibaGatewayView<T> {
    fn authorized_recipient(self: @T, actor: ContractAddress) -> bool;
    fn eligible(self: @T, actor: ContractAddress) -> bool;
    fn account_owner(self: @T, x: felt252, y: felt252) -> ContractAddress;
    fn account_owner_raw(self: @T, x: felt252, y: felt252) -> ContractAddress;
    fn is_key_retired(self: @T, x: felt252, y: felt252) -> bool;
    fn is_halted(self: @T) -> bool;
    fn is_paused(self: @T, flag: u8) -> bool;
    fn has_role(self: @T, actor: ContractAddress, role: u8) -> bool;
    fn config(self: @T) -> (ContractAddress, ContractAddress, ContractAddress, u256);
}
