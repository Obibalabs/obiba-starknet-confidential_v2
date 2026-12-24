#[starknet::contract]
mod MockPool {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        applied: felt252,
    }

    #[external(v0)]
    fn apply_actions(ref self: ContractState, first: felt252, second: felt252) {
        self.applied.write(first + second);
    }

    #[external(v0)]
    fn applied(self: @ContractState) -> felt252 {
        self.applied.read()
    }
}

#[starknet::contract]
mod MockSpendToken {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        allowed: u256,
    }

    #[external(v0)]
    fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
        let _ = spender;
        self.allowed.write(amount);
        true
    }

    #[external(v0)]
    fn allowed(self: @ContractState) -> u256 {
        self.allowed.read()
    }
}

use starknet::account::Call;
use starknet::syscalls::deploy_syscall;
use starknet::testing::{set_block_timestamp, set_contract_address, set_signature, set_version};
use starknet::{ContractAddress, SyscallResultTrait};
use super::personal_account_v2::ObibaPersonalAccountV2;

const SIG_SESSION: felt252 = 3;
const APPLY: felt252 = 0x246333a752c1ac637ff1591c5c885e27d56060d241a29aad8475072da0777db;
const APPROVE: felt252 = 0x219209e083275171774dab1df80982e9df2096516f06319c5c6d71ae0a8480c;
const POOL: felt252 = 0x15f6ee7675ebdcc3fec295d44497733dadd3b98f93b17a056d2d363c286f4dd;
const TOKEN: felt252 = 0x512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343;
const SESSION_KEY: felt252 = 0x7c9e6679b0e4d4b2c8bd1a9f2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1;
const AMOUNT: felt252 = 10000000;
const EXPIRES: felt252 = 1060;
const NONCE: felt252 = 0x9001;

#[starknet::interface]
trait ISessionAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>) -> Array<Span<felt252>>;
    fn session_scope_digest(
        self: @T,
        pool: felt252,
        viewing_commitment: felt252,
        operation: felt252,
        token: felt252,
        max_amount: u256,
        recipient: felt252,
        expires_at: u64,
        nonce: felt252,
        session_key: felt252,
    ) -> felt252;
    fn is_session_nonce_used(self: @T, nonce: felt252) -> bool;
    fn account_class(self: @T) -> u8;
}

fn address(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

fn deploy(salt: felt252) -> ISessionAccountDispatcher {
    let (account, _) = deploy_syscall(
        ObibaPersonalAccountV2::TEST_CLASS_HASH.try_into().unwrap(),
        salt,
        array![0x1234, address(0xF1).into(), 120, 0, 0, 1].span(),
        false,
    )
        .unwrap_syscall();
    ISessionAccountDispatcher { contract_address: account }
}

fn session_signature(
    pool: felt252, token: felt252, amount: felt252, recipient: felt252, expires: felt252, nonce: felt252,
) -> Span<felt252> {
    array![
        SIG_SESSION, pool, 0x77, 'SHIELD', token, recipient, amount, expires, nonce, SESSION_KEY,
        0x1111, 0x2222, 0, 0x3333, 0x4444,
    ]
        .span()
}

fn default_session() -> Span<felt252> {
    session_signature(POOL, TOKEN, AMOUNT, 0, EXPIRES, NONCE)
}

fn apply_call(target: felt252) -> Call {
    Call { to: address(target), selector: APPLY, calldata: array![0x1, 0x2].span() }
}

fn approve_call(target: felt252, spender: felt252, low: felt252, high: felt252) -> Call {
    Call { to: address(target), selector: APPROVE, calldata: array![spender, low, high].span() }
}

fn validate(account: ISessionAccountDispatcher, calls: Array<Call>) {
    set_version(3);
    set_block_timestamp(1000);
    set_signature(default_session());
    set_contract_address(address(0));
    account.__validate__(calls);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_call_a_selector_outside_its_scope() {
    let account = deploy(1);
    let call = Call {
        to: address(POOL), selector: 'transfer_everything', calldata: array![].span(),
    };
    validate(account, array![call]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_apply_actions_on_another_contract() {
    let account = deploy(2);
    validate(account, array![apply_call(0xdead)]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_approve_a_spender_other_than_the_pool() {
    let account = deploy(3);
    validate(account, array![approve_call(TOKEN, 0xdead, AMOUNT, 0), apply_call(POOL)]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_approve_more_than_the_authorized_amount() {
    let account = deploy(4);
    validate(account, array![approve_call(TOKEN, POOL, AMOUNT + 1, 0), apply_call(POOL)]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_approve_a_token_outside_its_scope() {
    let account = deploy(5);
    validate(account, array![approve_call(0xbeef, POOL, AMOUNT, 0), apply_call(POOL)]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_carry_two_pool_calls() {
    let account = deploy(6);
    validate(account, array![apply_call(POOL), apply_call(POOL)]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_carry_an_empty_call_list() {
    let account = deploy(7);
    validate(account, array![]);
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_carry_more_calls_than_a_deposit_needs() {
    let account = deploy(8);
    validate(
        account, array![approve_call(TOKEN, POOL, AMOUNT, 0), apply_call(POOL), apply_call(POOL)],
    );
}

#[test]
#[should_panic(expected: ('scope', 'ENTRYPOINT_FAILED'))]
fn session_cannot_put_the_allowance_after_the_pool_call() {
    let account = deploy(9);
    validate(account, array![apply_call(POOL), approve_call(TOKEN, POOL, AMOUNT, 0)]);
}

#[test]
#[should_panic(expected: ('expired', 'ENTRYPOINT_FAILED'))]
fn session_cannot_be_used_after_it_expires() {
    let account = deploy(10);
    set_version(3);
    set_block_timestamp(2000);
    set_signature(default_session());
    set_contract_address(address(0));
    account.__validate__(array![apply_call(POOL)]);
}

#[test]
#[should_panic(expected: ('sig', 'ENTRYPOINT_FAILED'))]
fn a_scoped_call_still_needs_a_real_signature() {
    let account = deploy(11);
    validate(account, array![apply_call(POOL)]);
}

#[test]
fn the_scope_digest_changes_with_every_field_it_binds() {
    let account = deploy(12);
    let base = account
        .session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000000, 0, 1060, NONCE, SESSION_KEY);
    let variants = array![
        account.session_scope_digest(0xdead, 0x77, 'SHIELD', TOKEN, 10000000, 0, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x78, 'SHIELD', TOKEN, 10000000, 0, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'WITHDRAW', TOKEN, 10000000, 0, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', 0xbeef, 10000000, 0, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000001, 0, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000000, 0x5, 1060, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000000, 0, 1061, NONCE, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000000, 0, 1060, 0x9002, SESSION_KEY),
        account.session_scope_digest(POOL, 0x77, 'SHIELD', TOKEN, 10000000, 0, 1060, NONCE, 0x5555),
    ];
    let mut i = 0;
    while i < variants.len() {
        assert(*variants.at(i) != base, 'field not bound');
        i += 1;
    };
}

#[test]
fn a_fresh_account_has_used_no_session_nonce() {
    let account = deploy(13);
    assert(!account.is_session_nonce_used(NONCE), 'unused');
    assert(account.account_class() == 1, 'personal');
}

fn deploy_pool(salt: felt252) -> ContractAddress {
    let (pool, _) = deploy_syscall(
        MockPool::TEST_CLASS_HASH.try_into().unwrap(), salt, array![].span(), false,
    )
        .unwrap_syscall();
    pool
}

fn deploy_token(salt: felt252) -> ContractAddress {
    let (token, _) = deploy_syscall(
        MockSpendToken::TEST_CLASS_HASH.try_into().unwrap(), salt, array![].span(), false,
    )
        .unwrap_syscall();
    token
}

fn spend_once(account: ISessionAccountDispatcher, pool: ContractAddress, token: ContractAddress) {
    set_version(3);
    set_block_timestamp(1000);
    set_signature(
        session_signature(pool.into(), token.into(), AMOUNT, 0, EXPIRES, NONCE),
    );
    set_contract_address(address(0));
    account
        .__execute__(
            array![
                Call {
                    to: token, selector: APPROVE, calldata: array![pool.into(), AMOUNT, 0].span(),
                },
                Call { to: pool, selector: APPLY, calldata: array![0x1, 0x2].span() },
            ],
        );
}

#[test]
fn a_session_nonce_is_spent_when_the_operation_executes() {
    let pool = deploy_pool(40);
    let token = deploy_token(41);
    let account = deploy(42);
    assert(!account.is_session_nonce_used(NONCE), 'unspent before');
    spend_once(account, pool, token);
    assert(account.is_session_nonce_used(NONCE), 'spent after');
}

#[test]
#[should_panic(expected: ('session used', 'ENTRYPOINT_FAILED'))]
fn a_spent_session_cannot_be_replayed() {
    let pool = deploy_pool(43);
    let token = deploy_token(44);
    let account = deploy(45);
    spend_once(account, pool, token);
    spend_once(account, pool, token);
}

const ROOT_KEY: felt252 = 0xfc7c35777d0af2a35e4fccf9ad23c0667b28d3d05739aebd2d8644391aaf71;
const SIGNED_DIGEST: felt252 = 0x1234abcd;

fn signed_at(now: u64, digest: felt252, signature: Array<felt252>) -> bool {
    let mut state = ObibaPersonalAccountV2::contract_state_for_testing();
    set_contract_address(address(0xACC));
    set_block_timestamp(now);
    ObibaPersonalAccountV2::set_root_for_testing(ref state, ROOT_KEY);
    ObibaPersonalAccountV2::verify_session_signature(@state, digest, signature.span())
}

fn ends_7300() -> Array<felt252> {
    array![0x3, 0xb001, 0x77, 0x534849454c44, 0xc001, 0x0, 0x186a0, 0x1c84, 0x9001, 0x576b4897a43f3e81dc1d04d986c6c9177ba0735d8ee26023899257aa08c487b, 0x48c5c932df33e7df139e5a0a2ab1725e5a76912fb340716b3d0e974dac3a6ea, 0x39af4d7f14a9b5cb6ba8e63e19f5080743ca8f9daea3cbf65da3fea6b23a721, 0x0, 0x5615acf2e7bc0361b4b33c83a04d9c793e8d618d22bf8ee1234fc42e7aec4b9, 0xe8de57f14640d2d793b0e3eeabba55b16972ba1498b67b8e14a18ad1098766]
}

fn ends_9000() -> Array<felt252> {
    array![0x3, 0xb001, 0x77, 0x534849454c44, 0xc001, 0x0, 0x186a0, 0x2328, 0x9001, 0x576b4897a43f3e81dc1d04d986c6c9177ba0735d8ee26023899257aa08c487b, 0x48c5c932df33e7df139e5a0a2ab1725e5a76912fb340716b3d0e974dac3a6ea, 0x39af4d7f14a9b5cb6ba8e63e19f5080743ca8f9daea3cbf65da3fea6b23a721, 0x0, 0x474b877fb403d1229bd3ccf0c3588db974572b8ed882529fe80286bd1b6fdcc, 0x272d3b20c72c6c169f3601e726320e577f32cb5910767465c073775f3dfd486]
}

fn ends_10900() -> Array<felt252> {
    array![0x3, 0xb001, 0x77, 0x534849454c44, 0xc001, 0x0, 0x186a0, 0x2a94, 0x9001, 0x576b4897a43f3e81dc1d04d986c6c9177ba0735d8ee26023899257aa08c487b, 0x48c5c932df33e7df139e5a0a2ab1725e5a76912fb340716b3d0e974dac3a6ea, 0x39af4d7f14a9b5cb6ba8e63e19f5080743ca8f9daea3cbf65da3fea6b23a721, 0x0, 0x115e4dbab387311c1bb965b1353de2263a906194c2dd36743493484ed19f8b8, 0x4fb9d23f4a9d25f32f77694d65e0b320bc2e9e8d72a2c078cff88d9dcde92c9]
}

#[test]
fn a_real_session_signature_is_accepted_inside_its_window() {
    assert(signed_at(7299, SIGNED_DIGEST, ends_7300()), 'last second');
    assert(signed_at(7201, SIGNED_DIGEST, ends_7300()), 'inside');
    assert(signed_at(8880, SIGNED_DIGEST, ends_9000()), 'longest');
}

#[test]
fn a_real_session_signature_is_refused_outside_its_window() {
    assert(!signed_at(7300, SIGNED_DIGEST, ends_7300()), 'ended');
    assert(!signed_at(8879, SIGNED_DIGEST, ends_9000()), 'too long');
}

#[test]
fn validation_time_rounded_down_to_the_hour_still_accepts_the_session() {
    assert(signed_at(7200, SIGNED_DIGEST, ends_9000()), 'rounded');
    assert(signed_at(7200, SIGNED_DIGEST, ends_10900()), 'end of the hour');
    assert(!signed_at(3600, SIGNED_DIGEST, ends_9000()), 'another hour');
}

#[test]
fn a_real_session_signature_does_not_cover_another_digest() {
    assert(!signed_at(7250, 0x1234abce, ends_7300()), 'digest');
}
