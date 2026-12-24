#[starknet::contract(account)]
pub mod ObibaPersonalAccountV2 {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use core::sha256::compute_sha256_byte_array;
    use starknet::account::Call;
    use starknet::secp256_trait::{Secp256Trait, is_valid_signature as verify_secp256_sig};
    use starknet::secp256r1::Secp256r1Point;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, VALIDATED, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };

    const SRC6_INTERFACE_ID: felt252 =
        0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;
    const SIG_STARK: felt252 = 0;
    const SIG_P256: felt252 = 1;
    const SIG_WEBAUTHN: felt252 = 2;
    const SIG_SESSION: felt252 = 3;
    const SESSION_TAG: felt252 = 'OBIBA_SESSION_V1';
    const SESSION_MAX_TTL: u64 = 120;
    const VALIDATE_ROUNDING: u64 = 3600;
    const SESSION_FIELDS: u32 = 10;
    const SELECTOR_APPLY_ACTIONS: felt252 =
        0x246333a752c1ac637ff1591c5c885e27d56060d241a29aad8475072da0777db;
    const SELECTOR_APPROVE: felt252 =
        0x219209e083275171774dab1df80982e9df2096516f06319c5c6d71ae0a8480c;
    const MIN_RECOVERY_DELAY: u64 = 60;
    const MAX_RECOVERY_DELAY: u64 = 2592000;
    const RECOVERY_WINDOW: u64 = 604800;
    const CLASS_PERSONAL: u8 = 1;
    const ANY_CALLER: felt252 = 'ANY_CALLER';
    const P256_N: u256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    const P256_HALF_N: u256 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    #[storage]
    struct Storage {
        public_key: felt252,
        passkey_x: u256,
        passkey_y: u256,
        passkey_rp_id_hash: u256,
        passkey_enabled: bool,
        guardian: ContractAddress,
        recovery_delay: u64,
        pending_public_key: felt252,
        recovery_eta: u64,
        recovery_expires_at: u64,
        bound_gateway: ContractAddress,
        bound_ledger: ContractAddress,
        outside_nonces: Map<felt252, bool>,
        session_nonces: Map<felt252, bool>,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        PublicKeyRotated: PublicKeyRotated,
        PasskeyUpdated: PasskeyUpdated,
        GuardianUpdated: GuardianUpdated,
        GuardianRevoked: GuardianRevoked,
        RecoveryInitiated: RecoveryInitiated,
        RecoveryCancelled: RecoveryCancelled,
        RecoveryFinalized: RecoveryFinalized,
        PolicyBound: PolicyBound,
        OutsideExecuted: OutsideExecuted,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PublicKeyRotated {
        pub old_public_key: felt252,
        pub new_public_key: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PasskeyUpdated {
        pub enabled: bool,
        pub x: u256,
        pub y: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GuardianUpdated {
        pub guardian: ContractAddress,
        pub delay: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GuardianRevoked {}

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryInitiated {
        pub new_public_key: felt252,
        pub eta: u64,
        pub expires_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryCancelled {}

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryFinalized {
        pub old_public_key: felt252,
        pub new_public_key: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyBound {
        pub gateway: ContractAddress,
        pub ledger: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OutsideExecuted {
        #[key]
        pub nonce: felt252,
        pub relayer: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        public_key: felt252,
        guardian: ContractAddress,
        recovery_delay: u64,
        bound_gateway: ContractAddress,
        bound_ledger: ContractAddress,
        passkey: Option<(u256, u256, u256)>,
    ) {
        match passkey {
            Option::Some((x, y, rp_id_hash)) => {
                assert(public_key == 0 && guardian.is_zero() && recovery_delay == 0, 'custody');
                assert(!bound_gateway.is_zero() && !bound_ledger.is_zero(), 'policy');
                assert(rp_id_hash != 0, 'rp id');
                assert(
                    Secp256Trait::<Secp256r1Point>::secp256_ec_new_syscall(x, y)
                        .unwrap_syscall().is_some(),
                    'passkey',
                );
                self.passkey_x.write(x);
                self.passkey_y.write(y);
                self.passkey_rp_id_hash.write(rp_id_hash);
                self.passkey_enabled.write(true);
            },
            Option::None => { assert(public_key != 0, 'key'); },
        }
        if !guardian.is_zero() {
            assert(
                guardian != get_contract_address()
                    && recovery_delay >= MIN_RECOVERY_DELAY
                    && recovery_delay <= MAX_RECOVERY_DELAY,
                'delay',
            );
        }
        if !bound_gateway.is_zero() || !bound_ledger.is_zero() {
            assert(
                !bound_gateway.is_zero() && !bound_ledger.is_zero() && bound_gateway != bound_ledger,
                'policy',
            );
        }
        self.public_key.write(public_key);
        self.guardian.write(guardian);
        self.recovery_delay.write(recovery_delay);
        self.bound_gateway.write(bound_gateway);
        self.bound_ledger.write(bound_ledger);
    }

    fn only_self() {
        assert(get_caller_address() == get_contract_address(), 'only self');
    }

    fn clear_pending_recovery(ref self: ContractState) {
        if self.recovery_eta.read() != 0 {
            self.pending_public_key.write(0);
            self.recovery_eta.write(0);
            self.recovery_expires_at.write(0);
            self.emit(RecoveryCancelled {});
        }
    }

    fn b64url_char(v: u8) -> u8 {
        if v < 26 {
            65 + v
        } else if v < 52 {
            97 + (v - 26)
        } else if v < 62 {
            48 + (v - 52)
        } else if v == 62 {
            45
        } else {
            95
        }
    }

    fn u256_to_be_bytes(v: u256) -> Array<u8> {
        let mut rev: Array<u8> = array![];
        let mut lo = v.low;
        let mut i: u32 = 0;
        while i < 16 {
            let b: u8 = (lo % 256).try_into().unwrap();
            rev.append(b);
            lo = lo / 256;
            i += 1;
        };
        let mut hi = v.high;
        let mut j: u32 = 0;
        while j < 16 {
            let b: u8 = (hi % 256).try_into().unwrap();
            rev.append(b);
            hi = hi / 256;
            j += 1;
        };
        let mut out: Array<u8> = array![];
        let mut k: u32 = 32;
        while k > 0 {
            k -= 1;
            out.append(*rev.at(k));
        };
        out
    }

    fn encode_hash_b64url(hash: felt252) -> ByteArray {
        let bytes = u256_to_be_bytes(hash.into());
        let mut out: ByteArray = "";
        let mut i: u32 = 0;
        while i < 30 {
            let b0 = *bytes.at(i);
            let b1 = *bytes.at(i + 1);
            let b2 = *bytes.at(i + 2);
            out.append_byte(b64url_char(b0 / 4));
            out.append_byte(b64url_char(((b0 % 4) * 16) + (b1 / 16)));
            out.append_byte(b64url_char(((b1 % 16) * 4) + (b2 / 64)));
            out.append_byte(b64url_char(b2 % 64));
            i += 3;
        };
        let b30 = *bytes.at(30);
        let b31 = *bytes.at(31);
        out.append_byte(b64url_char(b30 / 4));
        out.append_byte(b64url_char(((b30 % 4) * 16) + (b31 / 16)));
        out.append_byte(b64url_char((b31 % 16) * 4));
        out
    }

    fn bytes_match_at(haystack: @ByteArray, offset: u32, needle: @ByteArray) -> bool {
        let n_len = needle.len();
        if offset + n_len > haystack.len() {
            return false;
        }
        let mut i: u32 = 0;
        while i < n_len {
            if haystack[offset + i] != needle[i] {
                return false;
            }
            i += 1;
        };
        true
    }

    fn sha256_words_to_u256(w: [u32; 8]) -> u256 {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = w;
        let high: u128 = (w0.into() * 0x1000000000000000000000000_u128)
            + (w1.into() * 0x10000000000000000_u128)
            + (w2.into() * 0x100000000_u128)
            + w3.into();
        let low: u128 = (w4.into() * 0x1000000000000000000000000_u128)
            + (w5.into() * 0x10000000000000000_u128)
            + (w6.into() * 0x100000000_u128)
            + w7.into();
        u256 { low, high }
    }

    fn append_sha256_words(ref dst: ByteArray, w: [u32; 8]) {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = w;
        let arr: Array<u32> = array![w0, w1, w2, w3, w4, w5, w6, w7];
        let mut i: u32 = 0;
        while i < 8 {
            let word = *arr.at(i);
            dst.append_byte(((word / 0x1000000) % 256).try_into().unwrap());
            dst.append_byte(((word / 0x10000) % 256).try_into().unwrap());
            dst.append_byte(((word / 0x100) % 256).try_into().unwrap());
            dst.append_byte((word % 256).try_into().unwrap());
            i += 1;
        };
    }

    fn parse_p256_rs(sig: Span<felt252>) -> Option<(u256, u256)> {
        let r_low: u128 = (*sig.at(1)).try_into()?;
        let r_high: u128 = (*sig.at(2)).try_into()?;
        let s_low: u128 = (*sig.at(3)).try_into()?;
        let s_high: u128 = (*sig.at(4)).try_into()?;
        let r = u256 { low: r_low, high: r_high };
        let s = u256 { low: s_low, high: s_high };
        if r == 0 || r >= P256_N || s == 0 || s > P256_HALF_N {
            return Option::None;
        }
        Option::Some((r, s))
    }

    fn verify_webauthn_signature(self: @ContractState, hash: felt252, sig: Span<felt252>) -> bool {
        if sig.len() < 9 || !self.passkey_enabled.read() {
            return false;
        }
        let (r, s) = match parse_p256_rs(sig) {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        let type_offset: u32 = match (*sig.at(5)).try_into() {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        let challenge_offset: u32 = match (*sig.at(6)).try_into() {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        let auth_len: u32 = match (*sig.at(7)).try_into() {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        if auth_len < 37 || 8 + auth_len >= sig.len() {
            return false;
        }
        let client_len_idx = 8 + auth_len;
        let client_len: u32 = match (*sig.at(client_len_idx)).try_into() {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        if client_len < 78 || client_len_idx + 1 + client_len != sig.len() {
            return false;
        }
        let mut auth_data: ByteArray = "";
        let mut i: u32 = 0;
        while i < auth_len {
            let b: u8 = match (*sig.at(8 + i)).try_into() {
                Option::Some(v) => v,
                Option::None => { return false; },
            };
            auth_data.append_byte(b);
            i += 1;
        };
        if (auth_data[32] & 0x01) == 0 {
            return false;
        }
        if self.public_key.read() == 0 && (auth_data[32] & 0x04) == 0 {
            return false;
        }
        let expected_rp = self.passkey_rp_id_hash.read();
        if expected_rp != 0 {
            let rp_bytes = u256_to_be_bytes(expected_rp);
            let mut j: u32 = 0;
            while j < 32 {
                if auth_data[j] != *rp_bytes.at(j) {
                    return false;
                }
                j += 1;
            };
        }
        let mut client_data: ByteArray = "";
        let mut k: u32 = 0;
        while k < client_len {
            let b: u8 = match (*sig.at(client_len_idx + 1 + k)).try_into() {
                Option::Some(v) => v,
                Option::None => { return false; },
            };
            client_data.append_byte(b);
            k += 1;
        };
        let expected_type: ByteArray = "\"type\":\"webauthn.get\"";
        if !bytes_match_at(@client_data, type_offset, @expected_type) {
            return false;
        }
        let mut expected_challenge: ByteArray = "\"challenge\":\"";
        expected_challenge.append(@encode_hash_b64url(hash));
        expected_challenge.append_byte(34);
        if !bytes_match_at(@client_data, challenge_offset, @expected_challenge) {
            return false;
        }
        let client_hash = compute_sha256_byte_array(@client_data);
        append_sha256_words(ref auth_data, client_hash);
        let msg_hash = sha256_words_to_u256(compute_sha256_byte_array(@auth_data));
        let pk_opt = Secp256Trait::<Secp256r1Point>::secp256_ec_new_syscall(
            self.passkey_x.read(), self.passkey_y.read(),
        )
            .unwrap_syscall();
        let pk: Secp256r1Point = match pk_opt {
            Option::Some(p) => p,
            Option::None => { return false; },
        };
        verify_secp256_sig(msg_hash, r, s, pk)
    }

    #[derive(Copy, Drop)]
    struct SessionScope {
        pool: felt252,
        viewing_commitment: felt252,
        operation: felt252,
        token: felt252,
        max_amount: u256,
        recipient: felt252,
        expires_at: u64,
        nonce: felt252,
        session_key: felt252,
    }

    fn parse_session(sig: Span<felt252>) -> Option<(SessionScope, felt252, felt252, u32)> {
        if sig.len() < SESSION_FIELDS + 3 {
            return Option::None;
        }
        let expires: u256 = (*sig.at(7)).into();
        if expires >= 0x10000000000000000 {
            return Option::None;
        }
        let amount: u256 = (*sig.at(6)).into();
        if amount >= 0x100000000000000000000000000000000 {
            return Option::None;
        }
        let scope = SessionScope {
            pool: *sig.at(1),
            viewing_commitment: *sig.at(2),
            operation: *sig.at(3),
            token: *sig.at(4),
            max_amount: amount,
            recipient: *sig.at(5),
            expires_at: expires.try_into().unwrap(),
            nonce: *sig.at(8),
            session_key: *sig.at(9),
        };
        Option::Some((scope, *sig.at(10), *sig.at(11), 12))
    }

    fn session_scope_hash(account: felt252, scope: SessionScope) -> felt252 {
        let amount: felt252 = scope.max_amount.try_into().unwrap();
        poseidon_hash_span(
            array![
                SESSION_TAG,
                account,
                scope.pool,
                scope.viewing_commitment,
                scope.operation,
                scope.token,
                amount,
                scope.recipient,
                scope.expires_at.into(),
                scope.nonce,
                scope.session_key,
            ]
                .span(),
        )
    }

    fn session_window(now: u64) -> u64 {
        if now % VALIDATE_ROUNDING == 0 {
            SESSION_MAX_TTL + VALIDATE_ROUNDING
        } else {
            SESSION_MAX_TTL
        }
    }

    pub(crate) fn verify_session_signature(self: @ContractState, hash: felt252, sig: Span<felt252>) -> bool {
        let (scope, r, s, auth_at) = match parse_session(sig) {
            Option::Some(v) => v,
            Option::None => { return false; },
        };
        if scope.session_key == 0 || scope.pool == 0 || scope.token == 0 {
            return false;
        }
        let now = get_block_timestamp();
        if scope.expires_at <= now || scope.expires_at > now + session_window(now) {
            return false;
        }
        if self.session_nonces.read(scope.nonce) {
            return false;
        }
        if !check_ecdsa_signature(hash, scope.session_key, r, s) {
            return false;
        }
        let account: felt252 = get_contract_address().into();
        let scope_hash = session_scope_hash(account, scope);
        let mut auth: Array<felt252> = array![];
        let mut i = auth_at;
        while i < sig.len() {
            auth.append(*sig.at(i));
            i += 1;
        };
        verify_root_signature(self, scope_hash, auth.span())
    }

    fn session_scope_of(sig: Span<felt252>) -> Option<SessionScope> {
        if sig.len() == 0 || *sig.at(0) != SIG_SESSION {
            return Option::None;
        }
        match parse_session(sig) {
            Option::Some((scope, _, _, _)) => Option::Some(scope),
            Option::None => Option::None,
        }
    }

    fn session_allows(scope: SessionScope, calls: Span<Call>) -> bool {
        if calls.len() == 0 || calls.len() > 2 {
            return false;
        }
        let mut ok = true;
        let mut seen_apply = false;
        let mut i = 0;
        while i < calls.len() {
            let call = calls.at(i);
            let to: felt252 = (*call.to).into();
            let selector = *call.selector;
            if selector == SELECTOR_APPLY_ACTIONS {
                if to != scope.pool || seen_apply {
                    ok = false;
                    break;
                }
                seen_apply = true;
            } else if selector == SELECTOR_APPROVE {
                let data = *call.calldata;
                if to != scope.token || data.len() != 3 || i != 0 {
                    ok = false;
                    break;
                }
                if *data.at(0) != scope.pool {
                    ok = false;
                    break;
                }
                let low: u256 = (*data.at(1)).into();
                let high: u256 = (*data.at(2)).into();
                if low >= 0x100000000000000000000000000000000
                    || high >= 0x100000000000000000000000000000000 {
                    ok = false;
                    break;
                }
                let value: u256 = low + high * 0x100000000000000000000000000000000;
                if value > scope.max_amount {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
            i += 1;
        };
        ok && seen_apply
    }

    fn verify_root_signature(self: @ContractState, hash: felt252, sig: Span<felt252>) -> bool {
        let public_key = self.public_key.read();
        if sig.len() == 2 {
            return public_key != 0 && check_ecdsa_signature(hash, public_key, *sig.at(0), *sig.at(1));
        }
        if sig.len() == 3 && *sig.at(0) == SIG_STARK {
            return public_key != 0 && check_ecdsa_signature(hash, public_key, *sig.at(1), *sig.at(2));
        }
        if public_key != 0 && sig.len() == 5 && *sig.at(0) == SIG_P256 && self.passkey_enabled.read() {
            let (r, s) = match parse_p256_rs(sig) {
                Option::Some(v) => v,
                Option::None => { return false; },
            };
            let pk_opt = Secp256Trait::<Secp256r1Point>::secp256_ec_new_syscall(
                self.passkey_x.read(), self.passkey_y.read(),
            )
                .unwrap_syscall();
            let pk: Secp256r1Point = match pk_opt {
                Option::Some(p) => p,
                Option::None => { return false; },
            };
            let msg: u256 = hash.into();
            return verify_secp256_sig(msg, r, s, pk);
        }
        if sig.len() >= 9 && *sig.at(0) == SIG_WEBAUTHN {
            return verify_webauthn_signature(self, hash, sig);
        }
        false
    }

    fn verify_signature_internal(self: @ContractState, hash: felt252, sig: Span<felt252>) -> bool {
        if sig.len() != 0 && *sig.at(0) == SIG_SESSION {
            return verify_session_signature(self, hash, sig);
        }
        verify_root_signature(self, hash, sig)
    }

    fn hash_calls(calls: Span<Call>) -> felt252 {
        let mut acc: Array<felt252> = array!['OBIBA_CALLS_V1', calls.len().into()];
        let mut i = 0;
        while i < calls.len() {
            let c = calls.at(i);
            acc.append((*c.to).into());
            acc.append(*c.selector);
            acc.append(poseidon_hash_span(*c.calldata));
            i += 1;
        };
        poseidon_hash_span(acc.span())
    }

    #[cfg(test)]
    pub(crate) fn set_root_for_testing(ref self: ContractState, key: felt252) {
        self.public_key.write(key);
    }

    #[external(v0)]
    fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
        assert(get_caller_address().is_zero(), 'protocol only');
        let tx = get_tx_info().unbox();
        assert(tx.version != 0, 'version');
        match session_scope_of(tx.signature) {
            Option::Some(scope) => {
                assert(session_allows(scope, calls.span()), 'scope');
                assert(scope.expires_at > get_block_timestamp(), 'expired');
                assert(!self.session_nonces.read(scope.nonce), 'session used');
            },
            Option::None => {},
        }
        assert(verify_signature_internal(self, tx.transaction_hash, tx.signature), 'sig');
        let ledger = self.bound_ledger.read();
        if !ledger.is_zero() {
            let mut i = 0;
            while i < calls.len() {
                assert(*calls.at(i).to != ledger, 'bypass');
                i += 1;
            };
        }
        VALIDATED
    }

    #[external(v0)]
    fn __validate_declare__(self: @ContractState, class_hash: felt252) -> felt252 {
        assert(get_caller_address().is_zero() && class_hash != 0, 'protocol only');
        let tx = get_tx_info().unbox();
        assert(tx.version != 0, 'version');
        assert(verify_root_signature(self, tx.transaction_hash, tx.signature), 'sig');
        VALIDATED
    }

    #[external(v0)]
    fn __validate_deploy__(
        self: @ContractState,
        class_hash: felt252,
        contract_address_salt: felt252,
        public_key: felt252,
        guardian: ContractAddress,
        recovery_delay: u64,
        bound_gateway: ContractAddress,
        bound_ledger: ContractAddress,
        passkey: Option<(u256, u256, u256)>,
    ) -> felt252 {
        assert(get_caller_address().is_zero() && class_hash != 0, 'protocol only');
        let _ = (contract_address_salt, public_key, guardian, recovery_delay, bound_gateway, bound_ledger, passkey);
        let tx = get_tx_info().unbox();
        assert(tx.version != 0, 'version');
        assert(verify_root_signature(self, tx.transaction_hash, tx.signature), 'sig');
        VALIDATED
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
        assert(get_caller_address().is_zero(), 'protocol only');
        let tx = get_tx_info().unbox();
        assert(tx.version != 0, 'version');
        assert(!self.busy.read(), 'reentrant');
        match session_scope_of(tx.signature) {
            Option::Some(scope) => {
                let now = get_block_timestamp();
                assert(scope.expires_at > now, 'expired');
                assert(scope.expires_at <= now + SESSION_MAX_TTL, 'expiry');
                assert(!self.session_nonces.read(scope.nonce), 'session used');
                assert(session_allows(scope, calls.span()), 'scope');
                self.session_nonces.write(scope.nonce, true);
            },
            Option::None => {},
        }
        self.busy.write(true);
        let ledger = self.bound_ledger.read();
        let mut results: Array<Span<felt252>> = array![];
        let mut i = 0;
        while i < calls.len() {
            let call = calls.at(i);
            if !ledger.is_zero() {
                assert(*call.to != ledger, 'bypass');
            }
            let res = call_contract_syscall(*call.to, *call.selector, *call.calldata)
                .unwrap_syscall();
            results.append(res);
            i += 1;
        };
        self.busy.write(false);
        results
    }

    #[external(v0)]
    fn execute_from_outside(
        ref self: ContractState,
        expected_caller: felt252,
        nonce: felt252,
        execute_after: u64,
        execute_before: u64,
        calls: Array<Call>,
        signature: Span<felt252>,
    ) -> Array<Span<felt252>> {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
        let relayer = get_caller_address();
        assert(expected_caller == ANY_CALLER || relayer.into() == expected_caller, 'caller');
        let now = get_block_timestamp();
        assert(now >= execute_after && now <= execute_before, 'window');
        assert(calls.len() > 0, 'empty');
        assert(nonce != 0 && !self.outside_nonces.read(nonce), 'nonce');
        let digest = poseidon_hash_span(
            array![
                'OBIBA_OUTSIDE_V1',
                get_tx_info().unbox().chain_id,
                get_contract_address().into(),
                expected_caller,
                nonce,
                execute_after.into(),
                execute_before.into(),
                hash_calls(calls.span()),
            ]
                .span(),
        );
        assert(verify_root_signature(@self, digest, signature), 'sig');
        self.outside_nonces.write(nonce, true);
        let ledger = self.bound_ledger.read();
        let me = get_contract_address();
        let mut results: Array<Span<felt252>> = array![];
        let mut i = 0;
        while i < calls.len() {
            let call = calls.at(i);
            assert(*call.to != me, 'self call');
            if !ledger.is_zero() {
                assert(*call.to != ledger, 'bypass');
            }
            let res = call_contract_syscall(*call.to, *call.selector, *call.calldata)
                .unwrap_syscall();
            results.append(res);
            i += 1;
        };
        self.emit(OutsideExecuted { nonce, relayer });
        self.busy.write(false);
        results
    }

    #[external(v0)]
    fn is_valid_signature(self: @ContractState, hash: felt252, signature: Array<felt252>) -> felt252 {
        if let Option::Some(scope) = session_scope_of(signature.span()) {
            let caller: felt252 = get_caller_address().into();
            if caller != 0 && caller != scope.pool {
                return 0;
            }
        }
        if verify_signature_internal(self, hash, signature.span()) {
            VALIDATED
        } else {
            0
        }
    }

    #[external(v0)]
    fn rotate_public_key(ref self: ContractState, new_public_key: felt252) {
        only_self();
        let old = self.public_key.read();
        assert(new_public_key != 0 && new_public_key != old, 'key');
        clear_pending_recovery(ref self);
        self.public_key.write(new_public_key);
        self.emit(PublicKeyRotated { old_public_key: old, new_public_key });
    }

    #[external(v0)]
    fn set_passkey(ref self: ContractState, x: u256, y: u256) {
        assert(self.public_key.read() != 0, 'rp id required');
        only_self();
        let pt = Secp256Trait::<Secp256r1Point>::secp256_ec_new_syscall(x, y).unwrap_syscall();
        assert(pt.is_some(), 'p256 point');
        clear_pending_recovery(ref self);
        self.passkey_x.write(x);
        self.passkey_y.write(y);
        self.passkey_enabled.write(true);
        self.emit(PasskeyUpdated { enabled: true, x, y });
    }

    #[external(v0)]
    fn set_passkey_with_rp(ref self: ContractState, x: u256, y: u256, rp_id_hash: u256) {
        only_self();
        assert(rp_id_hash != 0, 'rp');
        let pt = Secp256Trait::<Secp256r1Point>::secp256_ec_new_syscall(x, y).unwrap_syscall();
        assert(pt.is_some(), 'p256 point');
        clear_pending_recovery(ref self);
        self.passkey_x.write(x);
        self.passkey_y.write(y);
        self.passkey_rp_id_hash.write(rp_id_hash);
        self.passkey_enabled.write(true);
        self.emit(PasskeyUpdated { enabled: true, x, y });
    }

    #[external(v0)]
    fn disable_passkey(ref self: ContractState) {
        assert(self.public_key.read() != 0, 'last signer');
        only_self();
        clear_pending_recovery(ref self);
        self.passkey_enabled.write(false);
        self.passkey_x.write(0);
        self.passkey_y.write(0);
        self.passkey_rp_id_hash.write(0);
        self.emit(PasskeyUpdated { enabled: false, x: 0, y: 0 });
    }

    #[external(v0)]
    fn set_guardian(ref self: ContractState, guardian: ContractAddress, delay: u64) {
        only_self();
        assert(!guardian.is_zero() && guardian != get_contract_address(), 'guardian');
        assert(delay >= MIN_RECOVERY_DELAY && delay <= MAX_RECOVERY_DELAY, 'delay');
        clear_pending_recovery(ref self);
        self.guardian.write(guardian);
        self.recovery_delay.write(delay);
        self.emit(GuardianUpdated { guardian, delay });
    }

    #[external(v0)]
    fn revoke_guardian(ref self: ContractState) {
        only_self();
        assert(!self.guardian.read().is_zero(), 'none');
        clear_pending_recovery(ref self);
        self.guardian.write(Zero::zero());
        self.recovery_delay.write(0);
        self.emit(GuardianRevoked {});
    }

    #[external(v0)]
    fn bind_gateway_policy(
        ref self: ContractState, gateway: ContractAddress, ledger: ContractAddress,
    ) {
        only_self();
        assert(self.bound_ledger.read().is_zero() && self.bound_gateway.read().is_zero(), 'locked');
        assert(!gateway.is_zero() && !ledger.is_zero() && gateway != ledger, 'policy');
        self.bound_gateway.write(gateway);
        self.bound_ledger.write(ledger);
        self.emit(PolicyBound { gateway, ledger });
    }

    #[external(v0)]
    fn migrate_gateway_policy(
        ref self: ContractState, new_gateway: ContractAddress, new_ledger: ContractAddress,
    ) {
        let cur_gw = self.bound_gateway.read();
        assert(!cur_gw.is_zero() && get_caller_address() == cur_gw, 'auth');
        assert(
            !new_gateway.is_zero() && !new_ledger.is_zero() && new_gateway != new_ledger, 'policy',
        );
        self.bound_gateway.write(new_gateway);
        self.bound_ledger.write(new_ledger);
        self.emit(PolicyBound { gateway: new_gateway, ledger: new_ledger });
    }

    #[external(v0)]
    fn initiate_recovery(ref self: ContractState, new_public_key: felt252) {
        let g = self.guardian.read();
        assert(!g.is_zero() && get_caller_address() == g, 'guardian');
        assert(new_public_key != 0 && new_public_key != self.public_key.read(), 'key');
        let now = get_block_timestamp();
        let active_eta = self.recovery_eta.read();
        if active_eta != 0 {
            assert(now > self.recovery_expires_at.read(), 'active');
        }
        let eta = now + self.recovery_delay.read();
        let expires_at = eta + RECOVERY_WINDOW;
        self.pending_public_key.write(new_public_key);
        self.recovery_eta.write(eta);
        self.recovery_expires_at.write(expires_at);
        self.emit(RecoveryInitiated { new_public_key, eta, expires_at });
    }

    #[external(v0)]
    fn cancel_recovery(ref self: ContractState) {
        only_self();
        assert(self.recovery_eta.read() != 0, 'none');
        clear_pending_recovery(ref self);
    }

    #[external(v0)]
    fn finalize_recovery(ref self: ContractState) {
        let caller = get_caller_address();
        let g = self.guardian.read();
        assert(caller == get_contract_address() || (!g.is_zero() && caller == g), 'auth');
        let eta = self.recovery_eta.read();
        let exp = self.recovery_expires_at.read();
        let now = get_block_timestamp();
        assert(eta != 0 && now >= eta && now <= exp, 'delay');
        let next = self.pending_public_key.read();
        assert(next != 0, 'key');
        let old = self.public_key.read();
        self.public_key.write(next);
        self.pending_public_key.write(0);
        self.recovery_eta.write(0);
        self.recovery_expires_at.write(0);
        self.passkey_enabled.write(false);
        self.passkey_x.write(0);
        self.passkey_y.write(0);
        self.passkey_rp_id_hash.write(0);
        self.emit(RecoveryFinalized { old_public_key: old, new_public_key: next });
    }

    #[external(v0)]
    fn account_class(self: @ContractState) -> u8 {
        CLASS_PERSONAL
    }

    #[external(v0)]
    fn session_scope_digest(
        self: @ContractState,
        pool: felt252,
        viewing_commitment: felt252,
        operation: felt252,
        token: felt252,
        max_amount: u256,
        recipient: felt252,
        expires_at: u64,
        nonce: felt252,
        session_key: felt252,
    ) -> felt252 {
        session_scope_hash(
            get_contract_address().into(),
            SessionScope {
                pool, viewing_commitment, operation, token, max_amount, recipient, expires_at,
                nonce, session_key,
            },
        )
    }

    #[external(v0)]
    fn is_session_nonce_used(self: @ContractState, nonce: felt252) -> bool {
        self.session_nonces.read(nonce)
    }

    #[external(v0)]
    fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
        interface_id == SRC6_INTERFACE_ID
    }

    #[external(v0)]
    fn is_outside_nonce_used(self: @ContractState, nonce: felt252) -> bool {
        self.outside_nonces.read(nonce)
    }

    #[external(v0)]
    fn get_public_key(self: @ContractState) -> felt252 {
        self.public_key.read()
    }

    #[external(v0)]
    fn get_passkey(self: @ContractState) -> (bool, u256, u256) {
        (self.passkey_enabled.read(), self.passkey_x.read(), self.passkey_y.read())
    }

    #[external(v0)]
    fn get_passkey_rp_id_hash(self: @ContractState) -> u256 {
        self.passkey_rp_id_hash.read()
    }

    #[external(v0)]
    fn get_recovery_state(self: @ContractState) -> (ContractAddress, u64, felt252, u64, u64) {
        (
            self.guardian.read(),
            self.recovery_delay.read(),
            self.pending_public_key.read(),
            self.recovery_eta.read(),
            self.recovery_expires_at.read(),
        )
    }

    #[external(v0)]
    fn get_policy(self: @ContractState) -> (ContractAddress, ContractAddress) {
        (self.bound_gateway.read(), self.bound_ledger.read())
    }
}
