#[starknet::contract]
pub mod ObibaComplianceRegistry {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{
        ContractAddress, get_block_timestamp, get_caller_address, get_contract_address, get_tx_info,
    };
    use super::super::interfaces::PubKey;
    use super::super::roles::{
        ACTION_GRACE_PERIOD, MASK_EMERGENCY_REVOCABLE, MAX_TIMELOCK_DELAY, MIN_TIMELOCK_DELAY,
        ROLE_ATTESTER, ROLE_COMPLIANCE, ROLE_GOV_CHECKER, ROLE_OWNER, ROLE_SECURITY_ADMIN,
        ROLE_SUPPORT, validate_role_combination,
    };
    use super::super::schnorr::validate_stark_point;

    pub const PURPOSE_SUPPORT: felt252 = 'SUPPORT';
    pub const PURPOSE_COMPLIANCE: felt252 = 'COMPLIANCE';
    pub const PURPOSE_THIRD_PARTY: felt252 = 'THIRD_PARTY';
    pub const MAX_SUPPORT_DISCLOSURE_TTL: u64 = 604800;
    pub const MAX_DISCLOSURE_TTL: u64 = 7776000;

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct GovAction {
        pub proposer: ContractAddress,
        pub approver: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
        pub immediate: bool,
        pub executed: bool,
        pub cancelled: bool,
    }

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct DisclosureGrant {
        pub owner: ContractAddress,
        pub reviewer: ContractAddress,
        pub scope_hash: felt252,
        pub purpose_tag: felt252,
        pub expires_at: u64,
        pub incoming_only: bool,
        pub revoked: bool,
    }

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct PaymentCredential {
        pub subject: ContractAddress,
        pub issuer: ContractAddress,
        pub credential_type: felt252,
        pub claim_commitment: felt252,
        pub issued_at: u64,
        pub expires_at: u64,
        pub revoked: bool,
    }

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct AccessLogEntry {
        pub case_id_hash: felt252,
        pub auditor_epoch: u64,
        pub scope_commitment: felt252,
        pub timestamp: u64,
        pub operator: ContractAddress,
        pub grant_id: felt252,
    }

    #[storage]
    struct Storage {
        roles: Map<ContractAddress, u8>,
        owner_count: u32,
        checker_count: u32,
        security_count: u32,
        timelock_delay: u64,
        paused: bool,
        gov_actions: Map<felt252, GovAction>,
        auditor_epoch: u64,
        auditor_keys: Map<u64, PubKey>,
        auditor_activated_at: Map<u64, u64>,
        disclosures: Map<(ContractAddress, felt252), DisclosureGrant>,
        credentials: Map<(ContractAddress, felt252), PaymentCredential>,
        access_log_count: u64,
        access_logs: Map<u64, AccessLogEntry>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RoleUpdated: RoleUpdated,
        EmergencyRoleRevoked: EmergencyRoleRevoked,
        RegistryPaused: RegistryPaused,
        ActionProposed: ActionProposed,
        ActionApproved: ActionApproved,
        ActionCancelled: ActionCancelled,
        AuditorRotated: AuditorRotated,
        DisclosureGranted: DisclosureGranted,
        DisclosureRevoked: DisclosureRevoked,
        CredentialIssued: CredentialIssued,
        CredentialRevoked: CredentialRevoked,
        ComplianceAccessRecorded: ComplianceAccessRecorded,
        ScopedAccessRecorded: ScopedAccessRecorded,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RoleUpdated {
        #[key]
        pub actor: ContractAddress,
        pub role_mask: u8,
    }

    #[derive(Drop, starknet::Event)]
    pub struct EmergencyRoleRevoked {
        #[key]
        pub actor: ContractAddress,
        pub revoked_bits: u8,
        pub by: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RegistryPaused {
        pub paused: bool,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionProposed {
        #[key]
        pub action_hash: felt252,
        pub proposer: ContractAddress,
        pub immediate: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionApproved {
        #[key]
        pub action_hash: felt252,
        pub approver: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionCancelled {
        #[key]
        pub action_hash: felt252,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AuditorRotated {
        #[key]
        pub epoch: u64,
        pub x: felt252,
        pub y: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DisclosureGranted {
        #[key]
        pub grant_id: felt252,
        #[key]
        pub owner: ContractAddress,
        pub reviewer_hash: felt252,
        pub purpose_tag: felt252,
        pub expires_at: u64,
        pub incoming_only: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DisclosureRevoked {
        #[key]
        pub grant_id: felt252,
        #[key]
        pub owner: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct CredentialIssued {
        #[key]
        pub credential_id: felt252,
        #[key]
        pub issuer: ContractAddress,
        #[key]
        pub subject: ContractAddress,
        pub credential_type: felt252,
        pub expires_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct CredentialRevoked {
        #[key]
        pub credential_id: felt252,
        #[key]
        pub issuer: ContractAddress,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ComplianceAccessRecorded {
        #[key]
        pub entry_id: u64,
        #[key]
        pub case_id_hash: felt252,
        pub auditor_epoch: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ScopedAccessRecorded {
        #[key]
        pub entry_id: u64,
        #[key]
        pub grant_id: felt252,
        pub case_id_hash: felt252,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        gov_checker: ContractAddress,
        security_admin: ContractAddress,
        auditor_x: felt252,
        auditor_y: felt252,
        timelock_delay: u64,
    ) {
        assert(
            !owner.is_zero()
                && !gov_checker.is_zero()
                && !security_admin.is_zero()
                && owner != gov_checker
                && owner != security_admin
                && gov_checker != security_admin
                && timelock_delay >= MIN_TIMELOCK_DELAY
                && timelock_delay <= MAX_TIMELOCK_DELAY,
            'config',
        );
        let _ = validate_stark_point(auditor_x, auditor_y);
        self.roles.write(owner, ROLE_OWNER);
        self.roles.write(gov_checker, ROLE_GOV_CHECKER);
        self.roles.write(security_admin, ROLE_SECURITY_ADMIN);
        self.owner_count.write(1);
        self.checker_count.write(1);
        self.security_count.write(1);
        self.timelock_delay.write(timelock_delay);
        self.auditor_epoch.write(1);
        self.auditor_keys.write(1, PubKey { x: auditor_x, y: auditor_y });
        self.auditor_activated_at.write(1, get_block_timestamp());
    }

    fn require_role(self: @ContractState, mask: u8) {
        assert((self.roles.read(get_caller_address()) & mask) != 0, 'auth');
    }

    fn domain_action_hash(tag: felt252, nonce: u64, mut params: Array<felt252>) -> felt252 {
        let mut data: Array<felt252> = array![
            'OBIBA_REG_V1',
            tag,
            get_tx_info().unbox().chain_id,
            get_contract_address().into(),
            nonce.into(),
        ];
        let mut i = 0;
        while i < params.len() {
            data.append(*params.at(i));
            i += 1;
        };
        poseidon_hash_span(data.span())
    }

    fn consume_gov_action(ref self: ContractState, action_hash: felt252, require_timelock: bool) {
        let mut a = self.gov_actions.read(action_hash);
        let now = get_block_timestamp();
        assert(
            !a.proposer.is_zero()
                && !a.approver.is_zero()
                && a.proposer != a.approver
                && !a.executed
                && !a.cancelled,
            'unapproved',
        );
        if require_timelock {
            assert(!a.immediate, 'timelock');
        }
        assert(now >= a.eta && now <= a.expires_at, 'timelock');
        a.executed = true;
        self.gov_actions.write(action_hash, a);
    }

    #[external(v0)]
    fn propose_action(ref self: ContractState, action_hash: felt252, immediate: bool) {
        require_role(@self, ROLE_OWNER);
        assert(action_hash != 0, 'action');
        let existing = self.gov_actions.read(action_hash);
        assert(existing.proposer.is_zero(), 'exists');
        let proposer = get_caller_address();
        self.gov_actions.write(
            action_hash,
            GovAction {
                proposer,
                approver: Zero::zero(),
                eta: 0,
                expires_at: 0,
                immediate,
                executed: false,
                cancelled: false,
            },
        );
        self.emit(ActionProposed { action_hash, proposer, immediate });
    }

    #[external(v0)]
    fn approve_action(ref self: ContractState, action_hash: felt252) {
        require_role(@self, ROLE_GOV_CHECKER);
        let approver = get_caller_address();
        let mut a = self.gov_actions.read(action_hash);
        assert(
            !a.proposer.is_zero()
                && a.approver.is_zero()
                && a.proposer != approver
                && !a.executed
                && !a.cancelled,
            'action',
        );
        let now = get_block_timestamp();
        let eta = if a.immediate {
            now
        } else {
            now + self.timelock_delay.read()
        };
        let expires_at = eta + ACTION_GRACE_PERIOD;
        a.approver = approver;
        a.eta = eta;
        a.expires_at = expires_at;
        self.gov_actions.write(action_hash, a);
        self.emit(ActionApproved { action_hash, approver, eta, expires_at });
    }

    #[external(v0)]
    fn cancel_action(ref self: ContractState, action_hash: felt252) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER | ROLE_SECURITY_ADMIN);
        let mut a = self.gov_actions.read(action_hash);
        assert(!a.proposer.is_zero() && !a.executed && !a.cancelled, 'action');
        a.cancelled = true;
        self.gov_actions.write(action_hash, a);
        self.emit(ActionCancelled { action_hash, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_set_role(
        ref self: ContractState, nonce: u64, actor: ContractAddress, new_mask: u8,
    ) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER);
        assert(!actor.is_zero() && actor != get_contract_address(), 'addr');
        validate_role_combination(new_mask);
        let h = domain_action_hash('SET_ROLE', nonce, array![actor.into(), new_mask.into()]);
        consume_gov_action(ref self, h, true);
        let prev = self.roles.read(actor);
        let was_owner = (prev & ROLE_OWNER) != 0;
        let is_owner = (new_mask & ROLE_OWNER) != 0;
        if was_owner && !is_owner {
            let c = self.owner_count.read();
            assert(c > 1, 'last owner');
            self.owner_count.write(c - 1);
        } else if !was_owner && is_owner {
            self.owner_count.write(self.owner_count.read() + 1);
        }
        let was_checker = (prev & ROLE_GOV_CHECKER) != 0;
        let is_checker = (new_mask & ROLE_GOV_CHECKER) != 0;
        if was_checker && !is_checker {
            let c = self.checker_count.read();
            assert(c > 1, 'last checker');
            self.checker_count.write(c - 1);
        } else if !was_checker && is_checker {
            self.checker_count.write(self.checker_count.read() + 1);
        }
        let was_sec = (prev & ROLE_SECURITY_ADMIN) != 0;
        let is_sec = (new_mask & ROLE_SECURITY_ADMIN) != 0;
        if was_sec && !is_sec {
            let c = self.security_count.read();
            assert(c > 1, 'last security');
            self.security_count.write(c - 1);
        } else if !was_sec && is_sec {
            self.security_count.write(self.security_count.read() + 1);
        }
        self.roles.write(actor, new_mask);
        self.emit(RoleUpdated { actor, role_mask: new_mask });
    }

    #[external(v0)]
    fn emergency_revoke_role(ref self: ContractState, actor: ContractAddress, revoke_bits: u8) {
        require_role(@self, ROLE_SECURITY_ADMIN | ROLE_OWNER);
        let safe_bits = revoke_bits & MASK_EMERGENCY_REVOCABLE;
        assert(!actor.is_zero() && safe_bits != 0, 'role');
        let prev = self.roles.read(actor);
        let cleared = prev & safe_bits;
        assert(cleared != 0, 'none');
        let next = prev & (~safe_bits);
        self.roles.write(actor, next);
        self.emit(EmergencyRoleRevoked { actor, revoked_bits: cleared, by: get_caller_address() });
        self.emit(RoleUpdated { actor, role_mask: next });
    }

    #[external(v0)]
    fn pause(ref self: ContractState) {
        require_role(@self, ROLE_SECURITY_ADMIN | ROLE_OWNER);
        self.paused.write(true);
        self.emit(RegistryPaused { paused: true, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_unpause(ref self: ContractState, nonce: u64) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER);
        let h = domain_action_hash('UNPAUSE', nonce, array![]);
        consume_gov_action(ref self, h, false);
        self.paused.write(false);
        self.emit(RegistryPaused { paused: false, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_auditor_rotation(ref self: ContractState, nonce: u64, x: felt252, y: felt252) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER);
        assert(!self.paused.read(), 'paused');
        let _ = validate_stark_point(x, y);
        let cur_ep = self.auditor_epoch.read();
        let cur_pk = self.auditor_keys.read(cur_ep);
        assert(cur_pk.x != x || cur_pk.y != y, 'same key');
        let h = domain_action_hash('ROTATE_AUDITOR', nonce, array![x, y]);
        consume_gov_action(ref self, h, true);
        let next_epoch = cur_ep + 1;
        self.auditor_epoch.write(next_epoch);
        self.auditor_keys.write(next_epoch, PubKey { x, y });
        self.auditor_activated_at.write(next_epoch, get_block_timestamp());
        self.emit(AuditorRotated { epoch: next_epoch, x, y });
    }

    #[external(v0)]
    fn grant_disclosure(
        ref self: ContractState,
        grant_id: felt252,
        reviewer: ContractAddress,
        scope_hash: felt252,
        purpose_tag: felt252,
        expires_at: u64,
        incoming_only: bool,
    ) {
        assert(!self.paused.read(), 'paused');
        let owner = get_caller_address();
        let now = get_block_timestamp();
        let max_ttl = if purpose_tag == PURPOSE_SUPPORT {
            MAX_SUPPORT_DISCLOSURE_TTL
        } else {
            assert(
                purpose_tag == PURPOSE_COMPLIANCE || purpose_tag == PURPOSE_THIRD_PARTY, 'purpose',
            );
            MAX_DISCLOSURE_TTL
        };
        assert(
            grant_id != 0
                && !reviewer.is_zero()
                && reviewer != owner
                && scope_hash != 0
                && expires_at > now
                && expires_at - now <= max_ttl,
            'grant',
        );
        let existing = self.disclosures.read((owner, grant_id));
        assert(existing.owner.is_zero(), 'exists');
        self.disclosures.write(
            (owner, grant_id),
            DisclosureGrant {
                owner,
                reviewer,
                scope_hash,
                purpose_tag,
                expires_at,
                incoming_only,
                revoked: false,
            },
        );
        let reviewer_hash = poseidon_hash_span(array![reviewer.into(), grant_id].span());
        self.emit(
            DisclosureGranted {
                grant_id, owner, reviewer_hash, purpose_tag, expires_at, incoming_only,
            },
        );
    }

    #[external(v0)]
    fn revoke_disclosure(ref self: ContractState, grant_id: felt252) {
        let owner = get_caller_address();
        let mut g = self.disclosures.read((owner, grant_id));
        assert(g.owner == owner && !g.revoked, 'auth');
        g.revoked = true;
        self.disclosures.write((owner, grant_id), g);
        self.emit(DisclosureRevoked { grant_id, owner });
    }

    #[external(v0)]
    fn is_disclosure_valid(
        self: @ContractState,
        grant_id: felt252,
        owner: ContractAddress,
        reviewer: ContractAddress,
        scope_hash: felt252,
    ) -> bool {
        let g = self.disclosures.read((owner, grant_id));
        !g.owner.is_zero()
            && g.owner == owner
            && g.reviewer == reviewer
            && g.scope_hash == scope_hash
            && !g.revoked
            && get_block_timestamp() <= g.expires_at
    }

    #[external(v0)]
    fn issue_credential(
        ref self: ContractState,
        credential_id: felt252,
        subject: ContractAddress,
        credential_type: felt252,
        claim_commitment: felt252,
        expires_at: u64,
    ) {
        assert(!self.paused.read(), 'paused');
        let issuer = get_caller_address();
        assert((self.roles.read(issuer) & ROLE_ATTESTER) != 0, 'attester');
        assert(
            credential_id != 0
                && !subject.is_zero()
                && credential_type != 0
                && claim_commitment != 0
                && expires_at > get_block_timestamp(),
            'credential',
        );
        let existing = self.credentials.read((issuer, credential_id));
        assert(existing.subject.is_zero(), 'exists');
        self.credentials.write(
            (issuer, credential_id),
            PaymentCredential {
                subject,
                issuer,
                credential_type,
                claim_commitment,
                issued_at: get_block_timestamp(),
                expires_at,
                revoked: false,
            },
        );
        self.emit(CredentialIssued { credential_id, issuer, subject, credential_type, expires_at });
    }

    #[external(v0)]
    fn revoke_credential(ref self: ContractState, issuer: ContractAddress, credential_id: felt252) {
        let actor = get_caller_address();
        let mut c = self.credentials.read((issuer, credential_id));
        assert(!c.subject.is_zero() && !c.revoked, 'state');
        assert(
            actor == c.subject
                || actor == c.issuer
                || (self.roles.read(actor) & (ROLE_SECURITY_ADMIN | ROLE_OWNER)) != 0,
            'auth',
        );
        c.revoked = true;
        self.credentials.write((issuer, credential_id), c);
        self.emit(CredentialRevoked { credential_id, issuer, actor });
    }

    #[external(v0)]
    fn verify_credential(
        self: @ContractState,
        issuer: ContractAddress,
        credential_id: felt252,
        subject: ContractAddress,
        credential_type: felt252,
        claim_commitment: felt252,
    ) -> bool {
        let c = self.credentials.read((issuer, credential_id));
        !c.subject.is_zero()
            && c.subject == subject
            && c.credential_type == credential_type
            && c.claim_commitment == claim_commitment
            && !c.revoked
            && get_block_timestamp() <= c.expires_at
    }

    #[external(v0)]
    fn record_compliance_access(
        ref self: ContractState,
        case_id_hash: felt252,
        auditor_epoch: u64,
        scope_commitment: felt252,
    ) -> u64 {
        let operator = get_caller_address();
        assert((self.roles.read(operator) & ROLE_COMPLIANCE) != 0, 'operator');
        assert(
            case_id_hash != 0
                && scope_commitment != 0
                && auditor_epoch >= 1
                && auditor_epoch <= self.auditor_epoch.read(),
            'entry',
        );
        let entry_id = self.access_log_count.read() + 1;
        self.access_log_count.write(entry_id);
        self.access_logs.write(
            entry_id,
            AccessLogEntry {
                case_id_hash,
                auditor_epoch,
                scope_commitment,
                timestamp: get_block_timestamp(),
                operator,
                grant_id: 0,
            },
        );
        self.emit(ComplianceAccessRecorded { entry_id, case_id_hash, auditor_epoch });
        entry_id
    }

    #[external(v0)]
    fn record_scoped_access(
        ref self: ContractState,
        owner: ContractAddress,
        grant_id: felt252,
        scope_hash: felt252,
        case_id_hash: felt252,
    ) -> u64 {
        assert(!self.paused.read(), 'paused');
        let operator = get_caller_address();
        let role = self.roles.read(operator);
        assert((role & (ROLE_SUPPORT | ROLE_COMPLIANCE)) != 0, 'operator');
        assert(case_id_hash != 0, 'entry');
        assert(is_disclosure_valid(@self, grant_id, owner, operator, scope_hash), 'grant');
        if (role & ROLE_SUPPORT) != 0 {
            let g = self.disclosures.read((owner, grant_id));
            assert(g.purpose_tag == PURPOSE_SUPPORT, 'purpose');
        }
        let entry_id = self.access_log_count.read() + 1;
        self.access_log_count.write(entry_id);
        self.access_logs.write(
            entry_id,
            AccessLogEntry {
                case_id_hash,
                auditor_epoch: self.auditor_epoch.read(),
                scope_commitment: scope_hash,
                timestamp: get_block_timestamp(),
                operator,
                grant_id,
            },
        );
        self.emit(ScopedAccessRecorded { entry_id, grant_id, case_id_hash });
        entry_id
    }

    #[external(v0)]
    fn get_role(self: @ContractState, actor: ContractAddress) -> u8 {
        self.roles.read(actor)
    }

    #[external(v0)]
    fn is_paused(self: @ContractState) -> bool {
        self.paused.read()
    }

    #[external(v0)]
    fn current_auditor(self: @ContractState) -> (u64, PubKey, u64) {
        let ep = self.auditor_epoch.read();
        (ep, self.auditor_keys.read(ep), self.auditor_activated_at.read(ep))
    }

    #[external(v0)]
    fn auditor_at(self: @ContractState, epoch: u64) -> (PubKey, u64) {
        (self.auditor_keys.read(epoch), self.auditor_activated_at.read(epoch))
    }

    #[external(v0)]
    fn get_disclosure(
        self: @ContractState, owner: ContractAddress, grant_id: felt252,
    ) -> DisclosureGrant {
        self.disclosures.read((owner, grant_id))
    }

    #[external(v0)]
    fn get_credential(
        self: @ContractState, issuer: ContractAddress, credential_id: felt252,
    ) -> PaymentCredential {
        self.credentials.read((issuer, credential_id))
    }

    #[external(v0)]
    fn get_access_log(self: @ContractState, entry_id: u64) -> AccessLogEntry {
        self.access_logs.read(entry_id)
    }

    #[external(v0)]
    fn access_log_count(self: @ContractState) -> u64 {
        self.access_log_count.read()
    }
}
