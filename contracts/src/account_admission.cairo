use starknet::ContractAddress;

#[starknet::interface]
pub trait IAdmissionGateway<T> {
    fn get_account_status(self: @T, actor: ContractAddress) -> (u8, bool, bool, bool, bool, u64);
    fn admit_smart_account(
        ref self: T,
        account: ContractAddress,
        expected_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    );
}

#[starknet::interface]
pub trait IAdmissionAccount<T> {
    fn get_public_key(self: @T) -> felt252;
    fn get_passkey(self: @T) -> (bool, u256, u256);
    fn get_policy(self: @T) -> (ContractAddress, ContractAddress);
    fn get_recovery_state(self: @T) -> (ContractAddress, u64, felt252, u64, u64);
}

#[starknet::contract]
pub mod ObibaAccountAdmission {
    use core::num::traits::Zero;
    use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_caller_address};
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::get_class_hash_at_syscall;
    use super::{IAdmissionAccountDispatcher, IAdmissionAccountDispatcherTrait, IAdmissionGatewayDispatcher, IAdmissionGatewayDispatcherTrait};
    use crate::gateway::ObibaPrivacyGateway::CLASS_PERSONAL;

    #[storage]
    struct Storage {
        gateway: ContractAddress,
        sponsor: ContractAddress,
        personal_class: ClassHash,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        gateway: ContractAddress,
        sponsor: ContractAddress,
        personal_class: ClassHash,
    ) {
        assert(!gateway.is_zero() && !sponsor.is_zero() && !personal_class.is_zero(), 'invalid binding');
        self.gateway.write(gateway);
        self.sponsor.write(sponsor);
        self.personal_class.write(personal_class);
    }

    #[external(v0)]
    fn get_admission_config(self: @ContractState) -> (ContractAddress, ContractAddress, ClassHash) {
        (self.gateway.read(), self.sponsor.read(), self.personal_class.read())
    }

    #[external(v0)]
    fn admit_provisioned_account(self: @ContractState, account: ContractAddress) {
        assert(get_caller_address() == self.sponsor.read(), 'unauthorized sponsor');
        let gateway = IAdmissionGatewayDispatcher { contract_address: self.gateway.read() };
        let (class, _, _, blocked, _, _) = gateway.get_account_status(account);
        assert(!blocked, 'blocked account');
        if class == CLASS_PERSONAL {
            return;
        }
        assert(class == 0, 'already classified');
        assert(get_class_hash_at_syscall(account).unwrap_syscall() == self.personal_class.read(), 'wrong account class');
        let owner = IAdmissionAccountDispatcher { contract_address: account };
        let (account_gateway, _) = owner.get_policy();
        assert(account_gateway == gateway.contract_address, 'wrong account gateway');
        let (passkey_enabled, _, _) = owner.get_passkey();
        let (guardian, _, _, _, _) = owner.get_recovery_state();
        assert(passkey_enabled && owner.get_public_key() == 0 && guardian.is_zero(), 'passkey owner required');
        gateway.admit_smart_account(account, CLASS_PERSONAL, true, true);
    }
}
