#[starknet::contract]
pub mod ObibaTongoVault {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::deploy_syscall;
    use starknet::{
        ClassHash, ContractAddress, SyscallResultTrait, get_caller_address, get_contract_address,
        get_tx_info,
    };
    use super::super::interfaces::{ITokenDispatcher, ITokenDispatcherTrait, PubKey};
    use super::super::tongo_types::VaultConfig;

    #[storage]
    struct Storage {
        admin: ContractAddress,
        erc20: ContractAddress,
        rate: u256,
        bit_size: u32,
        tongo_class_hash: ClassHash,
        known_tongo: Map<ContractAddress, bool>,
        tag_to_addr: Map<felt252, ContractAddress>,
        ledger_backing: Map<ContractAddress, u256>,
        total_backing: u256,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        TongoDeployed: TongoDeployed,
        VaultDeposit: VaultDeposit,
        VaultWithdraw: VaultWithdraw,
    }

    #[derive(Drop, starknet::Event)]
    pub struct TongoDeployed {
        #[key]
        pub tongo: ContractAddress,
        #[key]
        pub tag: felt252,
        pub owner: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VaultDeposit {
        #[key]
        pub ledger: ContractAddress,
        pub amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VaultWithdraw {
        #[key]
        pub ledger: ContractAddress,
        pub amount: u256,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        erc20: ContractAddress,
        rate: u256,
        bit_size: u32,
        tongo_class: ClassHash,
        admin: ContractAddress,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'testnet only');
        assert(
            !erc20.is_zero()
                && !admin.is_zero()
                && !tongo_class.is_zero()
                && rate > 0
                && rate.high == 0
                && bit_size >= 8
                && bit_size <= 32,
            'config',
        );
        self.erc20.write(erc20);
        self.rate.write(rate);
        self.bit_size.write(bit_size);
        self.tongo_class_hash.write(tongo_class);
        self.admin.write(admin);
    }

    fn enter_lock(ref self: ContractState) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
    }

    fn exit_lock(ref self: ContractState) {
        self.busy.write(false);
    }

    #[external(v0)]
    fn deploy_tongo(
        ref self: ContractState,
        owner: ContractAddress,
        tag: felt252,
        auditorKey: Option<PubKey>,
    ) -> ContractAddress {
        enter_lock(ref self);
        assert(get_caller_address() == self.admin.read(), 'auth');
        assert(!owner.is_zero() && tag != 0, 'params');
        assert(self.tag_to_addr.read(tag).is_zero(), 'tag exists');
        let erc20 = self.erc20.read();
        let rate = self.rate.read();
        let bit_size = self.bit_size.read();
        let mut calldata: Array<felt252> = array![];
        owner.serialize(ref calldata);
        tag.serialize(ref calldata);
        erc20.serialize(ref calldata);
        rate.serialize(ref calldata);
        bit_size.serialize(ref calldata);
        auditorKey.serialize(ref calldata);
        let (addr, _) = deploy_syscall(
            self.tongo_class_hash.read(), tag, calldata.span(), false,
        )
            .unwrap_syscall();
        self.known_tongo.write(addr, true);
        self.tag_to_addr.write(tag, addr);
        self.emit(TongoDeployed { tongo: addr, tag, owner });
        exit_lock(ref self);
        addr
    }

    #[external(v0)]
    fn deposit(ref self: ContractState, amount: u256) {
        enter_lock(ref self);
        let caller = get_caller_address();
        assert(self.known_tongo.read(caller), 'unknown tongo');
        assert(amount > 0, 'amount');
        let me = get_contract_address();
        let tok = ITokenDispatcher { contract_address: self.erc20.read() };
        let caller_before = tok.balance_of(caller);
        let vault_before = tok.balance_of(me);
        assert(
            tok.transfer_from(caller, me, amount)
                && tok.balance_of(me) == vault_before + amount
                && tok.balance_of(caller) + amount == caller_before,
            'deposit',
        );
        self.ledger_backing.write(caller, self.ledger_backing.read(caller) + amount);
        self.total_backing.write(self.total_backing.read() + amount);
        self.emit(VaultDeposit { ledger: caller, amount });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn withdraw(ref self: ContractState, amount: u256) {
        enter_lock(ref self);
        let caller = get_caller_address();
        assert(self.known_tongo.read(caller), 'unknown tongo');
        assert(amount > 0, 'amount');
        let backing = self.ledger_backing.read(caller);
        assert(backing >= amount, 'backing');
        let me = get_contract_address();
        let tok = ITokenDispatcher { contract_address: self.erc20.read() };
        let caller_before = tok.balance_of(caller);
        let vault_before = tok.balance_of(me);
        self.ledger_backing.write(caller, backing - amount);
        self.total_backing.write(self.total_backing.read() - amount);
        assert(
            tok.transfer(caller, amount)
                && tok.balance_of(me) + amount == vault_before
                && tok.balance_of(caller) == caller_before + amount,
            'withdraw',
        );
        self.emit(VaultWithdraw { ledger: caller, amount });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn get_vault_config(self: @ContractState) -> VaultConfig {
        VaultConfig {
            vault_address: get_contract_address(),
            tongo_class_hash: self.tongo_class_hash.read(),
            ERC20: self.erc20.read(),
            rate: self.rate.read(),
            bit_size: self.bit_size.read(),
        }
    }

    #[external(v0)]
    fn get_tongo_class_hash(self: @ContractState) -> ClassHash {
        self.tongo_class_hash.read()
    }

    #[external(v0)]
    fn ERC20(self: @ContractState) -> ContractAddress {
        self.erc20.read()
    }

    #[external(v0)]
    fn get_rate(self: @ContractState) -> u256 {
        self.rate.read()
    }

    #[external(v0)]
    fn get_bit_size(self: @ContractState) -> u32 {
        self.bit_size.read()
    }

    #[external(v0)]
    fn is_known_tongo(self: @ContractState, address: ContractAddress) -> bool {
        self.known_tongo.read(address)
    }

    #[external(v0)]
    fn tag_to_address(self: @ContractState, tag: felt252) -> ContractAddress {
        self.tag_to_addr.read(tag)
    }

    #[external(v0)]
    fn get_ledger_backing(self: @ContractState, ledger: ContractAddress) -> u256 {
        self.ledger_backing.read(ledger)
    }

    #[external(v0)]
    fn get_total_backing(self: @ContractState) -> u256 {
        self.total_backing.read()
    }

    #[external(v0)]
    fn get_admin(self: @ContractState) -> ContractAddress {
        self.admin.read()
    }
}
