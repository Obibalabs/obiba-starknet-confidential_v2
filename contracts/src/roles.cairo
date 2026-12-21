pub const ROLE_OWNER: u8 = 1;
pub const ROLE_GOV_CHECKER: u8 = 2;
pub const ROLE_SECURITY_ADMIN: u8 = 4;
pub const ROLE_OPS_ADMIN: u8 = 8;
pub const ROLE_SUPPORT: u8 = 16;
pub const ROLE_COMPLIANCE: u8 = 32;
pub const ROLE_ATTESTER: u8 = 64;
pub const ROLE_RELAYER: u8 = 128;

pub const MASK_PRIVILEGED_ADMIN: u8 = ROLE_OWNER | ROLE_GOV_CHECKER | ROLE_SECURITY_ADMIN;
pub const MASK_EMERGENCY_REVOCABLE: u8 =
    ROLE_OPS_ADMIN | ROLE_SUPPORT | ROLE_COMPLIANCE | ROLE_ATTESTER | ROLE_RELAYER;

pub const PAUSE_DEPOSITS: u8 = 1;
pub const PAUSE_TRANSFERS: u8 = 2;
pub const PAUSE_WITHDRAWALS: u8 = 4;
pub const PAUSE_PUBLIC_TRANSFERS: u8 = 8;
pub const PAUSE_KEY_OPS: u8 = 16;
pub const PAUSE_SHIELDED: u8 = 32;
pub const PAUSE_ALL: u8 = 63;

pub const MIN_TIMELOCK_DELAY: u64 = 60;
pub const MAX_TIMELOCK_DELAY: u64 = 2592000;
pub const ACTION_GRACE_PERIOD: u64 = 604800;
pub const KEY_ROTATION_WINDOW: u64 = 604800;

pub fn validate_role_combination(mask: u8) {
    let has_owner = (mask & ROLE_OWNER) != 0;
    let has_checker = (mask & ROLE_GOV_CHECKER) != 0;
    let has_security = (mask & ROLE_SECURITY_ADMIN) != 0;
    let has_ops = (mask & ROLE_OPS_ADMIN) != 0;
    let has_support = (mask & ROLE_SUPPORT) != 0;
    let has_compliance = (mask & ROLE_COMPLIANCE) != 0;
    let has_relayer = (mask & ROLE_RELAYER) != 0;
    assert(!(has_owner && has_checker), 'sod');
    assert(!(has_owner && has_security), 'sod');
    assert(!(has_checker && has_security), 'sod');
    if has_support {
        assert(mask == ROLE_SUPPORT, 'support sod');
    }
    if has_compliance {
        assert(
            !has_owner && !has_checker && !has_security && !has_ops && !has_support,
            'compliance sod',
        );
    }
    if has_relayer {
        assert(mask == ROLE_RELAYER, 'relayer sod');
    }
}
