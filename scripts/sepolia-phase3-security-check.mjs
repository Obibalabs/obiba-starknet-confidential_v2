import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { config, num, CallData } from 'starknet'
config.set('resourceBoundsOverhead', {
  l1_gas: { max_amount: 15, max_price_per_unit: 15 },
  l2_gas: { max_amount: 15, max_price_per_unit: 15 },
  l1_data_gas: { max_amount: 15, max_price_per_unit: 15 },
})
import { Account as Tongo } from '@fatsolutions/tongo-sdk'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils'
import { provider, setup, local } from '/Users/apple/Desktop/obiba_workspace/obiba_starknet/scripts/deployer.mjs'

const CIRCLE_NATIVE_USDC = '0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343'
const STARK_ORDER = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn
const dep = JSON.parse(readFileSync(join(local, 'phase3-deployment.json'), 'utf8'))
const secrets = JSON.parse(readFileSync(join(local, 'phase3-secrets.json'), 'utf8'))
const e2ePath = join(local, 'phase3-e2e.json')
const reportPath = '/Users/apple/Desktop/obiba_workspace/reports/STARKNET_SEPOLIA_PHASE3_E2E_EVIDENCE.json'
const evidence = JSON.parse(readFileSync(e2ePath, 'utf8'))

const ledger = dep.contracts.ObibaTongoLedger
const gateway = dep.contracts.ObibaPrivacyGateway
const vault = dep.contracts.ObibaTongoVault

const domain = [0x534e5f5345504f4c4941n, BigInt(ledger), BigInt(CIRCLE_NATIVE_USDC)]
  .map((n) => '0x' + n.toString(16))
  .join('/')
let priv0 = 0n
for (let i = 0; i < 256; i++) {
  const k = BigInt(
    '0x' + bytesToHex(hkdf(sha256, Buffer.from(secrets.user0Seed, 'hex'), utf8ToBytes(domain), utf8ToBytes('obiba-v1/tongo/' + i), 32)),
  )
  if (k > 0n && k < STARK_ORDER) {
    priv0 = k
    break
  }
}

const user0 = await setup('recipient0')
const attacker = await setup('sponsor')
const tongo = new Tongo(priv0, ledger, provider)

function extractRevertReason(e) {
  let cur = e?.baseError?.data?.execution_error
  while (cur && typeof cur === 'object' && cur.error && typeof cur.error === 'object') {
    cur = cur.error
  }
  if (cur && typeof cur === 'object' && typeof cur.error === 'string') return cur.error
  throw Error('Not an on-chain Starknet execution revert: ' + String(e?.message ?? e).slice(0, 240))
}

async function assertOnChainRevert(label, calls, expectedSubstring, acct = user0.account) {
  try {
    await acct.estimateInvokeFee(calls)
    throw Error(`Expected on-chain revert for ${label} but succeeded!`)
  } catch (e) {
    if (String(e?.message ?? '').startsWith('Expected on-chain revert')) throw e
    const reason = extractRevertReason(e)
    assert(reason.includes(expectedSubstring), `${label}: expected "${expectedSubstring}" in "${reason}"`)
    evidence.securityChecks[label] = { reverted: true, reason }
    console.log('VERIFIED ON-CHAIN REVERT:', label, '=>', reason)
  }
}

const toCalls = (op) => {
  const c = op.toCalldata()
  return Array.isArray(c) ? c : [c]
}

const fundOp = await tongo.fund({ amount: 100n, sender: user0.address })
const fundCalls = toCalls(fundOp)
const ledgerFundCall = fundCalls.find((c) => BigInt(c.contractAddress) === BigInt(ledger))
await assertOnChainRevert('direct_ledger_fund_blocked', [ledgerFundCall], 'gateway only')

const xferOp = await tongo.transfer({
  amount: 100n,
  to: tongo.publicKey,
  sender: user0.address,
})
await assertOnChainRevert('direct_ledger_transfer_blocked', toCalls(xferOp), 'gateway only')

const wdOp = await tongo.withdraw({
  amount: 100n,
  to: user0.address,
  sender: user0.address,
})
await assertOnChainRevert('direct_ledger_withdraw_blocked', toCalls(wdOp), 'gateway only')

const rqOp = await tongo.ragequit({
  to: user0.address,
  sender: user0.address,
})
await assertOnChainRevert('direct_ledger_ragequit_blocked', toCalls(rqOp), 'gateway only')

await assertOnChainRevert(
  'direct_ledger_rollover_blocked',
  [
    {
      contractAddress: ledger,
      entrypoint: 'rollover',
      calldata: [
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        '0x0',
        '0x0',
        '0x0',
        '0x0',
        '0x0',
        '0x0',
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        '0x1',
      ],
    },
  ],
  'gateway only',
)

await assertOnChainRevert(
  'direct_ledger_outside_fund_blocked',
  [
    {
      contractAddress: ledger,
      entrypoint: 'outside_fund',
      calldata: [num.toHex(tongo.publicKey.x), num.toHex(tongo.publicKey.y), '0x64'],
    },
  ],
  'gateway only',
)

await assertOnChainRevert(
  'direct_ledger_receive_external_transfer_disabled',
  [
    {
      contractAddress: ledger,
      entrypoint: 'receive_external_transfer',
      calldata: [
        ledger,
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        '0x0',
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        num.toHex(tongo.publicKey.x),
        num.toHex(tongo.publicKey.y),
        '0x0',
        '0x0',
        '0x0',
        '0x0',
        '0x0',
        '0x0',
      ],
    },
  ],
  'disabled',
)

const wdFeeOp = await tongo.withdraw({
  amount: 100n,
  to: user0.address,
  sender: gateway,
  feeToSender: 5n,
})
const wdFeeCall = toCalls(wdFeeOp)[0]
const wdFeeRaw = wdFeeCall.calldata.map((v) => num.toHex(BigInt(v)))
await assertOnChainRevert(
  'gateway_withdraw_fee_to_sender_blocked',
  [
    {
      contractAddress: gateway,
      entrypoint: 'withdraw_confidential_to_public',
      calldata: [num.toHex(wdFeeRaw.length), ...wdFeeRaw],
    },
  ],
  'fee',
)

await assertOnChainRevert(
  'vault_unknown_tongo_withdraw_blocked',
  [{ contractAddress: vault, entrypoint: 'withdraw', calldata: ['1000', '0'] }],
  'unknown tongo',
  attacker.account,
)

await assertOnChainRevert(
  'vault_non_admin_deploy_tongo_blocked',
  [{ contractAddress: vault, entrypoint: 'deploy_tongo', calldata: [attacker.address, '0x524f475545', '0x1'] }],
  'auth',
  attacker.account,
)

evidence.updatedAt = new Date().toISOString()
writeFileSync(e2ePath, JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 })
writeFileSync(reportPath, JSON.stringify(evidence, null, 2) + '\n')
console.log('ALL 10 ON-CHAIN SECURITY REVERTS VERIFIED LIVE ON SEPOLIA!')
