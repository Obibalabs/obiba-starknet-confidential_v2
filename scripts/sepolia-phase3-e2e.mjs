import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { config, num, CallData, hash, selector, shortString, ec } from 'starknet'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils'
config.set('resourceBoundsOverhead', {
  l1_gas: { max_amount: 15, max_price_per_unit: 15 },
  l2_gas: { max_amount: 15, max_price_per_unit: 15 },
  l1_data_gas: { max_amount: 15, max_price_per_unit: 15 },
})
import { Account as Tongo, parseCipherBalance } from '@fatsolutions/tongo-sdk'
import { provider, rpcUrl, setup, wait, local } from './deployer.mjs'
import {
  createStarknetWallet,
  createSplitAuditor,
  computeDisclosureScopeHash,
} from '../src/index.ts'

const CIRCLE_NATIVE_USDC = '0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343'
const deployPath = join(local, 'phase3-deployment.json')
if (!existsSync(deployPath)) throw Error('Run sepolia-phase3-deploy.mjs first')
const dep = JSON.parse(readFileSync(deployPath, 'utf8'))
const e2ePath = join(local, 'phase3-e2e.json')
const reportPath = join(process.cwd(), '../reports/STARKNET_SEPOLIA_PHASE3_E2E_EVIDENCE.json')
const secretsPath = join(local, 'phase3-secrets.json')

const secrets = existsSync(secretsPath)
  ? JSON.parse(readFileSync(secretsPath, 'utf8'))
  : (() => {
      const s = {
        user0Seed: randomBytes(32).toString('hex'),
        user1Seed: randomBytes(32).toString('hex'),
      }
      writeFileSync(secretsPath, JSON.stringify(s, null, 2) + '\n', { mode: 0o600 })
      return s
    })()

const evidence = existsSync(e2ePath)
  ? JSON.parse(readFileSync(e2ePath, 'utf8'))
  : {
      chain: 'SN_SEPOLIA',
      usdc: CIRCLE_NATIVE_USDC,
      contracts: dep.contracts,
      txs: {},
      balances: {},
      securityChecks: {},
      poolNote: null,
    }

function save() {
  evidence.updatedAt = new Date().toISOString()
  writeFileSync(e2ePath, JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 })
  writeFileSync(reportPath, JSON.stringify(evidence, null, 2) + '\n')
}

async function usdcBal(who) {
  const r = await provider.callContract({ contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'balance_of', calldata: [who] })
  return BigInt(r[0]) + (BigInt(r[1] ?? 0) << 128n)
}

function extractRevertReason(e) {
  let cur = e?.baseError?.data?.execution_error
  while (cur && typeof cur === 'object' && cur.error && typeof cur.error === 'object') {
    cur = cur.error
  }
  if (cur && typeof cur === 'object' && typeof cur.error === 'string') return cur.error
  return String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 180)
}

async function expectRevert(label, fn) {
  try {
    await fn()
    throw Error(`Expected revert did not happen: ${label}`)
  } catch (e) {
    const msg = String(e?.message ?? e)
    if (msg.startsWith('Expected revert did not happen')) throw e
    const reason = extractRevertReason(e)
    if (reason.includes('ENTRYPOINT_NOT_FOUND')) throw Error(`Wrong entrypoint in ${label}: ${reason}`)
    evidence.securityChecks[label] = { reverted: true, reason }
    save()
  }
}

const owner = await setup('deployer')
const ops = await setup('recipient1')
const user0 = await setup('recipient0')
const user1 = await setup('sponsor')
const maker = await setup('payer0')
const bizChecker = await setup('payer1')

const gateway = dep.contracts.ObibaPrivacyGateway
const ledger = dep.contracts.ObibaTongoLedger
const vault = dep.contracts.ObibaTongoVault
const pool = dep.contracts.ObibaShieldedPool
const registry = dep.contracts.ObibaComplianceRegistry
const personalAccount = dep.contracts.ObibaPersonalAccount
const bizAccount = dep.contracts.ObibaBusinessAccount

const ownerUsdc = await usdcBal(owner.address)
if (ownerUsdc < 5_000_000n && (await usdcBal(user0.address)) < 3_000_000n) {
  throw Error(`Need >= 5 Circle Native USDC (${CIRCLE_NATIVE_USDC}) on deployer ${owner.address}; current=${ownerUsdc}`)
}

if (!evidence.txs.fund_participants_usdc && (await usdcBal(user0.address)) < 4_000_000n) {
  const tx = await wait(
    await owner.account.execute([
      { contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'transfer', calldata: [user0.address, '5000000', '0'] },
      { contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'transfer', calldata: [bizAccount, '2000000', '0'] },
    ]),
  )
  evidence.txs.fund_participants_usdc = tx
  save()
}

if (!evidence.txs.admit_accounts) {
  const tx = await wait(
    await ops.account.execute([
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [user0.address, '1', '1', '1'] },
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [user1.address, '1', '1', '1'] },
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [personalAccount, '1', '1', '1'] },
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [bizAccount, '2', '0', '1'] },
    ]),
  )
  evidence.txs.admit_accounts = tx
  save()
}

const gwBlock = (await provider.getTransactionReceipt(dep.txs.deploy_gateway_and_atomic_lock)).block_number

const wallet0 = await createStarknetWallet({
  rpcUrl,
  ledger,
  vault,
  asset: CIRCLE_NATIVE_USDC,
  gateway,
  shieldedPool: pool,
  account: user0.address,
  key: Buffer.from(secrets.user0Seed, 'hex'),
  fromBlock: gwBlock,
  submit: async (calls) => ({ hash: await wait(await user0.account.execute(calls)) }),
  relay: async () => {
    throw Error('Unused')
  },
})

const wallet1 = await createStarknetWallet({
  rpcUrl,
  ledger,
  vault,
  asset: CIRCLE_NATIVE_USDC,
  gateway,
  shieldedPool: pool,
  account: user1.address,
  key: Buffer.from(secrets.user1Seed, 'hex'),
  fromBlock: gwBlock,
  submit: async (calls) => ({ hash: await wait(await user1.account.execute(calls)) }),
  relay: async () => {
    throw Error('Unused')
  },
})

const STARK_ORDER = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn

function deriveTongoPrivKey(seedHex, ledgerAddr, assetAddr) {
  const domain = [0x534e5f5345504f4c4941n, BigInt(ledgerAddr), BigInt(assetAddr)]
    .map((n) => '0x' + n.toString(16))
    .join('/')
  const seed = Buffer.from(seedHex, 'hex')
  for (let i = 0; i < 256; i++) {
    const k = BigInt(
      '0x' + bytesToHex(hkdf(sha256, seed, utf8ToBytes(domain), utf8ToBytes('obiba-v1/tongo/' + i), 32)),
    )
    if (k > 0n && k < STARK_ORDER) return k
  }
  throw Error('key')
}

function signPopV2(privKey, gatewayAddr, accountAddr, nonce) {
  const G = ec.starkCurve.ProjectivePoint.BASE
  const pub = G.multiply(privKey).toAffine()
  const k = (BigInt('0x' + randomBytes(31).toString('hex')) % (STARK_ORDER - 1n)) + 1n
  const r = G.multiply(k).toAffine()
  const e = BigInt(
    hash.computePoseidonHashOnElements([
      shortString.encodeShortString('OBIBA_POP_V2'),
      '0x534e5f5345504f4c4941',
      gatewayAddr,
      accountAddr,
      String(nonce),
      num.toHex(pub.x),
      num.toHex(pub.y),
      num.toHex(r.x),
      num.toHex(r.y),
    ]),
  )
  const s = (k + (e % STARK_ORDER) * privKey) % STARK_ORDER
  return [num.toHex(pub.x), num.toHex(pub.y), num.toHex(r.x), num.toHex(r.y), num.toHex(s)]
}

const tongoPriv0 = deriveTongoPrivKey(secrets.user0Seed, ledger, CIRCLE_NATIVE_USDC)
const tongoPriv1 = deriveTongoPrivKey(secrets.user1Seed, ledger, CIRCLE_NATIVE_USDC)

if (!(await wallet0.registered())) {
  evidence.txs.register_user0 = await wait(
    await user0.account.execute([
      {
        contractAddress: gateway,
        entrypoint: 'register_confidential_key',
        calldata: signPopV2(tongoPriv0, gateway, user0.address, 0),
      },
    ]),
  )
  save()
}
if (!(await wallet1.registered())) {
  evidence.txs.register_user1 = await wait(
    await user1.account.execute([
      {
        contractAddress: gateway,
        entrypoint: 'register_confidential_key',
        calldata: signPopV2(tongoPriv1, gateway, user1.address, 0),
      },
    ]),
  )
  save()
}

if (!evidence.txs.pool_fund_for_refund) {
  const note = await wallet0.prepareDeposit(1_000_000n)
  evidence.poolNote = { ...note, amount: note.amount.toString() }
  const u0Before = await usdcBal(user0.address)
  const poolBefore = await usdcBal(pool)
  evidence.txs.pool_fund_for_refund = (await wallet0.fund(note)).hash
  const u0After = await usdcBal(user0.address)
  const poolAfter = await usdcBal(pool)
  assert.equal(u0Before - u0After, 1_000_000n)
  assert.equal(poolAfter - poolBefore, 1_000_000n)
  save()
  console.log('Funded Shielded Pool for live refund test:', evidence.txs.pool_fund_for_refund)
}

const vaultBefore = await usdcBal(vault)

if (!evidence.txs.public_to_confidential) {
  const u0Before = await usdcBal(user0.address)
  const tx = await wait(
    await user0.account.execute([
      { contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'approve', calldata: [gateway, '2000000', '0'] },
      {
        contractAddress: gateway,
        entrypoint: 'deposit_public_to_confidential_idempotent',
        calldata: [
          '0x70336465703031',
          num.toHex(wallet0.publicKey.x),
          num.toHex(wallet0.publicKey.y),
          '2000',
        ],
      },
    ]),
  )
  const u0After = await usdcBal(user0.address)
  assert.equal(u0Before - u0After, 2_000_000n)
  evidence.txs.public_to_confidential = tx
  save()
}

if (!evidence.txs.rollover_user0) {
  evidence.txs.rollover_user0 = (await wallet0.rollover()).hash
  save()
}

if (!evidence.txs.confidential_transfer) {
  assert.equal((await wallet0.balance()).spendable, 2_000_000n)
  evidence.txs.confidential_transfer = (await wallet0.transfer(wallet1.address, 1_200_000n)).hash
  save()
}

if (!evidence.txs.rollover_user1) {
  evidence.txs.rollover_user1 = (await wallet1.rollover()).hash
  save()
}

if (!evidence.txs.confidential_to_public) {
  assert.equal((await wallet0.balance()).spendable, 800_000n)
  assert.equal((await wallet1.balance()).spendable, 1_200_000n)
  const u1PubBefore = await usdcBal(user1.address)
  evidence.txs.confidential_to_public = (await wallet1.withdraw(user1.address, 700_000n)).hash
  const u1PubAfter = await usdcBal(user1.address)
  assert.equal(u1PubAfter - u1PubBefore, 700_000n)
  save()
}

if (!evidence.txs.confidential_ragequit_user1) {
  const u1PubBefore = await usdcBal(user1.address)
  evidence.txs.confidential_ragequit_user1 = (await wallet1.ragequit(user1.address)).hash
  const u1PubAfter = await usdcBal(user1.address)
  assert.equal(u1PubAfter - u1PubBefore, 500_000n)
  assert.equal((await wallet1.balance()).spendable, 0n)
  save()
}

const paySel = selector.getSelectorFromName('transfer')
const payCalldata = [user1.address, '500000', '0']
const payCalldataHash = hash.computePoseidonHashOnElements(payCalldata)

if (!evidence.txs.business_execute) {
  const blk = await provider.getBlock('latest')
  const expiresAt = Number(blk.timestamp) + 3600
  if (!evidence.txs.business_propose) {
    evidence.txs.business_propose = await wait(
      await maker.account.execute([
        {
          contractAddress: bizAccount,
          entrypoint: 'propose_payment',
          calldata: [CIRCLE_NATIVE_USDC, paySel, payCalldataHash, '500000', '0', String(expiresAt)],
        },
      ]),
    )
    save()
  }
  await expectRevert('business_maker_self_approve_blocked', async () => {
    await maker.account.estimateInvokeFee([{ contractAddress: bizAccount, entrypoint: 'approve_payment', calldata: ['1'] }])
  })
  if (!evidence.txs.business_approve) {
    evidence.txs.business_approve = await wait(
      await bizChecker.account.execute([{ contractAddress: bizAccount, entrypoint: 'approve_payment', calldata: ['1'] }]),
    )
    save()
  }
  const u1Before = await usdcBal(user1.address)
  const bizBefore = await usdcBal(bizAccount)
  evidence.txs.business_execute = await wait(
    await maker.account.execute([
      {
        contractAddress: bizAccount,
        entrypoint: 'execute_payment',
        calldata: ['1', CIRCLE_NATIVE_USDC, paySel, String(payCalldata.length), ...payCalldata],
      },
    ]),
  )
  const u1After = await usdcBal(user1.address)
  const bizAfter = await usdcBal(bizAccount)
  assert.equal(u1After - u1Before, 500_000n)
  assert.equal(bizBefore - bizAfter, 500_000n)
  save()
}

await expectRevert('business_duplicate_execution_blocked', async () => {
  await maker.account.estimateInvokeFee([
    {
      contractAddress: bizAccount,
      entrypoint: 'execute_payment',
      calldata: ['1', CIRCLE_NATIVE_USDC, paySel, String(payCalldata.length), ...payCalldata],
    },
  ])
})

const badApproveSel = selector.getSelectorFromName('approve')
const badApproveCd = [user0.address, '999999999', '0']
const badApproveHash = hash.computePoseidonHashOnElements(badApproveCd)
if (!evidence.txs.business_bad_approve_proposed) {
  const blk = await provider.getBlock('latest')
  evidence.txs.business_bad_approve_proposed = await wait(
    await maker.account.execute([
      {
        contractAddress: bizAccount,
        entrypoint: 'propose_payment',
        calldata: [CIRCLE_NATIVE_USDC, badApproveSel, badApproveHash, '0', '0', String(Number(blk.timestamp) + 3600)],
      },
    ]),
  )
  evidence.txs.business_bad_approve_approved = await wait(
    await bizChecker.account.execute([{ contractAddress: bizAccount, entrypoint: 'approve_payment', calldata: ['2'] }]),
  )
  save()
}
await expectRevert('business_external_erc20_approve_cap_bypass_blocked', async () => {
  await maker.account.estimateInvokeFee([
    {
      contractAddress: bizAccount,
      entrypoint: 'execute_payment',
      calldata: ['2', CIRCLE_NATIVE_USDC, badApproveSel, String(badApproveCd.length), ...badApproveCd],
    },
  ])
})

await expectRevert('gateway_idempotent_deposit_replay_blocked', async () => {
  await user0.account.estimateInvokeFee([
    { contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'approve', calldata: [gateway, '2000000', '0'] },
    {
      contractAddress: gateway,
      entrypoint: 'deposit_public_to_confidential_idempotent',
      calldata: ['0x70336465703031', num.toHex(wallet0.publicKey.x), num.toHex(wallet0.publicKey.y), '2000'],
    },
  ])
})

await expectRevert('direct_ledger_lock_gateway_second_call_blocked', async () => {
  await user0.account.estimateInvokeFee([{ contractAddress: ledger, entrypoint: 'lock_gateway', calldata: [user0.address] }])
})

await expectRevert('direct_ledger_approveTongo_disabled', async () => {
  await user0.account.estimateInvokeFee([{ contractAddress: ledger, entrypoint: 'approveTongo', calldata: [user0.address] }])
})

await expectRevert('direct_ledger_rollover_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.rollover({ sender: user0.address })
  await user0.account.estimateInvokeFee([op.toCalldata()])
})

await expectRevert('direct_ledger_fund_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.fund({ amount: 100n, sender: user0.address })
  await user0.account.estimateInvokeFee([op.toCalldata()])
})

await expectRevert('direct_ledger_transfer_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.transfer({ amount: 100n, to: wallet1.publicKey, sender: user0.address })
  await user0.account.estimateInvokeFee([op.toCalldata()])
})

await expectRevert('direct_ledger_withdraw_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.withdraw({ amount: 100n, to: user0.address, sender: user0.address })
  await user0.account.estimateInvokeFee([op.toCalldata()])
})

await expectRevert('direct_ledger_ragequit_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.ragequit({ to: user0.address, sender: user0.address })
  await user0.account.estimateInvokeFee([op.toCalldata()])
})

await expectRevert('gateway_withdraw_fee_to_sender_blocked', async () => {
  const tongo = new Tongo(tongoPriv0, ledger, provider)
  const op = await tongo.withdraw({
    amount: 100n,
    to: user0.address,
    sender: gateway,
    fee_to_sender: 5n,
  })
  const raw = op.toCalldata().calldata
  await user0.account.estimateInvokeFee([
    {
      contractAddress: gateway,
      entrypoint: 'withdraw_confidential_to_public',
      calldata: [num.toHex(raw.length), ...raw],
    },
  ])
})

if (!evidence.txs.compliance_revoke) {
  const scopeHash = computeDisclosureScopeHash([evidence.txs.confidential_transfer], 777n)
  const blk = await provider.getBlock('latest')
  const expiresAt = Number(blk.timestamp) + 3 * 86400
  const grantId = '0x1'
  const purposeSupport = shortString.encodeShortString('SUPPORT')
  if (!evidence.txs.compliance_grant) {
    evidence.txs.compliance_grant = await wait(
      await user0.account.execute([
        {
          contractAddress: registry,
          entrypoint: 'grant_disclosure',
          calldata: [grantId, owner.address, num.toHex(scopeHash), purposeSupport, String(expiresAt), '1'],
        },
      ]),
    )
    save()
  }
  const validBefore = await provider.callContract({
    contractAddress: registry,
    entrypoint: 'is_disclosure_valid',
    calldata: [grantId, user0.address, owner.address, num.toHex(scopeHash)],
  })
  assert.equal(BigInt(validBefore[0]), 1n)
  evidence.txs.compliance_revoke = await wait(
    await user0.account.execute([
      {
        contractAddress: registry,
        entrypoint: 'revoke_disclosure',
        calldata: [grantId],
      },
    ]),
  )
  const validAfter = await provider.callContract({
    contractAddress: registry,
    entrypoint: 'is_disclosure_valid',
    calldata: [grantId, user0.address, owner.address, num.toHex(scopeHash)],
  })
  assert.equal(BigInt(validAfter[0]), 0n)
  evidence.securityChecks.complianceGrantAndRevokeVerified = true
  save()
}

if (!evidence.txs.pool_refund) {
  const noteObj = { ...evidence.poolNote, amount: BigInt(evidence.poolNote.amount) }
  const epoch = BigInt(noteObj.epoch)
  while (true) {
    const det = await provider.callContract({ contractAddress: pool, entrypoint: 'details', calldata: [epoch.toString()] })
    const openUntil = Number(BigInt(det[1]))
    const blk = await provider.getBlock('latest')
    if (Number(blk.timestamp) >= openUntil + 5) break
    const sleepSec = Math.min(30, Math.max(5, openUntil + 5 - Number(blk.timestamp)))
    console.log(`Waiting ${sleepSec}s for Shielded Pool epoch ${epoch} refund window (now=${blk.timestamp}, open_until=${openUntil})...`)
    await new Promise((r) => setTimeout(r, sleepSec * 1000))
  }
  const u0Before = await usdcBal(user0.address)
  const poolBefore = await usdcBal(pool)
  evidence.txs.pool_refund = (await wallet0.refund(noteObj)).hash
  const u0After = await usdcBal(user0.address)
  const poolAfter = await usdcBal(pool)
  assert.equal(u0After - u0Before, 1_000_000n)
  assert.equal(poolBefore - poolAfter, 1_000_000n)
  save()
  console.log('Shielded Pool refund confirmed:', evidence.txs.pool_refund)
}

await expectRevert('shielded_pool_double_refund_blocked', async () => {
  const noteObj = { ...evidence.poolNote, amount: BigInt(evidence.poolNote.amount) }
  const cm = BigInt(noteObj.commitment)
  await user0.account.estimateInvokeFee([
    {
      contractAddress: pool,
      entrypoint: 'refund',
      calldata: [noteObj.epoch.toString(), (cm & ((1n << 128n) - 1n)).toString(), (cm >> 128n).toString()],
    },
  ])
})

const [gwBal, vaultBal, poolBal, backingRes, totalBackingRes] = await Promise.all([
  usdcBal(gateway),
  usdcBal(vault),
  usdcBal(pool),
  provider.callContract({ contractAddress: vault, entrypoint: 'get_ledger_backing', calldata: [ledger] }),
  provider.callContract({ contractAddress: vault, entrypoint: 'get_total_backing', calldata: [] }),
])
const ledgerBacking = BigInt(backingRes[0]) + (BigInt(backingRes[1] ?? 0) << 128n)
const totalBacking = BigInt(totalBackingRes[0]) + (BigInt(totalBackingRes[1] ?? 0) << 128n)
assert.equal(gwBal, 0n)
assert.equal(poolBal, 0n)
assert.equal(vaultBal, ledgerBacking)
assert.equal(vaultBal, totalBacking)
assert.equal(vaultBal, 800_000n)

const splitAuditor = createSplitAuditor(0x11a5d30192b4c6f1n, 0x22c7e41203d5a8b3n, ledger, provider)
const u0Raw = await new Tongo(1n, ledger, provider).Tongo.get_audit({
  x: wallet0.publicKey.x,
  y: wallet0.publicKey.y,
})
const auditCipher = u0Raw.unwrap()
assert(auditCipher)
const decryptedUnits = splitAuditor.decryptCipherBalance(parseCipherBalance(auditCipher))
assert.equal(decryptedUnits * 1000n, 800_000n)

evidence.balances = {
  gatewayUsdcUnits: gwBal.toString(),
  vaultUsdcUnits: vaultBal.toString(),
  ledgerBackingUsdcUnits: ledgerBacking.toString(),
  poolUsdcUnits: poolBal.toString(),
  user0ConfidentialSpendableUnits: (await wallet0.balance()).spendable.toString(),
  user1ConfidentialSpendableUnits: (await wallet1.balance()).spendable.toString(),
  splitAuditorDecryptedUser0UsdcUnits: (decryptedUnits * 1000n).toString(),
}
evidence.securityChecks.splitAuditorDecryptsExactUsdcBalance = true
save()

console.log('PHASE 3 LIVE SEPOLIA E2E COMPLETE:', JSON.stringify(evidence, null, 2))
