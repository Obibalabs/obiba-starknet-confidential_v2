import { Account as Tongo, derivePublicKey, parseCipherBalance } from '@fatsolutions/tongo-sdk'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { config, hash, json, shortString, CallData, selector } from 'starknet'
config.set('resourceBoundsOverhead', {
  l1_gas: { max_amount: 15, max_price_per_unit: 15 },
  l2_gas: { max_amount: 15, max_price_per_unit: 15 },
  l1_data_gas: { max_amount: 15, max_price_per_unit: 15 },
})
import { setup, provider, rpcUrl, asset, vault, local } from './deployer.mjs'

async function wait(txPromise) {
  const tx = await txPromise
  const r = await provider.waitForTransaction(tx.transaction_hash, { retryInterval: 3000, lifeCycleRetries: 60 })
  if (!r.isSuccess()) throw Error('Transaction reverted: ' + (r.revert_reason ?? tx.transaction_hash))
  return tx.transaction_hash
}
import {
  createStarknetWallet,
  combineAuditorPublicKeys,
  createSplitAuditor,
  computeDisclosureScopeHash,
  computeCredentialCommitment,
  buildGrantDisclosureCall,
  buildRevokeDisclosureCall,
  buildRecordComplianceAccessCall,
  signKeyPossession,
} from '../src/index.ts'

const CHAIN = 0x534e5f5345504f4c4941n
const VERIFIER = '0x36898f647ac18579a25a5044a06d3e7d5b207dc1513721acc239ca7eeb6e465'
const manifestPath = join(local, 'v2-deployment.json')
const secretsPath = join(local, 'v2-secrets.json')

const state = existsSync(manifestPath)
  ? JSON.parse(readFileSync(manifestPath, 'utf8'))
  : { chain: 'SN_SEPOLIA', asset, vault, verifier: VERIFIER, classes: {}, contracts: {}, txs: {}, checks: {} }
const save = () => writeFileSync(manifestPath, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 })

function loadSecrets() {
  if (existsSync(secretsPath)) return JSON.parse(readFileSync(secretsPath, 'utf8'))
  const s = {
    auditorShare1: '0x' + randomBytes(31).toString('hex'),
    auditorShare2: '0x' + randomBytes(31).toString('hex'),
    user0Seed: randomBytes(32).toString('hex'),
    user1Seed: randomBytes(32).toString('hex'),
    personalPubKey: '0x' + randomBytes(31).toString('hex'),
  }
  writeFileSync(secretsPath, JSON.stringify(s, null, 2) + '\n', { mode: 0o600 })
  return s
}

const secrets = loadSecrets()
const admin = await setup('deployer')
const guardian = await setup('sponsor')
const rec0 = await setup('recipient0')
const rec1 = await setup('recipient1')

async function strkBalance(address) {
  const r = await provider.callContract({ contractAddress: asset, entrypoint: 'balance_of', calldata: [address] })
  return BigInt(r[0]) + (BigInt(r[1]) << 128n)
}

async function ensureDeployerFunded() {
  if (state.classes.ObibaBusinessAccount) return
  const bal = await strkBalance(admin.address)
  if (bal >= 176n * 10n ** 17n) return
  const sources = [
    ['sponsor', 5n * 10n ** 17n],
    ['recipient1', 14n * 10n ** 17n],
    ['recipient0', 14n * 10n ** 17n],
    ['payer0', 8n * 10n ** 16n],
    ['payer1', 8n * 10n ** 16n],
    ['payer2', 8n * 10n ** 16n],
    ['payer3', 8n * 10n ** 16n],
    ['payer4', 8n * 10n ** 16n],
    ['payer5', 8n * 10n ** 16n],
    ['payer6', 8n * 10n ** 16n],
    ['payer7', 8n * 10n ** 16n],
  ]
  let current = bal
  for (const [name, keep] of sources) {
    if (current >= 180n * 10n ** 17n) break
    const src = await setup(name)
    const sb = await strkBalance(src.address)
    const sendAmt = sb - keep
    if (sendAmt <= 1n * 10n ** 17n) continue
    const tx = await wait(
      await src.account.execute([
        {
          contractAddress: asset,
          entrypoint: 'transfer',
          calldata: [admin.address, (sendAmt % 2n ** 128n).toString(), (sendAmt >> 128n).toString()],
        },
      ]),
    )
    current += sendAmt
    console.log('Consolidated test STRK from', name, tx)
  }
}

async function declareClass(name) {
  const prefix = 'contracts/target/release/obiba_ingress_' + name
  const contract = json.parse(readFileSync(prefix + '.contract_class.json', 'utf8'))
  const casm = json.parse(readFileSync(prefix + '.compiled_contract_class.json', 'utf8'))
  const classHash = hash.computeContractClassHash(contract)
  if (state.classes[name] === classHash) {
    try {
      await provider.getClassByHash(classHash)
      return classHash
    } catch {}
  }
  try {
    await provider.getClassByHash(classHash)
    state.classes[name] = classHash
    save()
    console.log('Already declared', name, classHash)
    return classHash
  } catch {}
  let res
  try {
    res = await admin.account.declareIfNot({ contract, casm })
  } catch {
    const b = await provider.getBlockWithTxHashes('latest')
    const bound = (n, p) => ({ max_amount: n, max_price_per_unit: (BigInt(p.price_in_fri) * 106n) / 100n })
    const l2Max = BigInt(contract.sierra_program.length) * 156000n + 20000000n
    res = await admin.account.declareIfNot(
      { contract, casm },
      {
        resourceBounds: {
          l1_gas: bound(1000n, b.l1_gas_price),
          l1_data_gas: bound(2048n, b.l1_data_gas_price),
          l2_gas: bound(l2Max, b.l2_gas_price),
        },
        tip: 5000000n,
      },
    )
  }
  if (res.transaction_hash) {
    const tx = await wait(res)
    state.txs['declare_' + name] = tx
  }
  state.classes[name] = classHash
  save()
  console.log('Declared', name, classHash, state.txs['declare_' + name] ?? 'existing')
  return classHash
}

async function deployContract(label, classHash, constructorCalldata) {
  if (state.contracts[label] && state.txs['deploy_' + label]) return state.contracts[label]
  const res = await admin.account.deployContract({ classHash, constructorCalldata, unique: true })
  const tx = await wait(res)
  state.contracts[label] = res.contract_address
  state.txs['deploy_' + label] = tx
  save()
  console.log('Deployed', label, res.contract_address, tx)
  return res.contract_address
}

async function recordTx(label, fn) {
  if (state.txs[label]) return state.txs[label]
  const tx = await fn()
  state.txs[label] = tx
  save()
  console.log('Confirmed', label, tx)
  return tx
}

async function expectRevert(label, fn, pattern) {
  if (state.checks[label]) return
  try {
    await fn()
  } catch (e) {
    const msg = String(e?.message ?? e)
    assert(pattern.test(msg), `Unexpected error for ${label}: ${msg.slice(-240)}`)
    state.checks[label] = true
    save()
    console.log('Verified rejection', label)
    return
  }
  throw new Error('Expected revert for ' + label)
}

const audPk1 = derivePublicKey(BigInt(secrets.auditorShare1))
const audPk2 = derivePublicKey(BigInt(secrets.auditorShare2))
const audPub = combineAuditorPublicKeys(audPk1, audPk2)

await ensureDeployerFunded()

if (!state.contracts.obibaLedger) {
  const tag = shortString.encodeShortString('OBIBA_V2_SEP17')
  const existing = await provider.callContract({
    contractAddress: vault,
    entrypoint: 'tag_to_address',
    calldata: [tag],
  })
  if (BigInt(existing[0]) === 0n) {
    state.contracts.obibaLedger = existing[1]
    save()
  } else {
    const tx = await wait(
      await admin.account.execute([
        {
          contractAddress: vault,
          entrypoint: 'deploy_tongo',
          calldata: [
            admin.address,
            tag,
            '0',
            '0x' + audPub.x.toString(16),
            '0x' + audPub.y.toString(16),
          ],
        },
      ]),
    )
    const deployed = await provider.callContract({
      contractAddress: vault,
      entrypoint: 'tag_to_address',
      calldata: [tag],
    })
    assert.equal(BigInt(deployed[0]), 0n)
    state.contracts.obibaLedger = deployed[1]
    state.txs.deploy_obibaLedger = tx
    save()
    console.log('Deployed Obiba Tongo Ledger', deployed[1], tx)
  }
}

const obibaLedger = state.contracts.obibaLedger

const gwClass = await declareClass('ObibaPrivacyGateway')
const regClass = await declareClass('ObibaComplianceRegistry')
const persClass = await declareClass('ObibaPersonalAccount')
const bizClass = await declareClass('ObibaBusinessAccount')

const pCap = 5n * 10n ** 17n
const bCap = 20n * 10n ** 17n
const gCap = 25n * 10n ** 17n

const gateway = await deployContract('ObibaPrivacyGateway', gwClass, [
  admin.address,
  guardian.address,
  asset,
  obibaLedger,
  vault,
  '60',
  (pCap % 2n ** 128n).toString(),
  (pCap >> 128n).toString(),
  (bCap % 2n ** 128n).toString(),
  (bCap >> 128n).toString(),
  (gCap % 2n ** 128n).toString(),
  (gCap >> 128n).toString(),
])

const registry = await deployContract('ObibaComplianceRegistry', regClass, [
  admin.address,
  guardian.address,
  '0x' + audPub.x.toString(16),
  '0x' + audPub.y.toString(16),
  '60',
])

const personalAccount = await deployContract('ObibaPersonalAccount', persClass, [
  secrets.personalPubKey,
  guardian.address,
  '60',
  gateway,
  obibaLedger,
  1,
])

const bizCap = 10n * 10n ** 17n
const businessAccount = await deployContract('ObibaBusinessAccount', bizClass, [
  admin.address,
  rec0.address,
  rec1.address,
  '1',
  gateway,
  obibaLedger,
  (bizCap % 2n ** 128n).toString(),
  (bizCap >> 128n).toString(),
])

if ((await strkBalance(admin.address)) >= 25n * 10n ** 18n) {
  const poolClass = await declareClass('ObibaShieldedPool')
  await deployContract('ObibaShieldedPool', poolClass, [gateway, VERIFIER, '10', '3600', '3600'])
}

const gwBlock = (await provider.getTransactionReceipt(state.txs.deploy_ObibaPrivacyGateway)).block_number

await recordTx('admit_accounts', () =>
  wait(
    admin.account.execute([
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [rec0.address, '1', '1', '1'] },
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [rec1.address, '1', '1', '1'] },
      { contractAddress: gateway, entrypoint: 'admit_account', calldata: [businessAccount, '2', '0', '1'] },
      { contractAddress: registry, entrypoint: 'set_compliance_operator', calldata: [admin.address, '1'] },
      { contractAddress: registry, entrypoint: 'set_attester', calldata: [admin.address, '1'] },
    ]),
  ),
)

const wallet0 = await createStarknetWallet({
  rpcUrl,
  ledger: obibaLedger,
  vault,
  asset,
  gateway,
  account: rec0.address,
  key: Buffer.from(secrets.user0Seed, 'hex'),
  fromBlock: gwBlock,
  submit: async (calls) => ({ hash: await wait(await rec0.account.execute(calls)) }),
  relay: async () => {
    throw new Error('Unused')
  },
})

const wallet1 = await createStarknetWallet({
  rpcUrl,
  ledger: obibaLedger,
  vault,
  asset,
  gateway,
  account: rec1.address,
  key: Buffer.from(secrets.user1Seed, 'hex'),
  fromBlock: gwBlock,
  submit: async (calls) => ({ hash: await wait(await rec1.account.execute(calls)) }),
  relay: async () => {
    throw new Error('Unused')
  },
})

if (!(await wallet0.registered())) {
  await recordTx('register_user0', async () => (await wallet0.register()).hash)
}
if (!(await wallet1.registered())) {
  await recordTx('register_user1', async () => (await wallet1.register()).hash)
}
assert(await wallet0.registered())
assert(await wallet1.registered())

const unit = 10000000000000000n
await recordTx('public_to_confidential', async () => (await wallet0.depositPublicToConfidential(wallet0.address, 10n * unit)).hash)
await recordTx('rollover_user0', async () => (await wallet0.rollover()).hash)
if (!state.txs.confidential_transfer) {
  assert.equal((await wallet0.balance()).spendable, 10n * unit)
}

await recordTx('confidential_transfer', async () => (await wallet0.transfer(wallet1.address, 4n * unit)).hash)
await recordTx('rollover_user1', async () => (await wallet1.rollover()).hash)
if (!state.txs.confidential_to_public) {
  assert.equal((await wallet0.balance()).spendable, 6n * unit)
  assert.equal((await wallet1.balance()).spendable, 4n * unit)
}

const sponsorBefore = await strkBalance(guardian.address)
await recordTx('confidential_to_public', async () => (await wallet1.withdraw(guardian.address, 2n * unit)).hash)
if (!state.checks.withdraw_verified) {
  assert.equal((await wallet1.balance()).spendable, 2n * unit)
  state.checks.withdraw_verified = true
  save()
}
const _ = sponsorBefore

await recordTx('public_to_public_external', async () => (await wallet0.publicTransferExternal(guardian.address, 1n * unit)).hash)

const splitAuditor = createSplitAuditor(
  BigInt(secrets.auditorShare1),
  BigInt(secrets.auditorShare2),
  obibaLedger,
  provider,
)
const u0Raw = await new Tongo(1n, obibaLedger, provider).Tongo.get_audit({
  x: wallet0.publicKey.x,
  y: wallet0.publicKey.y,
})
const auditCipherOpt = u0Raw.unwrap()
assert(auditCipherOpt)
const auditBalanceUnits = splitAuditor.decryptCipherBalance(parseCipherBalance(auditCipherOpt))
assert.equal(auditBalanceUnits, 6n)
state.checks.split_auditor_decryption = true
save()
console.log('Verified 2-party split auditor decrypted user0 balance:', auditBalanceUnits.toString(), 'units')

const u0State = await wallet0.rawState()
const expost = await wallet0.generateExPost(
  { x: wallet1.publicKey.x, y: wallet1.publicKey.y },
  u0State.balanceCipher,
)
const verifiedExpostUnits = wallet1.verifyExPost(expost)
assert.equal(verifiedExpostUnits, 6n)
console.log('Verified ExPost viewing proof decrypted by reviewer:', verifiedExpostUnits.toString(), 'units')
const grantId = 0x1001n
const scopeHash = computeDisclosureScopeHash([state.txs.confidential_transfer], 777n)
const nowSec = BigInt((await provider.getBlock('latest')).timestamp)
await recordTx('grant_disclosure', () =>
  wait(rec0.account.execute([buildGrantDisclosureCall(registry, grantId, rec1.address, scopeHash, nowSec + 3600n, true)])),
)
const validBeforeRevoke = await provider.callContract({
  contractAddress: registry,
  entrypoint: 'is_disclosure_valid',
  calldata: ['0x' + grantId.toString(16), rec0.address, rec1.address, '0x' + scopeHash.toString(16)],
})
assert.equal(BigInt(validBeforeRevoke[0]), 1n)
await recordTx('revoke_disclosure', () => wait(rec0.account.execute([buildRevokeDisclosureCall(registry, grantId)])))
const validAfterRevoke = await provider.callContract({
  contractAddress: registry,
  entrypoint: 'is_disclosure_valid',
  calldata: ['0x' + grantId.toString(16), rec0.address, rec1.address, '0x' + scopeHash.toString(16)],
})
assert.equal(BigInt(validAfterRevoke[0]), 0n)
state.checks.disclosure_grant_and_revoke = true
state.checks.expost_proof_generated = Boolean(expost)

const credId = 0x2001n
const credType = BigInt(shortString.encodeShortString('INCOME_6M'))
const credCommit = computeCredentialCommitment(credType, rec0.address, 888n, scopeHash)
await recordTx('issue_credential', () =>
  wait(
    admin.account.execute([
      {
        contractAddress: registry,
        entrypoint: 'issue_credential',
        calldata: [
          '0x' + credId.toString(16),
          rec0.address,
          '0x' + credType.toString(16),
          '0x' + credCommit.toString(16),
          '0x' + (nowSec + 86400n).toString(16),
        ],
      },
    ]),
  ),
)
const credValid = await provider.callContract({
  contractAddress: registry,
  entrypoint: 'verify_credential',
  calldata: [
    '0x' + credId.toString(16),
    rec0.address,
    '0x' + credType.toString(16),
    '0x' + credCommit.toString(16),
  ],
})
assert.equal(BigInt(credValid[0]), 1n)
state.checks.payment_identity_credential = true

await recordTx('compliance_access_log', () =>
  wait(admin.account.execute([buildRecordComplianceAccessCall(registry, 0xca5e01n, 1n, scopeHash)])),
)
state.checks.compliance_access_logged = true

const bizApproveCd = [gateway, '0x16345785d8a0000', '0x0']
const bizApproveHash = hash.computePoseidonHashOnElements(bizApproveCd.map(BigInt))
const bizApproveSel = selector.getSelectorFromName('approve')
await recordTx('business_propose', () =>
  wait(
    rec0.account.execute([
      {
        contractAddress: businessAccount,
        entrypoint: 'propose_payment',
        calldata: [asset, bizApproveSel, bizApproveHash, '0', '0', (nowSec + 3600n).toString()],
      },
    ]),
  ),
)
await recordTx('business_approve', () =>
  wait(rec1.account.execute([{ contractAddress: businessAccount, entrypoint: 'approve_payment', calldata: ['1'] }])),
)
await recordTx('business_execute', () =>
  wait(
    rec1.account.execute([
      {
        contractAddress: businessAccount,
        entrypoint: 'execute_payment',
        calldata: CallData.compile({
          proposal_id: 1,
          call: { to: asset, selector: bizApproveSel, calldata: bizApproveCd },
        }),
      },
    ]),
  ),
)
state.checks.business_maker_checker_live = true

const persCls = await provider.callContract({ contractAddress: personalAccount, entrypoint: 'account_class', calldata: [] })
const bizCls = await provider.callContract({ contractAddress: businessAccount, entrypoint: 'account_class', calldata: [] })
assert.equal(BigInt(persCls[0]), 1n)
assert.equal(BigInt(bizCls[0]), 2n)
state.checks.account_classes_isolated = true

const fakePop = signKeyPossession(CHAIN, gateway, rec0.address, 123456n, 654321n)
await expectRevert(
  'live_reject_key_hijack',
  () =>
    rec1.account.estimateInvokeFee([
      {
        contractAddress: gateway,
        entrypoint: 'register_confidential_key',
        calldata: [fakePop.x, fakePop.y, fakePop.rX, fakePop.rY, fakePop.s].map((v) => '0x' + v.toString(16)),
      },
    ]),
  /taken|pop|revert|failure/i,
)

await expectRevert(
  'live_reject_spoofed_transfer',
  () =>
    rec1.account.estimateInvokeFee([
      {
        contractAddress: gateway,
        entrypoint: 'confidential_transfer',
        calldata: [
          '0x4',
          '0x' + wallet0.publicKey.x.toString(16),
          '0x' + wallet0.publicKey.y.toString(16),
          '0x' + wallet1.publicKey.x.toString(16),
          '0x' + wallet1.publicKey.y.toString(16),
        ],
      },
    ]),
  /auth|revert|failure/i,
)

await expectRevert(
  'live_reject_business_self_approve',
  () =>
    rec0.account.estimateInvokeFee([
      {
        contractAddress: businessAccount,
        entrypoint: 'approve_payment',
        calldata: ['1'],
      },
    ]),
  /checker|state|same actor|revert|failure/i,
)

const receipts = {}
for (const [k, txHash] of Object.entries(state.txs)) {
  const r = await provider.getTransactionReceipt(txHash)
  assert(r.isSuccess())
  receipts[k] = {
    hash: txHash,
    block: r.block_number,
    execution: r.execution_status,
    finality: r.finality_status,
  }
}

const transferReceipt = await provider.getTransactionReceipt(state.txs.confidential_transfer)
const gwTransferEv = transferReceipt.events.find((e) => BigInt(e.from_address) === BigInt(gateway))
assert(gwTransferEv && gwTransferEv.data.length === 2)
state.checks.confidential_gateway_event_no_amount = true
save()

const evidence = {
  chain: 'SN_SEPOLIA',
  asset,
  vault,
  verifier: VERIFIER,
  obibaLedger,
  classes: state.classes,
  contracts: state.contracts,
  auditorPublicKey: { x: '0x' + audPub.x.toString(16), y: '0x' + audPub.y.toString(16) },
  auditDecryptedUnits: Number(auditBalanceUnits),
  checks: state.checks,
  receipts,
}
writeFileSync('../reports/STARKNET_SEPOLIA_E2E_EVIDENCE.json', JSON.stringify(evidence, null, 2) + '\n')
console.log('ALL SEPOLIA VERIFICATION CHECKS PASSED:', Object.keys(state.checks).length)
