import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { CallData, config, hash, json, ec, num } from 'starknet'
config.set('resourceBoundsOverhead', {
  l1_gas: { max_amount: 15, max_price_per_unit: 15 },
  l2_gas: { max_amount: 15, max_price_per_unit: 15 },
  l1_data_gas: { max_amount: 15, max_price_per_unit: 15 },
})
import { provider, setup, wait, local, asset as strkAsset } from './deployer.mjs'

const UDC_ADDRESS = '0x041a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf'
const CIRCLE_NATIVE_USDC = '0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343'
const GARAGA_VERIFIER = '0x36898f647ac18579a25a5044a06d3e7d5b207dc1513721acc239ca7eeb6e465'
const TONGO_RATE = 1000n
const BIT_SIZE = 32
const TIMELOCK_DELAY = 60

const CLASSES = [
  'ObibaTongoVault',
  'ObibaTongoLedger',
  'ObibaPrivacyGateway',
  'ObibaShieldedPool',
  'ObibaPersonalAccount',
  'ObibaBusinessAccount',
  'ObibaComplianceRegistry',
]

const statePath = join(local, 'phase3-deployment.json')
const reportPath = join(process.cwd(), '../reports/STARKNET_SEPOLIA_PHASE3_DEPLOYMENT.json')
const state = existsSync(statePath)
  ? JSON.parse(readFileSync(statePath, 'utf8'))
  : {
      version: 'phase3-v2-hardened',
      chain: 'SN_SEPOLIA',
      usdc: CIRCLE_NATIVE_USDC,
      verifier: GARAGA_VERIFIER,
      classes: {},
      contracts: {},
      txs: {},
      feesStrk: {},
      checks: {},
    }

function save() {
  state.updatedAt = new Date().toISOString()
  writeFileSync(statePath, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 })
  writeFileSync(reportPath, JSON.stringify(state, null, 2) + '\n')
}

async function balanceOf(token, who) {
  const r = await provider.callContract({ contractAddress: token, entrypoint: 'balance_of', calldata: [who] })
  return BigInt(r[0]) + (BigInt(r[1] ?? 0) << 128n)
}

function tightenBounds(rb) {
  if (!rb) return undefined
  const scale = (v, numMul, denMul) => {
    const b = BigInt(v)
    return b === 0n ? 0n : (b * BigInt(numMul) + BigInt(denMul) - 1n) / BigInt(denMul)
  }
  return {
    l1_gas: {
      max_amount: scale(rb.l1_gas.max_amount, 85, 100),
      max_price_per_unit: scale(rb.l1_gas.max_price_per_unit, 85, 100),
    },
    l2_gas: {
      max_amount: scale(rb.l2_gas.max_amount, 80, 100),
      max_price_per_unit: scale(rb.l2_gas.max_price_per_unit, 80, 100),
    },
    l1_data_gas: {
      max_amount: scale(rb.l1_data_gas.max_amount, 85, 100),
      max_price_per_unit: scale(rb.l1_data_gas.max_price_per_unit, 85, 100),
    },
  }
}

async function recordFee(label, txHash) {
  const r = await provider.getTransactionReceipt(txHash)
  const wei = BigInt(r.actual_fee?.amount ?? 0)
  state.feesStrk[label] = (Number(wei) / 1e18).toFixed(6)
}

const deployer = await setup('deployer')
const checker = await setup('sponsor')
const security = await setup('recipient0')
const ops = await setup('recipient1')
const maker = await setup('payer0')
const bizChecker = await setup('payer1')
const guardian = await setup('payer2')

const [usdcDec, usdcVer, deployerStrk, deployerUsdc] = await Promise.all([
  provider.callContract({ contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'decimals', calldata: [] }),
  provider.callContract({ contractAddress: CIRCLE_NATIVE_USDC, entrypoint: 'version', calldata: [] }),
  balanceOf(strkAsset, deployer.address),
  balanceOf(CIRCLE_NATIVE_USDC, deployer.address),
])
if (Number(BigInt(usdcDec[0])) !== 6) throw Error('USDC decimals mismatch')
if (!usdcVer.length) throw Error('USDC version missing')

state.roles = {
  owner: deployer.address,
  govChecker: checker.address,
  securityAdmin: security.address,
  opsAdmin: ops.address,
  businessMaker: maker.address,
  businessChecker: bizChecker.address,
  personalGuardian: guardian.address,
}
state.deployerBalanceBefore = {
  strk: (Number(deployerStrk) / 1e18).toFixed(4),
  usdc: (Number(deployerUsdc) / 1e6).toFixed(6),
}

let neededEstWei = 0n
const loaded = {}
for (const name of CLASSES) {
  const base = join(process.cwd(), 'contracts/target/release', `obiba_ingress_${name}`)
  const sierra = json.parse(readFileSync(`${base}.contract_class.json`, 'utf8'))
  const casm = json.parse(readFileSync(`${base}.compiled_contract_class.json`, 'utf8'))
  const classHash = hash.computeContractClassHash(sierra)
  const compiledClassHash = hash.computeCompiledClassHash(casm)
  let declared = false
  try {
    await provider.getClassByHash(classHash)
    declared = true
  } catch {
    declared = false
  }
  let est = null
  if (!declared) {
    est = await deployer.account.estimateDeclareFee({ contract: sierra, casm }, { skipValidate: false })
    neededEstWei += BigInt(est.overall_fee)
  }
  loaded[name] = { sierra, casm, classHash, compiledClassHash, declared, est }
  state.classes[name] = {
    classHash,
    compiledClassHash,
    alreadyDeclared: declared,
    txHash: state.classes[name]?.txHash ?? null,
  }
}

const minRequiredWei = neededEstWei + 8n * 10n ** 18n
if (neededEstWei > 0n && deployerStrk < minRequiredWei) {
  save()
  console.error(
    JSON.stringify(
      {
        error: 'INSUFFICIENT_SEPOLIA_STRK',
        deployer: deployer.address,
        currentStrk: (Number(deployerStrk) / 1e18).toFixed(4),
        currentUsdc: (Number(deployerUsdc) / 1e6).toFixed(6),
        declareEstimate15PctStrk: (Number(neededEstWei) / 1e18).toFixed(4),
        recommendedFundingStrk: (Number(minRequiredWei) / 1e18).toFixed(4),
      },
      null,
      2,
    ),
  )
  process.exit(2)
}

for (const name of CLASSES) {
  const item = loaded[name]
  if (item.declared) {
    console.log('Already declared:', name, item.classHash)
    continue
  }
  console.log('Declaring:', name, item.classHash)
  const tx = await deployer.account.declare({ contract: item.sierra, casm: item.casm })
  const txHash = await wait(tx)
  state.classes[name].txHash = txHash
  state.classes[name].alreadyDeclared = true
  state.txs[`declare_${name}`] = txHash
  await recordFee(`declare_${name}`, txHash)
  save()
  console.log('Declared:', name, txHash, 'fee STRK:', state.feesStrk[`declare_${name}`])
}

const topUpTargets = [checker, security, ops, maker, bizChecker]
const topUpCalls = []
for (const acct of topUpTargets) {
  const b = await balanceOf(strkAsset, acct.address)
  if (b < 3n * 10n ** 18n) {
    topUpCalls.push({
      contractAddress: strkAsset,
      entrypoint: 'transfer',
      calldata: [acct.address, (5n * 10n ** 18n).toString(), '0'],
    })
  }
}
if (topUpCalls.length > 0) {
  const txTop = await wait(await deployer.account.execute(topUpCalls))
  state.txs.topup_role_accounts_strk = txTop
  save()
  console.log('Topped up role accounts with 5 STRK each:', txTop)
}

const saltBase = 0x50330001n
function computeUdcAddress(classHash, salt, constructorCalldata) {
  const finalSalt = hash.computePedersenHash(deployer.address, num.toHex(salt))
  return hash.calculateContractAddressFromHash(finalSalt, classHash, constructorCalldata, UDC_ADDRESS)
}
function udcCall(classHash, salt, constructorCalldata) {
  return {
    contractAddress: UDC_ADDRESS,
    entrypoint: 'deployContract',
    calldata: [classHash, num.toHex(salt), '0x1', num.toHex(constructorCalldata.length), ...constructorCalldata],
  }
}

const audPriv1 = 0x11a5d30192b4c6f1n
const audPriv2 = 0x22c7e41203d5a8b3n
const G = ec.starkCurve.ProjectivePoint.BASE
const audPt = G.multiply(audPriv1).add(G.multiply(audPriv2)).toAffine()
const audX = '0x' + audPt.x.toString(16)
const audY = '0x' + audPt.y.toString(16)
state.auditorPubKey = { x: audX, y: audY }

if (!state.contracts.ObibaTongoVault) {
  const vaultCd = CallData.compile([
    CIRCLE_NATIVE_USDC,
    { low: TONGO_RATE, high: 0n },
    BIT_SIZE,
    state.classes.ObibaTongoLedger.classHash,
    deployer.address,
  ])
  const vaultAddr = computeUdcAddress(state.classes.ObibaTongoVault.classHash, saltBase + 1n, vaultCd)
  const txHash = await wait(
    await deployer.account.execute([
      udcCall(state.classes.ObibaTongoVault.classHash, saltBase + 1n, vaultCd),
      {
        contractAddress: vaultAddr,
        entrypoint: 'deploy_tongo',
        calldata: [deployer.address, '0x4f424942415f555344435f5633', '0x0', audX, audY],
      },
    ]),
  )
  const rcpt = await provider.getTransactionReceipt(txHash)
  const deployEv = rcpt.events.find(
    (e) => BigInt(e.from_address) === BigInt(vaultAddr) && e.data.length >= 1,
  )
  const ledgerAddr = deployEv?.keys?.[1] ?? deployEv?.data?.[0]
  if (!ledgerAddr) throw Error('Could not extract ledger address from vault deploy_tongo receipt')
  state.contracts.ObibaTongoVault = vaultAddr
  state.contracts.ObibaTongoLedger = ledgerAddr
  state.txs.deploy_vault_and_ledger = txHash
  await recordFee('deploy_vault_and_ledger', txHash)
  save()
  console.log('Deployed Vault + Ledger:', vaultAddr, ledgerAddr, txHash)
}

if (!state.contracts.ObibaPrivacyGateway) {
  const gwCd = CallData.compile([
    deployer.address,
    checker.address,
    security.address,
    ops.address,
    CIRCLE_NATIVE_USDC,
    6,
    state.contracts.ObibaTongoLedger,
    state.contracts.ObibaTongoVault,
    TIMELOCK_DELAY,
    { low: 50_000_000n, high: 0n },
    { low: 500_000_000n, high: 0n },
    { low: 1_000_000_000n, high: 0n },
  ])
  const gwAddr = computeUdcAddress(state.classes.ObibaPrivacyGateway.classHash, saltBase + 2n, gwCd)
  const txHash = await wait(
    await deployer.account.execute([
      udcCall(state.classes.ObibaPrivacyGateway.classHash, saltBase + 2n, gwCd),
      {
        contractAddress: state.contracts.ObibaTongoLedger,
        entrypoint: 'lock_gateway',
        calldata: [gwAddr],
      },
    ]),
  )
  state.contracts.ObibaPrivacyGateway = gwAddr
  state.txs.deploy_gateway_and_atomic_lock = txHash
  await recordFee('deploy_gateway_and_atomic_lock', txHash)
  save()
  console.log('Deployed Gateway + Atomic Lock:', gwAddr, txHash)
}

if (!state.contracts.ObibaShieldedPool) {
  const poolCd = CallData.compile([
    state.contracts.ObibaPrivacyGateway,
    GARAGA_VERIFIER,
    1000n,
    300,
    300,
  ])
  const poolAddr = computeUdcAddress(state.classes.ObibaShieldedPool.classHash, saltBase + 3n, poolCd)
  const regCd = CallData.compile([
    deployer.address,
    checker.address,
    security.address,
    audX,
    audY,
    TIMELOCK_DELAY,
  ])
  const regAddr = computeUdcAddress(state.classes.ObibaComplianceRegistry.classHash, saltBase + 4n, regCd)
  const txHash = await wait(
    await deployer.account.execute([
      udcCall(state.classes.ObibaShieldedPool.classHash, saltBase + 3n, poolCd),
      udcCall(state.classes.ObibaComplianceRegistry.classHash, saltBase + 4n, regCd),
    ]),
  )
  state.contracts.ObibaShieldedPool = poolAddr
  state.contracts.ObibaComplianceRegistry = regAddr
  state.txs.deploy_pool_and_registry = txHash
  await recordFee('deploy_pool_and_registry', txHash)
  save()
  console.log('Deployed Pool + Registry:', poolAddr, regAddr, txHash)
}

if (!state.txs.authorize_pool_execute) {
  const nonce = 1n
  const actionHash = hash.computePoseidonHashOnElements([
    '0x4f424942415f474f565f5631',
    '0x5345545f504f4f4c',
    '0x534e5f5345504f4c4941',
    state.contracts.ObibaPrivacyGateway,
    num.toHex(nonce),
    state.contracts.ObibaShieldedPool,
    '0x1',
  ])
  if (!state.txs.authorize_pool_propose) {
    state.txs.authorize_pool_propose = await wait(
      await deployer.account.execute([
        {
          contractAddress: state.contracts.ObibaPrivacyGateway,
          entrypoint: 'propose_action',
          calldata: [actionHash, '0x0'],
        },
      ]),
    )
    save()
  }
  if (!state.txs.authorize_pool_approve) {
    state.txs.authorize_pool_approve = await wait(
      await checker.account.execute([
        {
          contractAddress: state.contracts.ObibaPrivacyGateway,
          entrypoint: 'approve_action',
          calldata: [actionHash],
        },
      ]),
    )
    save()
  }
  const latestBlk = await provider.getBlock('latest')
  const propRcpt = await provider.getTransactionReceipt(state.txs.authorize_pool_propose)
  const propBlk = await provider.getBlock(propRcpt.block_number)
  const eta = Number(propBlk.timestamp) + TIMELOCK_DELAY + 10
  if (Number(latestBlk.timestamp) < eta) {
    const waitMs = Math.max(5000, (eta - Number(latestBlk.timestamp)) * 1000)
    console.log(`Waiting ${Math.ceil(waitMs / 1000)}s for Gateway timelock (${TIMELOCK_DELAY}s)...`)
    await new Promise((r) => setTimeout(r, waitMs))
  }
  const txExec = await wait(
    await deployer.account.execute([
      {
        contractAddress: state.contracts.ObibaPrivacyGateway,
        entrypoint: 'execute_set_authorized_pool',
        calldata: [num.toHex(nonce), state.contracts.ObibaShieldedPool, '0x1'],
      },
    ]),
  )
  state.txs.authorize_pool_execute = txExec
  save()
  console.log('Authorized Pool via 2-party timelocked governance:', txExec)
}

if (!state.contracts.ObibaPersonalAccount) {
  const personalCd = CallData.compile([
    deployer.salt,
    guardian.address,
    60,
    state.contracts.ObibaPrivacyGateway,
    state.contracts.ObibaTongoLedger,
    1,
  ])
  const personalAddr = computeUdcAddress(state.classes.ObibaPersonalAccount.classHash, saltBase + 5n, personalCd)
  const bizCd = CallData.compile([
    deployer.address,
    maker.address,
    bizChecker.address,
    1,
    CIRCLE_NATIVE_USDC,
    state.contracts.ObibaPrivacyGateway,
    state.contracts.ObibaTongoLedger,
    { low: 25_000_000n, high: 0n },
    60,
  ])
  const bizAddr = computeUdcAddress(state.classes.ObibaBusinessAccount.classHash, saltBase + 6n, bizCd)
  const txHash = await wait(
    await deployer.account.execute([
      udcCall(state.classes.ObibaPersonalAccount.classHash, saltBase + 5n, personalCd),
      udcCall(state.classes.ObibaBusinessAccount.classHash, saltBase + 6n, bizCd),
    ]),
  )
  state.contracts.ObibaPersonalAccount = personalAddr
  state.contracts.ObibaBusinessAccount = bizAddr
  state.txs.deploy_personal_and_business_accounts = txHash
  await recordFee('deploy_personal_and_business_accounts', txHash)
  save()
  console.log('Deployed Personal + Business accounts:', personalAddr, bizAddr, txHash)
}

const [
  ledgerOwnerRes,
  ledgerLockedRes,
  poolAuthRes,
  vaultKnownRes,
  gwSecRes,
  gwDecRes,
  pClassRes,
  bClassRes,
  regAudRes,
] = await Promise.all([
  provider.callContract({ contractAddress: state.contracts.ObibaTongoLedger, entrypoint: 'get_owner', calldata: [] }),
  provider.callContract({ contractAddress: state.contracts.ObibaTongoLedger, entrypoint: 'is_gateway_locked', calldata: [] }),
  provider.callContract({
    contractAddress: state.contracts.ObibaTongoLedger,
    entrypoint: 'is_authorized_pool',
    calldata: [state.contracts.ObibaShieldedPool],
  }),
  provider.callContract({
    contractAddress: state.contracts.ObibaTongoVault,
    entrypoint: 'is_known_tongo',
    calldata: [state.contracts.ObibaTongoLedger],
  }),
  provider.callContract({ contractAddress: state.contracts.ObibaPrivacyGateway, entrypoint: 'verify_ledger_security', calldata: [] }),
  provider.callContract({ contractAddress: state.contracts.ObibaPrivacyGateway, entrypoint: 'asset_decimals', calldata: [] }),
  provider.callContract({ contractAddress: state.contracts.ObibaPersonalAccount, entrypoint: 'account_class', calldata: [] }),
  provider.callContract({ contractAddress: state.contracts.ObibaBusinessAccount, entrypoint: 'account_class', calldata: [] }),
  provider.callContract({ contractAddress: state.contracts.ObibaComplianceRegistry, entrypoint: 'current_auditor', calldata: [] }),
])

state.checks = {
  allSevenClassesDeclared: CLASSES.every((c) => state.classes[c].alreadyDeclared),
  ledgerOwnerMatchesGateway: BigInt(ledgerOwnerRes[0]) === BigInt(state.contracts.ObibaPrivacyGateway),
  ledgerGatewayLocked: BigInt(ledgerLockedRes[0]) === 1n,
  shieldedPoolAuthorized: BigInt(poolAuthRes[0]) === 1n,
  vaultRecognizesLedger: BigInt(vaultKnownRes[0]) === 1n,
  gatewayVerifyLedgerSecurity: BigInt(gwSecRes[0]) === 1n,
  gatewayAssetDecimalsIs6: Number(BigInt(gwDecRes[0])) === 6,
  personalAccountClassIs1: Number(BigInt(pClassRes[0])) === 1,
  businessAccountClassIs2: Number(BigInt(bClassRes[0])) === 2,
  complianceRegistryAuditorMatches:
    BigInt(regAudRes[1]) === BigInt(audX) && BigInt(regAudRes[2]) === BigInt(audY),
}
save()
console.log('VERIFICATION CHECKS:', JSON.stringify(state.checks, null, 2))
if (!Object.values(state.checks).every(Boolean)) {
  throw Error('Post-deployment verification failed')
}
