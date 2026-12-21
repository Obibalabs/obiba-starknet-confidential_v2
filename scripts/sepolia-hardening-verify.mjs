import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { Account, CallData, Contract, hash, json, RpcProvider } from 'starknet'
import { provider, setup, asset, local } from './deployer.mjs'

const contracts = [
  'ObibaPrivacyGateway',
  'ObibaShieldedPool',
  'ObibaPersonalAccount',
  'ObibaBusinessAccount',
  'ObibaComplianceRegistry',
]

const deployment = JSON.parse(
  readFileSync(join(process.cwd(), '../reports/STARKNET_SEPOLIA_E2E_EVIDENCE.json'), 'utf8'),
)
const deployer = await setup('deployer')
const block = await provider.getBlockWithTxHashes('latest')
const l2GasPriceFri = BigInt(block.l2_gas_price.price_in_fri)

const balRes = await provider.callContract({
  contractAddress: asset,
  entrypoint: 'balance_of',
  calldata: [deployer.address],
})
const deployerStrk = BigInt(balRes[0]) + (BigInt(balRes[1]) << 128n)

const ledgerOwnerRes = await provider.callContract({
  contractAddress: deployment.obibaLedger,
  entrypoint: 'get_owner',
  calldata: [],
})
const ledgerOwner = '0x' + BigInt(ledgerOwnerRes[0]).toString(16)

const ledgerVaultRes = await provider.callContract({
  contractAddress: deployment.obibaLedger,
  entrypoint: 'get_vault',
  calldata: [],
})
const ledgerRateRes = await provider.callContract({
  contractAddress: deployment.obibaLedger,
  entrypoint: 'get_rate',
  calldata: [],
})
const ledgerRate = BigInt(ledgerRateRes[0]) + (BigInt(ledgerRateRes[1]) << 128n)

const auditorRes = await provider.callContract({
  contractAddress: deployment.obibaLedger,
  entrypoint: 'auditor_key',
  calldata: [],
})

let directOutsideFundSimOk = false
try {
  const rec0 = await setup('recipient0')
  const fee = await rec0.account.estimateInvokeFee([
    {
      contractAddress: asset,
      entrypoint: 'approve',
      calldata: [deployment.obibaLedger, ledgerRate.toString(), '0'],
    },
    {
      contractAddress: deployment.obibaLedger,
      entrypoint: 'outside_fund',
      calldata: [
        deployment.auditorPublicKey.x,
        deployment.auditorPublicKey.y,
        '1',
      ],
    },
  ])
  directOutsideFundSimOk = BigInt(fee.overall_fee) > 0n
} catch {
  directOutsideFundSimOk = false
}

const classChecks = []
let totalDeclareCostWei = 0n

for (const name of contracts) {
  const base = join(process.cwd(), 'contracts/target/release', `obiba_ingress_${name}`)
  const sierra = json.parse(readFileSync(`${base}.contract_class.json`, 'utf8'))
  const casm = json.parse(readFileSync(`${base}.compiled_contract_class.json`, 'utf8'))
  const classHash = hash.computeContractClassHash(sierra)
  const compiledClassHash = hash.computeCompiledClassHash(casm)
  let alreadyDeclared = false
  try {
    await provider.getClassByHash(classHash)
    alreadyDeclared = true
  } catch {
    alreadyDeclared = false
  }
  let estFeeWei = null
  let simError = null
  if (!alreadyDeclared) {
    try {
      const est = await deployer.account.estimateDeclareFee(
        { contract: sierra, casm },
        { skipValidate: false },
      )
      estFeeWei = BigInt(est.overall_fee)
      totalDeclareCostWei += estFeeWei
    } catch (e) {
      simError = String(e?.message ?? e).slice(0, 220)
    }
  }
  classChecks.push({
    name,
    sierraFelts: sierra.sierra_program.length,
    classHash,
    compiledClassHash,
    alreadyDeclared,
    estimatedDeclareStrk: estFeeWei !== null ? (Number(estFeeWei) / 1e18).toFixed(4) : null,
    simError,
  })
}

const out = {
  timestamp: new Date().toISOString(),
  chain: 'SN_SEPOLIA',
  latestBlock: block.block_number,
  l2GasPriceFri: l2GasPriceFri.toString(),
  deployerAddress: deployer.address,
  deployerStrk: (Number(deployerStrk) / 1e18).toFixed(4),
  liveObibaLedger: {
    address: deployment.obibaLedger,
    owner: ledgerOwner,
    ownerMatchesGateway: BigInt(ledgerOwner) === BigInt(deployment.contracts.ObibaPrivacyGateway),
    vault: '0x' + BigInt(ledgerVaultRes[0]).toString(16),
    rate: ledgerRate.toString(),
    auditorPresent: BigInt(auditorRes[0]) === 0n,
    directOutsideFundBypassSimAccepted: directOutsideFundSimOk,
  },
  hardenedClasses: classChecks,
  totalEstimatedDeclareStrk: (Number(totalDeclareCostWei) / 1e18).toFixed(4),
}

writeFileSync(
  join(process.cwd(), '../reports/STARKNET_SEPOLIA_HARDENING_CHECK.json'),
  JSON.stringify(out, null, 2) + '\n',
)
console.log(JSON.stringify(out, null, 2))
