import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { hash, json } from 'starknet'
import { provider, setup, asset } from './deployer.mjs'

const usdcAddress = '0x053b40a647cedfca6ca84f542a0fe36736031905a9639a7f19a3c1e66bfd5080'

const contracts = [
  'ObibaTongoVault',
  'ObibaTongoLedger',
  'ObibaPrivacyGateway',
  'ObibaShieldedPool',
  'ObibaPersonalAccount',
  'ObibaBusinessAccount',
  'ObibaComplianceRegistry',
]

const deployer = await setup('deployer')
const block = await provider.getBlockWithTxHashes('latest')
const l2GasPriceFri = BigInt(block.l2_gas_price.price_in_fri)

const [strkBalRes, usdcBalRes, usdcDecRes, usdcClassHash] = await Promise.all([
  provider.callContract({ contractAddress: asset, entrypoint: 'balance_of', calldata: [deployer.address] }),
  provider.callContract({ contractAddress: usdcAddress, entrypoint: 'balance_of', calldata: [deployer.address] }),
  provider.callContract({ contractAddress: usdcAddress, entrypoint: 'decimals', calldata: [] }),
  provider.getClassHashAt(usdcAddress),
])

const deployerStrkWei = BigInt(strkBalRes[0]) + (BigInt(strkBalRes[1] ?? 0) << 128n)
const deployerUsdcUnits = BigInt(usdcBalRes[0]) + (BigInt(usdcBalRes[1] ?? 0) << 128n)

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
  deployerStrk: (Number(deployerStrkWei) / 1e18).toFixed(4),
  deployerUsdc: (Number(deployerUsdcUnits) / 1e6).toFixed(6),
  circleNativeUsdc: {
    address: usdcAddress,
    classHash: usdcClassHash,
    decimals: Number(BigInt(usdcDecRes[0])),
    recommendedTongoRate: '1000',
  },
  phase2Classes: classChecks,
  totalEstimatedDeclareStrk: (Number(totalDeclareCostWei) / 1e18).toFixed(4),
  fundingSufficientForBroadcast: deployerStrkWei >= totalDeclareCostWei + 20n * 10n ** 18n,
}

writeFileSync(
  join(process.cwd(), '../reports/STARKNET_SEPOLIA_PHASE2_VERIFICATION.json'),
  JSON.stringify(out, null, 2) + '\n',
)
console.log(JSON.stringify(out, null, 2))
