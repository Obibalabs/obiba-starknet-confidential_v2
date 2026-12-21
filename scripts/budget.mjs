import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { provider,setup,wait,asset,local } from './deployer.mjs'

const {gateway}=JSON.parse(readFileSync(join(local,'network.json'),'utf8'))
if(!gateway)throw Error('Missing deployment')
const details=await provider.callContract({contractAddress:gateway,entrypoint:'details',calldata:['1']})
const payerStart=Number(details[0]),remaining=8-Number(details[5])
const unit=BigInt((await provider.getBlockWithTxHashes('latest')).l2_gas_price.price_in_fri)
const admin=await setup()
const tokenBalance=async address=>BigInt((await provider.callContract({contractAddress:asset,entrypoint:'balance_of',calldata:[address]}))[0])
const calls=[]
let total=0n
async function topUp(role,amount){
  const {address}=await setup(role)
  const needed=amount-await tokenBalance(address)
  if(needed<=0n)return
  total+=needed
  calls.push({contractAddress:asset,entrypoint:'transfer',calldata:[address,needed.toString(),'0']})
}
const estimate=[160,239,159,377,159,239,159,515]
for(let i=payerStart;i<8;i++){
  await topUp('payer'+i,BigInt(estimate[i])*1000000n*unit*102n/100n+105000000000000000n)
}
await topUp('sponsor',BigInt(remaining)*159000000n*unit*102n/100n)
await topUp('recipient0',53000000n*unit*102n/100n)
await topUp('recipient1',35000000n*unit*102n/100n)
const remainingBudget=await tokenBalance(admin.address)-total
console.log('Test gas headroom after allocations',Number(remainingBudget)/1e18)
if(remainingBudget<500000000000000000n)throw Error('Insufficient test funds')
if(calls.length && process.argv.includes('--allocate')){
  console.log('Allocation',await wait(await admin.account.execute(calls)))
}
