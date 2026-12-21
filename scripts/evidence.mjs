import { readFileSync,existsSync } from 'node:fs'
import { join } from 'node:path'
import { provider,local,setup,asset,ledger,vault } from './deployer.mjs'
import { hash } from 'starknet'
import assert from 'node:assert/strict'

const read=name=>JSON.parse(readFileSync(join(local,name+'.json'),'utf8'))
const optional=name=>existsSync(join(local,name+'.json'))?read(name):{}
const direct=read('direct')
const participants=read('participants')
const gatewayDeclaration=optional('gw-declare')
const network=optional('network')
const setupReceipt='0xde2a6986549acadac5a3653c350c2d7519645b352a7976da9853a885817aa0'
const {address}=await setup()
const entries={
  deployer:setupReceipt,allocate:participants.initial,
  ...Object.fromEntries(Object.entries(participants.accounts).map(([key,v])=>[key,v.tx])),
  gatewayDeclaration:gatewayDeclaration.tx,
  ...Object.fromEntries(Object.entries(network).filter(([k])=>k.endsWith('Tx'))),
  admission:participants[network.gateway],
  ...Object.fromEntries(['fund','transfer','rollover','withdraw'].map(k=>['direct_'+k,direct[k]]))
}
const receipts={}
for(const [name,tx] of Object.entries(entries)){
  if(!tx)continue
  const r=await provider.getTransactionReceipt(tx)
  assert(r.isSuccess())
  assert(r.block_number && ['ACCEPTED_ON_L1','ACCEPTED_ON_L2'].includes(r.finality_status))
  receipts[name]={hash:tx,block:r.block_number,execution:r.execution_status,finality:r.finality_status}
}
const tx=await provider.getTransaction(direct.fund)
const receipt=await provider.getTransactionReceipt(direct.fund)
const event=receipt.events.find(e=>BigInt(e.from_address)===BigInt(ledger)&&BigInt(e.keys[0])===hash.starknetKeccak('FundEvent'))
assert(event && event.keys.length>=3)
const data=tx.calldata.map(BigInt)
const exposesRecipient=data.some((v,i)=>v===BigInt(event.keys[1]) && data[i+1]===BigInt(event.keys[2]))
assert(exposesRecipient)
assert(direct.verified)
console.log(JSON.stringify({
  chain:await provider.getChainId(),asset,ledger,vault,deployer:address,gatewayClass:gatewayDeclaration.classHash,
  verifier:network.verifier,verifierClass:network.verifierClass,gateway:network.gateway,
  controlRecipientInCalldataAndEvent:exposesRecipient,controlRecoveryAndDiscovery:direct.verified,receipts
},null,2))
