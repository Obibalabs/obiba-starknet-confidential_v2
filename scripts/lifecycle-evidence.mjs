import {readFileSync} from 'node:fs'
import {join} from 'node:path'
import {createDecipheriv} from 'node:crypto'
import {hash} from 'starknet'
import assert from 'node:assert/strict'
import {provider,local,asset,ledger,vault} from './deployer.mjs'
const {gateway,gatewayTx,verifier}=JSON.parse(readFileSync(join(local,'network.json'),'utf8'))
const bytes=readFileSync(join(local,gateway+'.sealed'))
const c=createDecipheriv('aes-256-gcm',readFileSync(join(local,'recovery.key')),bytes.subarray(0,12))
c.setAuthTag(bytes.subarray(12,28))
const {tx,checks}=JSON.parse(Buffer.concat([c.update(bytes.subarray(28)),c.final()]).toString())
const events=(r,contract,kind)=>r.events.filter(e=>BigInt(e.from_address)===BigInt(contract)&&BigInt(e.keys[0])===hash.starknetKeccak(kind))
const transfer=(r,payee)=>events(r,asset,'Transfer').filter(e=>BigInt(e.keys[2])===BigInt(payee)&&BigInt(e.data[0])===100000000000000000n&&BigInt(e.data[1])===0n)
const entries=[], funding=[],claims=[]
const deployment=await provider.getTransactionReceipt(gatewayTx)
assert(deployment.isSuccess())
for(const [label,id] of Object.entries(tx)){
  const receipt=await provider.getTransactionReceipt(id)
  assert(receipt.isSuccess())
  assert(receipt.block_number && ['ACCEPTED_ON_L1','ACCEPTED_ON_L2'].includes(receipt.finality_status))
  const operation=label.replace(/\d+$/,'')
  entries.push({operation,hash:id,block:receipt.block_number,execution:receipt.execution_status,finality:receipt.finality_status})
  if(operation==='fund'){
    assert.equal(events(receipt,gateway,'Funded').length,1)
    assert.equal(transfer(receipt,gateway).length,1)
    assert.equal(events(receipt,ledger,'OutsideFundEvent').length,0)
    const t=await provider.getTransaction(id)
    funding.push({sender:t.sender_address,data:t.calldata.map(BigInt)})
  }
  if(operation==='claim'){
    assert.equal(transfer(receipt,vault).length,1)
    const credited=events(receipt,ledger,'OutsideFundEvent')
    const claimed=events(receipt,gateway,'Claimed')
    assert.equal(credited.length,1)
    assert.equal(claimed.length,1)
    claims.push({point:credited[0].keys.slice(1,3).map(BigInt),nf:claimed[0].data.slice(0,2).join('/')})
  }
}
const direct=funding.filter(({data})=>claims.some(({point:[x,y]})=>data.some((v,i)=>v===x&&data[i+1]===y))).length
const details=(await provider.callContract({contractAddress:gateway,entrypoint:'details',calldata:['1']})).map(BigInt)
assert.equal(details[0],BigInt(funding.length))
assert.equal(details[5],BigInt(claims.length))
assert.equal(details[6]+(details[7]<<128n),BigInt(funding.length-claims.length)*100000000000000000n)
assert.equal(new Set(funding.map(f=>f.sender)).size,funding.length)
assert.equal(new Set(claims.map(c=>c.nf)).size,claims.length)
const reserve=(await provider.callContract({contractAddress:asset,entrypoint:'balance_of',calldata:[gateway]})).map(BigInt)
assert.equal(reserve[0]+(reserve[1]<<128n),details[6]+(details[7]<<128n))
const result={chain:await provider.getChainId(),gateway,verifier,fromBlock:deployment.block_number,
funding:funding.length,distinctPayers:funding.length,claims:claims.length,uniqueNullifiers:claims.length,
recipientPoints:new Set(claims.map(c=>String(c.point))).size,directRecipientPointMatchesInFunding:direct,
reserveReconciled:true,checks,entries}
console.log(JSON.stringify(result,null,2))
