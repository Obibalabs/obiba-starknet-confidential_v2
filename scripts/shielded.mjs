import { config } from 'starknet'
import { readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs'
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto'
import { join } from 'node:path'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import assert from 'node:assert/strict'
import { createStarknetWallet } from '../src/index.ts'
import { setup,wait,local,provider,rpcUrl,asset,ledger,vault } from './deployer.mjs'
import { relayServer,sponsored } from './relay.mjs'

const overhead={max_amount:0,max_price_per_unit:1}
config.set('resourceBoundsOverhead',{l1_gas:overhead,l2_gas:overhead,l1_data_gas:overhead})
const {gateway,gatewayTx}=JSON.parse(readFileSync(join(local,'network.json'),'utf8'))
if(!gateway || !gatewayTx)throw Error('Gateway unavailable')
const path=join(local,gateway+'.sealed'), secret=join(local,'recovery.key')
if(!existsSync(secret))writeFileSync(secret,randomBytes(32),{mode:0o600,flag:'wx'})
function load(){
  if(!existsSync(path))return {keys:[0,1].map(()=>randomBytes(32).toString('hex')),tx:{},notes:[],proofs:{},checks:{}}
  const bytes=readFileSync(path)
  const c=createDecipheriv('aes-256-gcm',readFileSync(secret),bytes.subarray(0,12))
  c.setAuthTag(bytes.subarray(12,28))
  return JSON.parse(Buffer.concat([c.update(bytes.subarray(28)),c.final()]).toString())
}
const state=load()
function save(){
  const iv=randomBytes(12)
  const c=createCipheriv('aes-256-gcm',readFileSync(secret),iv)
  const ciphertext=Buffer.concat([c.update(JSON.stringify(state,(_,v)=>typeof v==='bigint'?String(v):v)),c.final()])
  writeFileSync(path+'.new',Buffer.concat([iv,c.getAuthTag(),ciphertext]),{mode:0o600})
  renameSync(path+'.new',path)
}
save()
const {account:sponsor}=await setup('sponsor')
const relay=relayServer(gateway,call=>sponsored(sponsor,call).catch(e=>{relayFailure=e;throw e}))
relay.listen(0,'127.0.0.1')
await once(relay,'listening')
const block=(await provider.getTransactionReceipt(gatewayTx)).block_number
const quantum=10000000000000000n
let stage='start', relayFailure
const read=async (entrypoint,calldata=[]) => (await provider.callContract({contractAddress:gateway,entrypoint,calldata})).map(BigInt)
async function wallet(i,payer=false){
  const {account,address}=await setup(payer?'payer'+i:'recipient'+(i%2))
  return createStarknetWallet({
    rpcUrl,gateway,ledger,vault,asset,key:Buffer.from(load().keys[i%2],'hex'),account:address,fromBlock:block,
    submit:async calls=>({hash:await wait(await account.execute(calls))}),
    relay:async call=>{
      state.proofs[stage]=call
      save()
      const response=await fetch('http://127.0.0.1:'+relay.address().port+'/v1/starknet/claim',{
        method:'POST',body:JSON.stringify(call),headers:{'content-type':'application/json'}
      })
      if(!response.ok)throw relayFailure??Error('Relay rejected')
      return response.json()
    }
  })
}
async function step(label,run){
  if(state.tx[label])return
  stage=label
  const {hash}=await run()
  const receipt=await provider.getTransactionReceipt(hash)
  assert(receipt.isSuccess())
  state.tx[label]=hash
  save()
  console.log('Accepted',label,hash)
}
const note=i=>({...state.notes[i],amount:BigInt(state.notes[i].amount)})
async function denied(label,action,reason){
  stage=label
  try{await action()}catch(e){
    if(!reason.test(String(e)))throw e
    state.checks[label]=true
    save()
    return
  }
  throw Error('Expected rejection')
}
try {
  const users=await Promise.all([wallet(0),wallet(1)])
  for(const [i,user] of users.entries()){
    await step('register'+i,()=>user.register())
    assert(await user.registered())
  }
  for(let i=0;i<8;i++){
    if(state.tx['fund'+i])continue
    stage='prepare'
    const payer=await wallet(i,true)
    if(!state.notes[i]){
      state.notes[i]=await payer.prepareDeposit(10n*quantum)
      save()
    }
    await step('fund'+i,()=>payer.fund(note(i)))
  }
  const epoch=state.notes[0].epoch
  if(rpcUrl==='http://127.0.0.1:5158/rpc')await fetch(rpcUrl,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'devnet_increaseTime',params:{time:45}})})
  assert.equal((await read('details',[epoch]))[0],8n)
  stage='maturation'
  for(let attempt=0;attempt<32 && await users[0].status(note(0))==='pending';attempt++)await sleep(2500)
  if(!state.tx.claim0){
    await denied('wrong-seed',()=>users[1].claim(note(0)),/Operation unavailable/)
  }
  for(const i of [0,5,2,7,4,3,6,1]){
    await step('claim'+i,()=>users[i%2].claim(note(i)))
    assert.equal(await users[i%2].status(note(i)),'claimed')
    if(i===0 && !state.checks.replay){
      const call=state.proofs.claim0
      await denied('replay',()=>sponsor.estimateInvokeFee([call]),/spent/)
      const invalid=structuredClone(call)
      invalid.calldata[1]='0x0'
      await denied('unauthorized',()=>sponsor.estimateInvokeFee([invalid]),/recipient/)
      const altered=structuredClone(call)
      altered.calldata[4]='0x0'
      await denied('invalid-proof',()=>sponsor.estimateInvokeFee([altered]),/revert|failure|failed|invalid|panic/i)
    }
  }
  const details=await read('details',[epoch])
  assert.equal(details[5],8n)
  assert.equal(details[6]+details[7],0n)
  stage='balances'
  if(!state.tx.transfer){
    for(const [i,user] of users.entries()){
      const balance=await user.balance()
      assert.equal(balance.spendable+balance.pending,40n*quantum)
      if(balance.pending)await step('rollover'+i,()=>user.rollover())
    }
  }
  await step('transfer',()=>users[0].transfer(users[1].address,4n*quantum))
  if((await users[1].balance()).pending)await step('receive',()=>users[1].rollover())
  if(!state.tx.withdraw)assert.equal((await users[1].balance()).spendable,44n*quantum)
  await step('withdraw',async()=>users[1].withdraw((await setup('recipient1')).address,2n*quantum))
  stage='recovery'
  const restored=await wallet(1)
  assert.equal(restored.address,users[1].address)
  assert.equal((await restored.balance()).spendable,42n*quantum)
  assert.equal((await (await wallet(0)).balance()).spendable,36n*quantum)
  const history=await restored.history()
  for(const label of ['claim1','claim3','claim5','claim7','transfer','withdraw']){
    assert(history.some(item=>BigInt(item.hash)===BigInt(state.tx[label])))
  }
  state.checks.recovery=true
  state.checks.history=true
  save()
  console.log('Verified shielded lifecycle',Object.keys(state.checks))
}catch(e){
  const message=String(e.message).replace(/0x[0-9a-f]{8,}|\d{9,}/gi,'[value]')
  console.error('Lifecycle failed at',stage,message.split('\n').at(-1)?.slice(-270))
  process.exitCode=1
}finally{
  relay.close()
  await once(relay,'close')
  process.exit(process.exitCode??0)
}
