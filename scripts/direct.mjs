import { discover } from '../src/history.ts'
import { Account as Tongo } from '@fatsolutions/tongo-sdk'
import { randomBytes } from 'node:crypto'
import { existsSync,readFileSync,writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {setup,ledger,provider,asset,vault,wait,local} from './deployer.mjs'
import assert from 'node:assert/strict'
const manifest=join(local,'direct.json')
const data=existsSync(manifest)?JSON.parse(readFileSync(manifest,'utf8')):{}
function save(){writeFileSync(manifest,JSON.stringify(data,null,2)+'\n',{mode:0o600})}
function wallet(i){
 const file=join(local,'tongo-control'+i+'.key')
 if(!existsSync(file))writeFileSync(file,randomBytes(31),{mode:0o600,flag:'wx'})
 return new Tongo(readFileSync(file),ledger,provider)
}
const a=wallet(0),b=wallet(1)
const first=await setup('recipient0'),second=await setup('recipient1')
async function step(label,signer,operation){
 if(!data[label]){
  const op=await operation()
  const calls=op.toCalldata()
  if(op.approve)calls.unshift(op.approve)
  data[label]=await wait(await signer.account.execute(calls))
  save()
 }
 console.log(label,data[label])
}
try{
 if(!data.fromBlock){data.fromBlock=Number(await provider.getBlockNumber());save()}
 assert(BigInt(await a.Tongo.get_vault())===BigInt(vault))
 assert(BigInt(await a.Tongo.ERC20())===BigInt(asset))
 await step('fund',first,()=>a.fund({sender:first.address,amount:10n}))
 if(!data.transfer)assert((await a.state()).balance===10n)
 await step('transfer',first,()=>a.transfer({sender:first.address,amount:4n,to:b.publicKey}))
 if(!data.rollover)assert((await b.state()).pending===4n)
 await step('rollover',second,()=>b.rollover({sender:second.address}))
 if(!data.withdraw)assert((await b.state()).balance===4n)
 await step('withdraw',second,()=>b.withdraw({sender:second.address,amount:2n,to:second.address}))
 assert((await wallet(0).state()).balance===6n)
 assert((await wallet(1).state()).balance===2n)
 const history=await discover(provider,ledger,data.fromBlock,wallet(1).publicKey)
 assert(history.some(e=>BigInt(e.hash)===BigInt(data.transfer)))
 data.verified=true
 save()
 console.log('Direct Tongo control verified')
}catch(e){console.error(String(e.stack).split('\n').slice(1,6).join(' '));console.error('Control failed',e?.name,String(e.message).split('\n').at(-1)?.slice(0,152));process.exitCode=1}
