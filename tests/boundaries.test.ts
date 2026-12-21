import test from 'node:test'
import assert from 'node:assert/strict'
import { hash, type RpcProvider } from 'starknet'
import { createStarknetWallet, type Options } from '../src/index'
import { discover } from '../src/history'

test('wallet rejects absent seed and invalid discovery range before contacting RPC',async()=>{
  await assert.rejects(createStarknetWallet({key:new Uint8Array(32),fromBlock:1} as Options),/Operation unavailable/)
  await assert.rejects(createStarknetWallet({key:new Uint8Array(32).fill(1),fromBlock:-1} as Options),/Operation unavailable/)
})
test('public event scan handles first event, continuation, unrelated keys and transfer direction',async()=>{
  const at=hash.getSelectorFromName
  const event=(kind:string,hash:string,keys:string[])=>({keys:[at(kind+'Event'),...keys],transaction_hash:hash,block_number:50,event_index:0,transaction_index:0})
  const requests:unknown[]=[]
  const rpc={
    getBlockNumber:async()=>10050,
    async getEvents(r:{continuation_token?:string,from_block:{block_number:number}}){
      requests.push(r)
      if(r.from_block.block_number>50)return {events:[]}
      if(r.continuation_token)return {events:[event('Transfer','0x3',['0x1','0x2','0x7','0x8']),event('Withdraw','0x4',['0x1','0x2'])]}
      return {events:[event('OutsideFund','0x1',['0x7','0x8']),event('Transfer','0x2',['0x7','0x8','0x1','0x2'])],continuation_token:'cursor'}
    }
  }
  const items=await discover(rpc as unknown as RpcProvider,'0xabc',50,{x:7n,y:8n})
  assert.deepEqual(items.map(i=>i.kind),['OutsideFund','TransferIn','TransferOut'])
  assert.equal(requests.length,3)
  assert(requests.every(r=>!Object.hasOwn(r as object,'keys')))
})
