import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {relayServer,validClaim} from '../scripts/relay.mjs'

const call={contractAddress:'0x1',entrypoint:'claim',calldata:['0x1','0x2','0x3','0x400',...Array(1024).fill('0x0')]}
test('relay accepts only one bounded proof call to the configured gateway',()=>{
  assert(validClaim(call,'0x1'))
  for(const bad of [{...call,entrypoint:'fund'},{...call,contractAddress:'0x2'},{...call,email:'private'},{...call,calldata:call.calldata.slice(1)},{...call,calldata:[...call.calldata,'0x0']}]){
    assert(!validClaim(bad,'0x1'))
  }
})
test('relay rejects identity-bearing requests and returns receipt hash only',async()=>{
  let submits=0
  const server=relayServer('0x1',async()=>{submits++;return {hash:'0x3'}})
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  try{
    const submit=headers=>fetch('http://127.0.0.1:'+server.address().port+'/v1/starknet/claim',{method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(call)})
    assert.equal((await submit({cookie:'test'})).status,400)
    assert.equal((await submit({authorization:'test'})).status,400)
    assert.deepEqual(await (await submit({})).json(),{hash:'0x3'})
    assert.equal(submits,1)
  }finally{server.close()}
})
