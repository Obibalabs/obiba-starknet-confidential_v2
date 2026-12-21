import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { join } from 'node:path'
import { setup, local, wait } from './deployer.mjs'

const field=(1n<<251n)+17n*(1n<<192n)+1n
const valid=v=>typeof v==='string' && /^0x[0-9a-f]{1,64}$/i.test(v) && BigInt(v)<field
export function validClaim(call,gateway){
  return !!call && Object.keys(call).length===3 && valid(call.contractAddress)
    && BigInt(call.contractAddress)===BigInt(gateway) && call.entrypoint==='claim'
    && Array.isArray(call.calldata) && call.calldata.length>=1000 && call.calldata.length<=3500
    && call.calldata.every(valid) && BigInt(call.calldata[3])===BigInt(call.calldata.length-4)
}
export function relayServer(gateway,submit){
  let busy=false
  return createServer(async (req,res)=>{
    const reply=(code,payload={error:'Operation unavailable'})=>{
      res.writeHead(code,{'content-type':'application/json','cache-control':'no-store'})
      res.end(JSON.stringify(payload))
    }
    if(req.url!=='/v1/starknet/claim' || req.method!=='POST')return reply(404)
    if(busy)return reply(429)
    if(req.headers.authorization || req.headers.cookie || req.headers['content-type']?.split(';')[0]!=='application/json')return reply(400)
    busy=true
    try {
      const chunks=[]
      let length=0
      for await(const chunk of req){
        length+=chunk.length
        if(length>260000)return reply(413)
        chunks.push(chunk)
      }
      const call=JSON.parse(Buffer.concat(chunks).toString('utf8'))
      if(!validClaim(call,gateway))return reply(400)
      return reply(200,await submit(call))
    }catch{return reply(400)}
    finally{busy=false}
  })
}
export async function sponsored(account,call){
  const fee=await account.estimateInvokeFee([call])
  if(BigInt(fee.overall_fee)>8000000000000000000n)throw Error('Relay budget exceeded')
  return {hash:await wait(await account.execute([call],{resourceBounds:fee.resourceBounds}))}
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url){
  const {gateway}=JSON.parse(readFileSync(join(local,'network.json'),'utf8'))
  const {account}=await setup('sponsor')
  if(!gateway)throw Error('Gateway unavailable')
  relayServer(gateway,call=>sponsored(account,call)).listen(Number(process.env.PORT??8127),'127.0.0.1')
}
