import { setup, deployAccount, wait, asset, local, provider } from './deployer.mjs'
import { writeFileSync, existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
const store=join(local,'participants.json')
const data=existsSync(store)?JSON.parse(readFileSync(store,'utf8')):{accounts:{}}
const save=()=>writeFileSync(store,JSON.stringify(data,null,2)+'\n',{mode:0o600})
try{
 const admin=await setup()
 const names=['sponsor','recipient0','recipient1',...Array.from({length:8},(_,i)=>'payer'+i)]
 const roles=await Promise.all(names.map(n=>setup(n)))
 if(!data.initial){
   const transfers=roles.map(({address},i)=>({contractAddress:asset,entrypoint:'transfer',calldata:[address,String([8n,4n,4n][i]??3n)+'000000000000000000','0']}))
   data.initial=await wait(await admin.account.execute(transfers))
   save()
 }
 for(let i=0;i<names.length;i+=3){
   await Promise.all(roles.slice(i,i+3).map(async (role,offset)=>{
     const name=names[i+offset]
     if(data.accounts[name])return
     const tx=await deployAccount(role)
     data.accounts[name]={address:role.address,tx}
     save()
   }))
 }
 console.log('Participant accounts',Object.keys(data.accounts).length)
 const deployment=join(local,'network.json')
 if(existsSync(deployment)) {
   const {gateway}=JSON.parse(readFileSync(deployment,'utf8'))
   if(gateway && !data[gateway]){
     const calls=roles.slice(1).map(({address},i)=>({contractAddress:gateway,entrypoint:'admit',calldata:[address,i<2?'2':'1']}))
     data[gateway]=await wait(await admin.account.execute(calls))
     save()
     console.log('Admission',data[gateway])
   }
 }
}catch(e){ console.error('Settlement failed',String(e?.message).split('\n').at(-1)?.slice(-120));process.exitCode=1 }
