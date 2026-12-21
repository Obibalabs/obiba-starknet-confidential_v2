import {declare} from './declare.mjs'
import { hash, json } from 'starknet'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { provider,setup,wait,local,asset,ledger,vault } from './deployer.mjs'
const {account,address}=await setup()
const path=join(local,'network.json')
const data=existsSync(path)?JSON.parse(readFileSync(path,'utf8')):{asset,ledger,vault,deployer:address}
const save=()=>writeFileSync(path,JSON.stringify(data,null,2)+'\n',{mode:0o600})
async function deploy(label,prefix,args){
  const contract=json.parse(readFileSync(prefix+'.contract_class.json','utf8'))
  const casm=json.parse(readFileSync(prefix+'.compiled_contract_class.json','utf8'))
  const classHash=hash.computeContractClassHash(contract)
  if(data[label]&&data[label+'Class']===classHash)return
  const declared=await declare(account,contract,casm)
  if (declared.transaction_hash) {
    data[label+'DeclareTx']=await wait(declared)
    save()
  }
  const result=await account.deployContract({classHash,constructorCalldata:args,unique:true})
  data[label+'Tx']=await wait(result)
  data[label+'Class']=classHash
  data[label]=result.contract_address
  save()
  console.log(label,data[label],data[label+'Tx'])
}
try{
  await provider.getClassByHash('0x396d5915ecf475aab117bb25a0272b261e9e25ffe1c0ce05a51a3f77489c89e')
  await deploy('verifier','verifier/target/dev/obiba_semaphore_Groth16VerifierBN254',[])
  if(process.argv.includes('--gateway'))await deploy('gateway','contracts/target/dev/obiba_ingress_PrivacyGateway',[address,asset,ledger,vault,data.verifier,'3600'])
}catch(e){console.error(e.code,e.message?.slice(-620));process.exitCode=1}
