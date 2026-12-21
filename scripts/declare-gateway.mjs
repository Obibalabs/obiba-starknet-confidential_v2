import {declare} from './declare.mjs'
import { hash,json } from 'starknet'
import { readFileSync,writeFileSync } from 'node:fs'
import { setup, wait, local } from './deployer.mjs'
const p='contracts/target/dev/obiba_ingress_PrivacyGateway'
const contract=json.parse(readFileSync(p+'.contract_class.json','utf8'))
const casm=json.parse(readFileSync(p+'.compiled_contract_class.json','utf8'))
const classHash=hash.computeContractClassHash(contract)
const {account}=await setup()
try {
 const tx=await declare(account,contract,casm)
 if(tx.transaction_hash)writeFileSync(local+'/gw-declare.json',JSON.stringify({classHash,tx:await wait(tx)}),{mode:0o600})
 console.log('Declared',classHash)
}catch(e){console.log(String(e.message).split('\n').at(-1)?.slice(-360));process.exitCode=1}
