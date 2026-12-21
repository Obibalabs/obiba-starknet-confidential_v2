import { Account, RpcProvider, ec, hash, stark } from 'starknet'
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
export const rpcUrl = process.env.OBIBA_SEPOLIA_RPC ?? 'https://starknet-sepolia-rpc.publicnode.com'
export const provider = new RpcProvider({ nodeUrl: rpcUrl })
export const asset='0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d'
export const ledger='0x05FC29e43c43f53AD69A02028ceb8eDc6343aE9C6A59E5bC169089930d5b82B4'
export const vault='0x04cbd391c4c32e4db7898489c6e5340a1b6e7667838f668a178a9c353215420d'
export const local=join(homedir(),'.obiba','starknet-sepolia-study')
export const classHash='0x540d7f5ec7ecf317e68d48564934cb99259781b1ee3cedbbc37ec5337f8e688'
export async function setup(name='deployer') {
  if (BigInt(await provider.getChainId())!==0x534e5f5345504f4c4941n) throw Error('Wrong network')
  if (!/^(deployer|sponsor|recipient\d|payer\d)$/.test(name)) throw Error('Bad role')
  mkdirSync(local,{recursive:true,mode:0o700})
  const path=join(local,name+'.key')
  if (!existsSync(path)) writeFileSync(path,stark.randomAddress(),{mode:0o600,flag:'wx'})
  const key=readFileSync(path,'utf8')
  const salt=ec.starkCurve.getStarkKey(key)
  const constructorCalldata=[salt]
  const address=hash.calculateContractAddressFromHash(salt,classHash,constructorCalldata,0)
  const account=new Account({provider,address,signer:key,cairoVersion:'1'})
  return {account,address,salt,constructorCalldata}
}
export async function wait(tx) {
  const r=await provider.waitForTransaction(tx.transaction_hash,{retryInterval:2500})
  if (!r.isSuccess()) throw Error('Transaction reverted')
  return tx.transaction_hash
}
export async function deployAccount(data) {
  const {address,account,salt,constructorCalldata}=data
  try {
    const actual=await provider.getClassHashAt(address)
    if (BigInt(actual)!==BigInt(classHash)) throw Error('Class mismatch')
    return null
  } catch(e) {
    if (!/contract not found|contract address not found|contract_not_found/i.test(String(e))) throw e
  }
  return wait(await account.deployAccount({classHash,constructorCalldata,addressSalt:salt,contractAddress:address}))
}
