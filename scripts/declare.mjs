import {provider} from './deployer.mjs'

export async function declare(account,contract,casm){
  if (!process.env.OBIBA_SEPOLIA_DECLARE) return account.declareIfNot({contract,casm})
  const b=await provider.getBlockWithTxHashes('latest')
  const bound=(n,price)=>({max_amount:n,max_price_per_unit:BigInt(price.price_in_fri)*112n/100n})
  const resourceBounds={
    l1_gas:bound(1200n,b.l1_gas_price),
    l1_data_gas:bound(4096n,b.l1_data_gas_price),
    l2_gas:bound(contract.sierra_program.length>25000 ? 3900000000n : 1300000000n,b.l2_gas_price)
  }
  const budget=Object.values(resourceBounds).reduce((sum,r)=>sum+r.max_amount*r.max_price_per_unit,0n)
  if (budget>115000000000000000000n) throw Error('Declaration exceeds test budget')
  return account.declareIfNot({contract,casm},{resourceBounds,tip:1000000n})
}
