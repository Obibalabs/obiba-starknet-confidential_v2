import { hash, type RpcProvider } from 'starknet'
import type { Item } from './types.js'

const names = ['Fund','OutsideFund','Rollover','Withdraw','Transfer','Ragequit']
const selectors = new Map(names.map(name => [hash.starknetKeccak(name+'Event'), name]))

export async function discover(provider: RpcProvider, ledger: string, from: number, key: { x: bigint, y: bigint }): Promise<Item[]> {
  const result: Item[] = []
  const latest = await provider.getBlockNumber()
  while (from <= latest) {
    const end = Math.min(from + 9999,latest)
    let token: string | undefined
    do {
      const page = await provider.getEvents({
        address: ledger,
        from_block: {block_number:from},
        to_block: {block_number:end},
        chunk_size: 100,
        continuation_token: token
      })
      for(const event of page.events){
        const keys = event.keys.map(BigInt)
        if(keys[0] === undefined || event.block_number === undefined) continue
        const kind = selectors.get(keys[0])
        if(!kind) continue
        const match = (index: number) => keys[index] === key.x && keys[index+1] === key.y
        const outgoing = kind === 'Transfer' && match(3)
        if(!outgoing && !match(1)) continue
        result.push({
          hash: event.transaction_hash, block: event.block_number,
          kind: outgoing ? 'TransferOut' : kind === 'Transfer' ? 'TransferIn' : kind
        })
      }
      if(token && token === page.continuation_token) throw Error('Event lookup failed')
      token = page.continuation_token
    } while (token)
    from = end + 1
  }
  return result
}
