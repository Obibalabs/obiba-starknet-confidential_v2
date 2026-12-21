import type { CipherBalance, PubKey } from '@fatsolutions/tongo-sdk'

export type Call = { contractAddress: string; entrypoint: string; calldata: string[] }
export type Submission = { hash: string }
export type Options = {
  rpcUrl: string
  ledger: string
  vault: string
  asset: string
  gateway: string
  shieldedPool?: string
  account: string
  key: Uint8Array
  fromBlock: number
  submit: (calls: Call[]) => Promise<Submission>
  relay: (call: Call) => Promise<Submission>
  artifacts?: { wasm: string; zkey: string }
  complianceRegistry?: string
}
export type Deposit = { epoch: string; commitment: string; salt: string; amount: bigint }
export type Item = { hash: string; kind: string; block: number }
export interface StarknetWallet {
  address: string
  publicKey: { x: bigint; y: bigint }
  registered(): Promise<boolean>
  authorizedRecipient(actor: string): Promise<boolean>
  eligible(actor: string): Promise<boolean>
  register(): Promise<Submission>
  balance(): Promise<{ spendable: bigint; pending: bigint }>
  rawState(): Promise<{ balanceCipher: CipherBalance; pendingCipher: CipherBalance; nonce: bigint }>
  history(): Promise<Item[]>
  depositPublicToConfidential(to: string, amount: bigint): Promise<Submission>
  publicTransferExternal(to: string, amount: bigint): Promise<Submission>
  prepareDeposit(amount: bigint): Promise<Deposit>
  fund(deposit: Deposit): Promise<Submission>
  status(deposit: Deposit): Promise<'unfunded' | 'pending' | 'ready' | 'claimed' | 'refundable' | 'refunded'>
  claim(deposit: Deposit): Promise<Submission>
  refund(deposit: Deposit): Promise<Submission>
  reclaim(deposit: Deposit): Promise<Submission>
  transfer(to: string, amount: bigint): Promise<Submission>
  rollover(): Promise<Submission>
  withdraw(to: string, amount: bigint): Promise<Submission>
  ragequit(to: string): Promise<Submission>
  generateExPost(reviewerPubKey: PubKey, cipher: CipherBalance): Promise<unknown>
  verifyExPost(expost: unknown): bigint
}
