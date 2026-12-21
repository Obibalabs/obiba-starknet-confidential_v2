import { discover } from './history'
import { signKeyPossession, signKeyPossessionV2 } from './schnorr'
import { verifyTransactionDisclosure } from './disclosure'
import { Account as Tongo, pubKeyBase58ToAffine } from '@fatsolutions/tongo-sdk'
import { RpcProvider, hash, shortString, type Call as StarkCall } from 'starknet'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { keccak_256 } from '@noble/hashes/sha3'
import { bytesToHex, hexToBytes, utf8ToBytes, randomBytes } from '@noble/hashes/utils'
import { poseidon2 } from 'poseidon-lite'
import { Group } from '@semaphore-protocol/group'
import { Identity } from '@semaphore-protocol/identity'
import { generateProof, unpackGroth16Proof } from '@semaphore-protocol/proof'
import vk from './semaphore-vk.json' with { type: 'json' }
import type { Call, Deposit, Options, StarknetWallet } from './types.js'

export type * from './types.js'
export * from './schnorr'
export * from './disclosure'

const chain = 0x534e5f5345504f4c4941n
const order = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn
const integer = (b: Uint8Array) => BigInt('0x' + bytesToHex(b))
const digest = (n: bigint) => integer(keccak_256(hexToBytes(n.toString(16).padStart(64, '0')))) >> 8n
const split = (n: bigint) => [n % 2n ** 128n, n >> 128n]
const unpack = (a: bigint[], i: number) => (a[i] ?? fail()) + ((a[i + 1] ?? fail()) << 128n)
const number = (n: bigint) => '0x' + n.toString(16)
const fail = (): never => {
  throw new Error('Operation unavailable')
}
const pHash = (a: bigint[]) => BigInt(hash.computePoseidonHashOnElements(a))

function derive(seed: Uint8Array, domain: string, role: string) {
  return hkdf(sha256, seed, utf8ToBytes(domain), utf8ToBytes('obiba-v1/' + role), 32)
}

function key(seed: Uint8Array, domain: string) {
  for (let i = 0; i < 256; i++) {
    const k = integer(derive(seed, domain, 'tongo/' + i))
    if (k > 0n && k < order) return k
  }
  return fail()
}

function wrapPayload(gateway: string, entrypoint: string, calls: StarkCall[], ledger: string): Call[] {
  if (calls.length !== 1) fail()
  const c = calls[0]!
  if (BigInt(c.contractAddress) !== BigInt(ledger) || !Array.isArray(c.calldata)) fail()
  const raw = c.calldata as (string | number | bigint)[]
  const items = raw.map((v) => number(BigInt(v)))
  return [{ contractAddress: gateway, entrypoint, calldata: [number(BigInt(items.length)), ...items] }]
}

export async function createStarknetWallet(opts: Options): Promise<StarknetWallet> {
  const { ledger, vault, asset, gateway, shieldedPool, account, key: seed, fromBlock, submit, relay, artifacts } = opts
  const pool = shieldedPool ?? gateway
  if (seed.length !== 32 || !seed.some(Boolean) || !Number.isSafeInteger(fromBlock) || fromBlock < 0) fail()
  const rpc = new RpcProvider({ nodeUrl: opts.rpcUrl })
  if (BigInt(await rpc.getChainId()) !== chain) fail()
  const domain = [chain, BigInt(ledger), BigInt(asset)].map(number).join('/')
  const privKey = key(seed, domain)
  const owner = new Tongo(privKey, ledger, rpc)
  const x = BigInt(owner.publicKey.x)
  const y = BigInt(owner.publicKey.y)
  const call = (entrypoint: string, args: bigint[], contractAddress = gateway): Call => ({
    contractAddress,
    entrypoint,
    calldata: args.map(number),
  })
  const read = async (name: string, args: bigint[] = [], contractAddress = gateway) =>
    (await rpc.callContract(call(name, args, contractAddress), 'latest')).map(BigInt)
  const [config, rate, token, backing] = await Promise.all([
    read('config'),
    owner.rate(),
    owner.Tongo.ERC20(),
    owner.Tongo.get_vault(),
  ])
  const gwRate = unpack(config, 3)
  let trancheAmount = 10n * rate
  if (shieldedPool) {
    const pc = await read('pool_config', [], shieldedPool)
    trancheAmount = unpack(pc, 3)
  }
  if (
    rate !== gwRate ||
    BigInt(token) !== BigInt(asset) ||
    BigInt(backing) !== BigInt(vault) ||
    config[0] !== BigInt(asset) ||
    config[1] !== BigInt(ledger) ||
    config[2] !== BigInt(vault)
  )
    fail()

  function toUnits(n: bigint) {
    if (n <= 0n || n % rate !== 0n || n / rate >= 2n ** 32n) fail()
    return n / rate
  }

  const identity = (epoch: string, salt: string) =>
    new Identity(derive(seed, domain, 'note/' + BigInt(pool) + '/' + epoch + '/' + salt))
  const scope = (e: bigint, op: string) =>
    pHash([BigInt(shortString.encodeShortString(op)), chain, BigInt(pool), BigInt(asset), BigInt(ledger), e])

  function note(d: Deposit) {
    if (d.amount !== trancheAmount || !/^[0-9a-f]{64}$/.test(d.salt) || !/^[1-9][0-9]*$/.test(d.epoch)) fail()
    const id = identity(d.epoch, d.salt)
    if (id.commitment.toString() !== d.commitment) fail()
    return {
      id,
      e: BigInt(d.epoch),
      cm: id.commitment,
      nf: poseidon2([digest(scope(BigInt(d.epoch), 'OBIBA_CLAIM')), id.secretScalar]),
    }
  }

  async function proof(id: Identity, group: Group, message: bigint, context: bigint) {
    const garaga = await import('garaga')
    await garaga.init()
    const p = await generateProof(id, group, message, context, 3, artifacts)
    const raw = garaga.parseGroth16ProofFromObject(unpackGroth16Proof(p.points), [
      p.merkleTreeRoot,
      p.nullifier,
      digest(message).toString(),
      digest(context).toString(),
    ])
    return garaga.getGroth16CallData(raw, garaga.parseGroth16VerifyingKeyFromObject(vk), garaga.CurveId.BN254)
  }

  async function status(d: Deposit): ReturnType<StarknetWallet['status']> {
    const { e, cm, nf } = note(d)
    const state = await read('epoch_state', [e], pool)
    const count = Number(state[0])
    if (!Number.isSafeInteger(count) || count > 8 || state.length !== 1 + 5 * count) fail()
    const positions = Array.from({ length: count }, (_, i) => 1 + 5 * i)
    const position = positions.find((i) => unpack(state, i) === cm)
    if (position === undefined) return 'unfunded'
    if (state[position + 2]) return 'refunded'
    if (positions.some((i) => unpack(state, i + 3) === nf)) return 'claimed'
    const [size, deadline, sealed] = await read('details', [e], pool)
    if (size === undefined || deadline === undefined || sealed === undefined) return fail()
    const now = BigInt((await rpc.getBlock('latest')).timestamp)
    if (size < 8n && now >= deadline) return 'refundable'
    if (size === 8n && now >= sealed + 30n) return 'ready'
    return 'pending'
  }

  return {
    address: owner.tongoAddress(),
    publicKey: { x, y },
    async registered() {
      return Boolean((await read('account_owner', [x, y]))[0])
    },
    async authorizedRecipient(actor) {
      return (await read('authorized_recipient', [BigInt(actor)]))[0] === 1n
    },
    async eligible(actor) {
      return (await read('eligible', [BigInt(actor)]))[0] === 1n
    },
    async register() {
      let nonce: bigint | null = null
      try {
        const res = await read('key_reg_nonce', [BigInt(account)])
        if (res[0] !== undefined) nonce = res[0]
      } catch {
        nonce = null
      }
      const pop =
        nonce !== null
          ? signKeyPossessionV2(chain, gateway, account, nonce, privKey)
          : signKeyPossession(chain, gateway, account, privKey)
      return submit([call('register_confidential_key', [pop.x, pop.y, pop.rX, pop.rY, pop.s])])
    },
    async balance() {
      const { balance, pending } = await owner.state()
      return { spendable: balance * rate, pending: pending * rate }
    },
    async rawState() {
      const s = await owner.rawState()
      return {
        balanceCipher: s.balanceCipher,
        pendingCipher: s.pendingCipher,
        nonce: s.nonce,
      }
    },
    async history() {
      return discover(rpc, ledger, fromBlock, { x, y })
    },
    async depositPublicToConfidential(to, value) {
      const units = toUnits(value)
      const target = pubKeyBase58ToAffine(to)
      if (!(await read('account_owner', [target.x, target.y]))[0]) fail()
      return submit([
        call('approve', [BigInt(gateway), ...split(value)], asset),
        call('deposit_public_to_confidential', [target.x, target.y, units]),
      ])
    },
    async publicTransferExternal(to, value) {
      if (value <= 0n) fail()
      return submit([
        call('approve', [BigInt(gateway), ...split(value)], asset),
        call('public_transfer_external', [BigInt(to), ...split(value)]),
      ])
    },
    async prepareDeposit(value) {
      if (value !== trancheAmount) fail()
      const epoch = ((await read('next_epoch', [], pool))[0] ?? fail()).toString()
      const salt = bytesToHex(randomBytes(32))
      return { epoch, salt, commitment: identity(epoch, salt).commitment.toString(), amount: value }
    },
    async fund(d) {
      const { id, e, cm } = note(d)
      if (
        !(await read('account_owner', [x, y]))[0] ||
        (await read('eligible', [BigInt(account)]))[0] !== 1n ||
        (await status(d)) !== 'unfunded' ||
        e !== (await read('next_epoch', [], pool))[0]
      )
        fail()
      const data = await proof(id, new Group([cm]), BigInt(account), scope(e, 'OBIBA_FUND'))
      return submit([
        call('approve', [BigInt(pool), ...split(trancheAmount)], asset),
        call('fund', [e, ...split(cm), ...data], pool),
      ])
    },
    status,
    async claim(d) {
      const { id, e } = note(d)
      if ((await status(d)) !== 'ready') fail()
      const [member] = await read('account_owner', [x, y])
      const leaves = await read('leaves', [e], pool)
      if (!member || leaves[0] !== 8n || leaves.length !== 17) return fail()
      const group = new Group(Array.from({ length: 8 }, (_, i) => unpack(leaves, i * 2 + 1)))
      if (group.root !== unpack(await read('details', [e], pool), 3)) fail()
      const data = await proof(id, group, pHash([x, y, member]), scope(e, 'OBIBA_CLAIM'))
      return relay(call('claim', [e, x, y, ...data], pool))
    },
    async refund(d) {
      const { e, cm } = note(d)
      if ((await status(d)) !== 'refundable') fail()
      return submit([call('refund', [e, ...split(cm)], pool)])
    },
    async reclaim(d) {
      const { id, e, cm } = note(d)
      const leaves = await read('leaves', [e], pool)
      if (leaves[0] !== 8n || leaves.length !== 17) return fail()
      const group = new Group(Array.from({ length: 8 }, (_, i) => unpack(leaves, i * 2 + 1)))
      if (group.root !== unpack(await read('details', [e], pool), 3)) fail()
      const msg = pHash([BigInt(shortString.encodeShortString('OBIBA_RECLAIM')), BigInt(account)])
      const data = await proof(id, group, msg, scope(e, 'OBIBA_CLAIM'))
      return submit([call('reclaim', [e, ...split(cm), ...data], pool)])
    },
    async transfer(to, value) {
      const target = pubKeyBase58ToAffine(to)
      if (!(await read('account_owner', [target.x, target.y]))[0]) fail()
      const op = await owner.transfer({ sender: gateway, to: target, amount: toUnits(value) })
      return submit(wrapPayload(gateway, 'confidential_transfer', op.toCalldata(), ledger))
    },
    async rollover() {
      const op = await owner.rollover({ sender: gateway })
      return submit(wrapPayload(gateway, 'confidential_rollover', op.toCalldata(), ledger))
    },
    async withdraw(to, value) {
      const op = await owner.withdraw({ sender: gateway, to, amount: toUnits(value) })
      return submit(wrapPayload(gateway, 'withdraw_confidential_to_public', op.toCalldata(), ledger))
    },
    async ragequit(to) {
      const op = await owner.ragequit({ sender: gateway, to })
      return submit(wrapPayload(gateway, 'ragequit_confidential_to_public', op.toCalldata(), ledger))
    },
    async generateExPost(reviewerPubKey, cipher) {
      return owner.generateExPost(reviewerPubKey, cipher, gateway)
    },
    verifyExPost(expost) {
      return verifyTransactionDisclosure(owner, expost as Awaited<ReturnType<Tongo['generateExPost']>>)
    },
  }
}
