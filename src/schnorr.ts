import { randomBytes } from '@noble/hashes/utils'
import { bytesToHex } from '@noble/hashes/utils'
import { hash } from 'starknet'
import { ProjectivePoint, derivePublicKey, type PubKey } from '@fatsolutions/tongo-sdk'

const STARK_CURVE_ORDER = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn
const DOMAIN_POP = 0x4f424942415f504f505f5631n
const DOMAIN_POP_V2 = 0x4f424942415f504f505f5632n

function randomScalar(): bigint {
  for (let i = 0; i < 64; i++) {
    const v = BigInt('0x' + bytesToHex(randomBytes(32))) % STARK_CURVE_ORDER
    if (v > 0n) return v
  }
  throw new Error('Operation unavailable')
}

export type KeyPossessionProof = {
  x: bigint
  y: bigint
  rX: bigint
  rY: bigint
  s: bigint
}

export function signKeyPossession(
  chainId: bigint,
  gateway: string,
  account: string,
  privateKey: bigint,
  fixedNonce?: bigint,
): KeyPossessionProof {
  if (privateKey <= 0n || privateKey >= STARK_CURVE_ORDER) throw new Error('Invalid key')
  const pub = derivePublicKey(privateKey)
  const k = fixedNonce ?? randomScalar()
  if (k <= 0n || k >= STARK_CURVE_ORDER) throw new Error('Invalid nonce')
  const r = derivePublicKey(k)
  const px = BigInt(pub.x)
  const py = BigInt(pub.y)
  const rx = BigInt(r.x)
  const ry = BigInt(r.y)
  const e = BigInt(
    hash.computePoseidonHashOnElements([
      DOMAIN_POP,
      chainId,
      BigInt(gateway),
      BigInt(account),
      px,
      py,
      rx,
      ry,
    ]),
  )
  const s = (k + (e % STARK_CURVE_ORDER) * privateKey) % STARK_CURVE_ORDER
  if (s === 0n) throw new Error('Retry nonce')
  return { x: px, y: py, rX: rx, rY: ry, s }
}

export function signKeyPossessionV2(
  chainId: bigint,
  gateway: string,
  account: string,
  nonce: bigint,
  privateKey: bigint,
  fixedNonce?: bigint,
): KeyPossessionProof {
  if (privateKey <= 0n || privateKey >= STARK_CURVE_ORDER) throw new Error('Invalid key')
  if (nonce < 0n) throw new Error('Invalid nonce')
  const pub = derivePublicKey(privateKey)
  const k = fixedNonce ?? randomScalar()
  if (k <= 0n || k >= STARK_CURVE_ORDER) throw new Error('Invalid nonce')
  const r = derivePublicKey(k)
  const px = BigInt(pub.x)
  const py = BigInt(pub.y)
  const rx = BigInt(r.x)
  const ry = BigInt(r.y)
  const e = BigInt(
    hash.computePoseidonHashOnElements([
      DOMAIN_POP_V2,
      chainId,
      BigInt(gateway),
      BigInt(account),
      nonce,
      px,
      py,
      rx,
      ry,
    ]),
  )
  const s = (k + (e % STARK_CURVE_ORDER) * privateKey) % STARK_CURVE_ORDER
  if (s === 0n) throw new Error('Retry nonce')
  return { x: px, y: py, rX: rx, rY: ry, s }
}

export function combineAuditorPublicKeys(first: PubKey, second: PubKey): { x: bigint; y: bigint } {
  const p1 = new ProjectivePoint(BigInt(first.x), BigInt(first.y), 1n)
  const p2 = new ProjectivePoint(BigInt(second.x), BigInt(second.y), 1n)
  const sum = p1.add(p2).toAffine()
  return { x: sum.x, y: sum.y }
}

export function combineAuditorPrivateShares(share1: bigint, share2: bigint): bigint {
  const combined = (share1 + share2) % STARK_CURVE_ORDER
  if (combined <= 0n) throw new Error('Invalid auditor shares')
  return combined
}
