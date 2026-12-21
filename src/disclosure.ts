import {
  Account as Tongo,
  ProjectivePoint,
  compute_prefix,
  derivePublicKey,
  parseCipherBalance,
  starkPointToProjectivePoint,
  type CipherBalance,
  type PubKey,
} from '@fatsolutions/tongo-sdk'
import { hash, type RpcProvider } from 'starknet'
import { combineAuditorPrivateShares } from './schnorr'
import type { Call } from './types.js'

const AUDIT_CAIRO_STRING = 418581342580n
const STARK_CURVE_ORDER = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn
const hex = (n: bigint) => '0x' + n.toString(16)

export function computeDisclosureScopeHash(txHashes: string[], commitmentNonce: bigint): bigint {
  return BigInt(
    hash.computePoseidonHashOnElements([
      0x4f424942415f44495343n,
      commitmentNonce,
      ...txHashes.map((h) => BigInt(h)),
    ]),
  )
}

export function computeCredentialCommitment(
  credentialType: bigint,
  subject: string,
  salt: bigint,
  summaryDigest: bigint,
): bigint {
  return BigInt(
    hash.computePoseidonHashOnElements([
      0x4f424942415f43524544n,
      credentialType,
      BigInt(subject),
      salt,
      summaryDigest,
    ]),
  )
}

export function buildGrantDisclosureCall(
  registry: string,
  grantId: bigint,
  reviewer: string,
  scopeHash: bigint,
  expiresAt: bigint,
  incomingOnly: boolean,
): Call {
  return {
    contractAddress: registry,
    entrypoint: 'grant_disclosure',
    calldata: [
      hex(grantId),
      reviewer,
      hex(scopeHash),
      hex(expiresAt),
      incomingOnly ? '0x1' : '0x0',
    ],
  }
}

export function buildRevokeDisclosureCall(registry: string, grantId: bigint): Call {
  return {
    contractAddress: registry,
    entrypoint: 'revoke_disclosure',
    calldata: [hex(grantId)],
  }
}

export function buildRecordComplianceAccessCall(
  registry: string,
  caseIdHash: bigint,
  auditorEpoch: bigint,
  scopeCommitment: bigint,
): Call {
  return {
    contractAddress: registry,
    entrypoint: 'record_compliance_access',
    calldata: [hex(caseIdHash), hex(auditorEpoch), hex(scopeCommitment)],
  }
}

export async function generateTransactionDisclosure(
  account: Tongo,
  reviewerPubKey: PubKey,
  cipher: CipherBalance,
  sender: string,
) {
  return account.generateExPost(reviewerPubKey, cipher, sender)
}

export function verifyTransactionDisclosure(
  reviewerAccount: Tongo,
  expost: Awaited<ReturnType<Tongo['generateExPost']>>,
): bigint {
  const { inputs, proof } = expost
  if (
    BigInt(inputs.auditorPubKey.x) !== BigInt(reviewerAccount.publicKey.x) ||
    BigInt(inputs.auditorPubKey.y) !== BigInt(reviewerAccount.publicKey.y)
  ) {
    throw new Error('ExPost target mismatch')
  }
  const pd = inputs.prefix_data
  const prefix = compute_prefix([
    AUDIT_CAIRO_STRING,
    BigInt(inputs.y.x),
    BigInt(inputs.y.y),
    BigInt(inputs.auditorPubKey.x),
    BigInt(inputs.auditorPubKey.y),
    BigInt(inputs.storedBalance.L.x),
    BigInt(inputs.storedBalance.L.y),
    BigInt(inputs.storedBalance.R.x),
    BigInt(inputs.storedBalance.R.y),
    BigInt(inputs.auditedBalance.L.x),
    BigInt(inputs.auditedBalance.L.y),
    BigInt(inputs.auditedBalance.R.x),
    BigInt(inputs.auditedBalance.R.y),
    BigInt(pd.chain_id),
    BigInt(pd.tongo_address),
    BigInt(pd.sender_address),
  ])
  const pts = [proof.Ax, proof.AL0, proof.AL1, proof.AR1].map((p) => p.toAffine())
  const c =
    BigInt(
      hash.computePoseidonHashOnElements([
        prefix,
        ...pts.flatMap((p) => [p.x, p.y]),
      ]),
    ) % STARK_CURVE_ORDER
  if (c === 0n) throw new Error('Invalid challenge')
  const g = starkPointToProjectivePoint(derivePublicKey(1n))
  const y = starkPointToProjectivePoint(inputs.y)
  const aud = starkPointToProjectivePoint(inputs.auditorPubKey)
  const L0 = starkPointToProjectivePoint(inputs.storedBalance.L)
  const R0 = starkPointToProjectivePoint(inputs.storedBalance.R)
  const L1 = starkPointToProjectivePoint(inputs.auditedBalance.L)
  const R1 = starkPointToProjectivePoint(inputs.auditedBalance.R)
  const eq = (a: ProjectivePoint, b: ProjectivePoint) => a.equals(b)
  const ok1 = eq(g.multiply(proof.sx), proof.Ax.add(y.multiply(c)))
  const ok2 = eq(g.multiply(proof.sb).add(R0.multiply(proof.sx)), proof.AL0.add(L0.multiply(c)))
  const ok3 = eq(g.multiply(proof.sr), proof.AR1.add(R1.multiply(c)))
  const ok4 = eq(g.multiply(proof.sb).add(aud.multiply(proof.sr)), proof.AL1.add(L1.multiply(c)))
  if (!ok1 || !ok2 || !ok3 || !ok4) throw new Error('Invalid ExPost proof')
  return reviewerAccount.decryptCipherBalance(parseCipherBalance(inputs.auditedBalance))
}

export function createSplitAuditor(
  share1: bigint,
  share2: bigint,
  ledger: string,
  provider: RpcProvider,
): Tongo {
  const combined = combineAuditorPrivateShares(share1, share2)
  return new Tongo(combined, ledger, provider)
}
