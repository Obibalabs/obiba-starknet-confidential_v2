import test from 'node:test'
import assert from 'node:assert/strict'
import { hash } from 'starknet'
import { ProjectivePoint, derivePublicKey } from '@fatsolutions/tongo-sdk'
import {
  signKeyPossession,
  combineAuditorPublicKeys,
  combineAuditorPrivateShares,
  computeDisclosureScopeHash,
  computeCredentialCommitment,
  buildGrantDisclosureCall,
  buildRevokeDisclosureCall,
  buildRecordComplianceAccessCall,
} from '../src/index'

const STARK_ORDER = 0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2fn
const CHAIN = 0x534e5f5345504f4c4941n

test('Schnorr key possession proof satisfies s*G == R + e*Y matching Cairo verifier', () => {
  const gw = '0x123456'
  const acc = '0xabcdef'
  const sk = 987654321n
  const pop = signKeyPossession(CHAIN, gw, acc, sk, 555555555n)
  const e = BigInt(
    hash.computePoseidonHashOnElements([
      0x4f424942415f504f505f5631n,
      CHAIN,
      BigInt(gw),
      BigInt(acc),
      pop.x,
      pop.y,
      pop.rX,
      pop.rY,
    ]),
  )
  const lhs = derivePublicKey(pop.s)
  const rPt = new ProjectivePoint(pop.rX, pop.rY, 1n)
  const yPt = new ProjectivePoint(pop.x, pop.y, 1n)
  const rhs = rPt.add(yPt.multiply(e % STARK_ORDER)).toAffine()
  assert.equal(BigInt(lhs.x), rhs.x)
  assert.equal(BigInt(lhs.y), rhs.y)
})

test('2-party split auditor shares combine homomorphically to the combined public key', () => {
  const s1 = 1234567890123456789n
  const s2 = 9876543210987654321n
  const pk1 = derivePublicKey(s1)
  const pk2 = derivePublicKey(s2)
  const combinedPk = combineAuditorPublicKeys(pk1, pk2)
  const combinedSk = combineAuditorPrivateShares(s1, s2)
  const fromCombinedSk = derivePublicKey(combinedSk)
  assert.equal(combinedPk.x, BigInt(fromCombinedSk.x))
  assert.equal(combinedPk.y, BigInt(fromCombinedSk.y))
})

test('disclosure grants, credential commitments, and compliance access calls build cleanly', () => {
  const scope = computeDisclosureScopeHash(['0x111', '0x222'], 99n)
  assert.notEqual(scope, 0n)
  const cred = computeCredentialCommitment(0x494e434f4d45n, '0xabc', 77n, 88n)
  assert.notEqual(cred, 0n)
  const grantCall = buildGrantDisclosureCall('0x999', 1n, '0x777', scope, 1900000000n, true)
  assert.equal(grantCall.entrypoint, 'grant_disclosure')
  assert.equal(grantCall.calldata.length, 5)
  assert.equal(grantCall.calldata[4], '0x1')
  const revokeCall = buildRevokeDisclosureCall('0x999', 1n)
  assert.equal(revokeCall.entrypoint, 'revoke_disclosure')
  const logCall = buildRecordComplianceAccessCall('0x999', 42n, 1n, scope)
  assert.equal(logCall.entrypoint, 'record_compliance_access')
  assert.equal(logCall.calldata.length, 3)
})
