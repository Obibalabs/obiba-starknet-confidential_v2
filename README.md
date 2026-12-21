# Obiba Personal on Starknet Sepolia

This test deployment uses the shared STRK Tongo v2 ledger. A gateway collects eight equal public payments from eight admitted Personal funding accounts. The receipt is a local Semaphore identity derived from the wallet seed and fresh salt. A sponsored membership proof consumes one nullifier and the gateway calls Tongo outside funding for the registered receiving point. An incomplete group can be refunded to its original payer once the configured time expires.

## Sepolia deployment addresses (`SN_SEPOLIA`)

Hardened testnet deployment configured for Circle Native USDC (6 decimals, rate `1000`, `bit_size = 32`):

| Contract | Address | Class Hash |
|--|--|--|
| Circle Native USDC | `0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343` | `0x78a357382d29a07ab7e32c5ce3ffae20021abee67c353b8885737b1d643eac9` |
| Garaga Semaphore Verifier | `0x36898f647ac18579a25a5044a06d3e7d5b207dc1513721acc239ca7eeb6e465` | `0x13884f25f6d63f02eba8271ebb094b515efd5076a8691bd78efb7b9059ec14a` |
| `ObibaTongoVault` | `0x3fd733e73efdd8df3a256f9a1ccce5f32f4090b51cc3683bfeaea3d934a6420` | `0xa93975bf160aaa64cf8afe6541fc93c0fc97fbcdd86344cafcf4a9ee4d4357` |
| `ObibaTongoLedger` | `0x5125e8d06875b9bc8d86eff48a0c047cdfa7b33a2eb5a2f3bfe1e0286e5b605` | `0x2b6db3594749b746faf762453d6822f9c4c284d9d7db0b19298b7b3f925863b` |
| `ObibaPrivacyGateway` | `0x394e0a4fbcc13c41e316f211f540fb50b653e42e20610daddae287edf7e2f61` | `0x4457370898bc92af2fef8e825d7539df1d9d0afadd35decbd98d1a2bd464e8` |
| `ObibaShieldedPool` | `0xeae8e64b775146d213d06868ad6b64b164bdb8c545728298cf393b9f6df4de` | `0x4092d98f3b675cb9b56b44d03542736fa702b3efd017c60455addc9fd0344e` |
| `ObibaComplianceRegistry` | `0x605d2fe43805cdde3d2139904377490a1c4b82abc347c335f6b43e57b8588b9` | `0x56f4ff3bb412431be36c72ee56beea0dc229c51b4c93e31d159333117969350` |
| `ObibaPersonalAccount` | `0x754d986250c345e087637c0ba2913af4e3ef9890cf3320f5193c6c2d6b665f1` | `0x70aecf0307aa835a8bd356fd8790e90c164c5e1fb795e6ef080362c3cc346f` |
| `ObibaBusinessAccount` | `0x6c481af6ddce5ea2b3cc9cd068327360f261ae276b89ca2df99af80f3335e8f` | `0x63dafb6f5c0ae49f192ca2356244214565ed2b5f3785abb9e04e726fee73a54` |

## Local build

Use Node 22, npm and Scarb 2.22.0. The verifier uses the pinned Garaga 1.1.0 source archive and generated Groth16 verifier for the Semaphore depth-three key. The Cairo constants pack pairs of 96-bit field limbs into one felt to stay inside the class constant limit.

```
npm ci
node scripts/garaga.mjs
npm run typecheck
npm test
(cd contracts && scarb build && scarb test)
(cd verifier && scarb build)
```

## Disposable Sepolia exercise

The harness checks the chain ID and creates isolated test identities under the current user's home directory. Use a dedicated test profile. Keep its recovery files local. The browser adapter accepts an injected payer signature and a separate relay. The CLI creates disposable accounts for both roles.

```
node scripts/disposable.mjs
node scripts/disposable.mjs --deploy
node --import tsx scripts/direct.mjs
node scripts/deploy.mjs --gateway
node scripts/participants.mjs
node --import tsx scripts/shielded.mjs
```

Fund the printed address with test STRK before deploying. Set `OBIBA_SEPOLIA_RPC` to an RPC supporting SN_SEPOLIA, Sierra 1.10 and requests over 2 MB. If the provider's estimate endpoint runs the old Sierra compiler, `OBIBA_SEPOLIA_DECLARE=1` applies bounded resource limits to these two declaration transactions. Start the local claim sponsor with `node scripts/relay.mjs`. It binds to loopback on port 8127 and accepts one call at `POST /v1/starknet/claim`. Supply a same-origin reverse proxy with request logging off before exposing it to the browser. The endpoint requires no cookies or account identifier.

## Limits

This is a testnet experiment. The registration step reveals a public receiving point and its enrolling account. The payer and receiver must use distinct admitted addresses. Timing, network metadata, repeated behavior, deposit cancellations, collusion and withdrawals can narrow a group. Standard Tongo transfers and outside funding bypass this gateway. Tongo account secrets are sensitive spending credentials. Recovery of outstanding claims also needs the encrypted local deposit salts. Do not distribute a spending key as a viewing key.
