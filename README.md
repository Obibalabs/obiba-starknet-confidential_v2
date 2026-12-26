# Obiba Personal on Starknet Sepolia

Obiba runs two privacy tracks on Starknet Sepolia. STRK20 private savings integrates StarkWare's Starknet privacy protocol and is described first. Obiba's own Cairo contracts — the Tongo gateway, shielded pool and account layer — are in this repository and are described after it.

## STRK20 private savings

Money that sits still should not broadcast itself. Obiba Personal savings on Starknet hold balances as private notes, so the amount you keep and the amounts you send between Obiba accounts are not written on a public ledger. Deposits in and withdrawals out are deliberately public — that is what makes the pool auditable. The amounts in between are not.

### What the chain sees

```mermaid
sequenceDiagram
    autonumber
    participant D as Your device
    participant O as Obiba
    participant P as Obiba STRK20 pool
    participant E as Public explorer

    D->>O: Save 10 USDC
    O->>P: Shield
    P-->>E: 10 USDC in — visible
    Note over D,E: Balance now held as private notes

    D->>O: Send 3 USDC to another Obiba account
    O->>P: Private transfer
    P-->>E: Proof and account addresses — no amount
    Note over D,E: No public balance moves

    D->>O: Withdraw 1 USDC
    O->>P: Unshield
    P-->>E: 1 USDC out — visible
```

The ledger shows that someone put money in and someone took money out. It does not show how much moved in between. Account addresses are not hidden: the sender's account submits the transaction, and the receiver's address appears when a private channel is first opened to it.

### Where the keys live

```mermaid
sequenceDiagram
    autonumber
    participant D as Your device
    participant O as Obiba
    participant A as Isolated agent
    participant P as Pool contract

    D->>O: Start a private operation
    O->>D: Challenge bound to this exact operation
    D->>O: Signed approval — digest must match or it is refused
    D-->>A: Viewing key, sealed to the agent alone
    Note over A: Held in memory for a limited window,<br/>never written to disk, then released
    A->>A: Find your notes and build the proof
    A->>P: Submit
    P->>P: Verify the proof on chain
    P-->>D: Settled
```

Obiba can relay and sponsor an operation. Obiba cannot invent one: every operation waits on a signed approval whose digest matches the operation being submitted, and the pool verifies each proof itself. The viewing key that reads your notes is sealed to a single isolated agent, kept in memory for a bounded window and then released — it is not stored at rest and not held by the wider backend.

### Architecture

STRK20 is StarkWare's Starknet privacy protocol. The protocol contracts are StarkWare's, not Obiba's, and are not copied into this repository — Obiba wrote no Cairo for STRK20. Obiba built the layer around it: note discovery, proof transport, authorization binding, fee sponsorship and ledger reconciliation. That layer lives in the Obiba backend and is not part of this repository either, which is why this page exists.

Upstream protocol: [starkware-libs/starknet-privacy](https://github.com/starkware-libs/starknet-privacy) (Apache-2.0). Cairo sources under [`packages/privacy`](https://github.com/starkware-libs/starknet-privacy/tree/main/packages/privacy), including the SNIP-12 depositor attestation the pool checks on chain.

Obiba runs its own isolated pool, deployed from the official class. The shared pool operated by StarkWare is not used and was not modified.

| Item | Value |
|--|--|
| Obiba isolated pool (`SN_SEPOLIA`) | [`0x15f6ee7675ebdcc3fec295d44497733dadd3b98f93b17a056d2d363c286f4dd`](https://sepolia.voyager.online/contract/0x15f6ee7675ebdcc3fec295d44497733dadd3b98f93b17a056d2d363c286f4dd) |
| Class hash — the official STRK20 pool class | [`0x6d163f2b27df0f53c5b0d019366261ba8034af1bef949dee920a60fe58bcf83`](https://sepolia.voyager.online/class/0x6d163f2b27df0f53c5b0d019366261ba8034af1bef949dee920a60fe58bcf83) |
| Asset | Circle Native USDC, 6 decimals |

### Verified on Starknet Sepolia

One complete lifecycle — register, shield 10 USDC, transfer 3 privately, withdraw 1, withdraw 2 — every leg `SUCCEEDED`, and all of it has since settled `ACCEPTED_ON_L1`. Every row below was re-read on 2026-12-21 through the independent public endpoint `starknet-sepolia-rpc.publicnode.com`, so none of this evidence depends on Obiba's own view of the chain. The pool address and class hash in the table above were re-read the same way.

| Step | Transaction | Block |
|--|--|--|
| Pool deployed | [`0x779794379afa0959fdbb7d5c817e96c56e30259ca7bd4e4ee3c4df8292c3f00`](https://sepolia.voyager.online/tx/0x779794379afa0959fdbb7d5c817e96c56e30259ca7bd4e4ee3c4df8292c3f00) | 19970668 |
| Register receiving account | [`0x5a5a65fab30245607c5a20ae09f929a5311db2dc805d46262e5133c353ec274`](https://sepolia.voyager.online/tx/0x5a5a65fab30245607c5a20ae09f929a5311db2dc805d46262e5133c353ec274) | 19972849 |
| Shield 10 USDC | [`0x62bf3e3d6190e973b89f818d303a4d100391cfd83d0fd558198d6e6c9f6f382`](https://sepolia.voyager.online/tx/0x62bf3e3d6190e973b89f818d303a4d100391cfd83d0fd558198d6e6c9f6f382) | 19972937 |
| Private transfer 3 USDC | [`0xc6132cec9a91801d532929e82c1f1736e123987fad4077c32cb96abcdf2565`](https://sepolia.voyager.online/tx/0xc6132cec9a91801d532929e82c1f1736e123987fad4077c32cb96abcdf2565) | 19972981 |
| Withdraw 1 USDC | [`0x63aad07982a38bc59dd5d7d9a847b87471adf501f392c2fa167933cd1f9860e`](https://sepolia.voyager.online/tx/0x63aad07982a38bc59dd5d7d9a847b87471adf501f392c2fa167933cd1f9860e) | 19973030 |
| Withdraw 2 USDC | [`0x61f3352143e15bfc5064058255fa6ac491dc791b68939a9f33a16974475215a`](https://sepolia.voyager.online/tx/0x61f3352143e15bfc5064058255fa6ac491dc791b68939a9f33a16974475215a) | 19973058 |
| Withdraw 1 USDC, live fee estimation | [`0x5f0d164c40e5110ce32481aeef124af0dc835de4ffeef47ccf3af00e960363a`](https://sepolia.voyager.online/tx/0x5f0d164c40e5110ce32481aeef124af0dc835de4ffeef47ccf3af00e960363a) | 19973451 |

Public USDC balances after the run: sender `2.695`, receiver `3.100`, pool `6.000` — 10 in, 4 out. The 3 USDC private transfer moved no public balance. That gap between the two is the whole point.

Every hash above opens on Voyager. The pool's own [contract page](https://sepolia.voyager.online/contract/0x15f6ee7675ebdcc3fec295d44497733dadd3b98f93b17a056d2d363c286f4dd) shows the balance that remains, and the [class page](https://sepolia.voyager.online/class/0x6d163f2b27df0f53c5b0d019366261ba8034af1bef949dee920a60fe58bcf83) shows StarkWare's verified Apache-2.0 source behind it.

Prefer to ask a node directly:

```
curl -s https://starknet-sepolia-rpc.publicnode.com -X POST \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"starknet_getTransactionReceipt",
       "params":["0x62bf3e3d6190e973b89f818d303a4d100391cfd83d0fd558198d6e6c9f6f382"]}'
```

### STRK20 scope

Starknet Sepolia only; mainnet is disabled. The lifecycle above was driven by a standalone harness, so reconciliation between a settled private operation and Obiba account balances is not yet demonstrated end to end. The device signs each operation's digest today; having the device independently recompute and display that digest before signing is in progress, as are viewing-key recovery and note maturity checks. This pool charges no per-call fee, so fee accounting against a pool that does is untested. Deposits carry the protocol's depositor attestation, which fails closed without it.

## Obiba Cairo contracts on Sepolia (`SN_SEPOLIA`)

This test deployment uses the shared STRK Tongo v2 ledger. A gateway collects eight equal public payments from eight admitted Personal funding accounts. The receipt is a local Semaphore identity derived from the wallet seed and fresh salt. A sponsored membership proof consumes one nullifier and the gateway calls Tongo outside funding for the registered receiving point. An incomplete group can be refunded to its original payer once the configured time expires.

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
