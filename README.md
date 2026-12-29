# EIP-3009 · Transfer With Authorization

A clean, dependency-free **Foundry + Solidity** implementation of
[EIP-3009](https://eips.ethereum.org/EIPS/eip-3009) — gasless ERC-20 transfers
authorized by [EIP-712](https://eips.ethereum.org/EIPS/eip-712) signatures.

> **Saylani Bootcamp — Assignment #13 · EIP-3009**
> Author: [Uzair Baig](https://github.com/uzairbaigdev)

## What is EIP-3009?

Normally, sending ERC-20 tokens costs the sender ETH for gas. EIP-3009 removes
that friction:

1. The **payer** signs a typed message off-chain (in their wallet — free, no gas).
2. A **relayer** submits that signature to the token contract and pays the gas.
3. The contract verifies the signature and moves the tokens **directly** —
   no prior `approve` / `transferFrom` step is needed.

This is the same mechanism stablecoins like USDC use for gasless payments.

```text
Payer (Alice)                Relayer                  EIP3009Token
     |                           |                           |
     |  sign EIP-712 message     |                           |
     | ------------------------> |                           |
     |                           |  transferWithAuthorization|
     |                           | ------------------------> |
     |                           |     verify signature,     |
     |                           |     check nonce + window, |
     |                           |     transfer Alice -> Bob |
```

## Features

- ✅ `transferWithAuthorization` — any relayer can submit a signed payment
- ✅ `receiveWithAuthorization` — payee-only submission (front-running protection)
- ✅ `cancelAuthorization` — signer can invalidate an unused authorization
- ✅ `authorizationState` — check whether a nonce is used/canceled
- ✅ Replay protection via unique `bytes32` nonces
- ✅ Validity window with `validAfter` / `validBefore` timestamps
- ✅ EIP-712 domain separator bound to token name, version, chain id, and contract
  (computed dynamically, so signatures cannot be replayed across a chain fork)
- ✅ Signature malleability protection (rejects high-`s` and invalid `v`)
- ✅ Full ERC-20 surface: `transfer`, `approve`, `transferFrom`, `mint` (owner), `burn`
- ✅ Custom errors, complete NatSpec documentation, zero external dependencies
- ✅ 14 Foundry tests covering happy paths and every revert path

## Project structure

```text
EIP-3009/
├── src/
│   ├── EIP3009Token.sol          # ERC-20 + EIP-3009 implementation
│   └── interfaces/
│       └── IERC3009.sol          # EIP-3009 interface
├── test/
│   └── EIP3009Token.t.sol        # 14 Foundry tests
├── script/
│   └── DeployEIP3009.s.sol       # Deployment script
├── .github/workflows/test.yml    # CI: build + test on every push
├── foundry.toml
└── README.md
```

## How it works

### The signed message

The payer signs this EIP-712 struct (shown for `transferWithAuthorization`;
`receiveWithAuthorization` uses its own typehash):

```solidity
TransferWithAuthorization(
    address from,        // payer (signer)
    address to,          // payee
    uint256 value,       // amount
    uint256 validAfter,  // authorization valid after this Unix time
    uint256 validBefore, // authorization expires at this Unix time
    bytes32 nonce        // unique random nonce (replay protection)
)
```

The digest that gets signed is:

```text
keccak256(0x1901 || DOMAIN_SEPARATOR || keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce)))
```

where `DOMAIN_SEPARATOR` is built from the token name, version `"1"`, the
current `chainId`, and the token contract address — so a signature is valid
only for this token, on this chain, for exactly the amount and payee signed.

### Contract functions

| Function | Who calls it | Purpose |
| --- | --- | --- |
| `transferWithAuthorization(...)` | Any relayer | Execute a signed payment; relayer pays gas |
| `receiveWithAuthorization(...)` | Only the payee (`to`) | Execute a signed payment without front-running risk |
| `cancelAuthorization(...)` | Anyone with the cancel signature | Invalidate an unused authorization |
| `authorizationState(authorizer, nonce)` | Anyone (view) | Check if a nonce is used or canceled |
| `DOMAIN_SEPARATOR()` | Anyone (view) | EIP-712 domain separator for signing |

### Security notes

- **Replay:** each nonce can be used exactly once; it is marked used *before*
  tokens move.
- **Tampering:** changing the amount, payee, window, or nonce invalidates the
  signature.
- **Expiry:** authorizations revert before `validAfter` and at/after
  `validBefore`.
- **Malleability:** signatures with `s` in the upper half of the curve order,
  or `v` other than 27/28, are rejected.
- **Front-running:** use `receiveWithAuthorization` when the payee must be the
  one to claim the payment.
- **Failed transfers** (e.g. insufficient balance) revert the whole call, so
  the nonce is *not* consumed and the authorization can be retried.

> ⚠️ This is an educational implementation for a bootcamp assignment. It has
> not been audited — do not use it to custody real funds.

## Quick start

### Prerequisites

- [Foundry](https://book.getfoundry.sh/getting-started/installation)

### Build and test

```bash
git clone https://github.com/uzairbaigdev/EIP-3009.git
cd EIP-3009
forge build
forge test -vvv
```

Expected result: **14 tests passed, 0 failed.**

### Deploy locally (Anvil)

```bash
anvil   # in a separate terminal

forge script script/DeployEIP3009.s.sol:DeployEIP3009 \
  --rpc-url http://127.0.0.1:8545 \
  --private-key <ANVIL_PRIVATE_KEY> \
  --broadcast
```

This deploys **Saylani USD (sUSD)**, 6 decimals, and mints 1,000,000 sUSD to
the deployer.

### Deploy to Sepolia

```bash
cp .env.example .env   # fill in SEPOLIA_RPC_URL and PRIVATE_KEY
source .env

forge script script/DeployEIP3009.s.sol:DeployEIP3009 \
  --rpc-url sepolia \
  --private-key $PRIVATE_KEY \
  --broadcast
```

## Tech stack

- **Solidity** 0.8.26
- **Foundry** (Forge build/test, Anvil, deploy scripts)
- **EIP-20** (ERC-20), **EIP-712** (typed structured data signing),
  **EIP-3009** (transfer with authorization)

## License

[MIT](./LICENSE)
