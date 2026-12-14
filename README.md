# Exposed: quantum signing threats on Ethereum

An Ethereum address is a hash of a public key. The first time an account signs anything, its
full secp256k1 public key becomes recoverable from the signature, by anyone, forever. Shor's
algorithm on a large enough quantum computer turns that public key into the private key.

This repo is a dApp that shows that threat on real data and demonstrates a first line of defence.

## The site (`site/`, served by GitHub Pages)

| Tab | What it does |
|---|---|
| **1 · The threat** | Interactive key → public key → address pipeline. Paste any transaction hash or address (Ethereum, Sepolia, Base, OP, Arbitrum) and the page recovers the signer's public key from `(r, s, v)`, proves it hashes to the sender, and shows the balance at risk. Also scans the latest block and sums what its signers hold. |
| **2 · Remedies** | Layered defences. Level 1, deployable today: a **random password + custom account abstraction** (`HashLockAccount`), with an in-browser password → commitment demo and a live deploy / fund / commit / reveal flow. Then key hygiene, post-quantum signature smart accounts, and protocol-level plans. |
| **3 · Send a transaction** | Send ETH, an ERC-20 transfer or approval, any contract call, or sign a message / EIP-712 permit with your wallet (EIP-6963). The page then recovers your public key from what you just signed. |

No build step: plain ES modules with [viem](https://viem.sh) from esm.sh.

```bash
python3 -m http.server 8765 -d site        # then open http://localhost:8765
```

`?local` runs against anvil on `127.0.0.1:8545` with its unlocked dev account, so every wallet
flow can be tested without a browser wallet:

```bash
anvil --block-time 2
```

## The contract: `src/HashLockAccount.sol`

A smart account owned by a random 256-bit master password `P` instead of an ECDSA key.

- One-time secrets: `s_i = keccak256(P ‖ i)`. The account stores only `c = keccak256(s_nonce)`.
- **Commit**: anyone posts `keccak256(account, chainId, nonce, s, target, value, keccak256(data), c_next)`. Reveals nothing.
- **Execute** ≥ `minDelay` blocks later: reveal `s` and the call. The account checks the password and the
  sealed intent, rotates to `c_next`, then runs the call.

Breaking it means finding a keccak256 preimage (≈2^128 with Grover), not a discrete log. A
front-runner who copies `s` from the mempool can't redirect funds: their intent would have to have
been sealed before they learned `s`.

Limits: the gas-paying EOA still exposes its own key (keep only gas there, or use a relayer); a
reveal held back for `minDelay` blocks opens a window (use a private relay); losing `P` loses the
funds. Teaching code, not audited.

```bash
forge test                     # 12 tests, incl. a front-running attack and a fuzzed wrong password
./script/export-abi.sh         # rebuild site/contracts/HashLockAccount.json after changing the contract
```

## Deploying the site

`.github/workflows/pages.yml` publishes `site/` on every push to `main`. In the GitHub repo,
set **Settings → Pages → Source** to **GitHub Actions**.
