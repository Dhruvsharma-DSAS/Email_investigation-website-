# Polygon Amoy setup — evidence anchoring

Six steps, in order. Each depends on the one before it.

Time needed: about 45 minutes, most of it waiting on the faucet.

## Before you start

| Field | Value |
|---|---|
| Network name | Polygon Amoy Testnet |
| Chain ID | 80002 |
| Currency symbol | POL |
| Block explorer | https://amoy.polygonscan.com |

Amoy is a TEST network. The POL on it has no value. That is the point —
you can make mistakes safely.

NEVER use polygon-mainnet for this project. Mainnet POL is real money.
If you created a mainnet app in Alchemy, delete it.

## Step 1 — Alchemy RPC endpoint

1. Log in at https://www.alchemy.com
2. Create a new app. Chain: Polygon. Network: **Polygon Amoy**.
3. Open the app, click "API Key", copy the HTTPS URL. It looks like:
   `https://polygon-amoy.g.alchemy.com/v2/YOUR_KEY_HERE`

Test it before going further:

```bash
curl https://polygon-amoy.g.alchemy.com/v2/YOUR_KEY_HERE \
  --request POST \
  --header 'content-type: application/json' \
  --data '{"id":1,"jsonrpc":"2.0","method":"eth_blockNumber"}'
```

A hex block number coming back means it works. An error means the key
or network is wrong — fix it here, not later.

Put it in `.env` as `POLYGON_RPC_URL`.

Status: done for this project — the Amoy endpoint is already in `.env`
and verified reachable.

## Step 2 — MetaMask wallet

1. Install the MetaMask browser extension.
2. Create a **brand new wallet**. Do not reuse a personal one. This
   wallet will only ever hold worthless test tokens, and its private
   key is going into a file on your laptop.
3. Write the seed phrase on paper. Do not screenshot it, do not put it
   in the repo, do not put it in your group chat.

Add the Amoy network in MetaMask → Networks → Add network → Add
manually, using the four values from the table above and your Alchemy
URL as the RPC.

Copy your wallet address (starts with 0x). You need it for the faucet.

## Step 3 — Get test POL

Try in this order:

1. https://faucet.polygon.technology — select Polygon Amoy, paste your
   address. May require a social login or a small mainnet balance to
   prevent abuse.
2. Alchemy runs its own faucet, reachable from the Alchemy dashboard.
3. Search "Polygon Amoy faucet" for community alternatives if both fail.

You need very little — 0.1 POL is enough for the whole project. Confirm
it arrived in MetaMask, or look up your address on
https://amoy.polygonscan.com

Do this early. Faucets sometimes rate-limit or go down.

## Step 4 — Deploy the contract with Remix

No local toolchain needed. All in the browser.

1. Go to https://remix.ethereum.org
2. In the File Explorer, create `EvidenceAnchor.sol` and paste the
   contract from `contracts/EvidenceAnchor.sol` in this repo.
3. Solidity Compiler tab → select compiler 0.8.20 or later → Compile.
   Fix any error before continuing.
4. Deploy & Run tab:
   - Environment: **Injected Provider - MetaMask**
   - MetaMask will pop up. Approve the connection.
   - Confirm the box shows Chain 80002. If it shows anything else,
     switch networks in MetaMask before proceeding.
   - Contract: EvidenceAnchor
   - Click Deploy, confirm the transaction in MetaMask.
5. Wait for confirmation. Copy the deployed contract address.
6. Paste that address into `.env` as `EVIDENCE_CONTRACT_ADDRESS`.
7. Open https://amoy.polygonscan.com and search your address. You
   should see the contract. Screenshot this — it goes in your
   presentation.

## Step 5 — Export the private key

1. MetaMask → three dots → Account details → Show private key
2. Enter your MetaMask password, copy the key.
3. Paste into `.env` as `POLYGON_PRIVATE_KEY`.

Before you do this, confirm `.env` is already in `.gitignore`:

```bash
git check-ignore -v .env
```

If that prints nothing, `.env` is NOT ignored. Fix it before saving the
key. (Already verified ignored for this project.)

This is why the wallet must be a throwaway. A private key in a file is
a key that can leak.

## Step 6 — Verify from Python

```bash
pip install web3 python-dotenv
python anchor.py status
```

It should print the chain ID, your wallet address, balance, contract
address, and whether the contract owner matches your wallet. If balance
is 0, go back to step 3.

## Final .env for this module

```
POLYGON_RPC_URL=https://polygon-amoy.g.alchemy.com/v2/YOUR_KEY
POLYGON_PRIVATE_KEY=0x...
POLYGON_CHAIN_ID=80002
EVIDENCE_CONTRACT_ADDRESS=0x...
```

## If a key leaks

Rotate immediately — do not just delete the git commit, the key is
already scraped by bots that watch GitHub.

- Alchemy key: dashboard → app → rotate key
- Wallet: create a new MetaMask account, redeploy the contract from it,
  update `.env`. The old contract stays on chain harmlessly.

On a testnet a leaked key costs you nothing but a redeploy. Build the
habit here so it is automatic when it matters.
