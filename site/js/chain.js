// Networks, read clients, the browser wallet (EIP-6963), and public-key recovery.
import {
  createPublicClient, createWalletClient, custom, http, fallback, keccak256, serializeTransaction,
  recoverPublicKey, publicKeyToAddress, hashMessage, hashTypedData, hashAuthorization, getAddress,
  mainnet, sepolia, base, optimism, arbitrum, foundry,
} from './viem.js';

export const LOCAL = new URLSearchParams(location.search).has('local');

export const NETWORKS = {
  1: { chain: mainnet, name: 'Ethereum', rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org'],
       explorer: 'https://etherscan.io', blockscout: 'https://eth.blockscout.com', symbol: 'ETH' },
  11155111: { chain: sepolia, name: 'Sepolia', rpc: ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.drpc.org'],
       explorer: 'https://sepolia.etherscan.io', blockscout: 'https://eth-sepolia.blockscout.com', symbol: 'ETH', testnet: true },
  8453: { chain: base, name: 'Base', rpc: ['https://base-rpc.publicnode.com', 'https://mainnet.base.org'],
       explorer: 'https://basescan.org', blockscout: 'https://base.blockscout.com', symbol: 'ETH' },
  10: { chain: optimism, name: 'OP Mainnet', rpc: ['https://optimism-rpc.publicnode.com', 'https://mainnet.optimism.io'],
       explorer: 'https://optimistic.etherscan.io', blockscout: 'https://optimism.blockscout.com', symbol: 'ETH' },
  42161: { chain: arbitrum, name: 'Arbitrum One', rpc: ['https://arbitrum-one-rpc.publicnode.com', 'https://arb1.arbitrum.io/rpc'],
       explorer: 'https://arbiscan.io', blockscout: 'https://arbitrum.blockscout.com', symbol: 'ETH' },
};
if (LOCAL) {
  NETWORKS[31337] = { chain: foundry, name: 'Local anvil', rpc: ['http://127.0.0.1:8545'], explorer: null, blockscout: null, symbol: 'ETH', testnet: true };
}
const LOCAL_ACCOUNT = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266'; // anvil dev account 0

// ---------------------------------------------------------------- shared state

export const state = {
  chainId: LOCAL ? 31337 : 1, // chain shown when no wallet is connected
  account: null,
  walletChainId: null,
  provider: null, // EIP-1193 provider of the chosen wallet
  walletName: null,
};
const listeners = new Set();
export const onChange = (fn) => listeners.add(fn);
const emit = () => listeners.forEach((fn) => { try { fn(state); } catch (e) { console.error(e); } });

export function net(chainId = state.chainId) {
  return NETWORKS[chainId];
}

const clients = {};
export function publicClient(chainId = state.chainId) {
  if (!NETWORKS[chainId]) throw new Error(`Unsupported chain ${chainId}`);
  return (clients[chainId] ??= createPublicClient({
    chain: NETWORKS[chainId].chain,
    transport: fallback(NETWORKS[chainId].rpc.map((u) => http(u, { retryCount: 1 }))),
  }));
}

export function setChain(chainId) {
  state.chainId = Number(chainId);
  emit();
}

// ---------------------------------------------------------------- wallet (EIP-6963)

const announced = new Map();
window.addEventListener('eip6963:announceProvider', (e) => {
  announced.set(e.detail.info.uuid, e.detail);
});
window.dispatchEvent(new Event('eip6963:requestProvider'));

export function availableWallets() {
  return [...announced.values()];
}

export async function connect(detail) {
  if (LOCAL) {
    state.account = LOCAL_ACCOUNT;
    state.walletChainId = 31337;
    state.chainId = 31337;
    state.walletName = 'anvil';
    emit();
    return;
  }
  const provider = detail.provider;
  const [acct] = await provider.request({ method: 'eth_requestAccounts' });
  state.provider = provider;
  state.walletName = detail.info.name;
  state.account = getAddress(acct);
  state.walletChainId = Number(await provider.request({ method: 'eth_chainId' }));
  if (NETWORKS[state.walletChainId]) state.chainId = state.walletChainId;
  provider.on?.('accountsChanged', (a) => { state.account = a[0] ? getAddress(a[0]) : null; emit(); });
  provider.on?.('chainChanged', (c) => {
    state.walletChainId = Number(c);
    if (NETWORKS[state.walletChainId]) state.chainId = state.walletChainId;
    emit();
  });
  emit();
}

export function disconnect() {
  Object.assign(state, { account: null, provider: null, walletChainId: null, walletName: null });
  emit();
}

export async function switchWalletChain(chainId) {
  if (LOCAL || !state.provider) return setChain(chainId);
  const hex = `0x${Number(chainId).toString(16)}`;
  try {
    await state.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: hex }] });
  } catch (e) {
    if (e.code !== 4902) throw e;
    const n = NETWORKS[chainId];
    await state.provider.request({
      method: 'wallet_addEthereumChain',
      params: [{ chainId: hex, chainName: n.name, rpcUrls: n.rpc, blockExplorerUrls: [n.explorer],
                 nativeCurrency: { name: 'Ether', symbol: n.symbol, decimals: 18 } }],
    });
  }
}

/** A viem wallet client for the connected wallet, checked to be on the selected chain. */
export function walletClient() {
  if (!state.account) throw new Error('Connect a wallet first.');
  if (state.walletChainId !== state.chainId) {
    throw new Error(`Your wallet is on chain ${state.walletChainId}. Switch it to ${net().name}.`);
  }
  return createWalletClient({
    account: state.account,
    chain: net().chain,
    transport: LOCAL ? http(NETWORKS[31337].rpc[0]) : custom(state.provider),
  });
}

// ---------------------------------------------------------------- public key recovery

/**
 * Rebuild the exact bytes the sender signed, then recover the secp256k1 public key from
 * (r, s, yParity). This is what any observer, or a future quantum attacker, can do with a
 * transaction that is already on chain.
 */
export async function recoverTxPublicKey(tx) {
  const base = { nonce: tx.nonce, gas: tx.gas, to: tx.to ?? undefined, value: tx.value, data: tx.input };
  const typed = { ...base, chainId: tx.chainId, accessList: tx.accessList ?? [] };
  let unsigned;
  let yParity = tx.yParity;
  switch (tx.type) {
    case 'legacy': {
      const v = Number(tx.v);
      unsigned = { ...base, type: 'legacy', gasPrice: tx.gasPrice };
      if (v >= 35) {
        unsigned.chainId = Math.floor((v - 35) / 2); // EIP-155 replay protection
        yParity = (v - 35) % 2;
      } else {
        yParity = v - 27; // pre-EIP-155: the chain id is not part of what was signed
      }
      break;
    }
    case 'eip2930':
      unsigned = { ...typed, type: 'eip2930', gasPrice: tx.gasPrice };
      break;
    case 'eip1559':
      unsigned = { ...typed, type: 'eip1559', maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas };
      break;
    case 'eip4844':
      unsigned = { ...typed, type: 'eip4844', maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
                   maxFeePerBlobGas: tx.maxFeePerBlobGas, blobVersionedHashes: tx.blobVersionedHashes };
      break;
    case 'eip7702':
      unsigned = { ...typed, type: 'eip7702', maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
                   authorizationList: tx.authorizationList };
      break;
    default:
      throw new Error(`Transaction type "${tx.type}" carries no user signature (e.g. a rollup deposit or system transaction).`);
  }
  const signingHash = keccak256(serializeTransaction(unsigned));
  const publicKey = await recoverPublicKey({ hash: signingHash, signature: { r: tx.r, s: tx.s, yParity } });
  const recovered = publicKeyToAddress(publicKey);
  const authorities = [];
  for (const auth of tx.authorizationList ?? []) {
    try {
      const h = hashAuthorization({ address: auth.address, chainId: auth.chainId, nonce: auth.nonce });
      const pk = await recoverPublicKey({ hash: h, signature: { r: auth.r, s: auth.s, yParity: auth.yParity } });
      authorities.push({ address: publicKeyToAddress(pk), publicKey: pk, delegate: auth.address });
    } catch { /* malformed authorization: skip */ }
  }
  return { signingHash, publicKey, recovered, matches: recovered.toLowerCase() === tx.from.toLowerCase(), authorities, yParity };
}

export async function recoverMessagePublicKey(message, signature) {
  const hash = hashMessage(message);
  const publicKey = await recoverPublicKey({ hash, signature });
  return { hash, publicKey, recovered: publicKeyToAddress(publicKey) };
}

export async function recoverTypedDataPublicKey(typedData, signature) {
  const hash = hashTypedData(typedData);
  const publicKey = await recoverPublicKey({ hash, signature });
  return { hash, publicKey, recovered: publicKeyToAddress(publicKey) };
}

/** Find one transaction sent by `address`, through the chain's Blockscout API. */
export async function findOutgoingTx(address, chainId = state.chainId) {
  const bs = NETWORKS[chainId]?.blockscout;
  if (!bs) return null;
  try {
    const r = await fetch(`${bs}/api/v2/addresses/${address}/transactions?filter=from`);
    if (!r.ok) return null;
    const j = await r.json();
    return j.items?.[0]?.hash ?? null;
  } catch {
    return null;
  }
}

export function explorerTx(hash, chainId = state.chainId) {
  const e = NETWORKS[chainId]?.explorer;
  return e ? `${e}/tx/${hash}` : null;
}
export function explorerAddr(addr, chainId = state.chainId) {
  const e = NETWORKS[chainId]?.explorer;
  return e ? `${e}/address/${addr}` : null;
}
