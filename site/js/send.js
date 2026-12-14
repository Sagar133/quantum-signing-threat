// Tab 3: send any kind of transaction (or sign off-chain), then recover the key from it.
import { parseEther, parseUnits, isAddress, isHex, getAddress, parseAbi, formatUnits } from './viem.js';
import { state, net, publicClient, walletClient, recoverMessagePublicKey, recoverTypedDataPublicKey, explorerTx, onChange } from './chain.js';
import { $, $$, esc, short, link, status, errMsg, exposureCard, wireExposure } from './ui.js';
import { renderTxExposure } from './threat.js';

const erc20 = parseAbi([
  'function transfer(address,uint256) returns (bool)',
  'function approve(address,uint256) returns (bool)',
  'function decimals() view returns (uint8)',
  'function symbol() view returns (string)',
]);

let kind = 'eth';
const LABELS = { eth: 'Send', erc20: 'Send tokens', approve: 'Approve', call: 'Send call', message: 'Sign', typed: 'Sign' };

function setKind(k) {
  kind = k;
  $$('#kinds .seg').forEach((b) => b.classList.toggle('active', b.dataset.kind === k));
  $$('#send-form [data-for]').forEach((el) => el.classList.toggle('hidden', !el.dataset.for.split(' ').includes(k)));
  $('#amt-unit').textContent = k === 'erc20' || k === 'approve' ? '(tokens)' : `(${net()?.symbol ?? 'ETH'})`;
  $('#send-btn').textContent = LABELS[k];
}

function renderWalletNote() {
  const el = $('#send-wallet');
  if (!state.account) {
    el.className = 'note warn';
    el.innerHTML = 'Connect a wallet in the header to send or sign.';
  } else if (state.walletChainId !== state.chainId) {
    el.className = 'note warn';
    el.innerHTML = `Your wallet is on chain ${state.walletChainId}, which this page does not support. Pick a network in the header.`;
  } else {
    const n = net();
    el.className = `note ${n.testnet ? 'good' : 'bad'}`;
    el.innerHTML = `Signing as <span class="mono">${esc(state.account)}</span> on <b>${esc(n.name)}</b>.
      ${n.testnet ? '' : '<b>This is a real network: transactions here cost real money.</b> Switch to Sepolia to experiment.'}`;
  }
}

const addr = (v, what) => {
  if (!isAddress(v.trim(), { strict: false })) throw new Error(`Enter a valid ${what} address.`);
  return getAddress(v.trim());
};

async function tokenUnits(token, amount) {
  const decimals = await publicClient().readContract({ address: token, abi: erc20, functionName: 'decimals' });
  return parseUnits(amount || '0', decimals);
}

async function submit(e) {
  e.preventDefault();
  const f = Object.fromEntries(new FormData($('#send-form')));
  const st = $('#send-status');
  const out = $('#send-out');
  out.innerHTML = '';
  try {
    const w = walletClient();
    const client = publicClient();

    if (kind === 'message' || kind === 'typed') {
      status(st, 'Confirm the signature in your wallet…', 'busy');
      let rec;
      let via;
      if (kind === 'message') {
        const sig = await w.signMessage({ message: f.message });
        rec = await recoverMessagePublicKey(f.message, sig);
        via = 'signed message (never sent to the chain)';
      } else {
        const typed = {
          domain: { name: 'Demo Token', version: '1', chainId: state.chainId, verifyingContract: '0x000000000000000000000000000000000000dEaD' },
          types: { Permit: [
            { name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' },
            { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
          primaryType: 'Permit',
          message: { owner: state.account, spender: '0x000000000000000000000000000000000000dEaD', value: 1000000n, nonce: 0n,
                     deadline: BigInt(Math.floor(Date.now() / 1000) + 3600) },
        };
        const sig = await w.signTypedData(typed);
        rec = await recoverTypedDataPublicKey(typed, sig);
        via = 'EIP-712 permit signature (never sent to the chain)';
      }
      const balance = await client.getBalance({ address: rec.recovered });
      out.innerHTML = exposureCard({ address: rec.recovered, publicKey: rec.publicKey, via, chainId: state.chainId,
        matches: rec.recovered === state.account, balance });
      wireExposure(out);
      status(st, 'No transaction, no gas, and the key is out anyway: whoever receives this signature can recover it.', 'ok');
      return;
    }

    status(st, 'Confirm the transaction in your wallet…', 'busy');
    let hash;
    if (kind === 'eth') {
      hash = await w.sendTransaction({ to: addr(f.to, 'recipient'), value: parseEther(f.amount || '0') });
    } else if (kind === 'call') {
      if (!isHex(f.data)) throw new Error('Calldata must be hex starting with 0x.');
      hash = await w.sendTransaction({ to: addr(f.to, 'contract'), value: parseEther(f.amount || '0'), data: f.data });
    } else {
      const token = addr(f.token, 'token');
      const to = addr(f.to, kind === 'approve' ? 'spender' : 'recipient');
      const amount = await tokenUnits(token, f.amount);
      hash = await w.writeContract({ address: token, abi: erc20, functionName: kind === 'approve' ? 'approve' : 'transfer', args: [to, amount] });
    }
    status(st, `Sent ${link(short(hash, 8), explorerTx(hash))}. Waiting for it to be mined…`, 'busy');
    const r = await client.waitForTransactionReceipt({ hash });
    await renderTxExposure(out, hash);
    status(st, `Mined in block ${r.blockNumber}${r.status === 'success' ? '' : ' (reverted, which still publishes the signature)'}. Your public key was recovered from it below.`,
      r.status === 'success' ? 'ok' : 'err');
  } catch (err) {
    status(st, esc(errMsg(err)), 'err');
  }
}

export function initSend() {
  $$('#kinds .seg').forEach((b) => (b.onclick = () => setKind(b.dataset.kind)));
  $('#send-form').onsubmit = submit;
  setKind('eth');
  renderWalletNote();
  onChange(() => {
    renderWalletNote();
    setKind(kind);
    const to = $('#send-form [name=to]');
    if (state.account && !to.value) to.value = state.account; // a 0-value self-transfer is the cheapest demo
  });
}
