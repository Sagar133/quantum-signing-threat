// Tab 2: the password-owned account (src/HashLockAccount.sol), run from the browser.
//
// Derivation, identical to the contract and its tests:
//   secret_i     = keccak256(abi.encodePacked(P, uint256(i)))
//   commitment_i = keccak256(abi.encode(secret_i))
//   intent       = keccak256(abi.encode(account, chainId, nonce, secret, target, value, keccak256(data), nextCommitment))
// The secret is only ever hashed locally. It reaches the chain once, in the reveal transaction.
import {
  keccak256, encodePacked, encodeAbiParameters, parseEther, formatEther, isAddress, getAddress, toHex, isHex,
} from './viem.js';
import { state, net, publicClient, walletClient, explorerTx, explorerAddr, onChange } from './chain.js';
import { $, esc, short, link, status, errMsg } from './ui.js';

let artifact;
const loadArtifact = async () => (artifact ??= await (await fetch('contracts/HashLockAccount.json')).json());

export const secretAt = (P, i) => keccak256(encodePacked(['bytes32', 'uint256'], [P, BigInt(i)]));
export const commitmentOf = (s) => keccak256(encodeAbiParameters([{ type: 'bytes32' }], [s]));
export function intentHash({ account, chainId, nonce, secret, target, value, data = '0x', next }) {
  return keccak256(encodeAbiParameters(
    ['address', 'uint256', 'uint256', 'bytes32', 'address', 'uint256', 'bytes32', 'bytes32'].map((type) => ({ type })),
    [account, BigInt(chainId), BigInt(nonce), secret, target, value, keccak256(data), next],
  ));
}

const hl = { address: null, nonce: 0n, pending: null }; // pending: the committed-but-not-revealed intent

function password() {
  const v = $('#pw-input').value.trim();
  if (!isHex(v) || v.length !== 66) return null;
  return v.toLowerCase();
}

function renderPassword() {
  const P = password();
  const out = $('#pw-out');
  if (!P) {
    out.innerHTML = $('#pw-input').value.trim()
      ? '<div>Error</div><div class="bad">Must be 32 bytes of hex: 0x followed by 64 hex digits.</div>' : '';
    return;
  }
  const i = Number(hl.nonce);
  const s = secretAt(P, i);
  const c = commitmentOf(s);
  const cNext = commitmentOf(secretAt(P, i + 1));
  out.innerHTML = `
    <div>Master password P</div><div class="mono small">${P} <span class="dim">· keep offline, never on chain</span></div>
    <div>Secret s<sub>${i}</sub></div><div class="mono small">${s} <span class="dim">· revealed once, by the next action</span></div>
    <div>Commitment c<sub>${i}</sub></div><div class="mono small ok">${c} <span class="dim">· what the account stores</span></div>
    <div>Next c<sub>${i + 1}</sub></div><div class="mono small">${cNext}</div>
    <div>Quantum cost</div><div class="small">Recovering s<sub>${i}</sub> from c<sub>${i}</sub> is a keccak256 preimage search:
      about 2<sup>128</sup> Grover iterations. There is no public key and no elliptic curve to attack.</div>`;
}

function hlStatus(msg, kind) { status($('#hl-status'), msg, kind); }

async function refreshAccount() {
  const out = $('#hl-state');
  $('[data-step="deploy"]').classList.toggle('done', !!hl.address);
  if (!hl.address) { out.innerHTML = ''; return; }
  const { abi } = await loadArtifact();
  const c = publicClient();
  const [nonce, commitment, balance] = await Promise.all([
    c.readContract({ address: hl.address, abi, functionName: 'nonce' }),
    c.readContract({ address: hl.address, abi, functionName: 'commitment' }),
    c.getBalance({ address: hl.address }),
  ]);
  hl.nonce = nonce;
  const P = password();
  const match = P ? commitmentOf(secretAt(P, nonce)) === commitment : null;
  $('[data-step="fund"]').classList.toggle('done', balance > 0n);
  out.innerHTML = `
    <div>Account</div><div class="mono small">${link(hl.address, explorerAddr(hl.address))}</div>
    <div>Balance</div><div class="mono">${formatEther(balance)} ${net().symbol}</div>
    <div>Nonce</div><div class="mono">${nonce}</div>
    <div>Commitment</div><div class="mono small">${commitment}
      ${match === null ? '' : match ? '<span class="ok">✓ your password opens it</span>' : '<span class="bad">✗ not this password, or wrong nonce</span>'}</div>
    ${hl.pending ? `<div>Sealed intent</div><div class="mono small">${short(hl.pending.hash, 10)} · committed in block ${hl.pending.block}, revealable from block ${hl.pending.block + 1n}</div>` : ''}`;
  renderPassword();
}

async function deploy() {
  const P = password();
  if (!P) return hlStatus('Generate or enter a master password first.', 'err');
  try {
    const { abi, bytecode } = await loadArtifact();
    const w = walletClient();
    hlStatus('Confirm the deployment in your wallet…', 'busy');
    const hash = await w.deployContract({ abi, bytecode, args: [commitmentOf(secretAt(P, 0)), 1n] });
    hlStatus(`Deploying… ${link(short(hash), explorerTx(hash))}`, 'busy');
    const r = await publicClient().waitForTransactionReceipt({ hash });
    if (r.status !== 'success') throw new Error('Deployment reverted');
    hl.address = r.contractAddress;
    hl.pending = null;
    $('#hl-addr').value = hl.address;
    await refreshAccount();
    hlStatus(`Deployed. The account is owned by c<sub>0</sub>; no ECDSA key can move its funds.`, 'ok');
  } catch (e) { hlStatus(esc(errMsg(e)), 'err'); }
}

async function load() {
  const a = $('#hl-addr').value.trim();
  if (!isAddress(a, { strict: false })) return hlStatus('Enter the account address.', 'err');
  hl.address = getAddress(a);
  hl.pending = null;
  try { await refreshAccount(); hlStatus(''); } catch (e) { hlStatus(`Could not read a HashLockAccount there: ${esc(errMsg(e))}`, 'err'); }
}

async function fund() {
  if (!hl.address) return hlStatus('Deploy or load an account first.', 'err');
  try {
    const w = walletClient();
    hlStatus('Confirm in your wallet…', 'busy');
    const hash = await w.sendTransaction({ to: hl.address, value: parseEther($('#hl-fund-amt').value || '0') });
    await publicClient().waitForTransactionReceipt({ hash });
    await refreshAccount();
    hlStatus(`Funded. ${link('View transaction', explorerTx(hash))}`, 'ok');
  } catch (e) { hlStatus(esc(errMsg(e)), 'err'); }
}

function action() {
  const P = password();
  if (!P) throw new Error('Enter the master password that owns this account.');
  if (!hl.address) throw new Error('Deploy or load an account first.');
  const to = $('#hl-to').value.trim();
  if (!isAddress(to, { strict: false })) throw new Error('Enter a recipient address.');
  const secret = secretAt(P, hl.nonce);
  const next = commitmentOf(secretAt(P, hl.nonce + 1n));
  const a = { account: hl.address, chainId: state.chainId, nonce: hl.nonce, secret, target: getAddress(to),
              value: parseEther($('#hl-amt').value || '0'), data: '0x', next };
  return { ...a, hash: intentHash(a) };
}

async function commit() {
  try {
    await refreshAccount();
    const a = action();
    const { abi } = await loadArtifact();
    const w = walletClient();
    hlStatus('Confirm the commit in your wallet. It carries only a hash.', 'busy');
    const tx = await w.writeContract({ address: hl.address, abi, functionName: 'commit', args: [a.hash] });
    const r = await publicClient().waitForTransactionReceipt({ hash: tx });
    if (r.status !== 'success') throw new Error('Commit reverted');
    hl.pending = { ...a, block: r.blockNumber };
    await refreshAccount();
    hlStatus(`Sealed in block ${r.blockNumber}. Nothing about the password or the payment is visible yet. Reveal once the next block is mined.`, 'ok');
  } catch (e) { hlStatus(esc(errMsg(e)), 'err'); }
}

async function reveal() {
  try {
    const a = action();
    if (!hl.pending || hl.pending.hash !== a.hash) throw new Error('Commit this exact payment first (step 1). Changing the recipient or amount needs a new commit.');
    const c = publicClient();
    let bn = await c.getBlockNumber();
    while (bn < hl.pending.block + 1n) {
      hlStatus(`Waiting for block ${hl.pending.block + 1n} (now ${bn})…`, 'busy');
      await new Promise((r) => setTimeout(r, 2000));
      bn = await c.getBlockNumber();
    }
    const { abi } = await loadArtifact();
    const w = walletClient();
    hlStatus('Confirm the reveal in your wallet.', 'busy');
    const tx = await w.writeContract({ address: hl.address, abi, functionName: 'execute',
      args: [a.secret, a.target, a.value, '0x', a.next] });
    const r = await c.waitForTransactionReceipt({ hash: tx });
    if (r.status !== 'success') throw new Error('Execute reverted');
    hl.pending = null;
    await refreshAccount();
    hlStatus(`Paid ${formatEther(a.value)} ${net().symbol} to ${short(a.target)} using secret s<sub>${a.nonce}</sub>
      (${link('transaction', explorerTx(tx))}). That secret is now public and already spent: the account moved on to
      c<sub>${a.nonce + 1n}</sub>.`, 'ok');
  } catch (e) { hlStatus(esc(errMsg(e)), 'err'); }
}

export function initRemedies() {
  $('#pw-gen').onclick = () => {
    $('#pw-input').value = toHex(crypto.getRandomValues(new Uint8Array(32)));
    renderPassword();
    refreshAccount().catch(() => {});
  };
  $('#pw-input').oninput = () => { renderPassword(); refreshAccount().catch(() => {}); };
  $('#hl-deploy').onclick = deploy;
  $('#hl-load').onclick = load;
  $('#hl-fund').onclick = fund;
  $('#hl-commit').onclick = commit;
  $('#hl-reveal').onclick = reveal;
  onChange(() => { if (!state.account) return; if (!$('#hl-to').value) $('#hl-to').value = state.account; });
}
