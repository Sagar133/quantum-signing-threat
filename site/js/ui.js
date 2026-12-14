// Small DOM helpers and the shared "public key exposed" card used by every tab.
import { formatEther, keccak256 } from './viem.js';
import { net, explorerTx, explorerAddr } from './chain.js';

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
export const short = (h, n = 6) => (h && h.length > 2 * n + 4 ? `${h.slice(0, n + 2)}…${h.slice(-n)}` : h);

export function link(text, href) {
  return href ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(text)}</a>` : esc(text);
}

export function errMsg(e) {
  return e?.shortMessage || e?.details || e?.message || String(e);
}

export function status(el, msg, kind = '') {
  el.className = `status ${kind}`;
  el.innerHTML = msg;
}

/** Break a long hex string into fixed-width groups so it wraps readably. */
export function hexBlock(hex, group = 8) {
  const body = hex.replace(/^0x/, '');
  const parts = body.match(new RegExp(`.{1,${group}}`, 'g')) ?? [];
  return `<code class="hexblock">${parts.map((p) => `<span>${p}</span>`).join('')}</code>`;
}

/**
 * The card that says: this public key is now public, here is the proof that it belongs to the
 * address, and here is what a quantum attacker would do with it.
 */
export function exposureCard({ address, publicKey, via, txHash, chainId, matches = true, balance, authorities = [] }) {
  const xy = publicKey.replace(/^0x04/, '');
  const x = `0x${xy.slice(0, 64)}`;
  const y = `0x${xy.slice(64)}`;
  const hash = keccak256(`0x${xy}`);
  const n = net(chainId);
  const bal = balance != null ? `${Number(formatEther(balance)).toLocaleString(undefined, { maximumFractionDigits: 6 })} ${n?.symbol ?? 'ETH'}` : null;
  const auths = authorities.length
    ? `<div class="note warn"><b>This EIP-7702 transaction exposed ${authorities.length} more key${authorities.length > 1 ? 's' : ''}.</b>
        Each authorization is an ECDSA signature too:
        ${authorities.map((a) => `<div class="mono small">${link(a.address, explorerAddr(a.address, chainId))} → delegates to ${short(a.delegate)}</div>`).join('')}</div>`
    : '';
  return `
  <div class="exposure">
    <div class="exposure-head">
      <span class="chip red">PUBLIC KEY EXPOSED</span>
      <span>recovered from a ${esc(via)}${txHash ? ` ${link(short(txHash, 8), explorerTx(txHash, chainId))}` : ''}</span>
    </div>
    <div class="kv">
      <div>Signer address</div><div class="mono">${link(address, explorerAddr(address, chainId))}</div>
      ${bal ? `<div>Balance at risk</div><div class="mono"><b>${esc(bal)}</b> on ${esc(n?.name ?? '')}</div>` : ''}
      <div>Public key&nbsp;x</div><div>${hexBlock(x)}</div>
      <div>Public key&nbsp;y</div><div>${hexBlock(y)}</div>
      <div>keccak256(x‖y)</div><div class="mono small">0x<span class="dim">${hash.slice(2, 26)}</span><b>${hash.slice(26)}</b></div>
      <div>Last 20 bytes</div><div class="mono small">${matches
        ? `<span class="ok">✓ equals the signer address</span>: the key is proven to control this account`
        : '<span class="bad">✗ does not match the sender. Recovery failed for this transaction type.</span>'}</div>
    </div>
    ${auths}
    <div class="attack">
      <div class="attack-title">What a quantum attacker does next</div>
      <ol class="steps">
        <li data-step="1">Read the public key above from the chain. <span class="ok">Done by this page, for free.</span></li>
        <li data-step="2">Run Shor's algorithm on the secp256k1 discrete log: find <i>d</i> with <i>d·G = (x, y)</i>.
          <span class="dim">Estimated at roughly 2,300 logical qubits (Roetteler et al., 2017); no machine can do it today.</span></li>
        <li data-step="3">Sign any transaction as ${esc(short(address))}${bal ? `: move the ${esc(bal)}` : ''}, its tokens and NFTs, approvals, and anything it owns as admin.</li>
      </ol>
      <button class="btn ghost sim-attack">Simulate the attack</button>
      <div class="sim-out"></div>
    </div>
  </div>`;
}

/** Wire the "Simulate the attack" button inside an exposure card. */
export function wireExposure(root) {
  for (const btn of $$('.sim-attack', root)) {
    btn.onclick = async () => {
      btn.disabled = true;
      const out = btn.nextElementSibling;
      const steps = $$('.steps li', btn.closest('.attack'));
      steps.forEach((s) => s.classList.remove('active', 'done'));
      out.innerHTML = '';
      for (const s of steps) {
        s.classList.add('active');
        await new Promise((r) => setTimeout(r, s.dataset.step === '2' ? 1800 : 900));
        s.classList.replace('active', 'done');
      }
      out.innerHTML = `<div class="note bad"><b>Private key: ████████████████████████████████</b><br>
        Simulation only: nothing is computed. The point is that step 1 is already done for every
        account that has ever signed, so the only thing standing between a quantum computer and
        these funds is step 2.</div>`;
      btn.disabled = false;
    };
  }
}
