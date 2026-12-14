// Entry point: tabs, network picker, wallet button.
import { NETWORKS, LOCAL, state, onChange, setChain, connect, disconnect, availableWallets, switchWalletChain } from './chain.js';
import { $, $$, esc, short, errMsg } from './ui.js';
import { initThreat } from './threat.js';
import { initRemedies } from './remedies.js';
import { initSend } from './send.js';

function showTab(name) {
  $$('.tabs [data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  $$('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${name}`));
  history.replaceState(null, '', `${location.search}#${name}`);
}
$$('.tabs [data-tab]').forEach((b) => (b.onclick = () => showTab(b.dataset.tab)));
const initial = location.hash.slice(1);
if (['threat', 'remedies', 'send'].includes(initial)) showTab(initial);

// network picker
const sel = $('#network');
sel.innerHTML = Object.entries(NETWORKS).map(([id, n]) => `<option value="${id}">${esc(n.name)}</option>`).join('');
sel.value = String(state.chainId);
sel.onchange = async () => {
  const id = Number(sel.value);
  try {
    if (state.account) await switchWalletChain(id); // the wallet's chainChanged event updates state
    else setChain(id);
  } catch (e) {
    alert(errMsg(e));
    sel.value = String(state.chainId);
  }
};

// wallet button
const btn = $('#connect');
const menu = $('#wallet-menu');
btn.onclick = async () => {
  if (state.account) { disconnect(); return; }
  if (LOCAL) { await connect(null); return; }
  const wallets = availableWallets();
  if (!wallets.length) {
    menu.innerHTML = '<div class="dim small" style="padding:8px">No browser wallet found. Install one (MetaMask, Rabby, Coinbase Wallet…) to send transactions. Tab 1 works without a wallet.</div>';
  } else {
    menu.innerHTML = wallets.map((w, i) => `<button data-i="${i}"><img src="${esc(w.info.icon)}" alt="">${esc(w.info.name)}</button>`).join('');
    $$('button', menu).forEach((b) => (b.onclick = async () => {
      menu.classList.add('hidden');
      try { await connect(wallets[Number(b.dataset.i)]); } catch (e) { alert(errMsg(e)); }
    }));
  }
  menu.classList.toggle('hidden');
};
document.addEventListener('click', (e) => { if (!e.target.closest('.wallet')) menu.classList.add('hidden'); });

onChange(() => {
  btn.textContent = state.account ? `${short(state.account, 4)} · disconnect` : 'Connect wallet';
  sel.value = String(state.chainId);
});

initThreat();
initRemedies();
initSend();
