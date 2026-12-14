// Tab 1: show that a signature publishes the signer's public key.
import { isAddress, isHash, formatEther, parseAbi, getAddress } from './viem.js';
import { state, net, publicClient, recoverTxPublicKey, findOutgoingTx, explorerAddr, onChange } from './chain.js';
import { $, $$, esc, short, link, status, errMsg, exposureCard, wireExposure } from './ui.js';

const CAPTIONS = {
  hidden: `A fresh address that has only <em>received</em> funds. The chain knows the address, a hash of the
    public key, and nothing more. To steal from it, a quantum computer would first have to invert keccak256,
    and Grover's algorithm makes that only quadratically easier.`,
  exposed: `The same account after it signs one transaction. The signature lets anyone recompute the full public
    key, so the hash no longer shields anything. What remains is the elliptic-curve step, which is exactly the
    one Shor's algorithm breaks.`,
};

export function setPipeline(s) {
  $('#pipeline').dataset.state = s;
  $$('[data-pipe]').forEach((b) => b.classList.toggle('active', b.dataset.pipe === s));
  $('#pipe-caption').innerHTML = CAPTIONS[s];
}

const SIGNED_TYPES = new Set(['legacy', 'eip2930', 'eip1559', 'eip4844', 'eip7702']);

/** Recover and render the public key of a mined transaction. Exported for tab 3. */
export async function renderTxExposure(out, hash, chainId = state.chainId) {
  const client = publicClient(chainId);
  const tx = await client.getTransaction({ hash });
  const [rec, balance] = await Promise.all([recoverTxPublicKey(tx), client.getBalance({ address: tx.from })]);
  out.innerHTML = exposureCard({
    address: tx.from, publicKey: rec.publicKey, via: `${tx.type} transaction`, txHash: hash, chainId,
    matches: rec.matches, balance, authorities: rec.authorities,
  });
  wireExposure(out);
  return rec;
}

async function inspectAddress(addr, out, st) {
  const client = publicClient();
  const [nonce, code, balance] = await Promise.all([
    client.getTransactionCount({ address: addr }),
    client.getCode({ address: addr }),
    client.getBalance({ address: addr }),
  ]);
  const bal = `${Number(formatEther(balance)).toLocaleString(undefined, { maximumFractionDigits: 6 })} ${net().symbol}`;
  const delegated = code?.startsWith('0xef0100');
  const isContract = code && code !== '0x' && !delegated;

  if (isContract) {
    setPipeline('hidden');
    status(st, '');
    out.innerHTML = `<div class="note warn"><span class="chip amber">CONTRACT</span>
      ${link(addr, explorerAddr(addr))} is a contract, so it has no private key of its own.
      It is as safe as whatever authorises it: if its owners or signers are ordinary EOAs, inspect those.</div>`;
    return;
  }
  if (nonce === 0 && !delegated) {
    setPipeline('hidden');
    status(st, '');
    out.innerHTML = `<div class="safe"><span class="chip green">PUBLIC KEY NOT ON CHAIN</span>
      <div class="kv">
        <div>Address</div><div class="mono">${link(addr, explorerAddr(addr))}</div>
        <div>Balance</div><div class="mono">${esc(bal)}</div>
        <div>Transactions sent</div><div class="mono">0</div>
      </div>
      This address has never sent a transaction on ${esc(net().name)}, so only the hash of its key is public.
      <div class="note warn small">Not a guarantee: the same key may have signed on another chain, or signed an off-chain
        message (a login, a permit) that was published somewhere.</div></div>`;
    return;
  }

  setPipeline('exposed');
  status(st, `${nonce} transaction${nonce === 1 ? '' : 's'} sent. Looking one up to recover the key…`, 'busy');
  const hash = await findOutgoingTx(addr);
  if (hash) {
    await renderTxExposure(out, hash);
    status(st, '');
    return;
  }
  status(st, '');
  out.innerHTML = `<div class="exposure"><span class="chip red">PUBLIC KEY EXPOSED</span>
    <div class="kv">
      <div>Address</div><div class="mono">${link(addr, explorerAddr(addr))}</div>
      <div>Balance at risk</div><div class="mono"><b>${esc(bal)}</b></div>
      <div>Signed</div><div>${delegated ? 'an EIP-7702 delegation (its code starts with 0xef0100)' : `${nonce} transaction${nonce === 1 ? '' : 's'}`}</div>
    </div>
    The key is on chain, but no explorer API returned one of its transactions here. Paste any transaction hash
    it sent to see the key itself.</div>`;
}

async function inspect(raw) {
  const out = $('#inspect-out');
  const st = $('#inspect-status');
  const v = raw.trim();
  out.innerHTML = '';
  try {
    if (isHash(v)) {
      status(st, 'Fetching the transaction and recovering its signer…', 'busy');
      await renderTxExposure(out, v);
      setPipeline('exposed');
      status(st, '');
    } else if (isAddress(v, { strict: false })) {
      status(st, 'Reading the account…', 'busy');
      await inspectAddress(getAddress(v), out, st);
    } else {
      status(st, 'Enter a 32-byte transaction hash or a 20-byte address.', 'err');
    }
  } catch (e) {
    const notFound = /could not be found|not found/i.test(errMsg(e));
    status(st, notFound ? `Not found on ${esc(net().name)}. Pick the right network in the header.` : esc(errMsg(e)), 'err');
  }
}

async function randomTx() {
  const st = $('#inspect-status');
  status(st, 'Loading the latest block…', 'busy');
  try {
    const block = await publicClient().getBlock({ blockTag: 'latest', includeTransactions: true });
    const txs = block.transactions.filter((t) => SIGNED_TYPES.has(t.type));
    if (!txs.length) throw new Error('The latest block has no user transactions. Try again in a few seconds.');
    const tx = txs[Math.floor(Math.random() * txs.length)];
    $('#inspect-input').value = tx.hash;
    await inspect(tx.hash);
  } catch (e) {
    status(st, esc(errMsg(e)), 'err');
  }
}

const multicallAbi = parseAbi(['function getEthBalance(address) view returns (uint256)']);

async function scan() {
  const out = $('#scan-out');
  out.innerHTML = '<div class="status busy">Scanning…</div>';
  try {
    const client = publicClient();
    const block = await client.getBlock({ blockTag: 'latest', includeTransactions: true });
    const senders = [...new Set(block.transactions.filter((t) => SIGNED_TYPES.has(t.type)).map((t) => t.from))];
    let balances;
    const mc = client.chain.contracts?.multicall3?.address;
    if (mc) {
      const res = await client.multicall({
        contracts: senders.map((a) => ({ address: mc, abi: multicallAbi, functionName: 'getEthBalance', args: [a] })),
        allowFailure: true,
      });
      balances = res.map((r) => (r.status === 'success' ? r.result : 0n));
    } else {
      balances = await Promise.all(senders.map((a) => client.getBalance({ address: a })));
    }
    const rows = senders.map((a, i) => ({ a, b: balances[i] })).sort((x, y) => (y.b > x.b ? 1 : -1));
    const total = rows.reduce((s, r) => s + r.b, 0n);
    const fmt = (w) => Number(formatEther(w)).toLocaleString(undefined, { maximumFractionDigits: 2 });
    out.innerHTML = `
      <div class="scan-stats">
        <div class="stat"><b>${block.transactions.length}</b><span>transactions in block ${block.number}</span></div>
        <div class="stat"><b>${senders.length}</b><span>accounts whose public key is now on chain</span></div>
        <div class="stat"><b>${fmt(total)} ${net().symbol}</b><span>held by those accounts right now, native coin only</span></div>
      </div>
      <h3>Largest balances among this block's signers</h3>
      <div class="kv">${rows.slice(0, 5).map((r) => `<div class="mono">${fmt(r.b)} ${net().symbol}</div>
        <div class="mono small"><a href="#" data-inspect="${r.a}">${r.a}</a></div>`).join('')}</div>
      <p class="dim small">Tokens, NFTs and positions held by these accounts are exposed too and are not counted here.</p>`;
    $$('[data-inspect]', out).forEach((a) => (a.onclick = (e) => {
      e.preventDefault();
      $('#inspect-input').value = a.dataset.inspect;
      inspect(a.dataset.inspect);
      $('#inspect-input').scrollIntoView({ behavior: 'smooth', block: 'center' });
    }));
  } catch (e) {
    out.innerHTML = `<div class="status err">${esc(errMsg(e))}</div>`;
  }
}

export function initThreat() {
  setPipeline('hidden');
  $$('[data-pipe]').forEach((b) => (b.onclick = () => setPipeline(b.dataset.pipe)));
  $('#inspect-btn').onclick = () => inspect($('#inspect-input').value);
  $('#inspect-input').onkeydown = (e) => { if (e.key === 'Enter') inspect(e.target.value); };
  $('#inspect-random').onclick = randomTx;
  $('#scan-btn').onclick = scan;
  $('#inspect-me').onclick = () => {
    if (!state.account) return status($('#inspect-status'), 'Connect a wallet in the header first.', 'err');
    $('#inspect-input').value = state.account;
    inspect(state.account);
  };
  onChange(() => { $('#scan-out').innerHTML = ''; });
}
