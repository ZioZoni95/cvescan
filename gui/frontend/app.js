'use strict';
// Frontend di cvescan: i metodi Go sono esposti da Wails in window.go.gui.App (ognuno restituisce una Promise).
const A = () => window.go.gui.App;
const HOST = 'questo-pc'; // scan.Host
const $ = (id) => document.getElementById(id);
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const SEVLBL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', UNKNOWN: 'Unknown' };
const imgLabel = (i) => (i === HOST ? 'Questo PC' : i);

const S = {
  news: null, nsource: '', nmine: false, nq: '', nrows: [], nbusy: false, byCve: {},
  view: 'over', ov: null, sum: null, sumSig: '', dashSig: '',
  iq: '', ifilter: 'all', isort: { k: 'risk', asc: false },
  sel: '', detail: null, detSig: '',
  sevf: '', fixonly: false, showacc: false, fix: {}, vq: '', tab: 'vulns', vsort: { k: 'sev', asc: false }, rows: [], open: -1, shown: 200,
};

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const norm = (s) => s.replace(/\s+/g, ' ').trim();
const num = (n) => (n ? `<span class="cnt">${n}</span>` : '<span class="n0">–</span>');

function rel(t) {
  if (!t) return '';
  const d = (Date.now() - new Date(t.replace(' ', 'T')).getTime()) / 1000;
  if (isNaN(d)) return t;
  if (d < 60) return 'adesso';
  if (d < 3600) return `${Math.floor(d / 60)} min fa`;
  if (d < 86400) return `${Math.floor(d / 3600)} h fa`;
  return `${Math.floor(d / 86400)} g fa`;
}

function toast(msg, err) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.textContent = msg;
  $('toasts').appendChild(t);
  setTimeout(() => t.remove(), err ? 6000 : 3000);
}

async function call(fn, ...args) {
  try { return await A()[fn](...args); } catch (e) { toast(String(e), true); throw e; }
}

/* ---------- barra superiore ---------- */

function renderTop() {
  const o = S.ov;
  let t = `${o.scanned}/${o.total} scansionate`;
  if (o.running) t += ` · ${o.running} in corso`;
  if (o.stale) t += ` · ${o.stale} obsolete`;
  $('topstats').textContent = t;
  const host = S.view === 'detail' && S.sel === HOST;
  $('crumbs').innerHTML = S.view === 'detail' && !host ? `<i>/</i><b>${esc(S.sel)}</b>` : '';
  const pc = o.images.find((r) => r.name === HOST);
  $('nav-host').hidden = !pc;
  $('nav-host').classList.toggle('on', host);
  $('hostcount').textContent = pc?.fixable || '';
  $('nav-over').classList.toggle('on', S.view === 'over');
  $('nav-dash').classList.toggle('on', S.view === 'dash' || (S.view === 'detail' && !host));
  $('nav-fixed').classList.toggle('on', S.view === 'fixed');
  $('fixedcount').textContent = fixedImages().length || '';
  $('nav-news').classList.toggle('on', S.view === 'news');
}

/* ---------- dashboard ---------- */

const RISK = (r) => (r.state === 'done' || r.stale ? 0 : 1);
const ISORT = {
  name: (a, b) => a.name.localeCompare(b.name),
  risk: (a, b) => RISK(b) - RISK(a) || SEVS.reduce((acc, s) => acc || (a.sev[s] || 0) - (b.sev[s] || 0), 0) || b.name.localeCompare(a.name),
  crit: (a, b) => (a.sev.CRITICAL || 0) - (b.sev.CRITICAL || 0),
  high: (a, b) => (a.sev.HIGH || 0) - (b.sev.HIGH || 0),
  med: (a, b) => (a.sev.MEDIUM || 0) - (b.sev.MEDIUM || 0),
  low: (a, b) => (a.sev.LOW || 0) - (b.sev.LOW || 0),
  time: (a, b) => (a.time || '').localeCompare(b.time || ''),
};
const IFILTERS = [
  ['all', 'Tutte', () => true],
  ['risk', 'Critical / High', (r) => (r.sev.CRITICAL || 0) + (r.sev.HIGH || 0) > 0],
  ['fixed', 'Corrette', (r) => /-(patched|cvefix)$/.test(r.name)],
  ['todo', 'Da scansionare', (r) => r.state === 'new' || r.stale],
  ['err', 'Errori', (r) => r.state === 'error'],
];

function renderDash() {
  const o = { images: S.ov.images.filter((r) => r.name !== HOST) };
  const sig = JSON.stringify([o, S.iq, S.ifilter, S.isort]);
  if (sig === S.dashSig) return;
  S.dashSig = sig;

  $('ifilter').innerHTML = IFILTERS.map(([k, l, f]) =>
    `<button data-f="${k}" class="${S.ifilter === k ? 'on' : ''}">${l} <span class="n">${o.images.filter(f).length}</span></button>`).join('');

  const q = S.iq.toLowerCase();
  const f = IFILTERS.find((x) => x[0] === S.ifilter)[2];
  const rows = o.images.filter((r) => f(r) && (!q || r.name.toLowerCase().includes(q)));
  const cmp = ISORT[S.isort.k];
  rows.sort((a, b) => (S.isort.asc ? cmp(a, b) : -cmp(a, b)));
  $('icount').textContent = `${rows.length} immagini`;

  const th = (k, label, cls = '') => {
    const on = S.isort.k === k;
    return `<th data-k="${k}" class="sort ${cls} ${on ? 'on' : ''} ${on && S.isort.asc ? 'asc' : ''}">${label}</th>`;
  };
  let h = `<colgroup><col><col style="width:150px"><col style="width:76px"><col style="width:76px"><col style="width:76px"><col style="width:76px">
    <col style="width:170px"><col style="width:120px"></colgroup>
    <thead><tr>${th('name', 'Immagine')}${th('risk', 'Distribuzione')}${th('crit', 'Critical', 'num')}${th('high', 'High', 'num')}
    ${th('med', 'Medium', 'num')}${th('low', 'Low', 'num')}${th('time', 'Ultima scansione')}<th></th></tr></thead><tbody>`;
  for (const r of rows) {
    const total = SEVS.reduce((a, s) => a + (r.sev[s] || 0), 0);
    let distr = '<span class="n0">–</span>';
    if (r.state === 'done' || (r.time && r.state !== 'error')) {
      distr = total ? `<div class="distr">${SEVS.map((s) => r.sev[s] ? `<i class="b-${s}" style="width:${(r.sev[s] / total) * 100}%"></i>` : '').join('')}</div>`
        : '<div class="distr"><i class="b-OK" style="width:100%"></i></div>';
    }
    let st = `<span class="state">${rel(r.time) || '<span class="n0">mai</span>'}</span>`;
    if (r.state === 'scanning') st = `<span class="state"><span class="spin"></span>${esc(r.status || 'in coda')}</span>`;
    else if (r.state === 'error') st = `<span class="state err" title="${esc(r.error)}">Errore</span>`;
    else if (r.stale) st = `<span class="state stale" title="Immagine ricostruita dopo la scansione">↻ obsoleta</span>`;
    const act = r.state === 'scanning' ? '' : `<button class="btn small ghost rowact" data-scan="${esc(r.name)}">${r.state === 'new' ? 'Scansiona' : 'Riscansiona'}</button>`;
    h += `<tr data-img="${esc(r.name)}"><td class="stack"><div class="name">${esc(r.short)}</div><div class="sub">${esc(r.repo || 'locale')}</div></td>
      <td>${distr}</td><td class="num c-CRITICAL">${num(r.sev.CRITICAL)}</td><td class="num c-HIGH">${num(r.sev.HIGH)}</td>
      <td class="num c-MEDIUM">${num(r.sev.MEDIUM)}</td><td class="num c-LOW">${num(r.sev.LOW)}</td><td>${st}</td><td class="num">${act}</td></tr>`;
  }
  if (!rows.length) h += `<tr><td colspan="8" class="muted" style="text-align:center;height:120px">Nessuna immagine corrisponde ai filtri</td></tr>`;
  $('itable').innerHTML = h + '</tbody>';
}

$('itable').addEventListener('click', (e) => {
  const sc = e.target.closest('[data-scan]');
  if (sc) { e.stopPropagation(); call('Scan', sc.dataset.scan).then(poll); return; }
  const th = e.target.closest('th[data-k]');
  if (th) {
    const k = th.dataset.k;
    S.isort = S.isort.k === k ? { k, asc: !S.isort.asc } : { k, asc: k === 'name' };
    return renderDash();
  }
  const tr = e.target.closest('tr[data-img]');
  if (tr) showDetail(tr.dataset.img);
});
$('ifilter').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-f]');
  if (b) { S.ifilter = b.dataset.f; renderDash(); }
});
$('iq').addEventListener('input', (e) => { S.iq = e.target.value; renderDash(); });

/* ---------- dettaglio immagine ---------- */

const VIEWS = ['over', 'dash', 'detail', 'fixed', 'news'];
function switchView(view) {
  S.view = view;
  closeDrawer();
  for (const v of VIEWS) $(v).hidden = v !== view;
}

function showDash() {
  switchView('dash');
  S.dashSig = '';
  renderTop(); renderDash();
}

async function showDetail(name) {
  const host = name === HOST;
  switchView('detail'); S.sel = name; S.detSig = ''; S.sevf = ''; S.vq = ''; S.fixonly = false; S.showacc = false; S.open = -1; S.shown = 200;
  $('vq').value = ''; $('fixonly').checked = false; $('showacc').checked = false;
  $('fixdir').value = '';
  $('hostfix').hidden = !host;
  $('fixgrid').hidden = host;
  $('back').hidden = host;
  if (!host) suggestDir(name);
  document.querySelector('.tabs [data-tab="vulns"]').click();
  renderTop();
  await loadDetail();
  renderFix();
  if (S.fix.image === name) document.querySelector('.tabs [data-tab="plan"]').click();
}

async function loadDetail() {
  const d = await A().Image(S.sel);
  S.detail = d;
  S.detSig = [d.state, d.time, d.status, d.stale, d.error].join('|');
  renderDetail();
}

function renderDetail() {
  const d = S.detail;
  const host = d.name === HOST;
  $('dname').textContent = host ? 'Questo PC' : d.short;
  $('drepo').textContent = host ? 'pacchetti apt, Python, npm e programmi Go' : d.repo || 'immagine locale';
  $('dstale').hidden = !d.stale || host;
  $('hoststale').hidden = !d.stale || !host;
  $('rescan').disabled = d.state === 'scanning';
  $('rescan').querySelector('span').textContent = d.state === 'new' ? 'Scansiona' : 'Riscansiona';
  $('export').disabled = $('copyplan').disabled = !d.time;

  const chip = (l, v) => `<span class="chip">${l} <b>${esc(v)}</b></span>`;
  $('dmeta').innerHTML = d.time ? [
    chip('Sistema', d.info.os), host && d.kernel ? chip('Kernel in uso', d.kernel) : '', chip('Ecosistemi', (d.info.ecosystems || []).join(', ') || '–'),
    chip('Pacchetti', d.info.packages), chip('CVE', d.cves), chip('Con fix', d.fixable),
    `<span class="chip" title="Occorrenze per pacchetto binario: è il numero mostrato da Harbor/Trivy">Occorrenze <b>${d.occurrences}</b></span>`,
    chip('Scansione', rel(d.time)),
    d.vulns.some((v) => v.ignored) ? chip('Accettate', new Set(d.vulns.filter((v) => v.ignored).map((v) => v.id)).size) : '',
  ].join('') : '';

  const empty = $('dempty');
  empty.hidden = true; $('dbody').hidden = false;
  if (d.state === 'scanning' || d.state === 'error' || !d.time) {
    $('dbody').hidden = true; empty.hidden = false;
    if (d.state === 'scanning') {
      empty.innerHTML = `<h2>Scansione in corso</h2><p>${esc(d.status || 'In coda…')}</p><div class="progress"></div>`;
    } else if (d.state === 'error') {
      empty.innerHTML = `<h2>Scansione non riuscita</h2><p>${esc(d.error)}</p><button class="btn primary" data-act="scan">Riprova</button>`;
    } else {
      empty.innerHTML = `<h2>${host ? 'PC non ancora controllato' : 'Immagine non ancora analizzata'}</h2><p>${host ? 'cvescan legge l\'elenco dei pacchetti installati e lo confronta con il database OSV.dev: invia solo nomi e versioni.' : 'cvescan estrae i pacchetti di sistema e i binari Go dall\'immagine e li confronta con il database OSV.dev.'}</p>
        <button class="btn primary" data-act="scan">Scansiona ora</button>`;
    }
    return;
  }

  $('plan').innerHTML = d.plan.map((l) => (l.startsWith('#') ? `<span class="cm">${esc(l)}</span>` : esc(l))).join('\n');
  $('patchtag').textContent = d.patchTag;
  renderProposal();
  $('fixcount').textContent = d.fixable;
  $('fixcall').hidden = !d.fixable || S.tab === 'plan';
  $('fixcalltext').innerHTML = `<b>${d.fixable} CVE su ${d.cves} hanno una versione corretta.</b> <span class="muted">${host ? 'Vedi quali pacchetti cambiano prima di confermare.' : 'Vedi il diff prima di modificare qualsiasi cosa.'}</span>`;
  $('plansum').textContent = `${d.fixable} CVE correggibili su ${d.cves}`;
  renderVulns();
}

const VSORT = {
  sev: (a, b) => SEVS.indexOf(b.sev) - SEVS.indexOf(a.sev) || (a.score || 0) - (b.score || 0),
  id: (a, b) => a.id.localeCompare(b.id),
  pkg: (a, b) => a.pkg.localeCompare(b.pkg),
  cvss: (a, b) => (a.score || 0) - (b.score || 0),
};

function renderVulns() {
  const d = S.detail;
  const accepted = d.vulns.filter((v) => v.ignored).length;
  const base = d.vulns.filter((v) => S.showacc || !v.ignored);
  $('acccount').textContent = accepted;
  const counts = {};
  for (const v of base) counts[v.sev] = (counts[v.sev] || 0) + 1;
  $('sevf').innerHTML = `<button data-s="" class="${S.sevf === '' ? 'on' : ''}">Tutte <span class="n">${base.length}</span></button>` +
    SEVS.map((s) => `<button data-s="${s}" class="${S.sevf === s ? 'on' : ''} ${counts[s] ? '' : 'zero'}"><span class="dot b-${s}"></span>${SEVLBL[s]} <span class="n">${counts[s] || 0}</span></button>`).join('');

  const q = S.vq.toLowerCase();
  S.rows = base.filter((v) => (!S.sevf || v.sev === S.sevf) && (!S.fixonly || v.fixed) &&
    (!q || [v.id, v.pkg, v.summary, ...(v.aliases || [])].join(' ').toLowerCase().includes(q)));
  const cmp = VSORT[S.vsort.k];
  S.rows.sort((a, b) => (S.vsort.asc ? cmp(a, b) : -cmp(a, b)) || a.id.localeCompare(b.id));
  $('tcount').textContent = S.rows.length;

  const th = (k, label, cls = '') => {
    const on = S.vsort.k === k;
    return `<th data-k="${k}" class="sort ${cls} ${on ? 'on' : ''} ${on && S.vsort.asc ? 'asc' : ''}">${label}</th>`;
  };
  let h = `<colgroup><col style="width:112px"><col style="width:210px"><col style="width:20%"><col style="width:15%"><col style="width:13%">
    <col style="width:70px"><col></colgroup><thead><tr>${th('sev', 'Severità')}${th('id', 'ID')}${th('pkg', 'Pacchetto')}
    <th>Installata</th><th>Fix</th>${th('cvss', 'CVSS', 'num')}<th>Descrizione</th></tr></thead><tbody>`;
  // il resto si aggiunge scorrendo: migliaia di righe insieme bloccano la webview
  S.rows.slice(0, S.shown).forEach((v, i) => {
    h += `<tr data-i="${i}" class="${i === S.open ? 'sel' : ''} ${v.ignored ? 'acc' : ''}"><td><span class="sev-badge sev-${v.sev}">${SEVLBL[v.sev]}</span></td>
      <td class="mono" title="${esc(v.id)}">${esc(v.id)}${bulletinTag(v)}</td><td title="${esc(v.pkg)}">${esc(v.pkg)}</td><td class="ver" title="${esc(v.ver)}">${esc(v.ver)}${kernelTag(v.pkg, v.ver)}</td>
      <td>${v.fixed ? `<span class="fixed">${esc(v.fixed)}</span>` : '<span class="n0">nessuno</span>'}</td>
      <td class="num">${v.score ? v.score.toFixed(1) : '<span class="n0">–</span>'}</td><td class="muted" title="${esc(v.summary)}">${esc(v.summary)}</td></tr>`;
  });
  if (!S.rows.length) {
    h += `<tr><td colspan="7" class="muted" style="text-align:center;height:120px">${d.vulns.length ? 'Nessuna vulnerabilità corrisponde ai filtri' : 'Nessuna vulnerabilità trovata 🎉'}</td></tr>`;
  }
  $('vtable').innerHTML = h + '</tbody>';
}

$('vtable').parentElement.addEventListener('scroll', (e) => {
  const el = e.target;
  if (S.shown >= S.rows.length || el.scrollTop + el.clientHeight < el.scrollHeight - 600) return;
  S.shown += 200;
  renderVulns();
});

$('vtable').addEventListener('click', (e) => {
  const th = e.target.closest('th[data-k]');
  if (th) {
    const k = th.dataset.k;
    S.vsort = S.vsort.k === k ? { k, asc: !S.vsort.asc } : { k, asc: k === 'id' || k === 'pkg' };
    S.open = -1; closeDrawer();
    return renderVulns();
  }
  const tr = e.target.closest('tr[data-i]');
  if (tr) openDrawer(+tr.dataset.i);
});
$('sevf').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-s]');
  if (b) { S.sevf = b.dataset.s; closeDrawer(); renderVulns(); }
});
$('fixonly').addEventListener('change', (e) => { S.fixonly = e.target.checked; closeDrawer(); renderVulns(); });
$('showacc').addEventListener('change', (e) => { S.showacc = e.target.checked; closeDrawer(); renderVulns(); });
$('vq').addEventListener('input', (e) => { S.vq = e.target.value; closeDrawer(); renderVulns(); });
document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => {
  S.tab = b.dataset.tab;
  $('fixcall').hidden = S.tab === 'plan' || !S.detail?.fixable;
  document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('on', x === b));
  $('tab-vulns').hidden = S.tab !== 'vulns';
  $('tab-plan').hidden = S.tab !== 'plan';
  closeDrawer();
}));

function goFix() {
  closeDrawer();
  document.querySelector('.tabs [data-tab="plan"]').click();
}
$('fixcall').addEventListener('click', (e) => { if (e.target.closest('[data-act="gofix"]')) goFix(); });

/* ---------- pannello CVE ---------- */

async function openDrawer(i) {
  const v = S.rows[i];
  if (!v) return;
  S.open = i;
  if (i >= S.shown) { S.shown = i + 100; renderVulns(); }
  if (!v.full) { // descrizione e riferimenti arrivano solo quando servono
    try {
      const d = await A().Vuln(S.sel, v.id, v.pkg, v.ver);
      Object.assign(v, { summary: d.summary, details: d.details, refs: d.refs, full: true });
    } catch (e) { toast(String(e), true); }
    if (S.open !== i || S.rows[i] !== v) return;
  }
  document.querySelectorAll('#vtable tr.sel').forEach((t) => t.classList.remove('sel'));
  const tr = document.querySelector(`#vtable tr[data-i="${i}"]`);
  if (tr) { tr.classList.add('sel'); tr.scrollIntoView({ block: 'nearest' }); }
  const refs = (v.refs || []).filter((r) => /^https?:\/\//.test(r));
  const text = v.details || v.summary || 'Nessuna descrizione.';
  $('drawer').innerHTML = `<header><div style="flex:1;min-width:0">
      <span class="sev-badge sev-${v.sev}">${SEVLBL[v.sev]}${v.score ? ` · ${v.score.toFixed(1)}` : ''}</span><h2>${esc(v.id)}</h2></div>
      <button class="btn icon ghost" data-act="close" title="Chiudi (Esc)"><svg viewBox="0 0 16 16"><path d="M4 4l8 8M12 4l-8 8"/></svg></button></header>
    <div class="body">
      <dl class="fields">
        <dt>Pacchetto</dt><dd class="mono">${esc(v.pkg)}</dd>
        <dt>Ecosistema</dt><dd>${esc(v.eco)}</dd>
        <dt>Installata</dt><dd class="mono">${esc(v.ver)}${kernelTag(v.pkg, v.ver)}</dd>
        <dt>Fix</dt><dd>${v.fixed ? `<span class="fixed">${esc(v.fixed)}</span>` : '<span class="muted">nessuna versione corretta disponibile</span>'}</dd>
        ${(v.aliases || []).length ? `<dt>Alias</dt><dd class="tags">${v.aliases.map((a) => `<span>${esc(a)}</span>`).join('')}</dd>` : ''}
      </dl>
      ${v.fixed && !v.ignored ? '<div><button class="btn primary" data-act="gofix">Correggi</button> <span class="muted">la correzione riguarda tutte le CVE correggibili</span></div>' : ''}
      <div><h3>${v.ignored ? 'Accettata' : 'Accetta il rischio'}</h3>${v.ignored ? `<div class="accept">
          <div class="desc">${esc(v.ignored.reason)}</div>
          <div class="muted">${v.ignored.repo ? esc(v.ignored.repo) : 'tutte le immagini'} · dal ${esc(v.ignored.added)}${v.ignored.until ? ` · scade il ${esc(v.ignored.until)}` : ' · senza scadenza'}</div>
          <button class="btn" data-act="unaccept">Ripristina</button></div>` : `<div class="accept">
          <textarea class="field" id="reason" placeholder="Motivo (obbligatorio): perché non ti riguarda o la accetti" aria-label="Motivo"></textarea>
          <label class="muted">Scadenza (facoltativa) <input type="date" class="field" id="until"></label>
          <label class="muted"><input type="checkbox" id="everywhere"> Vale ovunque, non solo per ${esc(imgLabel(S.detail.imageRepo))}</label>
          <button class="btn" data-act="accept">Accetta</button></div>`}</div>
      ${v.summary && v.details && !norm(v.details).startsWith(norm(v.summary).slice(0, 80)) ? `<div><h3>Sintesi</h3><div class="desc">${esc(v.summary)}</div></div>` : ''}
      <div><h3>Descrizione</h3><div class="desc">${esc(text)}</div></div>
      ${bulletinsOf(v).length ? `<div><h3>Nei bollettini</h3><ul class="refs">${bulletinsOf(v).map((b) => `<li>${esc(b.source)}${b.poc ? '<span class="tag poc">il bollettino segnala un PoC</span>' : ''} <a data-url="${esc(b.url)}">${esc(b.title)}</a></li>`).join('')}</ul></div>` : ''}
      <div><h3>Trovato in</h3><ul class="where">${(v.where || []).map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>
      ${refs.length ? `<div><h3>Riferimenti</h3><ul class="refs">${refs.map((r) => `<li><a data-url="${esc(r)}">${esc(r)}</a></li>`).join('')}</ul></div>` : ''}
    </div>`;
  $('drawer').hidden = false;
  $('scrim').hidden = false;
}

function closeDrawer() {
  S.open = -1;
  $('drawer').hidden = true;
  $('scrim').hidden = true;
  document.querySelectorAll('#vtable tr.sel').forEach((t) => t.classList.remove('sel'));
}

$('drawer').addEventListener('click', (e) => {
  if (e.target.closest('[data-act="close"]')) return closeDrawer();
  if (e.target.closest('[data-act="gofix"]')) return goFix();
  const img = e.target.closest('a[data-img]');
  if (img) return showDetail(img.dataset.img);
  const v = S.rows[S.open];
  if (e.target.closest('[data-act="accept"]')) {
    return changeAccept('Accept', v.id, S.sel, $('reason').value, $('until').value, $('everywhere').checked);
  }
  if (e.target.closest('[data-act="unaccept"]')) return changeAccept('Unaccept', v.ignored.id, v.ignored.repo || '');
  const a = e.target.closest('a[data-url]');
  if (a) A().OpenURL(a.dataset.url);
});
$('scrim').addEventListener('click', closeDrawer);

async function changeAccept(fn, ...args) {
  await call(fn, ...args);
  closeDrawer();
  await loadDetail();
  poll();
}

/* ---------- risolvi ---------- */

// sul PC ogni riga si può correggere da sola: apt con anteprima e conferma, npm e Python copiando il comando
const shq = (s) => `'${s.replaceAll("'", "'\\''")}'`;
function rowAction(g) {
  if (g.kind === 'os') return `<button class="btn small job" data-one="${esc(g.pkg)}" title="Mostra cosa cambierebbe solo per questo pacchetto">Aggiorna</button>`;
  if ((g.kind !== 'npm' && g.kind !== 'PyPI') || !/^[0-9][\w.+!-]*$/.test(g.fixed)) return '';
  const cmd = [...g.bins].map((d) => (g.kind === 'npm' ? `(cd ${shq(d)} && npm update ${g.pkg})` : `${shq(`${d}/bin/pip`)} install ${shq(`${g.pkg}>=${g.fixed}`)}`)).join('\n');
  return `<button class="btn small" data-cmd="${esc(cmd)}" title="${esc(cmd)}">Copia comando</button>`;
}

// sul PC possono essere installati più kernel: si dice quale sta girando (7.0.0-48-generic -> versione 7.0.0-48.x)
function kernelTag(pkg, ver) {
  const running = S.detail?.kernel?.replace(/-[a-z]+$/, '');
  if (!running || pkg !== 'linux') return '';
  return ver.startsWith(running + '.') ? '<span class="tag">in uso</span>' : '<span class="tag">non in uso</span>';
}

// raggruppa le CVE correggibili per ciò che va aggiornato
function renderProposal() {
  const d = S.detail;
  const groups = new Map();
  for (const v of d.vulns) {
    if (!v.fixed || v.ignored) continue;
    const kind = v.eco === 'npm' || v.eco === 'PyPI' ? v.eco : v.eco !== 'Go' ? 'os' : v.pkg === 'stdlib' ? 'std' : 'mod';
    const k = `${kind}|${v.pkg}|${v.ver}`;
    const g = groups.get(k) || { kind, pkg: v.pkg, ver: v.ver, fixed: v.fixed, ids: new Set(), worst: 4, bins: new Set() };
    v.where.forEach((w) => g.bins.add(w));
    // confronto numerico approssimato, solo per mostrare la versione: l'upgrade vero lo decide apt/apk/go
    if (v.fixed.localeCompare(g.fixed, undefined, { numeric: true }) > 0) g.fixed = v.fixed;
    g.ids.add(v.id);
    g.worst = Math.min(g.worst, SEVS.indexOf(v.sev));
    groups.set(k, g);
  }
  const rows = [...groups.values()].sort((a, b) => a.worst - b.worst || b.ids.size - a.ids.size);
  const os = rows.filter((g) => g.kind === 'os').length;
  $('patchn').textContent = os === 1 ? '1 pacchetto di sistema' : `${os} pacchetti di sistema`;
  $('patch').hidden = !os;
  const rest = d.cves - d.fixable;
  const label = { os: 'Pacchetto di sistema', std: 'Toolchain Go', mod: 'Modulo Go', npm: 'npm', PyPI: 'Python' };
  $('proposal').innerHTML = rows.length ? `<h3>${d.name === HOST ? `Da dove vengono le ${d.fixable} CVE correggibili (su ${d.cves})` : `Cosa propongo: ${rows.length} aggiornamenti risolvono ${d.fixable} CVE su ${d.cves}`}</h3>
    ${rest ? `<p class="muted">Le altre ${rest} non hanno ancora una versione corretta: restano, puoi solo accettarle.</p>` : ''}
    <div class="proptable"><table class="grid"><colgroup><col style="width:170px"><col><col style="width:22%"><col style="width:22%"><col style="width:120px"><col style="width:110px">${d.name === HOST ? '<col style="width:160px">' : ''}</colgroup>
    <thead><tr><th>Tipo</th><th>Cosa aggiornare</th><th>Ora hai</th><th>Serve almeno</th><th class="num">CVE risolte</th><th>La peggiore</th>${d.name === HOST ? '<th></th>' : ''}</tr></thead>
    <tbody>${rows.map((g) => `<tr><td class="muted">${label[g.kind]}</td><td title="${esc([...g.bins].join(', '))}">${g.kind === 'std' ? 'Go (libreria standard)' : esc(g.pkg)}${
      g.kind === 'os' && !g.bins.has(g.pkg) ? ` <span class="muted">(${esc([...g.bins][0])}${g.bins.size > 1 ? ` +${g.bins.size - 1}` : ''})</span>` : ''}</td>
      <td class="ver" title="${esc(g.ver)}">${esc(g.ver)}${kernelTag(g.pkg, g.ver)}</td><td><span class="fixed" title="${esc(g.fixed)}">${esc(g.fixed)}</span></td><td class="num">${g.ids.size}</td>
      <td><span class="sev-badge sev-${SEVS[g.worst]}">${SEVLBL[SEVS[g.worst]]}</span></td>${d.name === HOST ? `<td class="num">${rowAction(g)}</td>` : ''}</tr>`).join('')}</tbody></table></div>`
    : '<h3>Niente da correggere</h3><p class="muted">Nessuna CVE ha ancora una versione corretta.</p>';
}

// diff leggibile: una riga per riga di file, senza intestazioni ---/+++
function diffHtml(d) {
  return d.replace(/\n$/, '').split('\n').slice(2).map((l) => {
    if (l.startsWith('@@')) return `<div class="dl hunk">… dalla riga ${esc((l.match(/\+(\d+)/) || [])[1] || '?')}</div>`;
    const c = l.startsWith('+') ? 'add' : l.startsWith('-') ? 'del' : '';
    return `<div class="dl ${c}"><i>${c ? l[0] : ''}</i><span>${esc(l.slice(1)) || ' '}</span></div>`;
  }).join('');
}

// frasi in italiano su cosa fa la modifica a un file
function explain(c) {
  const lines = c.diff.split('\n').slice(2);
  const added = lines.filter((l) => l.startsWith('+')).map((l) => l.slice(1).trim());
  const removed = lines.filter((l) => l.startsWith('-')).map((l) => l.slice(1).trim());
  const out = [];
  if (c.path.endsWith('go.sum')) return ['Impronte di controllo delle nuove versioni, generate da Go: non serve leggerle.'];
  if (c.path.endsWith('go.mod')) {
    const parse = (ls) => new Map(ls.map((l) => l.replace(/^require /, '').match(/^(\S+) (v\S+)/)).filter(Boolean).map((m) => [m[1], m[2]]));
    const old = parse(removed);
    for (const [m, v] of parse(added)) out.push(old.has(m) ? `${m}: da ${old.get(m)} a ${v}` : `aggiunge ${m} ${v}`);
    const tc = added.find((l) => l.startsWith('toolchain '));
    if (tc) out.unshift(`compila con ${tc.replace('toolchain go', 'Go ')}`);
  } else {
    for (const l of added) {
      const run = l.match(/^RUN (?:apt-get update && apt-get install -y --only-upgrade|apk upgrade --no-cache) (.+?)(?: && rm .*)?$/);
      if (run) out.push(`Aggiunge un passo di build che aggiorna ${run[1].split(' ').length} pacchetti di sistema: ${run[1].split(' ').join(', ')}.`);
      const from = l.match(/^FROM (\S+)/i);
      const was = removed.find((r) => /^FROM /i.test(r));
      if (from && was) out.push(`Cambia l'immagine base: da ${was.split(/\s+/)[1]} a ${from[1]}.`);
    }
  }
  return out.length ? out : [`${added.length} righe aggiunte, ${removed.length} tolte.`];
}

const STEPS = {
  hostpreview: [['Chiedo ad apt cosa cambierebbe', /./]],
  hostupdate: [['Scarico l\'elenco dei pacchetti (serve la password)', /./]],
  hostremove: [['Rimuovo il vecchio kernel (serve la password)', /./], ['Riscansiono il PC', /^Leggo/], ['Confronto prima e dopo', /interrogo OSV|vulnerabilità, scarico/]],
  hostapply: [['Aggiorno i pacchetti (serve la password)', /./], ['Riscansiono il PC', /^Leggo/], ['Confronto prima e dopo', /interrogo OSV|vulnerabilità, scarico/]],
  base: [['Cerco le righe FROM e preparo le modifiche', /./]],
  preview: [['Copio il progetto', /Copio/], ['Calcolo le versioni da aggiornare', /^\$ go /]],
  patch: [['Costruisco la copia corretta (apt/apk scaricano i pacchetti)', /^\$ docker build/], ['Scansiono la nuova immagine', /^Estraggo/], ['Confronto prima e dopo', /interrogo OSV|vulnerabilità, scarico/]],
  apply: [['Scrivo le modifiche nei tuoi file', /./]],
  rebuild: [['Scrivo le modifiche nei tuoi file', /^$/], ['Ricostruisco l\'immagine', /^\$ docker build/], ['Scansiono la nuova immagine', /^Estraggo/], ['Confronto prima e dopo', /interrogo OSV|vulnerabilità, scarico/]],
};
const elapsed = (t, end = Date.now()) => { const s = Math.round((end - t) / 1000); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };

function deltaHtml(d) {
  const pkgs = Object.entries(d.newByPkg).sort((a, b) => b[1] - a[1]);
  const box = (a, b, label) => `<div class="delta"><span>${a}<small>${label} prima</small></span><b>→</b><span>${b}<small>${label} dopo</small></span></div>`;
  return `<div class="deltas">${box(d.fixableBefore, d.fixableAfter, 'CVE correggibili')}${box(d.before, d.after, 'CVE totali')}</div>
    <div><b class="c-ok">${d.fixed.length}</b> CVE risolte${d.fixableAfter ? `. Ne restano ${d.fixableAfter} correggibili (aprile la nuova immagine per vedere quali)` : ', non resta nulla di correggibile'}.</div>
    ${d.new.length ? `<div class="banner">${d.new.length} CVE compaiono solo con le versioni nuove: ${pkgs.slice(0, 4).map(([p, n]) => `${n} in ${esc(p)}`).join(', ')}${pkgs.length > 4 ? ', …' : ''}.
      ${d.newFixable ? `${d.newFixable} hanno già una correzione.` : 'Nessuna ha ancora una correzione.'}${d.newByPkg.linux ? ' «linux» sono gli header del kernel usati per compilare, non un kernel in esecuzione.' : ''}</div>
      <details><summary>Elenco delle CVE nuove</summary><div class="idlist mono">${d.new.map(esc).join(', ')}</div></details>` : ''}
    <div class="dirrow"><button class="btn primary" data-act="open" data-img="${esc(d.image)}">Apri la nuova immagine</button>
      <button class="btn" data-act="copyrun" data-img="${esc(d.image)}">Copia il comando per provarla</button></div>
    <div class="muted">È solo sul tuo PC: cvescan non la invia a nessun registry. L'originale non è cambiata.</div>`;
}

// stato della correzione in S.fix: sopravvive ai ridisegni, vale solo per l'immagine che l'ha avviata
function renderFix() {
  const f = S.fix, mine = f.image === S.sel;
  document.querySelectorAll('.job').forEach((b) => { b.disabled = !!f.busy; });
  let h = '';
  if (mine && f.busy) {
    const steps = STEPS[f.kind];
    let cur = 0;
    for (const l of f.log) steps.forEach(([, re], i) => { if (i > cur && re.test(l)) cur = i; });
    h = `<div class="card outcard"><h3>Sto lavorando · <span id="elapsed">${elapsed(f.start)}</span></h3>
      <ul class="steps">${steps.map(([t], i) => `<li class="${i < cur ? 'done' : i === cur ? 'now' : ''}">${i === cur ? '<span class="spin"></span>' : `<b>${i < cur ? '✓' : i + 1}</b>`}${t}</li>`).join('')}</ul>
      <div class="muted">Può richiedere alcuni minuti. Puoi cambiare schermata, il lavoro continua.</div></div>`;
  }
  if (mine && f.error) h += `<div class="card outcard err"><h3>Non è riuscita</h3>${esc(f.error)}</div>`;
  if (mine && f.hostplan && !f.busy) h += hostPlanHtml(f.hostplan);
  if (mine && f.hostdone && !f.busy) h += hostDoneHtml(f.hostdone);
  if (mine && f.updated && !f.busy) h += '<div class="card outcard success"><h3>Elenco pacchetti aggiornato</h3><div class="muted">Premi «Anteprima» per vedere cosa si può aggiornare ora.</div></div>';
  if (mine && f.preview && !f.busy) {
    const p = f.preview;
    const files = p.changes.map((c) => `<div class="file"><h4 class="mono">${esc(c.path)}</h4>
      <ul>${explain(c).map((t) => `<li>${esc(t)}</li>`).join('')}</ul>
      <details ${c.path.endsWith('go.sum') ? '' : 'open'}><summary>Righe modificate (<span class="add">+ aggiunte</span>, <span class="del">− tolte</span>)</summary><div class="diff">${diffHtml(c.diff)}</div></details></div>`).join('');
    const base = f.kind === 'base' || p.dir === '/';
    h += `<div class="card outcard"><h3>${p.changes.length ? `Modificherei ${p.changes.length} file${base ? '' : ` in ${esc(p.dir)}`}` : 'Nessun file da modificare'}</h3>
      <div class="muted">${p.changes.length ? 'Per ora non ho toccato nulla.' : 'Ricostruire con immagini base aggiornate può comunque correggere.'}</div>
      ${p.notes.map((n) => `<div class="banner">${esc(n)}</div>`).join('')}${files}
      ${base ? `<div class="dirrow"><button class="btn primary job" data-act="apply">Applica ai ${p.changes.length} file</button></div>
      <div class="muted">Nessuna build e nessun commit. Poi ricostruisci e prova ogni progetto.</div></div>` : `<div class="dirrow"><button class="btn primary job" data-act="rebuild">${p.changes.length ? 'Applica, ricostruisci e verifica' : 'Ricostruisci e verifica'}</button>
        ${p.changes.length ? '<button class="btn job" data-act="apply">Applica soltanto ai file</button>' : ''}</div>
      <div class="muted">La verifica costruisce <span class="mono">${esc(S.detail.fixTag)}</span> senza toccare l'immagine originale.</div></div>`}`;
  }
  if (mine && f.done && !f.busy) {
    const { applied, delta } = f.done;
    const files = applied.length ? `<div>File modificati: <span class="mono">${applied.map(esc).join(', ')}</span> (controllali con <span class="mono">git diff</span>; nessun commit fatto)</div>` : '';
    const title = delta ? 'Finito: la nuova immagine è pronta' : 'Finito: ho modificato i tuoi file';
    h += `<div class="card outcard success"><div class="donehead"><span class="check">✓</span><div><h2>${title}</h2>
        <div class="muted">${delta ? 'Creata, scansionata e confrontata' : 'Nessuna immagine ricostruita'} in ${elapsed(f.start, f.end)}</div></div></div>
      ${delta ? `<div class="newimg"><span class="muted">Nuova immagine</span><b class="mono">${esc(delta.image)}</b></div>` : ''}
      ${files}${delta ? deltaHtml(delta) : ''}</div>`;
  }
  if (mine && f.log.length) h += `<details class="card manual" id="logbox" ${f.showlog ? 'open' : ''}><summary>Dettagli tecnici (comandi eseguiti)</summary><pre>${esc(f.log.join('\n'))}</pre></details>`;
  $('fixout').innerHTML = h;
  $('logbox')?.addEventListener('toggle', (e) => { f.showlog = e.target.open; });
}
setInterval(() => { if (S.fix.busy && $('elapsed')) $('elapsed').textContent = elapsed(S.fix.start); }, 1000);

function hostPlanHtml(p) {
  const n = p.upgrades.length;
  const missing = p.missing.length ? `<div class="banner">Per ${p.missing.length} pacchetti con CVE correggibili apt non propone nulla: ${esc(p.missing.slice(0, 8).join(', '))}${p.missing.length > 8 ? ', …' : ''}.
    Prova «Aggiorna elenco pacchetti»; la correzione potrebbe richiedere Ubuntu Pro o il pacchetto essere bloccato.</div>` : '';
  const k = p.removePkgs.length;
  const old = k ? `<div class="banner">Le CVE del kernel ${esc(p.oldKernels.join(', '))} restano finché è installato: è più vecchio di quello in uso, tenuto di riserva. Rimuovendolo, se il kernel attuale avesse problemi non avresti quello da cui ripartire.</div>
    <pre class="cmd">${p.removePkgs.map(esc).join('\n')}</pre>${p.removeNote ? `<div class="banner">Non lo rimuovo da qui: ${esc(p.removeNote)}.</div>`
    : S.fix.confirmKernel ? `<div class="dirrow"><button class="btn primary job" data-act="kernelgo">Sì, rimuovi questi ${k} pacchetti</button><button class="btn" data-act="kernelno">No, tienilo</button></div>`
      : '<div class="dirrow"><button class="btn job" data-act="kernelask">Rimuovi il vecchio kernel…</button></div>'}` : '';
  if (!n) return `<div class="card outcard"><h3>Niente da aggiornare con apt</h3>${old}${missing}</div>`;
  return `<div class="card outcard"><h3>Aggiornerei ${n} pacchetti</h3><div class="muted">Per ora non ho toccato nulla.</div>${old}${missing}
    <div class="proptable"><table class="grid"><colgroup><col><col style="width:30%"><col style="width:30%"></colgroup><thead><tr><th>Pacchetto</th><th>Ora</th><th>Diventa</th></tr></thead>
    <tbody>${p.upgrades.map((u) => `<tr><td class="mono" title="${esc(u.pkg)}">${esc(u.pkg)}</td><td class="ver" title="${esc(u.from)}">${u.from ? esc(u.from) : '<span class="tag">nuovo</span>'}</td>
      <td><span class="fixed" title="${esc(u.to)}">${esc(u.to)}</span></td></tr>`).join('')}</tbody></table></div>
    <div class="banner">Modifica il sistema: i servizi aggiornati possono riavviarsi (Docker compreso, con i suoi container) e non c'è un annulla automatico.</div>
    <div class="dirrow"><button class="btn primary job" data-act="hostapply">Conferma e aggiorna ${n} pacchetti</button><button class="btn" data-act="hostcancel">Annulla</button></div></div>`;
}

function hostDoneHtml({ updated, removed, reboot, delta }) {
  return `<div class="card outcard success"><div class="donehead"><span class="check">✓</span><div><h2>Finito: ${updated} pacchetti ${removed ? 'rimossi' : 'aggiornati'}</h2><div class="muted">PC riscansionato e confrontato</div></div></div>
    ${reboot ? '<div class="banner">Riavvia il PC per completare: fino ad allora gira ancora la versione precedente.</div>' : ''}
    <div class="deltas"><div class="delta"><span>${delta.fixableBefore}<small>correggibili prima</small></span><b>→</b><span>${delta.fixableAfter}<small>dopo</small></span></div>
      <div class="delta"><span>${delta.before}<small>CVE totali prima</small></span><b>→</b><span>${delta.after}<small>dopo</small></span></div></div>
    <div><b class="c-ok">${delta.fixed.length}</b> CVE risolte.${delta.fixableAfter ? ' Quelle del kernel possono restare finché il kernel precedente è installato (dopo il riavvio: <span class="mono">sudo apt autoremove</span>).' : ''}</div></div>`;
}

async function runFix(kind, field, fn, ...args) {
  if (S.fix.busy) return toast('C\'è già una correzione in corso', true);
  const f = S.fix = { image: S.sel, kind, busy: true, start: Date.now(), log: [], preview: field === 'preview' || S.sel === HOST ? null : S.fix.preview };
  renderFix();
  $('fixout').scrollIntoView({ behavior: 'smooth', block: 'start' });
  try {
    f[field] = await A()[fn](...args);
    if (field === 'done') f.preview = null;
  } catch (e) {
    f.error = String(e);
    if (field === 'done') f.preview = null;
  }
  f.busy = false;
  f.end = Date.now();
  renderFix();
  if (S.sel === f.image) $('fixout').scrollIntoView({ block: 'start' });
  const ok = { preview: 'Anteprima pronta: nessun file modificato', hostplan: 'Anteprima pronta: nulla è stato modificato', hostdone: 'PC aggiornato', updated: 'Elenco pacchetti aggiornato' }[field];
  toast(f.error ? 'Operazione non riuscita' : ok || (f.done.delta ? `Finito: creata ${f.done.delta.image}` : 'Finito: file modificati'), !!f.error);
  if (field === 'updated') f.updated = !f.error; // RefreshApt non restituisce nulla
  renderFix();
  S.dashSig = '';
  poll();
}

// precompila la cartella: non sovrascrive ciò che si è già scritto né risposte per un'altra immagine
async function suggestDir(image) {
  setMode('own');
  $('btable').innerHTML = '';
  $('dirlist').innerHTML = '';
  $('dirhint').textContent = 'Cerco la cartella del progetto…';
  let dirs = [];
  try { dirs = await A().ProjectDirs(image); } catch { /* resta la scelta a mano */ }
  if (S.sel !== image) return;
  if (!dirs.length) {
    $('dirhint').textContent = 'Cerco i Dockerfile che la usano come base…';
    let uses = [];
    try { uses = await A().BaseUsers(image); } catch (e) { toast(String(e), true); }
    if (S.sel !== image) return;
    $('dirhint').textContent = '';
    if (!uses.length) return setMode('ext');
    setMode('base');
    S.uses = uses;
    const home = (f) => f.replace(/^\/home\/[^/]+/, '~');
    $('btable').innerHTML = `<colgroup><col style="width:44px"><col><col style="width:24%"><col style="width:28%"></colgroup>
      <thead><tr><th></th><th>Dockerfile</th><th>Tag attuale</th><th>Nuovo tag</th></tr></thead><tbody>${uses.map((u, i) => `<tr>
      <td><input type="checkbox" data-i="${i}" aria-label="Aggiorna ${esc(u.file)}"></td><td class="mono" title="${esc(u.file)}:${u.line + 1}">${esc(home(u.file))}</td>
      <td class="ver" title="${esc(u.ref)}">${esc(u.tag)}</td><td><input class="field tagin" data-i="${i}" value="${esc(u.suggest)}" spellcheck="false" aria-label="Nuovo tag"></td></tr>`).join('')}</tbody>`;
    return;
  }
  if (!$('fixdir').value) $('fixdir').value = dirs[0];
  $('dirlist').innerHTML = dirs.map((d) => `<option value="${esc(d)}">`).join('');
  $('dirhint').textContent = dirs.length > 1 ? `Trovate ${dirs.length} cartelle possibili: controlla che sia quella giusta (cancella il campo per vedere le altre).` : 'Trovata automaticamente: controlla che sia quella giusta.';
}

// own: tuo progetto; base: usata nei tuoi Dockerfile; ext: di terzi
function setMode(mode) {
  for (const m of ['own', 'base', 'ext']) $('a-' + m).hidden = m !== mode;
  $('fixgrid').classList.toggle('stacked', mode === 'base');
  $('bnote').hidden = mode === 'own';
}
$('basepreview').onclick = () => {
  const tags = {};
  $('btable').querySelectorAll('input[type=checkbox]:checked').forEach((c) => {
    const u = S.uses[c.dataset.i];
    tags[`${u.file}:${u.line}`] = $('btable').querySelector(`.tagin[data-i="${c.dataset.i}"]`).value.trim();
  });
  runFix('base', 'preview', 'PreviewBase', S.sel, tags);
};

$('pickdir').onclick = async () => { const d = await call('PickDir'); if (d) $('fixdir').value = d; };
$('preview').onclick = () => {
  const dir = $('fixdir').value.trim();
  runFix('preview', 'preview', 'PreviewFix', S.sel, dir);
};
$('patch').onclick = () => runFix('patch', 'done', 'PatchImage', S.sel);
$('hostpreview').onclick = () => runFix('hostpreview', 'hostplan', 'PreviewHost', '');
$('proposal').addEventListener('click', (e) => {
  const b = e.target.closest('[data-one], [data-cmd]');
  if (b?.dataset.one) runFix('hostpreview', 'hostplan', 'PreviewHost', b.dataset.one);
  if (b?.dataset.cmd) window.runtime.ClipboardSetText(b.dataset.cmd).then(() => toast('Comando copiato negli appunti'));
});
$('hostrefresh').onclick = () => runFix('hostupdate', 'updated', 'RefreshApt');
$('fixout').addEventListener('click', (e) => {
  const b = e.target.closest('[data-act]');
  if (b?.dataset.act === 'apply') runFix('apply', 'done', 'ApplyFix', S.sel, false);
  if (b?.dataset.act === 'rebuild') runFix('rebuild', 'done', 'ApplyFix', S.sel, true);
  if (b?.dataset.act === 'open') showDetail(b.dataset.img);
  if (b?.dataset.act === 'hostapply') runFix('hostapply', 'hostdone', 'ApplyHost');
  if (b?.dataset.act === 'kernelask' || b?.dataset.act === 'kernelno') { S.fix.confirmKernel = b.dataset.act === 'kernelask'; renderFix(); }
  if (b?.dataset.act === 'kernelgo') runFix('hostremove', 'hostdone', 'RemoveOldKernels');
  if (b?.dataset.act === 'hostcancel') { S.fix = {}; renderFix(); }
  if (b?.dataset.act === 'copyrun') {
    window.runtime.ClipboardSetText(`docker run --rm -it ${b.dataset.img}`).then(() => toast('Comando copiato negli appunti'));
  }
});

/* ---------- panoramica ---------- */

// il riepilogo costa: si ricalcola solo quando cambia una scansione o l'elenco
async function renderOverview() {
  if (!S.ov) return;
  const sig = JSON.stringify([S.ov.images.map((r) => [r.name, r.time, r.cves]), S.news?.items.length]);
  if (sig === S.sumSig) return;
  S.sumSig = sig;
  const m = await A().Summary();
  const own = S.ov.images.filter((r) => !FIXTAG.test(r.name) && r.name !== HOST);
  const pc = S.ov.images.find((r) => r.name === HOST);
  const critical = own.filter((r) => r.sev.CRITICAL > 0).length;
  const mine = S.news ? S.news.items.filter((b) => imagesOf(b).length).length : null;
  const todo = S.ov.images.filter((r) => r.state === 'new' || r.stale).length; // PC compreso
  const n = (x) => x.toLocaleString('it-IT');
  const pct = m.cves ? Math.round((m.fixable / m.cves) * 100) : 0;
  const kpi = (label, value, note, go) => `<button class="kpi" data-go="${go}"><span class="label">${label}</span><span class="value">${value}</span><span class="note">${note}</span></button>`;
  const worst = own.filter((r) => (r.sev.CRITICAL || 0) + (r.sev.HIGH || 0) > 0)
    .sort((a, b) => (b.sev.CRITICAL || 0) - (a.sev.CRITICAL || 0) || (b.sev.HIGH || 0) - (a.sev.HIGH || 0)).slice(0, 10);
  const maxImg = Math.max(1, ...worst.map((r) => (r.sev.CRITICAL || 0) + (r.sev.HIGH || 0)));
  const maxUp = Math.max(1, ...m.top.map((u) => u.cves));
  const seg = (sev, v, total) => (v ? `<i class="b-${sev}" style="width:${(v / total) * 100}%" title="${SEVLBL[sev]}: ${n(v)}"></i>` : '');
  $('over').innerHTML = `
    <section class="kpis">
      ${kpi('CVE distinte', n(m.cves), `in ${m.images} immagini scansionate`, 'dash')}
      ${kpi('Correggibili', n(m.fixable), `${pct}% del totale`, 'dash')}
      ${kpi('Immagini con Critical', n(critical), `su ${own.length}`, 'risk')}
      ${kpi('Bollettini che ti riguardano', mine === null ? '–' : n(mine), todo ? `${todo} da riscansionare` : 'scansioni aggiornate', 'news')}
    </section>
    ${pc ? `<div class="callout"><span><b>Questo PC:</b> ${pc.time ? `${n(pc.fixable)} CVE correggibili su ${n(pc.cves)} nei pacchetti installati.` : 'non ancora controllato.'}</span>
      <div class="spacer"></div><button class="btn" data-img="${HOST}">Apri</button></div>` : ''}
    <section class="card block"><h3>CVE distinte nelle immagini, per severità</h3>
      <div class="sevbar">${SEVS.map((s) => seg(s, m.bySev[s] || 0, m.cves || 1)).join('')}</div>
      <div class="legend">${SEVS.map((s) => `<span><i class="dot b-${s}"></i>${SEVLBL[s]} <b>${n(m.bySev[s] || 0)}</b></span>`).join('')}</div>
    </section>
    <div class="overgrid">
      <section class="card block"><h3>Immagini più a rischio</h3><p class="muted">Critical e High per immagine. Clic per aprirla.</p>
        <ul class="bars">${worst.map((r) => `<li><button data-img="${esc(r.name)}" title="${esc(r.name)}"><span class="blabel mono">${esc(worst.filter((x) => x.short === r.short).length > 1 ? r.name : r.short)}</span>
          <span class="track"><span style="width:${(((r.sev.CRITICAL || 0) + (r.sev.HIGH || 0)) / maxImg) * 100}%">${seg('CRITICAL', r.sev.CRITICAL, (r.sev.CRITICAL || 0) + (r.sev.HIGH || 0))}${seg('HIGH', r.sev.HIGH, (r.sev.CRITICAL || 0) + (r.sev.HIGH || 0))}</span></span>
          <span class="bval"><b>${n(r.sev.CRITICAL || 0)}</b> C · <b>${n(r.sev.HIGH || 0)}</b> H</span></button></li>`).join('') || '<li class="muted">Nessuna immagine con Critical o High.</li>'}</ul></section>
      <section class="card block"><h3>Aggiornamenti che risolvono di più</h3><p class="muted">CVE correggibili per pacchetto, su tutte le immagini.${m.top.some((u) => u.pkg === 'linux') ? ' «linux» sono file per compilare, non un kernel in esecuzione.' : ''}</p>
        <ul class="bars">${m.top.map((u) => `<li><div title="${esc(u.pkg)} · la peggiore: ${SEVLBL[u.sev]}"><span class="blabel mono">${esc(u.go && u.pkg === 'stdlib' ? 'Go (stdlib)' : u.pkg === 'linux' ? 'linux (header kernel)' : u.pkg)}</span>
          <span class="track"><span class="one" style="width:${(u.cves / maxUp) * 100}%"></span></span>
          <span class="bval"><b>${n(u.cves)}</b> CVE · ${u.images} img</span></div></li>`).join('') || '<li class="muted">Niente da aggiornare.</li>'}</ul></section>
    </div>`;
}

$('over').addEventListener('click', (e) => {
  const img = e.target.closest('[data-img]');
  if (img) return showDetail(img.dataset.img);
  const go = e.target.closest('[data-go]')?.dataset.go;
  if (go === 'news') return showNews();
  if (go) { S.ifilter = go === 'risk' ? 'risk' : 'all'; showDash(); }
});

/* ---------- immagini corrette ---------- */

const FIXTAG = /-(patched|cvefix)$/;
const fixedImages = () => (S.ov?.images || []).filter((r) => FIXTAG.test(r.name));

function renderFixed() {
  const rows = fixedImages().sort((a, b) => (b.time || '').localeCompare(a.time || ''));
  $('xwrap').hidden = !rows.length;
  $('xempty').hidden = !!rows.length;
  const byName = new Map(S.ov.images.map((r) => [r.name, r]));
  // "prima → dopo": il prima è la scansione dell'originale, se c'è ancora
  const delta = (o, n, key) => (n.state === 'done'
    ? `<span class="muted">${o?.state === 'done' ? o[key] : '?'}</span> → <b class="${o?.state === 'done' && n[key] < o[key] ? 'c-ok' : ''}">${n[key]}</b>`
    : '<span class="n0">–</span>');
  const html = `<colgroup><col><col style="width:24%"><col style="width:120px"><col style="width:150px"><col style="width:130px"><col style="width:110px"><col style="width:90px"></colgroup>
    <thead><tr><th>Immagine corretta</th><th>Creata da</th><th>Come</th><th class="num">CVE correggibili</th><th class="num">CVE totali</th><th>Scansione</th><th></th></tr></thead><tbody>` +
    rows.map((n) => {
      const base = n.name.replace(FIXTAG, '');
      const o = byName.get(base);
      return `<tr data-img="${esc(n.name)}"><td class="stack"><div class="name" title="${esc(n.name)}">${esc(n.short)}</div><div class="sub">${esc(n.repo || 'locale')}</div></td>
        <td class="muted" title="${esc(base)}">${esc(o ? o.short : `${base} (non più presente)`)}</td>
        <td class="muted">${n.name.endsWith('-patched') ? 'copia' : 'dai sorgenti'}</td>
        <td class="num">${delta(o, n, 'fixable')}</td><td class="num">${delta(o, n, 'cves')}</td>
        <td class="muted">${n.state === 'scanning' ? '<span class="spin"></span>' : esc(rel(n.time) || 'mai')}</td><td class="num"><button class="btn small">Apri</button></td></tr>`;
    }).join('') + '</tbody>';
  if (html !== S.fixedSig) { $('xtable').innerHTML = html; S.fixedSig = html; }
}

function showFixed() {
  switchView('fixed');
  renderTop(); renderFixed();
}
$('nav-fixed').onclick = showFixed;
$('xtable').addEventListener('click', (e) => { const tr = e.target.closest('tr[data-img]'); if (tr) showDetail(tr.dataset.img); });

/* ---------- bollettini del cve_bot ---------- */

const cveIds = (v) => [...new Set([v.id, ...(v.aliases || [])].join(' ').match(/CVE-\d{4}-\d+/g) || [])];
const bulletinsOf = (v) => [...new Set(cveIds(v).flatMap((id) => S.byCve[id] || []))];
// solo la fonte: il PoC di un bollettino può riguardare un'altra delle CVE che cita
function bulletinTag(v) {
  const b = bulletinsOf(v);
  return b.length ? `<span class="tag">${b.some((x) => x.source === 'ACN') ? 'ACN' : 'NVD'}</span>` : '';
}
const imagesOf = (b) => [...new Set(b.cves.flatMap((id) => S.news.local[id] || []))];

function setNews(n) {
  S.news = n;
  S.byCve = {};
  for (const b of n.items) for (const id of b.cves) (S.byCve[id] ||= []).push(b);
  const mine = n.items.filter((b) => imagesOf(b).length).length;
  $('newscount').textContent = mine || '';
  $('nav-news').title = mine ? `${mine} bollettini ti riguardano` : '';
  if (S.view === 'news') renderNews();
  if (S.view === 'over') renderOverview();
}

async function loadNews(refresh) {
  if (S.nbusy) return;
  S.nbusy = refresh;
  if (S.view === 'news') renderNews();
  try {
    const n = await A().Bulletins(refresh);
    S.nbusy = false;
    setNews(n);
    if (!refresh && n.stale && n.botDir) await loadNews(true);
  } catch (e) {
    S.nbusy = false;
    toast(String(e), true);
    if (refresh) setNews(await A().Bulletins(false)); // un primo scaricamento parziale è comunque in cache
    if (S.view === 'news') renderNews();
  }
}

function showNews() {
  switchView('news');
  renderTop(); renderNews();
  loadNews(false);
}

function renderNews() {
  const n = S.news;
  const configured = !!n?.botDir;
  $('nbg').checked = !!n?.background;
  $('nbg').disabled = !configured;
  const empty = !n || !n.items.length;
  $('nrefresh').disabled = S.nbusy || !configured;
  $('nupdated').textContent = S.nbusy ? 'Scarico da ACN e NVD…' : n?.updated ? `aggiornati ${rel(n.updated)}` : '';
  $('nwrap').hidden = empty; $('nempty').hidden = !empty;
  if (empty) {
    $('nempty').innerHTML = S.nbusy ? '<h2>Scarico i bollettini</h2><p>Può richiedere qualche minuto: NVD limita le richieste senza chiave.</p><div class="progress"></div>'
      : !configured ? '<h2>Collega il tuo cve_bot</h2><p>Scegli la cartella del bot: cvescan usa le sue fonti e i suoi filtri, senza inviare nulla su Telegram.</p><button class="btn primary" data-act="botdir">Scegli cartella</button>'
        : '<h2>Nessun bollettino</h2><p>Premi «Aggiorna bollettini».</p>';
    $('nsource').innerHTML = '';
    return;
  }
  $('nsource').innerHTML = [['', 'Tutti'], ['ACN', 'ACN'], ['NVD', 'NVD']].map(([k, l]) =>
    `<button data-s="${k}" class="${S.nsource === k ? 'on' : ''}">${l} <span class="n">${n.items.filter((b) => !k || b.source === k).length}</span></button>`).join('');
  const q = S.nq.toLowerCase();
  S.nrows = n.items.filter((b) => (!S.nsource || b.source === S.nsource) && (!S.nmine || imagesOf(b).length) &&
    (!q || [b.title, b.summary, b.section, ...b.cves, ...b.products.map((p) => p.name)].join(' ').toLowerCase().includes(q)));
  S.nrows.sort((a, b) => imagesOf(b).length - imagesOf(a).length || b.date.localeCompare(a.date) || SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev));
  let h = `<colgroup><col style="width:112px"><col style="width:70px"><col><col style="width:170px"><col style="width:70px"><col style="width:105px"><col style="width:160px"></colgroup>
    <thead><tr><th>Gravità</th><th>Fonte</th><th>Titolo</th><th>Sezione</th><th class="num">CVE</th><th>Data</th><th>Ti riguarda</th></tr></thead><tbody>`;
  S.nrows.forEach((b, i) => {
    const m = imagesOf(b).length;
    h += `<tr data-i="${i}"><td><span class="sev-badge sev-${b.sev}">${SEVLBL[b.sev]}</span></td><td class="muted">${b.source}</td>
      <td title="${esc(b.title)}">${esc(b.title)}${b.poc ? '<span class="tag poc">PoC</span>' : ''}</td><td class="muted">${esc(b.section)}</td>
      <td class="num">${b.cves.length}</td><td class="muted">${esc(b.date)}</td>
      <td>${m ? `<span class="state err">${whereLabel(imagesOf(b))}</span>` : '<span class="n0">–</span>'}</td></tr>`;
  });
  if (!S.nrows.length) h += '<tr><td colspan="7" class="muted" style="text-align:center;height:120px">Nessun bollettino corrisponde ai filtri</td></tr>';
  $('ntable').innerHTML = h + '</tbody>';
}

function whereLabel(list) {
  const n = list.filter((i) => i !== HOST).length;
  return [list.includes(HOST) ? 'PC' : '', n ? `${n} ${n === 1 ? 'immagine' : 'immagini'}` : ''].filter(Boolean).join(' + ');
}

function openBulletin(b) {
  const imgs = imagesOf(b);
  $('drawer').innerHTML = `<header><div style="flex:1;min-width:0">
      <span class="sev-badge sev-${b.sev}">${SEVLBL[b.sev]}${b.score ? ` · ${b.score.toFixed(1)}` : ''}</span>${b.poc ? '<span class="tag poc">PoC pubblico</span>' : ''}<h2>${esc(b.title)}</h2></div>
      <button class="btn icon ghost" data-act="close" title="Chiudi (Esc)"><svg viewBox="0 0 16 16"><path d="M4 4l8 8M12 4l-8 8"/></svg></button></header>
    <div class="body">
      <div><h3>Sul tuo PC e nelle immagini</h3>${imgs.length ? `<ul class="refs imgs">${imgs.map((i) => `<li><a data-img="${esc(i)}">${esc(imgLabel(i))}</a><div class="muted">${b.cves.filter((c) => (S.news.local[c] || []).includes(i)).map(esc).join(', ')}</div></li>`).join('')}</ul>`
        : '<div class="muted">Nessuna scansione locale contiene queste CVE. Le scansioni precedenti al bollettino vanno ripetute.</div>'}</div>
      <div><h3>Descrizione</h3><div class="desc">${esc(b.summary)}</div>${b.impact ? `<div class="muted">Impatto ACN: ${esc(b.impact)}</div>` : ''}</div>
      ${b.products.length ? `<div><h3>Prodotti</h3><dl class="fields">${b.products.map((p) => `<dt>${esc(p.name)}</dt><dd>${esc((p.affected || []).join('; '))}${(p.fixed || []).length ? ` → <span class="fixed">${esc(p.fixed.join('; '))}</span>` : ''}</dd>`).join('')}</dl></div>` : ''}
      <div><h3>CVE</h3><div class="tags">${b.cves.map((c) => `<span>${esc(c)}</span>`).join('')}</div></div>
      ${/^https?:\/\//.test(b.url) ? `<div><h3>Fonte</h3><ul class="refs"><li><a data-url="${esc(b.url)}">${esc(b.url)}</a></li></ul></div>` : ''}
    </div>`;
  S.open = -1;
  $('drawer').hidden = false;
  $('scrim').hidden = false;
}

$('nav-dash').onclick = showDash;
$('nav-host').onclick = () => showDetail(HOST);
$('nav-over').onclick = () => { switchView('over'); S.sumSig = ''; renderTop(); renderOverview(); };
$('nav-news').onclick = showNews;
$('nrefresh').onclick = () => loadNews(true);
$('nbg').addEventListener('change', async (e) => {
  const on = e.target.checked;
  try {
    await call('SetBackgroundNotify', on);
    S.news.background = on;
    toast(on ? 'Attivato: controllo ogni 30 minuti' : 'Controllo ad app chiusa disattivato');
  } catch { e.target.checked = !on; }
});
$('nq').addEventListener('input', (e) => { S.nq = e.target.value; renderNews(); });
$('nmine').addEventListener('change', (e) => { S.nmine = e.target.checked; renderNews(); });
$('nsource').addEventListener('click', (e) => { const b = e.target.closest('button[data-s]'); if (b) { S.nsource = b.dataset.s; renderNews(); } });
$('ntable').addEventListener('click', (e) => { const tr = e.target.closest('tr[data-i]'); if (tr) openBulletin(S.nrows[+tr.dataset.i]); });
$('nempty').addEventListener('click', async (e) => {
  if (!e.target.closest('[data-act="botdir"]')) return;
  if (await call('PickBotDir')) loadNews(false);
});

/* ---------- temi ---------- */

const darkMedia = matchMedia('(prefers-color-scheme: dark)');
function applyTheme(name) {
  $('theme').value = name;
  document.documentElement.dataset.theme = name === 'system' ? (darkMedia.matches ? 'dark' : 'light') : name;
}
$('theme').addEventListener('change', (e) => { applyTheme(e.target.value); call('SetTheme', e.target.value); });
darkMedia.addEventListener('change', () => applyTheme($('theme').value));

/* ---------- azioni ---------- */

$('back').onclick = showDash;
$('rescan').onclick = () => call('Scan', S.sel).then(poll);
$('dempty').addEventListener('click', (e) => { if (e.target.closest('[data-act="scan"]')) call('Scan', S.sel).then(poll); });
$('scanall').onclick = async () => { const n = await call('ScanAll'); toast(n ? `${n} immagini in coda (2 alla volta)` : 'Tutte le immagini sono già aggiornate'); poll(); };
$('refresh').onclick = async () => { await call('Refresh'); S.dashSig = ''; await poll(); toast('Elenco immagini aggiornato'); };
$('export').onclick = async () => { const p = await call('Export', S.sel); if (p) toast('Esportati ' + p); };
$('copyplan').onclick = async () => { await call('CopyPlan', S.sel); toast('Piano di correzione copiato negli appunti'); };

document.addEventListener('keydown', (e) => {
  const typing = e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA';
  if (e.key === 'Escape') {
    if (typing) { e.target.blur(); return; }
    if (!$('drawer').hidden) return closeDrawer();
    if (S.view === 'detail') return showDash();
  }
  if (typing) return;
  if (e.key === '/') { e.preventDefault(); $({ dash: 'iq', news: 'nq', detail: 'vq' }[S.view])?.focus(); }
  if (S.view === 'detail' && !$('drawer').hidden && (e.key === 'ArrowDown' || e.key === 'j')) { e.preventDefault(); openDrawer(Math.min(S.open + 1, S.rows.length - 1)); }
  if (S.view === 'detail' && !$('drawer').hidden && (e.key === 'ArrowUp' || e.key === 'k')) { e.preventDefault(); openDrawer(Math.max(S.open - 1, 0)); }
});

/* ---------- aggiornamento periodico ---------- */

async function poll() {
  try { S.ov = await A().Overview(); } catch { return; }
  renderTop();
  if (S.view === 'over') return renderOverview();
  if (S.view === 'dash') return renderDash();
  if (S.view === 'news') return;
  if (S.view === 'fixed') return renderFixed();
  const r = S.ov.images.find((x) => x.name === S.sel);
  const sig = r ? [r.state, r.time, r.status, r.stale, r.error].join('|') : '';
  if (sig !== S.detSig) await loadDetail();
}

(function start() {
  if (!window.go || !window.go.gui) return setTimeout(start, 30); // i binding Wails arrivano dopo il caricamento
  window.runtime?.EventsOn('fixlog', (m) => { if (S.fix.busy) { S.fix.log.push(m); renderFix(); } });
  A().Theme().then(applyTheme);
  poll();
  loadNews(false); // bollettini salvati; se vecchi li riscarica in sottofondo
  setInterval(poll, 1000);
  window.runtime?.EventsOn('news', () => loadNews(false)); // scaricati dal backend ogni 30 minuti
})();
