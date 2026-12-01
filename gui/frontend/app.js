'use strict';
// Frontend di cvescan: i metodi Go sono esposti da Wails in window.go.gui.App (ognuno restituisce una Promise).
const A = () => window.go.gui.App;
const $ = (id) => document.getElementById(id);
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const SEVLBL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', UNKNOWN: 'Unknown' };

const S = {
  view: 'dash', ov: null, dashSig: '',
  iq: '', ifilter: 'all', isort: { k: 'risk', asc: false },
  sel: '', detail: null, detSig: '',
  sevf: '', fixonly: false, showacc: false, fix: {}, vq: '', tab: 'vulns', vsort: { k: 'sev', asc: false }, rows: [], open: -1,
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
  $('crumbs').innerHTML = S.view === 'dash' ? '<i>/</i><b>Immagini</b>'
    : `<i>/</i><a id="crumbhome">Immagini</a><i>/</i><b>${esc(S.sel)}</b>`;
  const h = $('crumbhome');
  if (h) h.onclick = showDash;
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
  ['todo', 'Da scansionare', (r) => r.state === 'new' || r.stale],
  ['err', 'Errori', (r) => r.state === 'error'],
];

function renderDash() {
  const o = S.ov;
  const sig = JSON.stringify([o, S.iq, S.ifilter, S.isort]);
  if (sig === S.dashSig) return;
  S.dashSig = sig;

  const withSev = (s) => o.images.filter((r) => r.sev[s] > 0).length;
  const todo = o.images.filter((r) => r.state === 'new' || r.stale).length;
  $('kpis').innerHTML = [
    ['Immagini locali', `${o.total}<small>${o.scanned} scansionate</small>`, ''],
    ['Con vulnerabilità Critical', withSev('CRITICAL'), 'CRITICAL'],
    ['Con vulnerabilità High', withSev('HIGH'), 'HIGH'],
    ['Da scansionare o obsolete', todo, ''],
  ].map(([l, v, s]) => `<div class="kpi"><div class="label">${s ? `<span class="dot b-${s}"></span>` : ''}${l}</div><div class="value">${v}</div></div>`).join('');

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

function showDash() {
  S.view = 'dash'; S.dashSig = '';
  closeDrawer();
  $('detail').hidden = true; $('dash').hidden = false;
  renderTop(); renderDash();
}

async function showDetail(name) {
  S.view = 'detail'; S.sel = name; S.detSig = ''; S.sevf = ''; S.vq = ''; S.fixonly = false; S.showacc = false; S.open = -1;
  $('vq').value = ''; $('fixonly').checked = false; $('showacc').checked = false;
  $('fixdir').value = localStorage.getItem('dir:' + name) || '';
  $('dash').hidden = true; $('detail').hidden = false;
  renderTop();
  await loadDetail();
  renderFix();
}

async function loadDetail() {
  const d = await A().Image(S.sel);
  S.detail = d;
  S.detSig = [d.state, d.time, d.status, d.stale, d.error].join('|');
  renderDetail();
}

function renderDetail() {
  const d = S.detail;
  $('dname').textContent = d.short;
  $('drepo').textContent = d.repo || 'immagine locale';
  $('dstale').hidden = !d.stale;
  $('rescan').disabled = d.state === 'scanning';
  $('rescan').querySelector('span').textContent = d.state === 'new' ? 'Scansiona' : 'Riscansiona';
  $('export').disabled = $('copyplan').disabled = !d.time;

  const chip = (l, v) => `<span class="chip">${l} <b>${esc(v)}</b></span>`;
  $('dmeta').innerHTML = d.time ? [
    chip('Sistema', d.info.os), chip('Ecosistemi', (d.info.ecosystems || []).join(', ') || '–'),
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
      empty.innerHTML = `<h2>Immagine non ancora analizzata</h2><p>cvescan estrae i pacchetti di sistema e i binari Go dall'immagine e li confronta con il database OSV.dev.</p>
        <button class="btn primary" data-act="scan">Scansiona ora</button>`;
    }
    return;
  }

  $('plan').innerHTML = d.plan.map((l) => (l.startsWith('#') ? `<span class="cm">${esc(l)}</span>` : esc(l))).join('\n');
  $('patchtag').textContent = d.patchTag;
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
  S.rows.forEach((v, i) => {
    h += `<tr data-i="${i}" class="${i === S.open ? 'sel' : ''} ${v.ignored ? 'acc' : ''}"><td><span class="sev-badge sev-${v.sev}">${SEVLBL[v.sev]}</span></td>
      <td class="mono">${esc(v.id)}</td><td title="${esc(v.pkg)}">${esc(v.pkg)}</td><td class="ver" title="${esc(v.ver)}">${esc(v.ver)}</td>
      <td>${v.fixed ? `<span class="fixed">${esc(v.fixed)}</span>` : '<span class="n0">nessuno</span>'}</td>
      <td class="num">${v.score ? v.score.toFixed(1) : '<span class="n0">–</span>'}</td><td class="muted" title="${esc(v.summary)}">${esc(v.summary)}</td></tr>`;
  });
  if (!S.rows.length) {
    h += `<tr><td colspan="7" class="muted" style="text-align:center;height:120px">${d.vulns.length ? 'Nessuna vulnerabilità corrisponde ai filtri' : 'Nessuna vulnerabilità trovata 🎉'}</td></tr>`;
  }
  $('vtable').innerHTML = h + '</tbody>';
}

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
  document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('on', x === b));
  $('tab-vulns').hidden = S.tab !== 'vulns';
  $('tab-plan').hidden = S.tab !== 'plan';
  closeDrawer();
}));

/* ---------- pannello CVE ---------- */

function openDrawer(i) {
  const v = S.rows[i];
  if (!v) return;
  S.open = i;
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
        <dt>Installata</dt><dd class="mono">${esc(v.ver)}</dd>
        <dt>Fix</dt><dd>${v.fixed ? `<span class="fixed">${esc(v.fixed)}</span>` : '<span class="muted">nessuna versione corretta disponibile</span>'}</dd>
        ${(v.aliases || []).length ? `<dt>Alias</dt><dd class="tags">${v.aliases.map((a) => `<span>${esc(a)}</span>`).join('')}</dd>` : ''}
      </dl>
      <div><h3>${v.ignored ? 'Accettata' : 'Accetta il rischio'}</h3>${v.ignored ? `<div class="accept">
          <div class="desc">${esc(v.ignored.reason)}</div>
          <div class="muted">${v.ignored.repo ? esc(v.ignored.repo) : 'tutte le immagini'} · dal ${esc(v.ignored.added)}${v.ignored.until ? ` · scade il ${esc(v.ignored.until)}` : ' · senza scadenza'}</div>
          <button class="btn" data-act="unaccept">Ripristina</button></div>` : `<div class="accept">
          <textarea class="field" id="reason" placeholder="Motivo (obbligatorio): perché non ti riguarda o la accetti" aria-label="Motivo"></textarea>
          <label class="muted">Scadenza (facoltativa) <input type="date" class="field" id="until"></label>
          <label class="muted"><input type="checkbox" id="everywhere"> Vale per tutte le immagini, non solo ${esc(S.detail.imageRepo)}</label>
          <button class="btn" data-act="accept">Accetta</button></div>`}</div>
      ${v.summary && v.details && !norm(v.details).startsWith(norm(v.summary).slice(0, 80)) ? `<div><h3>Sintesi</h3><div class="desc">${esc(v.summary)}</div></div>` : ''}
      <div><h3>Descrizione</h3><div class="desc">${esc(text)}</div></div>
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

const diffHtml = (d) => d.split('\n').map((l) => {
  const c = l.startsWith('@@') ? 'hunk' : l.startsWith('+') ? 'add' : l.startsWith('-') ? 'del' : '';
  return `<span class="${c}">${esc(l)}</span>`;
}).join('\n');

// stato della correzione in S.fix: sopravvive ai ridisegni, vale solo per l'immagine che l'ha avviata
function renderFix() {
  const f = S.fix, mine = f.image === S.sel;
  document.querySelectorAll('.job').forEach((b) => { b.disabled = !!f.busy; });
  $('fixlog').hidden = !mine || !f.log.length;
  if (mine) { $('fixlog').textContent = f.log.join('\n'); $('fixlog').scrollTop = 1e9; }
  let h = '';
  if (mine && f.busy) h = `<div class="card outcard"><span class="state"><span class="spin"></span>${esc(f.busy)}</span></div>`;
  if (mine && f.error) h += `<div class="card outcard err">${esc(f.error)}</div>`;
  if (mine && f.preview) {
    const p = f.preview;
    h += `<div class="card outcard"><b>Anteprima su ${esc(p.dir)}</b>
      ${p.notes.map((n) => `<div class="banner">${esc(n)}</div>`).join('')}
      ${p.changes.map((c) => `<pre>${diffHtml(c.diff)}</pre>`).join('') || '<div class="muted">Nessun file da modificare: ricostruire con le immagini base aggiornate può comunque correggere.</div>'}
      <div class="dirrow">${p.changes.length ? '<button class="btn job" data-act="apply">Applica ai file</button>' : ''}
        <button class="btn primary job" data-act="rebuild">${p.changes.length ? 'Applica, ricostruisci' : 'Ricostruisci'} e verifica (${esc(S.detail.fixTag)})</button></div></div>`;
  }
  if (mine && f.done) {
    const { applied, delta } = f.done;
    h += `<div class="card outcard">${applied.length ? `<div>File modificati: <span class="mono">${applied.map(esc).join(', ')}</span></div>` : ''}
      ${delta ? `<b>${esc(delta.image)}: da ${delta.before} a ${delta.after} CVE · ${delta.fixed.length} risolte · ${delta.new.length} nuove</b>
        ${delta.fixed.length ? `<div class="muted mono">Risolte: ${delta.fixed.map(esc).join(', ')}</div>` : ''}
        ${delta.new.length ? `<div class="mono c-HIGH">Nuove: ${delta.new.map(esc).join(', ')}</div>` : ''}` : ''}</div>`;
  }
  $('fixout').innerHTML = h;
}

async function runFix(label, field, fn, ...args) {
  if (S.fix.busy) return toast('C\'è già una correzione in corso', true);
  const f = S.fix = { image: S.sel, busy: label, log: [], preview: field === 'preview' ? null : S.fix.preview };
  renderFix();
  try {
    f[field] = await A()[fn](...args);
    if (field === 'done') f.preview = null;
  } catch (e) {
    f.error = String(e);
    if (field === 'done') f.preview = null;
  }
  f.busy = '';
  renderFix();
  toast(f.error ? 'Correzione non riuscita' : 'Operazione completata', !!f.error);
  S.dashSig = '';
  poll();
}

$('pickdir').onclick = async () => { const d = await call('PickDir'); if (d) $('fixdir').value = d; };
$('preview').onclick = () => {
  const dir = $('fixdir').value.trim();
  localStorage.setItem('dir:' + S.sel, dir);
  runFix('Calcolo le modifiche su una copia del progetto…', 'preview', 'PreviewFix', S.sel, dir);
};
$('patch').onclick = () => runFix('Costruisco e scansiono l\'immagine corretta…', 'done', 'PatchImage', S.sel);
$('fixout').addEventListener('click', (e) => {
  const act = e.target.closest('[data-act]')?.dataset.act;
  if (act === 'apply') runFix('Applico le modifiche…', 'done', 'ApplyFix', S.sel, false);
  if (act === 'rebuild') runFix('Applico, ricostruisco e riscansiono (può richiedere minuti)…', 'done', 'ApplyFix', S.sel, true);
});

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
  if (e.key === '/') { e.preventDefault(); $(S.view === 'dash' ? 'iq' : 'vq').focus(); }
  if (!$('drawer').hidden && (e.key === 'ArrowDown' || e.key === 'j')) { e.preventDefault(); openDrawer(Math.min(S.open + 1, S.rows.length - 1)); }
  if (!$('drawer').hidden && (e.key === 'ArrowUp' || e.key === 'k')) { e.preventDefault(); openDrawer(Math.max(S.open - 1, 0)); }
});

/* ---------- aggiornamento periodico ---------- */

async function poll() {
  try { S.ov = await A().Overview(); } catch { return; }
  renderTop();
  if (S.view === 'dash') return renderDash();
  const r = S.ov.images.find((x) => x.name === S.sel);
  const sig = r ? [r.state, r.time, r.status, r.stale, r.error].join('|') : '';
  if (sig !== S.detSig) await loadDetail();
}

(function start() {
  if (!window.go || !window.go.gui) return setTimeout(start, 30); // i binding Wails arrivano dopo il caricamento
  window.runtime?.EventsOn('fixlog', (m) => { if (S.fix.busy) { S.fix.log.push(m); renderFix(); } });
  poll();
  setInterval(poll, 1000);
})();
