import {
  act, api, confirmDialog, date, dayChart, dialog, external, field, formDialog, h, label, listing, percent, query,
  readForm, severity, table, time, toast,
} from './ui.js';

const root = document.getElementById('root');
let me = null;
const go = hash => { location.hash = hash; };
const head = (title, ...actions) => h('div', { class: 'head' }, h('h1', {}, title), h('div', { class: 'row' }, actions));
const button = (text, fn, cls = '') => h('button', { class: cls, onclick: act(fn) }, text);
const clamp = text => h('div', { class: 'clamp' }, text);
const kev = c => (c.kev ? h('span', { class: 'kev', title: 'On the CISA Known Exploited Vulnerabilities list' }, 'Exploited') : null);
const regions = new Intl.DisplayNames(undefined, { type: 'region' });
const country = code => { try { return code ? regions.of(code) : ''; } catch { return code; } };
const facts = pairs => h('dl', {}, pairs.filter(p => p && p[1] !== '' && p[1] !== null).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

// --- dashboard ---
async function dashboard() {
  const [d, status] = await Promise.all([api('/dashboard'), api('/alerts/unread')]);
  const stat = (n, text, href) => h('a', { href }, h('b', { class: 'num' }, n.toLocaleString()), text);
  return [
    head('Dashboard'),
    emailNotice(status),
    !d.cve_loaded && h('div', { class: 'panel' }, 'CVE data is still loading. The first import takes several minutes; products are matched as soon as it finishes.'),
    h('div', { class: 'stats' },
      stat(d.new_findings, 'findings to review', '#/findings?status=new'),
      stat(d.open_cves, 'confirmed CVEs to fix', '#/vulns?confidence=confirmed'),
      stat(d.kev_cves, 'of those known exploited', '#/vulns?confidence=confirmed&kev=true'),
      stat(d.possible_cves, 'possible CVEs to check', '#/vulns?confidence=possible'),
      stat(d.victims_week, 'ransomware victims this week', '#/victims?days=7')),
    h('div', { class: 'cols' },
      h('section', { class: 'panel' }, h('h2', {}, 'CVEs to fix first'),
        d.top_cves.length ? h('ul', { class: 'list' }, d.top_cves.map(c => h('li', {},
          h('div', { class: 'row' }, h('a', { href: `#/cve/${c.id}` }, c.id), severity(c.severity), kev(c),
            h('span', { class: 'muted small' }, `${c.product}, ${percent(c.epss)} exploit likelihood`)), clamp(c.summary))))
          : h('p', { class: 'muted' }, d.products ? 'No confirmed CVEs are open on your products.' : ['Nothing to match yet. ', h('a', { href: '#/products' }, 'Add a product')])),
      h('section', { class: 'panel' }, h('h2', {}, 'Latest findings'),
        d.recent_findings.length ? h('ul', { class: 'list' }, d.recent_findings.map(f => h('li', {},
          h('div', { class: 'row' }, h('a', { href: `#/findings/${f.id}` }, f.title), severity(f.severity)),
          h('span', { class: 'muted small' }, `${f.indicator}, ${f.source}, ${time(f.seen_at)}`))))
          : h('p', { class: 'muted' }, d.indicators ? 'No findings waiting for review.' : ['No indicators yet. ', h('a', { href: '#/indicators' }, 'Add an indicator')]))),
    h('section', { class: 'panel' }, h('h2', {}, 'New ransomware victims per day'), dayChart(d.victims_per_day)),
  ];
}

// --- dark web ---
const INDICATOR_HINTS = {
  email: 'A full address, for example name@example.com', username: 'At least 3 characters, matched as a whole word',
  domain: 'For example example.com. Subdomains are included.', keyword: 'A company or project name, matched as a whole phrase',
  group: 'A ransomware group name, for example akira. You get every new victim it lists.',
};
function editIndicator(ind, done) {
  formDialog(ind ? 'Edit indicator' : 'Add indicator', [
    { name: 'type', label: 'Type', type: 'select', options: ['email', 'username', 'domain', 'keyword', ['group', 'Ransomware group']], disabled: !!ind },
    { name: 'value', label: 'Value', required: true, hint: INDICATOR_HINTS[ind?.type || 'email'] },
    { name: 'schedule', label: 'Check', type: 'select', options: ['hourly', 'daily', 'weekly'] },
    { name: 'severity', label: 'Severity', type: 'select', options: [['auto', 'Set by source'], 'low', 'medium', 'high', 'critical'] },
    { name: 'note', label: 'Note', type: 'textarea' },
    { name: 'active', label: 'Monitoring is on', type: 'checkbox' },
  ], ind || { type: 'email', schedule: 'daily', severity: 'auto', active: true }, async v => {
    await api(ind ? `/indicators/${ind.id}` : '/indicators', { method: ind ? 'PUT' : 'POST', body: v });
    toast(ind ? 'Saved' : 'Added. The first check starts within seconds.');
    done();
  }, form => form.elements.type.addEventListener('change', e => {
    form.elements.value.parentElement.querySelector('small').textContent = INDICATOR_HINTS[e.target.value];
  }));
}

async function indicators() {
  const rows = await api('/indicators');
  return [
    head('Indicators', button('Add indicator', () => editIndicator(null, render), 'primary')),
    h('p', { class: 'lead' }, 'Emails, domains, names and keywords to look for in breach data, ransomware leak sites and watched pages.'),
    table([
      ['Indicator', i => h('b', { class: 'wrap' }, i.value)], ['Type', i => label(i.type)],
      ['Check', i => (i.active ? label(i.schedule) : 'Paused')],
      ['Last checked', i => [time(i.last_checked), i.last_error && h('div', { class: 'error small wrap' }, i.last_error)]],
      ['To review', i => (i.new_findings ? h('a', { href: `#/findings?indicator=${i.id}&status=new` }, i.new_findings) : '0'), 'num'],
      ['', i => h('div', { class: 'row' },
        i.active && button('Check now', async () => { await api(`/indicators/${i.id}/run`, { method: 'POST' }); toast('Check queued. Results appear within a minute or so.'); }),
        button('Edit', () => editIndicator(i, render)),
        button('Delete', () => confirmDialog('Delete indicator', `Delete ${i.value} and all its findings?`, 'Delete',
          async () => { await api(`/indicators/${i.id}`, { method: 'DELETE' }); render(); }), 'danger'))],
    ], rows, { empty: 'No indicators yet. Add your company domain to start.' }),
  ];
}

async function showFinding(id, done) {
  const f = await api(`/findings/${id}`);
  const patch = (body, text) => act(async () => {
    await api(`/findings/${id}`, { method: 'PATCH', body });
    toast(text);
    d.close();
  });
  const d = dialog(f.title || 'Finding', h('div', {}, facts([
    ['Indicator', `${f.indicator} (${f.indicator_type})`], ['Source', f.source], ['Link', f.url && external(f.url)],
    ['Severity', severity(f.severity)], ['Confidence', `${f.confidence} of 100`], ['Found', time(f.seen_at)],
    ['Status', label(f.status) + (f.locked ? ', kept past retention' : '')],
  ]), h('p', { class: 'prose' }, f.snippet || 'No text stored.')), {
    wide: true, onclose: done,
    actions: f.status === 'expired' ? [] : [
      h('button', { onclick: patch({ locked: !f.locked }, f.locked ? 'Will be purged on schedule' : 'Kept past retention') }, f.locked ? 'Stop keeping' : 'Keep for investigation'),
      f.status !== 'false_positive' && h('button', { onclick: patch({ status: 'false_positive' }, 'Marked as false positive. It will not be reported again.') }, 'False positive'),
      f.status !== 'ignored' && h('button', { onclick: patch({ status: 'ignored' }, 'Ignored') }, 'Ignore'),
      f.status === 'new' ? h('button', { class: 'primary', onclick: patch({ status: 'reviewed' }, 'Marked as reviewed') }, 'Mark reviewed')
        : h('button', { onclick: patch({ status: 'new' }, 'Back in review') }, 'Reopen'),
    ],
  });
}

async function findings(params, id) {
  const [inds, sources] = await Promise.all([api('/indicators'), api('/finding-sources')]);
  const list = listing('/findings', [
    { name: 'q', label: 'Search findings' },
    { name: 'indicator', label: 'Indicator', options: [['', 'All indicators'], ...inds.map(i => [String(i.id), i.value])] },
    { name: 'source', label: 'Source', options: [['', 'All sources'], ...sources.map(s => [s, s])] },
    { name: 'status', label: 'Status', options: [['', 'Any status'], ...['new', 'reviewed', 'false_positive', 'ignored', 'expired'].map(s => [s, label(s)])] },
  ], [
    ['Found', f => time(f.seen_at), 'nowrap'], ['Indicator', f => f.indicator, 'wrap'],
    ['Finding', f => [h('b', {}, f.title), clamp(f.snippet)], 'text'], ['Source', f => f.source],
    ['Severity', f => severity(f.severity)], ['Confidence', f => f.confidence, 'num'], ['Status', f => label(f.status), 'nowrap'],
  ], { initial: params, onclick: f => showFinding(f.id, list.reload), empty: 'No findings match.' });
  if (id) showFinding(id, list.reload).catch(e => toast(e.message));
  return [head('Findings'), list.el];
}

function editPage(p) {
  formDialog(p ? 'Edit watched page' : 'Watch a page', [
    { name: 'name', label: 'Name', required: true },
    { name: 'url', label: 'Address', required: true, placeholder: 'https:// or http://….onion', hint: 'Public pages only. Onion addresses need Tor running on the server.' },
    { name: 'active', label: 'Monitoring is on', type: 'checkbox' },
  ], p || { active: true }, async v => { await api(p ? `/pages/${p.id}` : '/pages', { method: p ? 'PUT' : 'POST', body: v }); render(); });
}

async function sources() {
  const s = await api('/sources'), admin = me.role === 'admin';
  return [
    head('Sources', admin && button('Watch a page', () => editPage(null), 'primary')),
    h('p', { class: 'lead' }, 'Where indicators are looked up. Watched pages are public pages or onion sites you are allowed to monitor. The platform follows their robots.txt and never signs in.'),
    table([['Source', x => h('b', {}, x.name)], ['Covers', x => x.covers],
      ['Status', x => h('span', { class: `tag ${x.ready ? 'good' : 'none'}` }, x.ready ? 'On' : 'Off')], ['', x => x.note]], s.builtin),
    h('h3', {}, 'Watched pages'),
    table([
      ['Page', p => [h('b', {}, p.name), h('div', { class: 'wrap small' }, external(p.url))]],
      ['Status', p => (p.active ? 'On' : 'Paused')],
      ['Last fetched', p => [time(p.last_checked), p.last_error && h('div', { class: 'error small wrap' }, p.last_error)]],
      ['', p => admin && h('div', { class: 'row' }, button('Edit', () => editPage(p)),
        button('Delete', () => confirmDialog('Stop watching', `Remove ${p.name}? Existing findings stay.`, 'Remove',
          async () => { await api(`/pages/${p.id}`, { method: 'DELETE' }); render(); }), 'danger'))],
    ], s.pages, { empty: 'No watched pages.' }),
  ];
}

// --- products and CVEs ---
const PLATFORMS = [['', 'Not sure'], ['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS'], ['android', 'Android'], ['ios', 'iPhone or iPad']];
const IMPORTANCE = [['low', 'Low'], ['normal', 'Normal'], ['high', 'High'], ['critical', 'Critical: the business stops without it']];

function editProduct(p) {
  formDialog(p ? 'Edit product' : 'Add product', [
    { name: 'name', label: 'Product', required: true, placeholder: 'chrome', hint: 'Start typing and pick a suggestion. It fills in the exact names used in CVE data.' },
    { name: 'vendor', label: 'Vendor', placeholder: 'google', hint: 'Without it, matches can only be possible, never confirmed.' },
    { name: 'version', label: 'Version', placeholder: '120.0', hint: 'The exact version you run. It is usually under Help or About.' },
    { name: 'platform', label: 'Runs on', type: 'select', options: PLATFORMS, hint: 'Leaves out CVEs that only affect other systems.' },
    { name: 'importance', label: 'How important is it?', type: 'select', options: IMPORTANCE, hint: 'CVEs on important products are listed first.' },
    { name: 'context', label: 'Note', placeholder: 'Reception PC' },
    { name: 'cpe', label: 'CPE (optional, for experts)', placeholder: 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', hint: 'The official product ID. If set, it replaces the names above.' },
    { name: 'purl', label: 'PURL (optional, for software libraries)', placeholder: 'pkg:pypi/django@4.2', hint: 'Checked against OSV.dev, a public database. The package name and version are sent there.' },
    { name: 'active', label: 'Monitoring is on', type: 'checkbox' },
  ], p || { active: true, importance: 'normal', platform: '' }, async v => {
    const saved = await api(p ? `/products/${p.id}` : '/products', { method: p ? 'PUT' : 'POST', body: v });
    render();
    if (!p || p.name !== saved.name || p.vendor !== saved.vendor) chooseNames(saved, true);
    if (saved.osv_error) toast('Saved, but OSV.dev could not be reached. It is tried again every day.');
  }, form => {
    const box = h('div', { class: 'suggest', hidden: true });
    const { name, vendor } = form.elements;
    name.parentElement.after(box);
    name.autocomplete = 'off';
    let timer;
    name.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const rows = name.value.trim().length > 1 ? await api('/cpe-suggest' + query({ q: name.value })).catch(() => []) : [];
        box.hidden = !rows.length;
        box.replaceChildren(...rows.slice(0, 6).map(r => h('button', {
          type: 'button', onclick: () => { name.value = r.product; vendor.value = r.vendor; box.hidden = true; },
        }, `${r.vendor} / ${r.product}`, h('span', { class: 'muted small' }, `${r.cves} entries`))));
      }, 200);
    });
  });
}

// CVE data often splits one product over several names. Only the user knows which ones they run.
async function chooseNames(p, quiet) {
  const rows = await api(`/products/${p.id}/names`);
  if (!rows.length) { if (!quiet) toast('CVE data has no other names for this product.'); return; }
  const boxes = rows.map(r => h('input', { type: 'checkbox', value: r.name, checked: r.chosen }));
  const d = dialog('Is your product also one of these?', h('div', {},
    h('p', {}, `CVE data uses more than one name for products like ${p.name}. Tick the ones you really use, so none of their CVEs are missed. Leave the others empty.`),
    h('div', {}, rows.map((r, i) => h('label', { class: 'check' }, boxes[i], h('span', {}, r.name.replace('/', ' / '), h('span', { class: 'muted small' }, `  ${r.cves} CVEs`)))))), {
    actions: [h('button', { onclick: () => d.close() }, 'Close without changes'), h('button', { class: 'primary', onclick: act(async () => {
      await api(`/products/${p.id}/names`, { method: 'PUT', body: { names: boxes.filter(b => b.checked).map(b => b.value) } });
      d.close();
      render();
    }) }, 'Save')],
  });
}

async function products() {
  const link = (n, p, confidence) => (n ? h('a', { href: `#/vulns?product=${p.id}&confidence=${confidence}` }, n) : '0');
  return [
    head('Products', button('Add product', () => editProduct(null), 'primary')),
    h('p', { class: 'lead' }, 'Software you run. New CVEs are matched against this list every day. When you update something, change its version here: CVEs that no longer apply are marked fixed for you.'),
    table([
      ['Product', p => [h('b', {}, [p.vendor, p.name].filter(Boolean).join(' ')), p.also.length > 0 && h('div', { class: 'small muted wrap' }, 'Also: ' + p.also.join(', ')), p.context && h('div', { class: 'small muted' }, p.context),
        (p.cpe || p.purl) && h('div', { class: 'wrap' }, h('code', {}, p.purl || p.cpe)), p.osv_error && h('div', { class: 'error small wrap' }, p.osv_error)]],
      ['Version', p => p.version || (p.purl.match(/@([^@?#/]+)(?:[?#].*)?$/) || [])[1] || h('span', { class: 'tag medium' }, 'Not set')], ['Runs on', p => (PLATFORMS.find(x => x[0] === p.platform && x[0]) || ['', '–'])[1]],
      ['Importance', p => label(p.importance)], ['Monitoring', p => (p.active ? 'On' : 'Paused')],
      ['Confirmed', p => link(p.confirmed, p, 'confirmed'), 'num'], ['Possible', p => link(p.possible, p, 'possible'), 'num'],
      ['', p => h('div', { class: 'row' }, button('Edit', () => editProduct(p)),
        !p.cpe && !p.purl && button('Other names', () => chooseNames(p)),
        button('Delete', () => confirmDialog('Delete product', `Delete ${p.name} and its CVE history?`, 'Delete',
          async () => { await api(`/products/${p.id}`, { method: 'DELETE' }); render(); }), 'danger'))],
    ], await api('/products'), { empty: 'No products yet. Add one to see which CVEs affect it.' }),
  ];
}

const DECISIONS = {
  confirmed: ['Yes, it affects us', 'Stays on the list to fix.'],
  rejected: ['No, it does not affect us', 'Leaves the list. Not reported again unless you change the product.'],
  fixed: ['Fixed', 'You updated the software or closed the hole another way.'],
  accepted: ['Accept the risk', 'You know about it and choose to live with it. You are told if it gets worse.'],
  ignored: ['Ignore', 'Leaves the list without any further alerts.'],
  open: ['Reopen', 'Goes back on the list to fix.'],
};
const STATUS = { open: 'Open', fixed: 'Fixed', accepted: 'Risk accepted', ignored: 'Ignored', rejected: 'Not affected' };
const ACTIONS = { ...STATUS, confirmed: 'Confirmed', reopened: 'Reopened', added: 'Added by hand' };
const sureness = c => h('span', { class: `tag ${c.confidence === 'confirmed' ? 'high' : 'none'}` }, label(c.confidence));

function decideDialog(ids, start, done) {
  const hint = d => DECISIONS[d][1];
  formDialog(ids.length === 1 ? 'What did you decide?' : `Decide on ${ids.length} CVEs`, [
    { name: 'decision', label: 'Decision', type: 'select', options: Object.entries(DECISIONS).map(([k, v]) => [k, v[0]]), hint: hint(start) },
    { name: 'note', label: 'Reason', type: 'textarea', hint: 'Kept in the history. Needed when you accept a risk.' },
    { name: 'review_by', label: 'Remind me to review it on (optional)', type: 'date' },
  ], { decision: start }, async v => {
    await api('/vulns/decide', { method: 'POST', body: { ids, decision: v.decision, note: v.note, review_by: (v.decision === 'accepted' && v.review_by) || null } });
    toast('Saved');
    done();
  }, form => {
    const update = () => {
      const d = form.elements.decision.value;
      form.elements.decision.parentElement.querySelector('small').textContent = hint(d);
      form.elements.review_by.parentElement.hidden = d !== 'accepted';
    };
    form.elements.decision.addEventListener('change', update);
    update();
  });
}

const range = a => {
  if (!['*', '-', ''].includes(a.version)) return a.version + (['*', '-', ''].includes(a.update) ? '' : ` ${a.update}`);
  return [['from', a.start_incl], ['after', a.start_excl], ['up to', a.end_incl], ['before', a.end_excl]]
    .filter(x => x[1]).map(x => x.join(' ')).join(', ') || 'All versions';
};

const NEEDS = Object.fromEntries(PLATFORMS);
async function showCve(id, done) {
  const [c, prods] = await Promise.all([api(`/cves/${encodeURIComponent(id)}`), api('/products')]);
  let again = false;
  const reopen = () => { again = true; d.close(); showCve(id, done).catch(e => toast(e.message)); };
  const choose = (x, start) => () => decideDialog([x.link_id], start, reopen);
  const free = prods.filter(p => !c.links.some(x => x.product_id === p.id));
  const pick = h('select', { 'aria-label': 'Product' }, free.map(p => h('option', { value: p.id }, [p.vendor, p.name, p.version].filter(Boolean).join(' '))));
  const d = dialog(c.id, h('div', {}, facts([
    ['Severity', [severity(c.severity), c.cvss !== null ? ` CVSS ${c.cvss} ` : ' ', kev(c)]], ['Vector', c.vector && h('code', {}, c.vector)],
    ['Exploit likelihood', c.epss !== null ? `${percent(c.epss)} in the next 30 days (EPSS)` : null],
    ['Published', date(c.published)], ['Updated', date(c.modified)],
    ['Official pages', [external(`https://nvd.nist.gov/vuln/detail/${c.id}`), h('br'), external(`https://www.cve.org/CVERecord?id=${c.id}`)]],
  ]), h('p', { class: 'prose' }, c.summary),
  c.links.length ? h('h3', {}, 'Your products') : null,
  c.links.map(x => h('div', { class: 'match' },
    h('div', { class: 'row' }, h('b', {}, x.product), x.status === 'open' ? sureness(x) : h('span', { class: 'tag good' }, STATUS[x.status])),
    h('p', { class: 'small' }, `Matched on: ${x.matched_on}`),
    x.status === 'open' && x.doubt && h('p', { class: 'small' }, h('b', {}, 'Please check: '), x.doubt + '.'),
    x.reason && h('p', { class: 'small wrap' }, `Reason: ${x.reason}`), x.review_by && h('p', { class: 'small' }, `Review on ${date(x.review_by)}`),
    h('div', { class: 'row' }, x.status !== 'open' ? h('button', { onclick: choose(x, 'open') }, 'Change decision')
      : [x.confidence === 'possible' && [h('button', { onclick: choose(x, 'confirmed') }, 'It affects us'), h('button', { onclick: choose(x, 'rejected') }, 'It does not')],
        h('button', { onclick: choose(x, 'fixed') }, 'Mark fixed'), h('button', { onclick: choose(x, 'accepted') }, 'Accept risk')]))),
  c.history.length ? h('details', {}, h('summary', {}, `Decision history (${c.history.length})`), table([
    ['When', x => time(x.at), 'nowrap'], ['Product', x => x.product], ['Decision', x => ACTIONS[x.action] || x.action], ['Reason', x => x.note || '–', 'wrap'], ['By', x => (x.actor === 'system' ? 'Automatic' : x.actor), 'wrap'],
  ], c.history)) : null,
  c.affected.length ? h('details', {}, h('summary', {}, `Affected products (${c.affected.length}${c.affected.length === 200 ? '+' : ''})`),
    table([['Vendor', a => a.vendor], ['Product', a => a.product], ['Versions', range], ['Only on', a => a.needs.split(',').map(n => (n && NEEDS[n]) || n).join(', ') || '–']], c.affected)) : null,
  c.references.length ? h('details', {}, h('summary', {}, `References (${c.references.length})`),
    h('ul', { class: 'list wrap' }, c.references.map(u => h('li', {}, external(u))))) : null,
  free.length ? h('details', {}, h('summary', {}, 'Does it affect a product that is not listed?'), h('div', { class: 'row filters' }, pick,
    button('Add', async () => { await api(`/cves/${c.id}/link`, { method: 'POST', body: { product_id: Number(pick.value) } }); toast('Added'); reopen(); }))) : null), {
    wide: true, onclose: () => { if (!again) done(); }, actions: [h('button', { onclick: () => d.close() }, 'Close')],
  });
}

async function vulns(params, id) {
  const prods = await api('/products');
  const chosen = new Set();
  const bar = h('div', { class: 'row filters', hidden: true }), count = h('b', {});
  const all = h('input', { type: 'checkbox', 'aria-label': 'Select all on this page', onchange: () => {
    list.el.querySelectorAll('tbody input[type=checkbox]').forEach(b => { b.checked = all.checked; all.checked ? chosen.add(Number(b.value)) : chosen.delete(Number(b.value)); });
    show();
  } });
  const show = () => { bar.hidden = !chosen.size; count.textContent = `${chosen.size} selected`; };
  bar.append(count, h('button', { onclick: () => decideDialog([...chosen], 'fixed', list.reload) }, 'Decide'));
  const list = listing('/vulns', [
    { name: 'q', label: 'Search CVEs' },
    { name: 'product', label: 'Product', options: [['', 'All products'], ...prods.map(p => [String(p.id), [p.vendor, p.name, p.version].filter(Boolean).join(' ')])] },
    { name: 'confidence', label: 'Match', options: [['', 'Confirmed and possible'], ['confirmed', 'Confirmed'], ['possible', 'Possible']] },
    { name: 'status', label: 'Status', options: Object.entries(STATUS) },
    { name: 'kev', label: 'Exploitation', options: [['', 'Exploited or not'], ['true', 'Known exploited']] },
    { name: 'sort', label: 'Sort by', options: [['priority', 'Fix first'], ['cvss', 'Highest CVSS'], ['epss', 'Highest EPSS'], ['published', 'Newest']] },
  ], [
    [all, c => h('input', { type: 'checkbox', value: c.link_id, 'aria-label': `Select ${c.id}`, onchange: e => { e.target.checked ? chosen.add(c.link_id) : chosen.delete(c.link_id); show(); } })],
    ['CVE', c => [h('b', {}, c.id), ' ', kev(c)], 'nowrap'],
    [h('span', { title: 'What to fix first, from 0 to 100. Combines severity, known exploitation, exploit likelihood and how important the product is.' }, 'Priority'), c => c.priority, 'num'],
    ['Severity', c => [severity(c.severity), h('div', { class: 'num small muted' }, c.cvss ?? '')]], ['EPSS', c => percent(c.epss), 'num'],
    ['Product', c => c.product], ['Match', c => [sureness(c), c.doubt && h('div', { class: 'small muted' }, label(c.doubt))], 'match-cell'],
    ['Summary', c => clamp(c.summary), 'text wrap'], ['Published', c => date(c.published), 'nowrap'],
  ], { initial: { status: 'open', sort: 'priority', ...params }, onload: () => { chosen.clear(); all.checked = false; show(); },
    onclick: c => showCve(c.id, list.reload).catch(e => toast(e.message)), empty: 'No CVEs match.' });
  if (id) showCve(id, list.reload).catch(e => toast(e.message));
  return [head('Vulnerabilities', button('Look up a CVE', () => formDialog('Look up a CVE', [{ name: 'id', label: 'CVE number', placeholder: 'CVE-2026-12345', required: true }], {},
    async v => { const c = await api(`/cves/${encodeURIComponent(v.id.trim())}`); showCve(c.id, list.reload); }))), bar, list.el];
}

// --- ransomware ---
async function showVictim(id) {
  const v = await api(`/ransom/victims/${id}`);
  const d = dialog(v.victim, h('div', {}, facts([
    ['Group', h('a', { href: `#/groups/${encodeURIComponent(v.group_name)}`, onclick: () => d.close() }, v.group_name)],
    ['Website', v.domain], ['Country', country(v.country)], ['Industry', v.industry], ['Attack date', date(v.attack_date)], ['First seen', time(v.discovered)],
    ['Leak site', v.leak_url && external(v.leak_url)], ['Record', v.permalink && external(v.permalink)],
  ]), v.description && [h('h3', {}, 'Claim made by the group'), h('p', { class: 'prose' }, v.description)]), { wide: true, actions: [h('button', { onclick: () => d.close() }, 'Close')] });
}

const victimColumns = [
  ['Seen', v => time(v.discovered), 'nowrap'], ['Victim', v => [h('b', {}, v.victim), v.domain && h('div', { class: 'small muted' }, v.domain)], 'wrap'],
  ['Group', v => h('a', { href: `#/groups/${encodeURIComponent(v.group_name)}` }, v.group_name)], ['Country', v => country(v.country) || '–'], ['Industry', v => v.industry || '–'],
];

function addRule(filters, values, done) {
  formDialog('Alert me about new victims', [
    { name: 'country', label: 'Country', type: 'select', options: [['', 'Any country'], ...filters.countries.map(c => [c, country(c)]).sort((a, b) => a[1].localeCompare(b[1]))] },
    { name: 'industry', label: 'Industry', type: 'select', options: [['', 'Any industry'], ...filters.industries.map(x => [x, x])] },
    { name: 'group_name', label: 'Group (optional)', placeholder: 'akira', hint: 'Choose at least one of the three. A victim must fit everything you fill in.' },
  ], { country: '', industry: '', ...values }, async v => { await api('/ransom/rules', { method: 'POST', body: v }); toast('Saved. You are told about new victims from now on.'); done?.(); });
}

async function victims(params, id) {
  const filters = await api('/ransom/filters');
  const now = { ...params };
  if (id) showVictim(id).catch(e => toast(e.message));
  return [head('Ransomware victims', button('Alert me about new victims', () => addRule(filters, { country: now.country || '', industry: now.industry || '' }))),
    listing('/ransom/victims', [
      { name: 'q', label: 'Victim, group or industry' },
      { name: 'country', label: 'Country', options: [['', 'All countries'], ...filters.countries.map(c => [c, country(c)]).sort((a, b) => a[1].localeCompare(b[1]))] },
      { name: 'industry', label: 'Industry', options: [['', 'All industries'], ...filters.industries.map(x => [x, x])] },
      { name: 'days', label: 'Period', options: [['', 'Any time'], ['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days']] },
    ], victimColumns, { initial: params, onload: state => Object.assign(now, state), onclick: v => showVictim(v.id).catch(e => toast(e.message)), empty: 'No victims match.' }).el,
    h('p', { class: 'small muted' }, 'Data from ', external('https://www.ransomware.live'), '. Listings are claims by criminals and may be false.')];
}

async function groups(params) {
  return [head('Ransomware groups'), listing('/ransom/groups', [{ name: 'q', label: 'Search groups' }], [
    ['Group', g => [h('b', {}, g.name), g.altname && h('div', { class: 'small muted' }, g.altname)]],
    ['Victims stored here', g => g.tracked_victims, 'num'], ['First seen', g => date(g.first_seen)], ['Last active', g => date(g.last_seen)],
  ], { initial: params, onclick: g => go(`#/groups/${encodeURIComponent(g.name)}`) }).el];
}

const iocColumns = [
  ['Type', i => i.type], ['Value', i => h('code', { class: 'wrap' }, i.value)], ['Group', i => i.group_name], ['Source', i => i.source], ['Confidence', i => i.confidence, 'num'],
  ['', i => button('Copy', async () => { await navigator.clipboard.writeText(i.value); toast('Copied'); })],
];

async function group(_, name) {
  const path = `/ransom/groups/${encodeURIComponent(name)}`;
  const extra = h('div', {}), about = h('p', { class: 'prose' });
  const fill = g => {
    about.textContent = g.description || 'No description available.';
    const needKey = !g.pro && h('p', { class: 'muted' }, 'Ransom notes and indicators of compromise need a Ransomware.live API key (Admin → Settings).');
    extra.replaceChildren(...[
      g.ioc_count ? [h('h3', {}, 'Indicators of compromise'), listing('/ransom/iocs', [], iocColumns, { initial: { group: g.name } }).el] : [],
      g.notes?.length ? [h('h3', {}, 'Ransom notes'), g.notes.map(n => h('details', {}, h('summary', {}, n.name), h('pre', {}, n.content)))] : [],
      g.yara?.length ? [h('h3', {}, 'YARA rules'), g.yara.map(y => h('details', {}, h('summary', {}, y.filename), h('pre', {}, y.content)))] : [],
      needKey || [],
    ].flat(3));
  };
  const g = await api(path);
  fill(g);
  if (!g.detail_at || Date.now() - new Date(g.detail_at) > 864e5) {
    api(path + '/refresh', { method: 'POST' }).then(fill, e => toast(e.message));
  }
  return [head(g.name, button('Alert me about new victims', async () => {
    await api('/ransom/rules', { method: 'POST', body: { group_name: g.name } });
    toast('Saved. You are told about new victims of this group.');
  })),
  h('section', { class: 'panel' }, facts([['Also known as', g.altname], ['First seen', date(g.first_seen)], ['Last active', date(g.last_seen)],
    ['Victims', `${g.tracked_victims} stored here` + (g.victims_count ? `, ${g.victims_count} in total` : '')]]), about, extra),
  h('h2', {}, 'Victims'), listing('/ransom/victims', [], victimColumns, { initial: { group: g.name }, onclick: v => showVictim(v.id).catch(e => toast(e.message)) }).el];
}

async function iocs(params) {
  return [head('Indicators of compromise'),
    h('p', { class: 'lead' }, 'Collected when you open a ransomware group. Needs a Ransomware.live API key.'),
    listing('/ransom/iocs', [{ name: 'q', label: 'Search values' },
      { name: 'type', label: 'Type', options: [['', 'All types'], ...['md5', 'sha1', 'sha256', 'ip', 'domain', 'url', 'email', 'btc'].map(t => [t, t])] }],
    iocColumns, { initial: params, empty: 'No indicators of compromise stored.' }).el];
}

// --- alerts ---
const KINDS = { finding: 'Dark web findings', cve: 'CVEs on your products', victim: 'Ransomware victims' };
const EMAIL_STATUS = { pending: 'Waiting', sent: 'Sent', failed: 'Failed', skipped: 'Not emailed' };

// Says plainly when emails are not getting through, instead of leaving people to wonder.
function emailNotice(s) {
  if (!s.email_wanted || (s.email_ready && !s.email_error)) return null;
  const waiting = s.email_waiting ? ` ${s.email_waiting} ${s.email_waiting === 1 ? 'alert is' : 'alerts are'} waiting to be sent.` : '';
  return h('div', { class: 'panel notice' }, h('b', {}, s.email_ready ? 'The last email could not be sent. ' : 'Email is not set up yet. '),
    s.email_ready ? s.email_error : 'You only see alerts here in the app.', waiting, ' ',
    me.role === 'admin' ? h('a', { href: '#/settings' }, 'Open the email settings') : 'Please tell your administrator.');
}

async function alerts(params) {
  const mark = (a, is_read) => api(`/alerts/${a.id}`, { method: 'PATCH', body: { is_read } });
  const list = listing('/alerts', [
    { name: 'q', label: 'Search alerts' },
    { name: 'unread', label: 'Show', options: [['', 'Read and unread'], ['true', 'Unread only']] },
    { name: 'type', label: 'About', options: [['', 'Everything'], ...Object.entries(KINDS)] },
    { name: 'severity', label: 'Severity', options: [['', 'Any severity'], ...['critical', 'high', 'medium', 'low'].map(x => [x, label(x)])] },
  ], [
    ['When', a => time(a.created_at), 'nowrap'], ['Alert', a => [a.title, h('div', { class: 'clamp muted' }, a.message)], 'text wrap'],
    ['Severity', a => severity(a.severity)], ['Email', a => EMAIL_STATUS[a.email_status], 'nowrap'],
    ['', a => button(a.is_read ? 'Mark unread' : 'Mark read', async () => { await mark(a, !a.is_read); list.reload(); badge(); }), 'nowrap'],
  ], {
    initial: params, rowClass: a => (a.is_read ? '' : 'unread'), empty: 'No alerts.',
    onclick: async a => { await mark(a, true).catch(() => {}); go(a.link); },
  });
  const all = (method, path) => async () => { await api(path, { method }); list.reload(); badge(); };
  return [head('Alerts', h('a', { class: 'button', href: '#/choices' }, 'Choose what you get'), button('Mark all read', all('POST', '/alerts/read-all')),
    button('Clear read alerts', () => confirmDialog('Clear read alerts', 'Alerts you have read are deleted. The findings and CVEs themselves stay.', 'Clear', all('DELETE', '/alerts')))),
  emailNotice(await api('/alerts/unread')), list.el];
}

const LEVELS = [['low', 'All'], ['medium', 'Medium and above'], ['high', 'High and critical'], ['critical', 'Only critical'], ['off', 'None']];
async function choices() {
  const [rules, filters, status] = await Promise.all([api('/ransom/rules'), api('/ransom/filters'), api('/alerts/unread')]);
  const select = (kind, channel) => {
    const s = h('select', { name: `${kind}.${channel}`, 'aria-label': `${KINDS[kind]}, ${channel === 'app' ? 'in the app' : 'by email'}` },
      (kind === 'victim' ? [['low', 'Yes'], ['off', 'No']] : LEVELS).map(([v, t]) => h('option', { value: v }, t)));
    const v = me.alert_prefs[kind][channel];
    s.value = kind === 'victim' && v !== 'off' ? 'low' : v;
    return s;
  };
  const form = h('form', { onsubmit: async e => {
    e.preventDefault();
    const v = readForm(form), prefs = {};
    for (const kind in KINDS) prefs[kind] = { app: v[`${kind}.app`], email: v[`${kind}.email`] };
    try { me = await api('/me', { method: 'PUT', body: { notify_email: v.notify_email, email_alerts: v.email_alerts, alert_prefs: prefs } }); toast('Saved'); } catch (err) { toast(err.message); }
  } }, table([['Tell me about', k => h('b', {}, KINDS[k])], ['In the app', k => select(k, 'app')], ['By email', k => select(k, 'email')]], Object.keys(KINDS)),
  h('p', { class: 'small muted' }, 'This applies to new alerts. Reminders you set yourself, such as reviewing an accepted risk, always appear in the app.'),
  h('div', { class: 'form' }, field({ name: 'email_alerts', label: 'Send me emails', type: 'checkbox' }, me.email_alerts),
    field({ name: 'notify_email', label: 'Send them to', type: 'email', placeholder: me.email, hint: `Leave empty to use ${me.email}` }, me.notify_email),
    h('button', { class: 'primary' }, 'Save')));
  return [head('Alert choices'), emailNotice(status), h('section', { class: 'panel' }, h('h2', {}, 'What you get'), form),
    h('section', { class: 'panel' }, h('div', { class: 'head' }, h('h2', {}, 'New ransomware victims'), button('Add', () => addRule(filters, {}, render))),
      h('p', { class: 'muted' }, 'You are told when a new victim fits one of these. About one in ten victims is listed without a country or industry; if that is added within a week, you still get the alert.'),
      table([['Country', x => country(x.country) || 'Any'], ['Industry', x => x.industry || 'Any'], ['Group', x => x.group_name || 'Any'],
        ['', x => button('Remove', async () => { await api(`/ransom/rules/${x.id}`, { method: 'DELETE' }); render(); }, 'danger')]], rules, { empty: 'None yet. For example, choose your own country.' }))];
}

// --- settings and admin ---
function inlineForm(fields, values, text, save) {
  const form = h('form', { class: 'form', onsubmit: async e => {
    e.preventDefault();
    const b = form.querySelector('button.primary');
    b.disabled = true;
    try { await save(readForm(form), form); } catch (err) { toast(err.message); } finally { b.disabled = false; }
  } }, fields.map(f => field(f, values[f.name])), h('button', { class: 'primary' }, text));
  return form;
}

async function account() {
  return [head('My account'),
    h('p', { class: 'lead' }, 'Looking for emails and alerts? ', h('a', { href: '#/choices' }, 'Choose what you get')),
    h('section', { class: 'panel' }, h('h2', {}, 'Password'), inlineForm([
      { name: 'current', label: 'Current password', type: 'password', required: true, autocomplete: 'current-password' },
      { name: 'new', label: 'New password', type: 'password', required: true, minLength: 12, autocomplete: 'new-password', hint: 'At least 12 characters. Other devices are signed out.' },
    ], {}, 'Change password', async (v, form) => { await api('/me/password', { method: 'POST', body: v }); form.reset(); toast('Password changed'); }))];
}

async function settings() {
  const s = await api('/settings');
  const secrets = ['smtp_password', 'ransomware_live_key', 'hibp_key'];
  const secret = (name, text, hint) => ({ name, label: text, type: 'password', autocomplete: 'off', placeholder: s[name] ? 'Saved. Type to replace.' : 'Not set', hint });
  const plain = Object.fromEntries(Object.entries(s).filter(([k]) => !secrets.includes(k)));
  const save = async v => {
    const body = { ...plain, ...v };
    for (const k of secrets) if (!body[k]) delete body[k];
    await api('/settings', { method: 'PUT', body });
    toast('Saved');
    render();
  };
  const remove = name => s[name] && button('Remove saved key', async () => { await api('/settings', { method: 'PUT', body: { ...plain, [name]: '' } }); render(); }, 'danger');
  return [head('Settings'),
    h('section', { class: 'panel' }, h('h2', {}, 'Email server'), inlineForm([
      { name: 'smtp_host', label: 'Server', placeholder: 'smtp.gmail.com', hint: 'Your email provider lists this under SMTP. For Gmail it is smtp.gmail.com with port 587 and STARTTLS.' }, { name: 'smtp_port', label: 'Port', type: 'number', min: 1, max: 65535 },
      { name: 'smtp_tls', label: 'Encryption', type: 'select', options: [['starttls', 'STARTTLS'], ['ssl', 'TLS'], ['none', 'None']] },
      { name: 'smtp_from', label: 'Sender address', type: 'email' }, { name: 'smtp_user', label: 'Username', autocomplete: 'off' }, secret('smtp_password', 'Password', 'Gmail and many others need an app password here, made in your account\'s security settings. Your normal password will not work.'),
      { name: 'public_url', label: 'Address of this platform', hint: 'Used for links in emails' },
    ], plain, 'Save', save), h('p', {}), h('div', { class: 'row' },
      button('Send test email', async () => { const r = await api('/settings/test-email', { method: 'POST' }); toast(`Sent to ${r.sent_to}`); }))),
    h('section', { class: 'panel' }, h('h2', {}, 'Data sources'), inlineForm([
      secret('ransomware_live_key', 'Ransomware.live API key', 'Adds ransom notes, IoCs and more victim detail. Free at ransomware.live/my'),
      secret('hibp_key', 'Have I Been Pwned API key', 'Needed to check email addresses. Watched addresses are sent to Have I Been Pwned.'),
    ], {}, 'Save', save), h('p', {}), h('div', { class: 'row' }, remove('ransomware_live_key'), remove('hibp_key'))),
    h('section', { class: 'panel' }, h('h2', {}, 'Retention'), inlineForm([
      { name: 'retention_days', label: 'Delete finding details after (days)', type: 'number', min: 1, max: 3650, hint: 'Findings marked to keep are not affected.' },
    ], plain, 'Save', save))];
}

function showPassword(r) {
  const d = dialog('Temporary password', h('div', {}, h('p', {}, `Give this to ${r.email}. It is shown only once.`), h('pre', {}, r.password)),
    { actions: [h('button', { onclick: () => d.close() }, 'Done')], onclose: render });
}

async function users() {
  const patch = (u, body) => api(`/users/${u.id}`, { method: 'PATCH', body });
  return [head('Users', button('Add user', () => formDialog('Add user', [
    { name: 'email', label: 'Email', type: 'email', required: true }, { name: 'role', label: 'Role', type: 'select', options: ['analyst', 'admin'] },
  ], { role: 'analyst' }, async v => showPassword(await api('/users', { method: 'POST', body: v }))), 'primary')),
  h('p', { class: 'lead' }, 'Everyone has their own indicators, products and alerts. Admins also manage settings, users and watched pages.'),
  table([
    ['User', u => h('b', { class: 'wrap' }, u.email)], ['Role', u => label(u.role)], ['Status', u => (u.is_active ? 'Active' : 'Disabled')], ['Added', u => date(u.created_at)],
    ['', u => (u.id === me.id ? h('span', { class: 'muted' }, 'You') : h('div', { class: 'row' },
      button(u.role === 'admin' ? 'Make analyst' : 'Make admin', async () => { await patch(u, { role: u.role === 'admin' ? 'analyst' : 'admin' }); render(); }),
      button(u.is_active ? 'Disable' : 'Enable', async () => { await patch(u, { is_active: !u.is_active }); render(); }),
      button('Reset password', () => confirmDialog('Reset password', `${u.email} will be signed out and need the new password.`, 'Reset', async () => showPassword(await patch(u, { reset_password: true })))),
      button('Delete', () => confirmDialog('Delete user', `Permanently delete ${u.email} with all their indicators, findings, products and alerts?`, 'Delete',
        async () => { await api(`/users/${u.id}`, { method: 'DELETE' }); render(); }), 'danger')))],
  ], await api('/users'))];
}

const JOBS = { cve: 'CVE data', older_cves: 'Older CVEs for packages', ransomware: 'Ransomware data', indicators: 'Indicator checks', email: 'Email', retention: 'Clean-up' };
async function system() {
  const status = j => {
    if (j.requested) return h('span', { class: 'tag medium' }, 'Queued');
    if (!j.started_at) return h('span', { class: 'tag none' }, 'Not run yet');
    if (!j.finished_at || j.started_at > j.finished_at) return h('span', { class: 'tag medium' }, 'Running');
    return j.ok_at === j.finished_at ? h('span', { class: 'tag good' }, 'OK') : h('span', { class: 'tag critical' }, 'Failed');
  };
  return [head('System', button('Refresh', render)),
    table([
      ['Job', j => h('b', {}, JOBS[j.name])], ['Status', status], ['Last finished', j => time(j.finished_at), 'nowrap'], ['Result', j => j.message || '–', 'text wrap'],
      ['', j => ['cve', 'ransomware', 'retention'].includes(j.name) && button('Run now', async () => { await api(`/jobs/${j.name}/run`, { method: 'POST' }); render(); })],
    ], await api('/jobs')),
    h('h3', {}, 'Activity'), listing('/audit', [], [['When', a => time(a.at), 'nowrap'], ['Who', a => a.actor, 'wrap'], ['Action', a => a.action], ['Detail', a => a.detail, 'wrap']]).el,
    h('h3', {}, 'Emails'), listing('/email-log', [], [['When', a => time(a.at), 'nowrap'], ['To', a => a.recipient, 'wrap'], ['Alerts', a => a.alerts, 'num'], ['Result', a => [label(a.status), a.error && h('div', { class: 'error small wrap' }, a.error)]]], { empty: 'No emails sent yet.' }).el];
}

// --- shell and routing ---
const NAV = [
  ['dashboard', 'Dashboard', dashboard], ['alerts', 'Alerts', alerts],
  ['', 'Dark web'], ['findings', 'Findings', findings], ['indicators', 'Indicators', indicators], ['sources', 'Sources', sources],
  ['', 'Software'], ['vulns', 'Vulnerabilities', vulns], ['products', 'Products', products],
  ['', 'Ransomware'], ['victims', 'Victims', victims], ['groups', 'Groups', groups], ['iocs', 'IoCs', iocs],
  ['', 'Admin', null, true], ['settings', 'Settings', settings, true], ['users', 'Users', users, true], ['system', 'System', system, true],
];

function login() {
  const error = h('p', { class: 'error', role: 'alert' });
  const form = h('form', { class: 'panel', onsubmit: async e => {
    e.preventDefault();
    try { me = await api('/login', { method: 'POST', body: readForm(form) }); render(); } catch (err) { error.textContent = err.message; }
  } }, h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Darkmoon CTI'),
  field({ name: 'email', label: 'Email', type: 'email', required: true, autocomplete: 'username' }),
  field({ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'current-password' }), error,
  h('button', { class: 'primary' }, 'Sign in'));
  root.replaceChildren(h('div', { class: 'login' }, form));
}

async function badge() {
  const el = document.querySelector('.side .badge');
  if (!me || !el) return;
  const { count } = await api('/alerts/unread').catch(() => ({ count: 0 }));
  el.hidden = !count;
  el.textContent = count > 99 ? '99+' : count;
}

let visit = 0;
async function render() {
  if (!me) return login();
  const mine = ++visit;
  const [path, search = ''] = location.hash.replace(/^#\/?/, '').split('?');
  let [name, id] = path.split('/');
  const params = Object.fromEntries(new URLSearchParams(search));
  if (id) id = decodeURIComponent(id);
  let view = NAV.find(n => n[0] && n[0] === name && (!n[3] || me.role === 'admin'))?.[2];
  let active = name;
  if (name === 'cve') { view = vulns; active = 'vulns'; }
  if (name === 'groups' && id) view = group;
  if (name === 'account') view = account;
  if (name === 'choices') { view = choices; active = 'alerts'; }
  if (!view) { view = dashboard; active = 'dashboard'; }
  const main = h('main', {}, h('p', { class: 'muted' }, 'Loading…'));
  document.querySelectorAll('dialog').forEach(d => d.remove());
  root.replaceChildren(h('div', { class: 'shell' }, h('nav', { class: 'side', 'aria-label': 'Main' },
    h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Darkmoon CTI'),
    NAV.filter(n => !n[3] || me.role === 'admin').map(([key, text]) => (key
      ? h('a', { href: `#/${key}`, ...(key === active ? { 'aria-current': 'page' } : {}) }, text, key === 'alerts' && h('span', { class: 'badge', hidden: true }))
      : h('div', { class: 'group' }, text))),
    h('div', { class: 'who' }, me.email, h('a', { href: '#/account', ...(active === 'account' ? { 'aria-current': 'page' } : {}) }, 'My account'),
      button('Sign out', async () => { await api('/logout', { method: 'POST' }); me = null; login(); }))), main));
  badge();
  try {
    const content = await view(params, id);
    if (mine === visit) main.replaceChildren(...content.flat().filter(Boolean));
  } catch (e) { if (mine === visit) main.replaceChildren(h('p', { class: 'error' }, e.message)); }
}

window.addEventListener('hashchange', render);
window.addEventListener('signed-out', () => { if (me) { me = null; login(); } });
setInterval(badge, 60000);
api('/me').then(u => { me = u; render(); }, login);
