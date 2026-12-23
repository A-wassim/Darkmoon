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
const facts = pairs => h('dl', {}, pairs.filter(p => p && p[1] !== '' && p[1] !== null).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

// --- dashboard ---
async function dashboard() {
  const d = await api('/dashboard');
  const stat = (n, text, href) => h('a', { href }, h('b', { class: 'num' }, n.toLocaleString()), text);
  return [
    head('Dashboard'),
    !d.cve_loaded && h('div', { class: 'panel' }, 'CVE data is still loading. The first import takes several minutes; products are matched as soon as it finishes.'),
    h('div', { class: 'stats' },
      stat(d.new_findings, 'findings to review', '#/findings?status=new'),
      stat(d.open_cves, 'open CVEs on your products', '#/vulns'),
      stat(d.kev_cves, 'of those known exploited', '#/vulns?kev=true'),
      stat(d.victims_week, 'ransomware victims this week', '#/victims?days=7')),
    h('div', { class: 'cols' },
      h('section', { class: 'panel' }, h('h2', {}, 'CVEs to fix first'),
        d.top_cves.length ? h('ul', { class: 'list' }, d.top_cves.map(c => h('li', {},
          h('div', { class: 'row' }, h('a', { href: `#/cve/${c.id}` }, c.id), severity(c.severity), kev(c),
            h('span', { class: 'muted small' }, `${c.product}, ${percent(c.epss)} exploit likelihood`)), clamp(c.summary))))
          : h('p', { class: 'muted' }, d.products ? 'No open CVEs match your products.' : ['Nothing to match yet. ', h('a', { href: '#/products' }, 'Add a product')])),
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
function editProduct(p) {
  formDialog(p ? 'Edit product' : 'Add product', [
    { name: 'name', label: 'Product', required: true, placeholder: 'nginx', hint: 'Pick a suggestion when there is one: exact names match best.' },
    { name: 'vendor', label: 'Vendor', placeholder: 'f5' },
    { name: 'version', label: 'Version', placeholder: '1.24.0', hint: 'One version, or a range such as 1.20 - 1.24. Leave empty to match every version.' },
    { name: 'cpe', label: 'CPE (optional)', placeholder: 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', hint: 'The official product ID. If set, it is used instead of the names above.' },
    { name: 'context', label: 'Role', placeholder: 'Critical server' },
    { name: 'active', label: 'Monitoring is on', type: 'checkbox' },
  ], p || { active: true }, async v => {
    await api(p ? `/products/${p.id}` : '/products', { method: p ? 'PUT' : 'POST', body: v });
    render();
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

async function products() {
  return [
    head('Products', button('Add product', () => editProduct(null), 'primary')),
    h('p', { class: 'lead' }, 'Software you run. New CVEs are matched against this list every day.'),
    table([
      ['Product', p => [h('b', {}, [p.vendor, p.name].filter(Boolean).join(' ')), p.cpe && h('div', {}, h('code', {}, p.cpe))]],
      ['Version', p => p.version || 'Any'], ['Role', p => p.context || '–'], ['Monitoring', p => (p.active ? 'On' : 'Paused')],
      ['Open CVEs', p => (p.open_cves ? h('a', { href: `#/vulns?product=${p.id}` }, p.open_cves) : '0'), 'num'],
      ['', p => h('div', { class: 'row' }, button('Edit', () => editProduct(p)),
        button('Delete', () => confirmDialog('Delete product', `Delete ${p.name} and its CVE history?`, 'Delete',
          async () => { await api(`/products/${p.id}`, { method: 'DELETE' }); render(); }), 'danger'))],
    ], await api('/products'), { empty: 'No products yet. Add one to see which CVEs affect it.' }),
  ];
}

const range = a => {
  if (!['*', '-', ''].includes(a.version)) return a.version + (['*', '-', ''].includes(a.update) ? '' : ` ${a.update}`);
  return [['from', a.start_incl], ['after', a.start_excl], ['up to', a.end_incl], ['before', a.end_excl]]
    .filter(x => x[1]).map(x => x.join(' ')).join(', ') || 'All versions';
};

async function showCve(id, done) {
  const c = await api(`/cves/${encodeURIComponent(id)}`);
  const set = (link, status) => act(async () => {
    await api(`/vulns/${link.link_id}`, { method: 'PATCH', body: { status } });
    d.close();
    toast(status === 'open' ? 'Reopened' : `Marked as ${status}. No more alerts for this CVE on this product.`);
  });
  const d = dialog(c.id, h('div', {}, facts([
    ['Severity', [severity(c.severity), c.cvss !== null ? ` CVSS ${c.cvss} ` : ' ', kev(c)]], ['Vector', c.vector && h('code', {}, c.vector)],
    ['Exploit likelihood', c.epss !== null ? `${percent(c.epss)} in the next 30 days (EPSS)` : null],
    ['Published', date(c.published)], ['Updated', date(c.modified)],
    ['Official pages', [external(`https://nvd.nist.gov/vuln/detail/${c.id}`), h('br'), external(`https://www.cve.org/CVERecord?id=${c.id}`)]],
  ]), h('p', { class: 'prose' }, c.summary),
  c.links.length ? [h('h3', {}, 'Your products'), table([['Product', x => h('b', {}, x.product)], ['Why it matched', x => x.matched_on], ['Status', x => label(x.status)],
    ['', x => h('div', { class: 'row' }, x.status === 'open'
      ? [h('button', { onclick: set(x, 'fixed') }, 'Mark fixed'), h('button', { onclick: set(x, 'ignored') }, 'Ignore')]
      : h('button', { onclick: set(x, 'open') }, 'Reopen'))]], c.links)] : null,
  c.affected.length ? h('details', {}, h('summary', {}, `Affected products (${c.affected.length}${c.affected.length === 200 ? '+' : ''})`),
    table([['Vendor', a => a.vendor], ['Product', a => a.product], ['Versions', range]], c.affected)) : null,
  c.references.length ? h('details', {}, h('summary', {}, `References (${c.references.length})`),
    h('ul', { class: 'list wrap' }, c.references.map(u => h('li', {}, external(u))))) : null), {
    wide: true, onclose: done, actions: [h('button', { onclick: () => d.close() }, 'Close')],
  });
}

async function vulns(params, id) {
  const prods = await api('/products');
  const list = listing('/vulns', [
    { name: 'q', label: 'Search CVEs' },
    { name: 'product', label: 'Product', options: [['', 'All products'], ...prods.map(p => [String(p.id), [p.vendor, p.name, p.version].filter(Boolean).join(' ')])] },
    { name: 'status', label: 'Status', options: [['open', 'Open'], ['fixed', 'Fixed'], ['ignored', 'Ignored']] },
    { name: 'kev', label: 'Exploitation', options: [['', 'Any'], ['true', 'Known exploited']] },
    { name: 'sort', label: 'Sort by', options: [['cvss', 'Highest CVSS'], ['epss', 'Highest EPSS'], ['published', 'Newest']] },
  ], [
    ['CVE', c => [h('b', {}, c.id), ' ', kev(c)], 'nowrap'], ['Severity', c => [severity(c.severity), h('div', { class: 'num small muted' }, c.cvss ?? '')]],
    ['EPSS', c => percent(c.epss), 'num'], ['Product', c => c.product], ['Summary', c => clamp(c.summary), 'text'], ['Published', c => date(c.published), 'nowrap'],
  ], { initial: { status: 'open', sort: 'cvss', ...params }, onclick: c => showCve(c.id, list.reload), empty: 'No CVEs match.' });
  if (id) showCve(id, list.reload).catch(e => toast(e.message));
  return [head('Vulnerabilities'), list.el];
}

// --- ransomware ---
async function showVictim(id) {
  const v = await api(`/ransom/victims/${id}`);
  const d = dialog(v.victim, h('div', {}, facts([
    ['Group', h('a', { href: `#/groups/${encodeURIComponent(v.group_name)}`, onclick: () => d.close() }, v.group_name)],
    ['Website', v.domain], ['Country', v.country], ['Industry', v.industry], ['Attack date', date(v.attack_date)], ['First seen', time(v.discovered)],
    ['Leak site', v.leak_url && external(v.leak_url)], ['Record', v.permalink && external(v.permalink)],
  ]), v.description && [h('h3', {}, 'Claim made by the group'), h('p', { class: 'prose' }, v.description)]), { wide: true, actions: [h('button', { onclick: () => d.close() }, 'Close')] });
}

const victimColumns = [
  ['Seen', v => time(v.discovered), 'nowrap'], ['Victim', v => [h('b', {}, v.victim), v.domain && h('div', { class: 'small muted' }, v.domain)], 'wrap'],
  ['Group', v => h('a', { href: `#/groups/${encodeURIComponent(v.group_name)}` }, v.group_name)], ['Country', v => v.country || '–'], ['Industry', v => v.industry || '–'],
];

async function victims(params) {
  return [head('Ransomware victims'), listing('/ransom/victims', [
    { name: 'q', label: 'Victim, group or industry' }, { name: 'country', label: 'Country code' },
    { name: 'days', label: 'Period', options: [['', 'Any time'], ['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days']] },
  ], victimColumns, { initial: params, onclick: v => showVictim(v.id).catch(e => toast(e.message)), empty: 'No victims match.' }).el,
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
    await api('/indicators', { method: 'POST', body: { type: 'group', value: g.name, schedule: 'daily' } });
    toast('Added to your indicators');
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
async function alerts(params) {
  const list = listing('/alerts', [{ name: 'unread', label: 'Show', options: [['', 'All alerts'], ['true', 'Unread only']] }], [
    ['When', a => time(a.created_at), 'nowrap'], ['Alert', a => [a.title, h('div', { class: 'clamp muted' }, a.message)], 'text'],
    ['Severity', a => severity(a.severity)], ['Email', a => label(a.email_status)],
  ], {
    initial: params, rowClass: a => (a.is_read ? '' : 'unread'), empty: 'No alerts.',
    onclick: async a => { await api(`/alerts/${a.id}/read`, { method: 'POST' }).catch(() => {}); go(a.link); },
  });
  const all = (method, path) => async () => { await api(path, { method }); list.reload(); badge(); };
  return [head('Alerts', button('Mark all read', all('POST', '/alerts/read-all')), button('Clear read alerts', all('DELETE', '/alerts'))), list.el];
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
    h('section', { class: 'panel' }, h('h2', {}, 'Alert emails'), inlineForm([
      { name: 'email_alerts', label: 'Email me when something new is found', type: 'checkbox' },
      { name: 'notify_email', label: 'Send to', type: 'email', placeholder: me.email, hint: `Leave empty to use ${me.email}` },
    ], me, 'Save', async v => { me = await api('/me', { method: 'PUT', body: v }); toast('Saved'); })),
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
      { name: 'smtp_host', label: 'Server', placeholder: 'smtp.example.com' }, { name: 'smtp_port', label: 'Port', type: 'number', min: 1, max: 65535 },
      { name: 'smtp_tls', label: 'Encryption', type: 'select', options: [['starttls', 'STARTTLS'], ['ssl', 'TLS'], ['none', 'None']] },
      { name: 'smtp_from', label: 'Sender address', type: 'email' }, { name: 'smtp_user', label: 'Username', autocomplete: 'off' }, secret('smtp_password', 'Password'),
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

const JOBS = { cve: 'CVE data', ransomware: 'Ransomware data', indicators: 'Indicator checks', email: 'Email', retention: 'Clean-up' };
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
