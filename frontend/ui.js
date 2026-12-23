// Small DOM helpers. Text always goes in as text nodes, so scraped content can never become markup.
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...children.flat(3).filter(c => c !== null && c !== undefined && c !== false));
  return el;
}

export async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch('/api' + path, {
    method,
    headers: { 'X-Requested-With': 'cti', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.ok) return data;
  if (res.status === 401 && path !== '/login') window.dispatchEvent(new Event('signed-out'));
  const d = data.detail;
  const text = Array.isArray(d) ? d.map(e => `${e.loc.at(-1)}: ${e.msg.replace('Value error, ', '')}`).join('. ') : d;
  throw new Error(text || `Request failed (${res.status})`);
}

export function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined && v !== false) q.set(k, v);
  const s = q.toString();
  return s ? '?' + s : '';
}

export function toast(text) {
  document.querySelector('.toast')?.remove();
  const el = h('div', { class: 'toast', role: 'status' }, text);
  (document.querySelector('dialog[open]') || document.body).append(el);
  setTimeout(() => el.remove(), 5000);
}

// Wraps a click handler: disables the button while it runs and reports failures.
export const act = fn => async e => {
  const b = e.currentTarget;
  b.disabled = true;
  try { await fn(e); } catch (err) { toast(err.message); } finally { b.disabled = false; }
};

export const date = s => (s ? new Date(s).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '–');
export const time = s => (s ? new Date(s).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Never');
export const label = s => (s ? s[0].toUpperCase() + s.slice(1).replaceAll('_', ' ') : '');
export const severity = s => h('span', { class: `tag ${s || 'none'}` }, s ? label(s) : 'Not rated');
export const percent = n => (n === null ? '–' : (n * 100).toFixed(n < 0.1 ? 1 : 0) + '%');
export const external = url => (/^https?:\/\//.test(url) && !/^https?:\/\/[^/]*\.onion/i.test(url)
  ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, url)
  // Onion links are shown defanged: never one accidental click away.
  : h('code', {}, url.replace(/^http/i, 'hxxp').replace(/\.onion/i, '[.]onion')));

export function dialog(title, content, { wide = false, actions = [], onclose } = {}) {
  const d = h('dialog', { class: wide ? 'wide' : '', 'aria-label': title }, h('h2', {}, title), content,
    actions.length ? h('div', { class: 'actions' }, actions) : null);
  d.addEventListener('close', () => {
    const message = d.querySelector('.toast'); // keep "Saved" on screen when its dialog goes away
    d.remove();
    if (message) (document.querySelector('dialog[open]') || document.body).append(message);
    onclose?.();
  });
  d.addEventListener('click', e => { if (e.target === d) d.close(); });
  document.body.append(d);
  d.showModal();
  return d;
}

export function confirmDialog(title, text, verb, fn) {
  const d = dialog(title, h('p', {}, text), {
    actions: [h('button', { onclick: () => d.close() }, 'Cancel'),
      h('button', { class: 'danger', onclick: act(async () => { await fn(); d.close(); }) }, verb)],
  });
}

// fields: [{name, label, type, options, hint, required, ...}]
export function field(f, value) {
  const props = { name: f.name, required: f.required, placeholder: f.placeholder, disabled: f.disabled, min: f.min, max: f.max, minLength: f.minLength, autocomplete: f.autocomplete };
  for (const k in props) if (props[k] === undefined) delete props[k];
  if (f.type === 'checkbox') return h('label', { class: 'check' }, h('input', { ...props, type: 'checkbox', checked: !!value }), f.label);
  let input;
  if (f.type === 'select') {
    input = h('select', props, f.options.map(o => { const [v, t] = Array.isArray(o) ? o : [o, label(o)]; return h('option', { value: v }, t); }));
    if (value !== undefined) input.value = value;
  } else if (f.type === 'textarea') input = h('textarea', { ...props, rows: 3, value: value ?? '' });
  else input = h('input', { ...props, type: f.type || 'text', value: value ?? '' });
  return h('label', { class: 'field' }, h('span', {}, f.label), input, f.hint ? h('small', {}, f.hint) : null);
}

export function readForm(form) {
  const out = {};
  for (const el of form.elements) if (el.name) out[el.name] = el.type === 'checkbox' ? el.checked : el.value;
  return out;
}

export function formDialog(title, fields, values, save, extra) {
  const error = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary', type: 'submit' }, 'Save');
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault();
      submit.disabled = true;
      error.textContent = '';
      try { await save(readForm(form)); d.close(); } catch (err) { error.textContent = err.message; } finally { submit.disabled = false; }
    },
  }, fields.map(f => field(f, values[f.name])), error,
  h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'), submit));
  extra?.(form);
  const d = dialog(title, form);
}

// columns: [[heading, row => cell, class]]
export function table(columns, rows, { onclick, empty = 'Nothing here yet.', rowClass } = {}) {
  if (!rows.length) return h('div', { class: 'table' }, h('div', { class: 'empty' }, empty));
  return h('div', { class: 'table' }, h('table', {},
    h('thead', {}, h('tr', {}, columns.map(c => h('th', { scope: 'col' }, c[0])))),
    h('tbody', {}, rows.map(r => h('tr', {
      class: [onclick ? 'click' : '', rowClass?.(r) || ''].join(' ').trim(),
      ...(onclick ? {
        tabIndex: 0,
        onclick: e => { if (!e.target.closest('a,button,input')) onclick(r); },
        onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) onclick(r); },
      } : {}),
    }, columns.map(c => h('td', { class: c[2] || '' }, c[1](r))))))));
}

// A filterable, paginated list bound to an endpoint that returns {items,total,page,size}.
export function listing(endpoint, filters, columns, options = {}) {
  const state = { page: 1, ...options.initial };
  const body = h('div', {});
  let latest = 0;
  async function load() {
    const mine = ++latest;
    try {
      const data = await api(endpoint + query(state));
      if (mine !== latest) return;
      options.onload?.(state);
      const pages = Math.max(1, Math.ceil(data.total / data.size));
      const go = n => () => { state.page = n; load(); };
      body.replaceChildren(table(columns, data.items, options), h('div', { class: 'row small muted' },
        h('p', { class: 'num' }, `${data.total.toLocaleString()} total`),
        pages > 1 && [h('button', { disabled: data.page <= 1, onclick: go(data.page - 1) }, 'Previous'),
          `Page ${data.page} of ${pages}`,
          h('button', { disabled: data.page >= pages, onclick: go(data.page + 1) }, 'Next')]));
    } catch (e) { if (mine === latest) body.replaceChildren(h('p', { class: 'error' }, e.message)); }
  }
  let timer;
  const controls = filters.map(f => {
    const set = v => { state[f.name] = v; state.page = 1; load(); };
    if (f.options) {
      const s = h('select', { 'aria-label': f.label, onchange: e => set(e.target.value) }, f.options.map(([v, t]) => h('option', { value: v }, t)));
      s.value = state[f.name] ?? '';
      return s;
    }
    return h('input', { type: 'search', placeholder: f.label, 'aria-label': f.label, value: state[f.name] ?? '',
      oninput: e => { clearTimeout(timer); timer = setTimeout(() => set(e.target.value.trim()), 250); } });
  });
  const el = h('div', {}, controls.length ? h('div', { class: 'row filters' }, controls) : null, body);
  load();
  return { el, reload: load };
}

const SVG = 'http://www.w3.org/2000/svg';
function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...children);
  return el;
}

export function dayChart(days) {
  const W = 1000, H = 190, left = 34, bottom = 22, top = 10;
  const raw = Math.max(1, ...days.map(d => d.count));
  const mag = 10 ** Math.floor(Math.log10(raw));
  const max = Math.max(2, [1, 2, 4, 5, 10].map(m => m * mag).find(m => m >= raw));
  const step = (W - left) / days.length, y = v => top + (H - top - bottom) * (1 - v / max);
  const box = h('div', { class: 'chartbox' });
  const tip = h('div', { class: 'tip', hidden: true });
  const chart = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'New ransomware victims per day, last 30 days' });
  for (const v of [0, max / 2, max]) {
    chart.append(svg('line', { x1: left, x2: W, y1: y(v), y2: y(v) }), svg('text', { x: left - 6, y: y(v) + 4, 'text-anchor': 'end' }, String(v)));
  }
  days.forEach((d, i) => {
    const x = left + i * step + 3, w = step - 6, yy = y(d.count), base = y(0), r = Math.min(4, base - yy);
    const name = new Date(d.day + 'T12:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const hit = svg('rect', { class: 'hit', x: left + i * step, y: top, width: step, height: H - top - bottom });
    hit.addEventListener('mouseenter', () => {
      tip.textContent = `${name}: ${d.count} ${d.count === 1 ? 'victim' : 'victims'}`;
      tip.style.left = Math.min(93, Math.max(7, (x + w / 2) / W * 100)) + '%';
      tip.hidden = false;
    });
    hit.addEventListener('mouseleave', () => { tip.hidden = true; });
    chart.append(hit);
    if (d.count) chart.append(svg('path', { class: 'bar', 'pointer-events': 'none', d: `M${x} ${base}V${yy + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${base}z` }));
    if (i % 7 === 0) chart.append(svg('text', { x: x + w / 2, y: H - 5, 'text-anchor': 'middle' }, name));
  });
  box.append(chart, tip, h('details', {}, h('summary', {}, 'Show as table'),
    table([['Day', d => date(d.day + 'T12:00')], ['Victims', d => d.count, 'num']], [...days].reverse())));
  return box;
}
