'use strict';
// All API values, including email bodies, are inserted as text. No scanned URL is opened.
const $ = (id) => document.getElementById(id);
const paths = {
  plus: 'M5 12h14M12 5v14',
  moon: 'M20.7 14A9 9 0 0 1 10 3.3 9 9 0 1 0 20.7 14Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
  high: 'M8 3h8l5 5v8l-5 5H8l-5-5V8ZM12 7v6m0 3.5h.01',
  medium: 'M10.3 4a2 2 0 0 1 3.4 0L22 18a2 2 0 0 1-1.7 3H3.7A2 2 0 0 1 2 18ZM12 9v5m0 3h.01',
  low: 'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0ZM7.5 12l3 3 6-6',
  all: 'M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z',
  shield: 'M12 2 3.5 5.5V11c0 5 4.5 9 8.5 11 4-2 8.5-6 8.5-11V5.5ZM8 12l2.5 2.5 5.5-6',
  scan: 'M3 8V5a2 2 0 0 1 2-2h3m8 0h3a2 2 0 0 1 2 2v3m0 8v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3M3 12h18',
  history: 'M3 11a9 9 0 1 1 2.4 7M3 5v6h6m3-4v5l3 2',
  chart: 'M3 3v16a2 2 0 0 0 2 2h16M8 16v-5m5 5V5m5 11V8',
  fingerprint:
    'M3 11a9 9 0 0 1 18 0M5 18c2-2 2-4 2-7a5 5 0 0 1 10 0c0 5-1 8-2 10M12 11c0 3 0 7-3 10m11-6-1 3M3 14v1',
  network:
    'M8 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0m0 14a3 3 0 1 1-6 0 3 3 0 1 1 6 0m14-7a3 3 0 1 1-6 0 3 3 0 1 1 6 0M8 5h1c3 0 2 7 6 7h1m-8 7h1c3 0 2-7 6-7',
  timeline: 'M6 7V3m0 12v-4m0 10v-2M4 7h4v4H4zM4 15h4v4H4zM12 8h9m-9 3h5m-5 5h9m-9 3h5',
  mail: 'M4 4.5h16a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-11a2 2 0 0 1 2-2ZM3 6l9 7 9-7',
  qr: 'M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h2v2h-2zm6 0h1v4m-7 1v2h3m3 0h1',
  link: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71',
  server:
    'M4 3h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM3 15a1 1 0 0 1 1-1h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1zM7 6.5h.5M7 17.5h.5',
  book: 'M12 6c-2-2-6-2.5-10-1v14c4-1.5 8-1 10 1 2-2 6-2.5 10-1V5c-4-1.5-8-1-10 1Zm0 0v14',
  globe:
    'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM2.5 12h19M12 2.5c-5.3 5.2-5.3 13.8 0 19 5.3-5.2 5.3-13.8 0-19Z',
  clipboard: 'M9 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3M9 3h6v4H9z',
  lock: 'M5 10h14v11H5ZM8 10V7a4 4 0 1 1 8 0v3m-4 5v2',
  refresh: 'M20 10a8.3 8.3 0 0 0-14-4L3 9m0-6v6h6m-5 5a8.3 8.3 0 0 0 14 4l3-3m0 6v-6h-6',
  help: 'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0ZM9 9a3 3 0 1 1 4 2.83c-1 .4-1 1.17-1 2.17m0 3h.01',
  info: 'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0ZM12 11v6m0-10h.01',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  upload: 'M12 16V3m-5 5 5-5 5 5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4',
  arrow: 'M4 12h16m-7-7 7 7-7 7',
  right: 'm9 6 6 6-6 6',
  left: 'm15 6-6 6 6 6',
  down: 'm6 9 6 6 6-6',
  close: 'M6 6l12 12M6 18 18 6',
  menu: 'M3 6h18M3 12h18M3 18h18',
  chevrons: 'm8 9 4-4 4 4m0 6-4 4-4-4',
  copy: 'M9 9h12v12H9ZM15 6V3H3v12h3',
  download: 'M12 3v13m-5-5 5 5 5-5M3 16v5h18v-5',
};
function icon(name, cls = '') {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg'),
    path = document.createElementNS(ns, 'path');
  for (const [key, value] of Object.entries({
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 1.5,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
    class: cls,
  }))
    svg.setAttribute(key, value);
  path.setAttribute('d', paths[name]);
  svg.append(path);
  return svg;
}
function el(tag, cls = '', ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of children) if (child != null) node.append(child instanceof Node ? child : String(child));
  return node;
}
const box = (cls, ...content) => el('div', cls, ...content);
const span = (text, cls = '') => el('span', cls, text);
function button(text, cls, fn, symbol) {
  const b = el('button', cls, symbol ? icon(symbol) : null, text);
  b.type = 'button';
  b.onclick = fn;
  return b;
}
function tool(name, label, fn, cls = 'icon') {
  const b = button('', cls, fn, name);
  b.title = label;
  b.setAttribute('aria-label', label);
  return b;
}
document.querySelectorAll('[data-icon]').forEach((n) => n.prepend(icon(n.dataset.icon)));

const routes = {
  scan: 'Scanner',
  history: 'History',
  logins: 'Sign-ins',
  correlations: 'Linked activity',
  timeline: 'Timeline',
  analytics: 'Reports',
};
const typeIcon = {
  'QR code': 'qr',
  Email: 'mail',
  URL: 'link',
  Login: 'fingerprint',
  Correlation: 'network',
};
const words = {
  HIGH: 'High risk',
  MEDIUM: 'Needs review',
  LOW: 'Low risk',
  'LOGIN ALERT': 'Alert',
  'NO LOGIN ALERT': 'No alert',
  URL: 'Link',
  Login: 'Sign-in',
  Correlation: 'Linked activity',
};
const label = (s) => words[s] || s;
const fmt = (t) =>
  t && Number.isFinite(Date.parse(t))
    ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
    : 'Time unknown';
const types = ['URL', 'QR code', 'Email'];
const tabScans = [];
let route = 'scan',
  mode = 'URL',
  revision = 0,
  sampleData,
  engine,
  toastTimer,
  timelineUser = '',
  scanning = false,
  picked = null;

const phone = matchMedia('(max-width:760px)');
const headings = {
  history: ['All checks', 'High risk', 'Needs review', 'Low risk'],
  logins: ['All sign-ins', 'Alerts', 'Needs review', 'No alert'],
  correlations: ['All pairs', 'Possible link', 'No link'],
  timeline: ['All events', 'High risk or alert', 'Needs review', 'Low risk or no alert'],
};
function tag(tone, type) {
  const tags = { high: 'High risk', medium: 'Needs review', low: 'Low risk' };
  if (type === 'Login') Object.assign(tags, { high: 'Alert', low: 'No alert' });
  if (type === 'Correlation') Object.assign(tags, { medium: 'Possible link', low: 'No link' });
  return el('span', 'tag ' + tone, icon(tone), tags[tone]);
}
async function unpack(response) {
  const data = await response.json().catch(() => null);
  if (!response.ok || !data)
    throw new Error(
      typeof data?.detail === 'string'
        ? data.detail
        : 'Request failed (' + response.status + '). Check your input and try again.',
    );
  return data;
}
const jsonBody = (data) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(data),
});
const request = (path, opts) => fetch(path, opts).then(unpack);
const message = (e) =>
  e instanceof TypeError
    ? 'Can’t reach QRakshak. Make sure the local service is running and try again.'
    : e.message;
function toast(text) {
  $('toast').textContent = text;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($('toast').hidden = true), 3400);
}
function modal(title, ...nodes) {
  $('dialog-title').textContent = title;
  $('dialog-content').replaceChildren(...nodes);
  if (!$('dialog').open) $('dialog').showModal();
}
const closeDialog = () => $('dialog').close();
$('close').onclick = closeDialog;
$('dialog').onclick = (e) => {
  if (
    e.target === $('dialog') &&
    !$('dialog').contains(document.elementFromPoint(e.clientX, e.clientY)?.parentElement)
  ) {
    const b = $('dialog').getBoundingClientRect();
    if (e.clientX < b.left || e.clientX > b.right || e.clientY < b.top || e.clientY > b.bottom) closeDialog();
  }
};
function facts(entries) {
  const list = el('dl', 'facts');
  for (const [key, val] of entries)
    if (val !== undefined && val !== null && val !== '') {
      const content =
        typeof val === 'string' && val.length > 150
          ? section(val.slice(0, 100) + '…  Show full text', el('p', '', val))
          : val;
      list.append(el('dt', '', key), el('dd', '', content));
    }
  return list;
}
function section(title, ...children) {
  return el('details', '', el('summary', '', title), ...children);
}
function rawDetails(data) {
  const pre = el('pre');
  let json;
  const copy = button(
    'Copy JSON',
    'secondary',
    async () => {
      try {
        await navigator.clipboard.writeText(json);
        toast('JSON copied');
      } catch {
        window.getSelection().selectAllChildren(pre);
        toast('Select Copy to copy the highlighted text.');
      }
    },
    'copy',
  );
  const save = button(
    'Export JSON',
    'secondary',
    () => {
      const a = el('a');
      a.href = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
      a.download = 'qrakshak-report.json';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    },
    'download',
  );
  const details = section('Technical details', box('line', copy, save), pre);
  details.ontoggle = () => {
    if (details.open && !json) {
      json = JSON.stringify(data, null, 2);
      pre.textContent = json;
    }
  };
  return details;
}
function choose(name, options, fn) {
  const sel = el('select');
  sel.setAttribute('aria-label', name);
  options.forEach((v, i) => sel.add(new Option(i ? label(v) : v, i ? v : '')));
  sel.onchange = () => fn(sel.value);
  return el('label', 'choose', sel, icon('down'));
}
function subject(symbol, title, sub) {
  const text = el('strong', '', title);
  text.title = title;
  return el(
    'span',
    'subject',
    el('i', 'tile ' + symbol, icon(symbol)),
    el('span', '', text, el('small', '', sub)),
  );
}
function empty(title, description, symbol = 'scan', action) {
  return box('empty', icon(symbol), el('h3', '', title), el('p', '', description), action);
}
function goTimeline(user) {
  timelineUser = user || '';
  if (route === 'timeline') loadPage();
  else location.hash = 'timeline';
}
function fileField(labelText, accept) {
  const input = el('input', 'field');
  input.type = 'file';
  input.accept = accept;
  input.required = true;
  return { input, label: el('label', '', labelText, input) };
}
function importLogins() {
  const events = fileField('New sign-ins (.csv)', '.csv'),
    history = fileField('Past sign-ins (.csv)', '.csv');
  const submit = button('Analyze and save', 'primary', null, 'upload');
  submit.type = 'submit';
  const error = box('error');
  error.hidden = true;
  const form = el(
    'form',
    'form-stack',
    events.label,
    history.label,
    section(
      'Spreadsheet columns',
      el(
        'p',
        '',
        'Each CSV needs user_id and timestamp. Use UTC or include a time zone. Include login_id, latitude, longitude, device_id, ip_address, mfa_attempts and is_vpn when available.',
      ),
    ),
    box('note', 'Using the same login ID updates that sign-in and clears its previous matches.'),
    error,
    submit,
  );
  form.onsubmit = async (e) => {
    e.preventDefault();
    error.hidden = true;
    submit.disabled = true;
    submit.textContent = 'Analyzing…';
    try {
      const files = [events.input.files[0], history.input.files[0]];
      if (files.some((f) => f.size > 10 * 1024 * 1024)) throw new Error('Each CSV must be 10 MB or smaller.');
      const [ev, hist] = await Promise.all(files.map((f) => f.text()));
      const result = await request('/api/logins/import', jsonBody({ events: ev, history: hist }));
      if (form.isConnected) closeDialog();
      toast(result.results.length + ' sign-ins checked · ' + result.alerts.length + ' alerts');
      loadPage();
    } catch (ex) {
      error.hidden = false;
      error.textContent = message(ex);
    } finally {
      submit.disabled = false;
      submit.textContent = 'Analyze and save';
    }
  };
  modal(
    'Check sign-ins',
    el('p', '', 'Choose two spreadsheets to check for unusual activity on the same accounts.'),
    form,
  );
}
function runCorrelations() {
  const hours = el('input', 'field');
  hours.type = 'number';
  hours.min = '0.01';
  hours.step = 'any';
  hours.value = '72';
  hours.required = true;
  const submit = button('Find links', 'primary', null, 'network');
  submit.type = 'submit';
  const error = box('error');
  error.hidden = true;
  const form = el(
    'form',
    'form-stack',
    el('label', '', 'Time window in hours', hours),
    box('note', 'This replaces any previous matches. Only saved emails and imported sign-ins are compared.'),
    error,
    submit,
  );
  form.onsubmit = async (e) => {
    e.preventDefault();
    submit.disabled = true;
    submit.textContent = 'Matching events…';
    try {
      const x = await request('/api/correlations/run', jsonBody({ window_hours: Number(hours.value) }));
      if (form.isConnected) closeDialog();
      toast(x.possible_count + ' possible matches in ' + x.results.length + ' pairs');
      loadPage();
    } catch (ex) {
      error.hidden = false;
      error.textContent = message(ex);
    } finally {
      submit.disabled = false;
      submit.textContent = 'Find links';
    }
  };
  modal(
    'Find linked activity',
    el('p', '', 'Check whether a sign-in alert followed a high-risk email for the same user.'),
    form,
  );
}

function domain(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return 'Unreadable link';
  }
}
function scanItem(type, data, title, time) {
  const mail = data.email || data,
    url = data.url || data.analysis?.url;
  const name =
    type === 'Email'
      ? mail.subject || 'No subject'
      : url
        ? domain(url)
        : data.upi?.payee || data.upi?.vpa || 'Text in QR code';
  const subtitle = type === 'Email' ? mail.sender : title || (data.upi ? 'Payment request' : null);
  return { data, type, title: name, sub: subtitle, time: time || data.analyzed_at || data.timestamp };
}
function toneFor({ type, data: d }) {
  if (type === 'Correlation') return d.status === 'Possible cross-channel correlation' ? 'medium' : 'low';
  const level = d.risk_level || d.status;
  if (['HIGH', 'LOGIN ALERT'].includes(level)) return 'high';
  if (
    d.error ||
    d.review_required ||
    d.manual_review ||
    d.review_flags?.length ||
    d.evidence?.review_flags?.length
  )
    return 'medium';
  return ['LOW', 'NO LOGIN ALERT'].includes(level) ? 'low' : 'medium';
}
function payment(upi) {
  const amount = upi.amount;
  const sum =
    amount && upi.currency === 'INR' && /^\d+(\.\d{1,2})?$/.test(amount) && Number(amount) < 1e12
      ? new Intl.NumberFormat('en-IN', {
          style: 'currency',
          currency: 'INR',
          minimumFractionDigits: 0,
        }).format(Number(amount))
      : [amount, upi.currency].filter(Boolean).join(' ');
  return [
    ['Recipient', upi.payee || 'Name missing'],
    ['UPI ID', upi.vpa || 'Missing'],
    ['Amount', amount ? sum : 'Not specified'],
  ];
}

function guardrailReason(link) {
  return (link?.reasons || []).find(
    (r) =>
      typeof r === 'string' &&
      /risk guardrail applied: verified (official|trusted) domain/i.test(r),
  );
}
function explainLink(link) {
  const rules = (link.reasons || []).join('\n');
  const reasons = [];
  if (link.error || link.risk_level == null)
    return ['Unsupported / Malformed URL (Manual Review) — this address cannot be scored offline.'];
  const guard = link.risk_level === 'LOW' ? guardrailReason(link) : null;
  if (guard) return [guard];
  const brand = rules.match(/impersonation suspected: '[^']+' \((.+)\) in non-official domain/i);
  if (brand) reasons.push('The website address doesn’t match known sites for ' + brand[1] + '.');
  else if (/impersonation|lookalike|typosquatt/i.test(rules))
    reasons.push('The address looks like a copy of a familiar website.');
  if (/userinfo obfuscation/.test(rules))
    reasons.push('The actual website comes after the @ sign. The name before it can be misleading.');
  if (/credential-related keyword/.test(rules))
    reasons.push('The link may ask for your password or identity details.');
  if (/unencrypted HTTP/.test(rules))
    reasons.push('The connection isn’t private. Others could read what you send.');
  if (/short.?link|shorten/i.test(rules) && !link.resolved_url)
    reasons.push('This shortened link hides where it leads.');
  if (/punycode/.test(rules)) reasons.push('Some letters in the address could look like other letters.');
  if (/raw IPv/.test(rules)) reasons.push('A number replaces the website name, making it hard to recognise.');
  if (/suspicious top-level/.test(rules))
    reasons.push('The website address has an ending often used in suspicious links.');
  if (/subdomain depth|long URL|many hyphens|multiple hyphens/.test(rules))
    reasons.push('Extra words or punctuation make the website name harder to recognise.');
  if (!reasons.length)
    reasons.push(
      link.manual_review
        ? 'This address needs a second check before you use it.'
        : 'The address resembles links used to trick people into sharing information.',
    );
  return reasons.slice(0, 3);
}
const signalText = {
  'Impossible travel':
    'Two sign-ins were too far apart for the time between them. Location estimates can be wrong.',
  'New device': 'This device was not seen in previous sign-ins.',
  'Repeated MFA attempts': 'Someone tried to complete the extra sign-in step several times.',
  'Unusual login hour': 'This account usually signs in at a different time.',
  vpn_location_change_review: 'A VPN can make a sign-in appear to come from another place.',
  timezone_ambiguity_review: 'The time zone is unclear, so the sign-in time may be misleading.',
  insufficient_baseline: 'There are too few past sign-ins to tell what is normal for this account.',
};
function advice(item) {
  const { type, data: d, tone } = item,
    high = tone === 'high',
    low = tone === 'low';
  const why = [],
    info = [];
  let title, next;
  if (type === 'Correlation') {
    const { email, login } = d.evidence;
    title = low ? 'No clear link between these events' : 'Check this sign-in with the account owner';
    why.push(
      low
        ? {
            'No correlation: Login did not happen after email': 'The sign-in didn’t come after the message.',
            'No correlation: Missing or invalid timestamp': 'One of the events has no reliable time.',
          }[d.status] ||
            (/Outside/.test(d.status)
              ? 'The sign-in fell outside the time period you chose.'
              : 'These events don’t meet the conditions for a match.')
        : 'A sign-in alert followed a high-risk email to the same account. Timing alone can’t tell us whether anyone used the email.',
    );
    info.push(
      ['Account', d.user_id],
      ['Email', email.evidence?.subject],
      ['Email time', fmt(email.timestamp)],
      ['Sign-in', fmt(login.timestamp)],
    );
    next = low
      ? 'Check the email and sign-in separately. Either could still be risky.'
      : 'If the sign-in is unfamiliar, change the password through the official app and sign out of other devices.';
  } else if (type === 'Login') {
    const ev = d.evidence || {};
    title = high ? 'Was this sign-in yours?' : low ? 'No sign-in alert' : 'Check this sign-in';
    for (const s of [...(d.signals || []), ...(d.review_flags || [])])
      if (signalText[s]) why.push(signalText[s]);
    if (!why.length)
      why.push(
        low
          ? 'This sign-in didn’t trigger any alerts.'
          : 'We couldn’t confirm this sign-in matches past activity.',
      );
    next =
      'If you don’t recognise this sign-in, change your password through the official app and sign out of other devices.';
    info.push(
      ['Account', d.user_id],
      ['Time', fmt(d.timestamp)],
      ['Device', ev.device_id],
      ['Verification attempts', ev.mfa_attempts],
    );
  } else {
    const email = type === 'Email',
      m = d.email || {},
      url = d.analysis || (type === 'URL' ? d : null);
    const paymentList = d.upi ? [d.upi] : m.upi_details || [];
    const risky = (d.url_analyses || [])
      .filter((a) => toneFor({ data: a }) !== 'low')
      .sort((a, b) => Number(b.risk_level === 'HIGH') - Number(a.risk_level === 'HIGH'));
    const link = url || risky[0];
    const incomplete = url && (url.error || !url.risk_level);
    if (email) {
      info.push(['Subject', m.subject || 'No subject'], ['From', m.sender || 'Unknown sender']);
      const reviews = d.email_event?.evidence?.review_reasons || m.review_reasons || [];
      const mismatched = reviews.find((t) => t.startsWith('Displayed link domain'));
      if (mismatched) {
        const names = mismatched.match(/^Displayed link domain '([^']+)' differs from destination '([^']+)'/);
        why.push(
          names
            ? 'A link shows ' + names[1] + ' but actually leads to ' + names[2] + '.'
            : 'A link shows one website name but actually leads to another.',
        );
      }
      for (const f of m.suspicious_files || [])
        why.push(
          f.filename === '(email body)'
            ? 'The message contains code that could perform an unwanted action.'
            : 'The attachment “' + f.filename + '” contains suspicious code.',
        );
      if (risky.length) {
        const a = risky[0];
        info.push([a.source?.startsWith('qr_') ? 'Link in QR code' : 'Flagged link', a.url]);
        if (a.file) info.push(['Found in', a.file]);
        if (risky.length > 1) why.push(risky.length + ' links in this email need attention.');
      }
      if (m.files_checked?.length || m.qr_payloads?.length) {
        const parts = [
          (d.url_analyses || []).length + ' links',
          m.files_checked.length + ' files',
          (m.qr_payloads || []).length + ' QR codes',
        ];
        info.push(['In this email', parts.map((t) => (t.startsWith('1 ') ? t.slice(0, -1) : t)).join(' · ')]);
      }
      if (reviews.some((t) => t.includes('could not read')))
        why.push('At least one attachment couldn’t be checked.');
      if (reviews.some((t) => t.includes('QR code')))
        why.push('The message mentions a QR code that couldn’t be read.');
      if (reviews.some((t) => t.includes('email date')))
        why.push('The date on the email is missing or unreadable.');
      const txt = d.text_analysis || d.email_event?.evidence?.text_analysis;
      if (txt && ['MEDIUM', 'HIGH'].includes(txt.risk_level))
        for (const r of txt.reasons || []) why.push('Message text: ' + r);
    } else if (url) info.push([type === 'QR code' ? 'Link in QR code' : 'Link', url.url]);
    if (link && !low) why.push(...explainLink(link));
    else if (link && low) {
      const guard = guardrailReason(link);
      if (guard) why.push(guard);
    }
    if (url?.resolved_url && url.resolved_url !== url.url) info.push(['Leads to', url.resolved_url]);
    for (const upi of paymentList) {
      const fields = payment(upi);
      info.push(...fields);
      const amount = fields.find(([label]) => label === 'Amount')[1];
      const hasAmount = upi.currency === 'INR' && /^₹/.test(amount);
      why.push(
        upi.valid
          ? hasAmount
            ? 'Approving this request would send ' + amount + ' from your account.'
            : 'Approving this payment would send money from your account.'
          : 'The payment request is missing the recipient’s UPI ID.',
      );
    }
    if (paymentList.some((p) => p.valid)) why.push('You never need a UPI PIN to receive money.');
    if (high) {
      title = email ? 'Don’t trust this email' : 'Don’t open this link';
      next = email
        ? 'Leave the links and attachments unopened. Contact the sender using a phone number you already trust.'
        : 'Open the official app or type the website address yourself. Keep passwords and one-time codes private.';
    } else if (low) {
      title = 'No obvious warning signs';
      why.push(
        email
          ? 'We found no suspicious links, files or payment requests.'
          : 'We found no clear signs of a scam in the web address.',
      );
      if (url) why.push('The website itself hasn’t been opened or verified.');
      next = email
        ? 'If the message was unexpected, confirm it with the sender before opening any files.'
        : 'Check the spelling of the website name before signing in. A low-risk result can’t guarantee the site is safe.';
    } else if (paymentList.length) {
      const valid = paymentList.every((p) => p.valid);
      title = valid ? 'Check who you’re paying' : 'Don’t approve this payment';
      next = valid
        ? 'Only enter your PIN if you intend to pay. Confirm the recipient and amount in your payment app first.'
        : 'Ask the recipient for a fresh payment request through a trusted contact.';
    } else if (type === 'QR code' && !url) {
      title = 'Check the contents before using them';
      info.push(['QR contents', d.payload]);
      why.push('This code contains text we can’t assess as a website or UPI payment.');
      next = 'Confirm the code with its owner before following any instructions.';
    } else {
      title = incomplete
        ? 'We couldn’t check this link'
        : email
          ? 'Confirm who sent this email'
          : 'Check the address before opening';
      next = incomplete
        ? 'Check the address and local service status, then try again. Leave the link unopened for now.'
        : 'Ask the sender through a separate, trusted contact before opening anything or sharing personal details.';
    }
  }
  if (!why.length) why.push('There wasn’t enough information to rule out a risk.');
  return { title, next, why: [...new Set(why)], info };
}

function renderDetail(item, container, back) {
  const { title, why, next, info } = advice(item);
  const content = box(
    'reading',
    box(
      'split',
      tag(item.tone, item.type),
      span(
        item.sample
          ? 'Example'
          : item.saved
            ? 'Saved email'
            : route === 'history'
              ? 'This tab only'
              : label(item.type) || '',
        'muted',
      ),
    ),
    el('h2', 'verdict', title),
    facts(info),
    el('h3', '', 'Why this result'),
    el('ul', 'reasons', ...why.map((t) => el('li', '', t))),
    box('action', icon('shield'), box('', el('h3', '', 'What to do next'), el('p', '', next))),
  );
  if (item.data.user_id && !item.sample && (item.saved || ['logins', 'correlations'].includes(route)))
    content.append(
      button('View account timeline', 'text-button', () => goTimeline(item.data.user_id), 'timeline'),
    );
  if (route === 'history')
    content.append(
      button(
        'View full result',
        'text-button',
        () => {
          setMode(item.type);
          $('url-input').value = item.data.url || '';
          present([item]);
          location.hash = 'scan';
        },
        'arrow',
      ),
    );
  container.replaceChildren(back, content, rawDetails(item.original || item.data));
}

function workspace(items, summary) {
  const page = route;
  for (const item of items) item.tone = toneFor(item);
  const tones = page === 'correlations' ? ['all', 'medium', 'low'] : ['all', 'high', 'medium', 'low'];
  const metrics = box('metrics'),
    list = box('panel list'),
    view = box('panel verdict-card');
  const body = box('panes', list, view);
  view.setAttribute('aria-label', 'Selected result');
  view.setAttribute('role', 'region');
  const input = el('input');
  input.type = 'search';
  input.placeholder =
    'Search ' +
    { history: 'checks', logins: 'sign-ins', correlations: 'accounts or emails', timeline: 'events' }[page];
  input.setAttribute('aria-label', input.placeholder);
  let filter = 'all',
    type = '',
    offset = 0,
    active = null;
  const pageSize = 8;
  const headline = {
    history: 'Recent checks',
    logins: 'Sign-in activity',
    correlations: 'Email and sign-in pairs',
    timeline: 'Events in time order',
  }[page];
  const records = box('records'),
    footer = box('footer');
  function reset() {
    offset = 0;
    draw();
  }
  input.oninput = reset;
  const selector = ['history', 'timeline'].includes(page)
    ? choose('All types', ['All types', ...types, ...(page === 'timeline' ? ['Login'] : [])], (v) => {
        type = v;
        reset();
      })
    : null;
  const search = box('filters', el('label', 'search', icon('search'), input), selector);
  list.append(
    box(
      'list-top',
      box(
        'split',
        el('h2', '', headline),
        tool('refresh', 'Refresh', () => loadPage()),
      ),
      search,
    ),
    records,
    footer,
  );
  const counts = tones.map((t) => (t === 'all' ? items.length : items.filter((r) => r.tone === t).length));
  tones.forEach((tone, i) => {
    const current = counts[i],
      track = box('track');
    const tile = button('', 'metric ' + tone, () => {
      filter = filter === tone ? 'all' : tone;
      reset();
    });
    tile.append(
      box('metric-label', icon(tone), headings[page][i]),
      box(
        'amount',
        el('strong', '', items.length ? current : '—'),
        i && items.length ? span('of ' + items.length) : null,
      ),
      track,
    );
    if (items.length)
      for (const part of i ? [i] : tones.slice(1).map((_, n) => n + 1)) {
        if (!counts[part]) continue;
        const fill = el('i', tones[part]);
        fill.style.width = (100 * counts[part]) / Math.max(items.length, 1) + '%';
        track.append(fill);
      }
    metrics.append(tile);
  });
  const back = button(
    'Back to list',
    'text-button back',
    () => {
      body.classList.remove('open');
      records.querySelector('[aria-pressed=true]')?.focus();
    },
    'left',
  );
  function select(item, open) {
    active = item;
    for (const b of records.querySelectorAll('.record'))
      b.setAttribute('aria-pressed', String(b.entry === active));
    if (open && phone.matches) {
      body.classList.add('open');
      window.scrollTo(0, 0);
    }
    if (item.saved && !item.data.email) {
      view.replaceChildren(back, box('skeleton', 'Loading email…'));
      request('/api/emails/' + encodeURIComponent(item.data.email_id))
        .then((data) => {
          item.data = data;
          if (active === item && view.isConnected) renderDetail(item, view, back);
        })
        .catch(() => {
          if (active === item)
            view.replaceChildren(
              back,
              empty(
                'Email unavailable',
                'Try loading the email again.',
                'mail',
                button('Retry', 'secondary', () => select(item, true)),
              ),
            );
        });
    } else renderDetail(item, view, back);
    if (open && phone.matches) back.focus();
    else if (open && view.getBoundingClientRect().top < 0) view.scrollIntoView({ block: 'start' });
  }
  function draw() {
    body.classList.remove('open');
    [...metrics.children].forEach((b, i) => b.setAttribute('aria-pressed', String(filter === tones[i])));
    const query = input.value.trim().toLowerCase();
    const match = items.filter(
      (r) =>
        (filter === 'all' || r.tone === filter) &&
        (!type || type === r.type) &&
        [r.title, r.sub, r.data.url, r.data.payload, r.data.user_id, r.data.evidence?.device_id]
          .join(' ')
          .toLowerCase()
          .includes(query),
    );
    const batch = match.slice(offset, offset + pageSize);
    records.replaceChildren();
    footer.replaceChildren();
    active = null;
    if (!batch.length) {
      const copy = {
        history: [
          'No checks yet',
          'Check a link, QR image or email to see your first result.',
          'scan',
          button('New check', 'primary', () => openScan(), 'plus'),
        ],
        logins: [
          'No sign-ins yet',
          'Import new and past sign-ins to spot unusual activity.',
          'fingerprint',
          button('Import sign-ins', 'primary', importLogins, 'upload'),
        ],
        correlations: [
          'No matches to show',
          'Save a high-risk email, import sign-ins for that account and choose Find links.',
          'network',
        ],
        timeline: ['No saved events', 'Saved email checks and imported sign-ins appear here.', 'timeline'],
      }[page];
      records.append(
        items.length
          ? empty(
              'No matching results',
              'Try another search or filter.',
              'search',
              button('Clear filters', 'secondary', () => {
                input.value = '';
                filter = 'all';
                type = '';
                if (selector) selector.firstChild.value = '';
                reset();
              }),
            )
          : empty(...copy),
      );
      view.replaceChildren(empty('No selection', 'Select an item to see the result and next steps.', 'book'));
      return;
    }
    for (const item of batch) {
      const row = button('', 'record', () => select(item, true));
      row.entry = item;
      const subtitle =
        item.type === 'Correlation'
          ? fmt(item.data.evidence.login.timestamp) + ' · ' + (item.sub || 'Email')
          : [label(item.type), item.time && !item.sample ? fmt(item.time) : null, item.sub]
              .filter(Boolean)
              .join(' · ');
      row.append(
        subject(typeIcon[item.type], item.title, subtitle),
        tag(item.tone, item.type),
        icon('right', 'mobile-arrow'),
      );
      records.append(row);
    }
    if (match.length > pageSize) {
      const previous = tool('left', 'Previous page', () => {
        offset -= pageSize;
        draw();
      });
      const next = tool('right', 'Next page', () => {
        offset += pageSize;
        draw();
      });
      previous.disabled = offset === 0;
      next.disabled = offset + pageSize >= match.length;
      footer.append(span(offset + 1 + '–' + (offset + batch.length) + ' of ' + match.length), previous, next);
    }
    select(batch[0], false);
  }
  draw();
  return box('dashboard', summary, metrics, body);
}
function timelineItem(event) {
  const ev = event.evidence || {},
    q = ev.qr_metadata,
    m = ev.evidence || {};
  const type = { qr: 'QR code', url: 'URL', login: 'Login', email: 'Email' }[event.event_type];
  const data = { ...event, ...ev };
  if (type === 'Email')
    Object.assign(data, { email: m, url_analyses: m.url_analyses, review_required: m.review_required });
  if (type === 'URL') Object.assign(data, ev.url_metadata);
  if (type === 'QR code' && q) {
    data.manual_review = q.manual_review;
    data.payload = q.payload;
    if (q.kind === 'url') data.analysis = { ...q, risk_level: event.risk_level, reasons: ev.indicators };
    if (q.kind === 'upi') data.upi = q;
  }
  const item =
    type === 'Login' ? { title: event.user_id || 'Unknown account', type, data } : scanItem(type, data);
  return { ...item, time: event.timestamp, sub: null, original: event };
}
async function loadRows(page) {
  if (page === 'history') {
    const { emails } = await request('/api/emails?limit=1000');
    const saved = emails.map((d) => ({ ...scanItem('Email', d), saved: true }));
    const all = [...tabScans, ...saved].sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
    return {
      items: all,
      summary: saved.length === 1000 ? el('p', 'muted', 'Up to 1,000 saved emails shown.') : null,
    };
  }
  if (page === 'logins') {
    const { logins } = await request('/api/logins');
    return {
      items: logins.reverse().map((data) => ({
        type: 'Login',
        data,
        title: data.user_id || 'Unknown account',
        time: data.timestamp,
      })),
    };
  }
  if (page === 'correlations') {
    const { correlations } = await request('/api/correlations');
    return {
      items: correlations.map((data) => ({
        type: 'Correlation',
        data,
        title: data.user_id || 'Unknown account',
        sub: data.evidence.email.evidence?.subject,
      })),
    };
  }
  const result = await request(
    '/api/timeline' + (timelineUser ? '?user_id=' + encodeURIComponent(timelineUser) : ''),
  );
  return {
    items: result.timeline.map(timelineItem),
    summary: timelineUser
      ? button(timelineUser + ' · Show all accounts', 'secondary', () => goTimeline(''), 'close')
      : null,
  };
}

const tones = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low', 'LOGIN ALERT': 'high', 'NO LOGIN ALERT': 'low' };
function chart(title, values, total) {
  const c = box('panel chart', el('h2', '', title));
  if (total != null) c.append(el('b', '', total));
  for (const [key, count] of Object.entries(values)) {
    const bar = el('i');
    bar.style.width = (100 * count) / Math.max(1, total ?? Math.max(...Object.values(values))) + '%';
    c.append(
      box(
        'bar ' + (tones[key] || ''),
        box(
          'split',
          span(
            {
              unspecified: 'No warning signs recorded',
              'Repeated MFA attempts': 'Repeated verification attempts',
              'Impossible travel': 'Distant sign-ins close together',
              'Unusual login hour': 'Unusual sign-in time',
            }[key] || label(key).replaceAll('_', ' '),
          ),
          el('strong', '', count),
        ),
        box('track', bar),
      ),
    );
  }
  return c;
}
async function analyticsPage() {
  const data = await request('/api/analytics'),
    count = Object.values(data.emails_by_risk).reduce((a, b) => a + b, 0);
  const logins = data.total_incidents;
  if (!(count + logins))
    return box(
      'panel',
      empty(
        'No saved activity yet',
        'Save an email scan or import login activity to see risk levels and login signals.',
        'chart',
        box(
          'line',
          button('Scan email', 'primary', () => openScan('Email'), 'mail'),
          button('Import sign-ins', 'secondary', importLogins, 'upload'),
        ),
      ),
    );
  const charts = box('charts');
  if (count) charts.append(chart('Emails by risk', data.emails_by_risk, count));
  if (logins)
    charts.append(
      chart('Sign-ins', data.incidents_by_severity, logins),
      chart('Sign-in patterns', data.incidents_by_signal_type),
      chart('Sign-ins by date · UTC', data.incidents_by_date),
    );
  return box('', box('heading', el('p', '', 'All saved activity')), charts);
}

const startCheck = () => button('New check', 'primary', () => openScan(), 'plus');
function pageActions(page) {
  if (page === 'history') return startCheck();
  if (page === 'logins') return button('Import sign-ins', 'primary', importLogins, 'upload');
  if (page === 'correlations') return button('Find links', 'primary', runCorrelations, 'network');
  return button('Refresh', 'secondary', () => loadPage(), 'refresh');
}
async function loadPage(fresh = false) {
  const id = ++revision,
    page = route,
    root = $('records');
  $('scanner').hidden = page !== 'scan';
  $('library').hidden = page === 'scan';
  if (page === 'scan') {
    document.title = 'QRakshak · Scanner';
    return;
  }
  $('page-title').textContent = routes[page];
  document.title = 'QRakshak · ' + routes[page];
  $('actions').replaceChildren(pageActions(page));
  $('actions').inert = true;
  if (fresh) root.replaceChildren(box('skeleton', 'Loading…'));
  root.setAttribute('aria-busy', 'true');
  root.inert = true;
  try {
    const report = page === 'analytics' ? await analyticsPage() : null;
    const rows = report ? null : await loadRows(page);
    if (id !== revision) return;
    root.replaceChildren(report || workspace(rows.items, rows.summary));
  } catch (err) {
    if (id === revision)
      root.replaceChildren(
        box(
          'panel',
          empty(
            'Couldn’t load this view',
            message(err),
            'refresh',
            button('Retry', 'secondary', () => loadPage()),
          ),
        ),
      );
  } finally {
    if (id === revision) {
      $('actions').inert = false;
      root.inert = false;
      root.removeAttribute('aria-busy');
    }
  }
}
function menu(show) {
  $('menu').setAttribute('aria-expanded', String(show));
  $('nav').classList.toggle('visible', show);
}
$('menu').onclick = () => menu(!$('nav').classList.contains('visible'));
document.addEventListener('click', (e) => {
  if (!e.target.closest('#menu')) menu(false);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && $('nav').classList.contains('visible')) {
    menu(false);
    $('menu').focus();
  }
});
function navigate() {
  menu(false);

  if ($('dialog').open) closeDialog();
  const key = location.hash.slice(1);
  route = Object.hasOwn(routes, key) ? key : 'scan';
  for (const a of $('nav').children)
    if (a.hash === '#' + route) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  if (route !== 'timeline') timelineUser = '';
  window.scrollTo(0, 0);
  loadPage(true);
}
window.addEventListener('hashchange', navigate);
async function checkHealth() {
  try {
    engine = await request('/health');
  } catch {
    engine = null;
  }
  $('status').classList.toggle('bad', !engine?.ml_ready);
  $('status').lastElementChild.textContent = engine?.ml_ready ? 'Local only' : 'Check service';
}
$('status').onclick = async () => {
  await checkHealth();
  modal(
    'Service status',
    facts([
      ['Link checker', engine?.ml_ready ? 'Ready' : 'Unavailable'],
      ['Processing', 'On this device'],
      ['Saved records', 'Local database'],
    ]),
    el(
      'p',
      '',
      engine?.ml_ready
        ? 'The checker analyses addresses without visiting the websites.'
        : 'Check the service and model files, then restart QRakshak.',
    ),
  );
};
function theme(value) {
  document.documentElement.style.colorScheme = value;
  $('theme').replaceChildren(icon(value === 'light' ? 'moon' : 'sun'));
  $('theme').title = value === 'light' ? 'Use dark theme' : 'Use light theme';
}
theme(localStorage.getItem('theme') || 'light');
$('theme').onclick = () => {
  const next = document.documentElement.style.colorScheme === 'light' ? 'dark' : 'light';
  theme(next);
  localStorage.setItem('theme', next);
};
$('help').onclick = () =>
  modal(
    'Using QRakshak',
    el('h3', '', 'Check a message'),
    el(
      'p',
      '',
      'Paste a link, upload a QR image or choose a downloaded email. Choose Check to see the result. History lets you filter previous checks.',
    ),
    el('h3', '', 'Understand a result'),
    el(
      'p',
      '',
      'Avoid high-risk items. For items marked Needs review, confirm the source first. Low risk means we found no obvious warning signs. A scam can still slip through.',
    ),
    el('h3', '', 'Your data'),
    el(
      'p',
      '',
      'The last 100 unsaved checks stay in this tab until you reload or close it. Saved emails and imported sign-ins stay in the local database. Reports use saved records only.',
    ),
    el('h3', '', 'Find linked activity'),
    el(
      'p',
      '',
      'Save an email, import sign-ins, then choose Find links to look for sign-in alerts after high-risk messages to the same account.',
    ),
  );

// The model scores web addresses only. A UPI request or plain text has no numerical risk score.
function linkResult(item) {
  return item.type === 'URL' ? item.data : item.data.analysis;
}
function riskNumber(value) {
  // Keep up to two digits after the decimal so a value below 70 doesn't become a high-risk 70.
  return Number.isFinite(value) ? Math.round(value * 10000) / 100 : null;
}
function scoreBlock(item) {
  const email = item.type === 'Email';
  const link = linkResult(item);
  const rawScore = email ? item.data.risk_score : link?.final_score;
  const score = riskNumber(rawScore);
  const guardedLow = Boolean(link && link.risk_level === 'LOW' && guardrailReason(link));
  const block = box(
    'score-block ' + item.tone,
    el('h2', '', icon('chart'), email ? 'Risk score' : 'Risk score'),
  );
  if (guardedLow) {
    block.append(
      el('strong', 'unscored', 'Verified LOW'),
      span('Trusted/official domain guardrail applied', 'score-note'),
    );
  } else if (score !== null) {
    const bar = el('meter', 'score-meter');
    bar.min = 0;
    bar.max = 100;
    bar.value = score;
    bar.setAttribute('aria-label', 'Risk score');
    block.append(box('number', el('strong', '', score), span('/ 100')), bar);
  } else {
    block.append(
      el('strong', 'unscored', 'Not scored'),
      span(
        item.data.upi
          ? 'UPI payment request'
          : email
            ? 'No scored links'
            : link && (link.error || link.risk_level == null)
              ? 'Unsupported / Malformed URL (Manual Review)'
              : link
                ? 'Link check incomplete'
                : 'Text in QR code',
        'score-note',
      ),
    );
  }
  block.append(tag(item.tone, item.type));
  return block;
}
function points(lines, tone) {
  const bullets = el('ul', 'findings ' + tone);
  for (const line of lines) bullets.append(el('li', '', icon(tone), span(line)));
  return bullets;
}
function detailsFor(item, info, next, more) {
  const d = item.data,
    link = linkResult(item),
    email = item.type === 'Email';
  const factsList = [...info];
  if (item.type === 'QR code')
    factsList.unshift(['Code type', link ? 'Website link' : d.upi ? 'UPI payment' : 'Plain text']);
  if (link) {
    const address = link.resolved_url || link.url;
    factsList.push(
      ['Website', domain(address)],
      [
        'Connection',
        /^https:\/\//i.test(address)
          ? 'HTTPS · encrypted link'
          : /^http:\/\//i.test(address)
            ? 'HTTP · unencrypted link'
            : 'Unknown',
      ],
    );
  }
  if (!item.sample && item.time) factsList.push(['Checked', fmt(item.time)]);
  if (email) factsList.push(['Storage', item.saved ? 'Saved on this device' : 'This tab only']);
  const detail = box(
    'case-details',
    el(
      'h2',
      'case-heading',
      icon('book'),
      email ? 'Email details' : link && item.type === 'URL' ? 'Link details' : 'QR details',
    ),
    box(
      'case-grid',
      facts(factsList),
      box(
        'next-move',
        el('h3', '', icon('shield'), 'What to do next'),
        el('ul', '', ...next.split(/(?<=\.)\s+/).map((t) => el('li', '', t))),
      ),
    ),
  );
  detail.id = 'check-details';
  if (more.length) detail.append(el('h3', 'more-title', 'Other findings'), points(more, item.tone));
  if (link && Number.isFinite(link.final_score)) {
    const guard = link.risk_level === 'LOW' ? guardrailReason(link) : null;
    if (guard) {
      const vals = [['Risk level', 'LOW (guardrail applied)']];
      if (Number.isFinite(link.rule_score)) vals.push(['Warning signs', link.rule_score + ' / 100']);
      detail.append(
        box(
          'score-info',
          el('h3', '', 'How the link scored'),
          facts(vals),
          el('p', '', guard),
        ),
      );
    } else {
      const vals = [['Risk score', riskNumber(link.final_score) + ' / 100']];
      if (Number.isFinite(link.rule_score)) vals.push(['Warning signs', link.rule_score + ' / 100']);
      if (Number.isFinite(link.ml_probability))
        vals.push(['Pattern match', riskNumber(link.ml_probability) + ' / 100']);
      detail.append(
        box(
          'score-info',
          el('h3', '', 'How the link scored'),
          facts(vals),
          el(
            'p',
            '',
            'Higher scores mean more risk. The checker combines known warning signs with patterns learned from other links.',
          ),
        ),
      );
    }
  }
  if (email && d.url_analyses?.length) {
    detail.append(el('h3', 'more-title', 'Links in the email'));
    for (const a of d.url_analyses) {
      const score = riskNumber(a.final_score);
      detail.append(
        box(
          'mail-link',
          span(a.url),
          span(score === null ? 'Not scored' : score + ' / 100'),
          tag(toneFor({ data: a }), 'URL'),
        ),
      );
    }
  }
  if (item.saved && d.user_id)
    detail.append(button('View account timeline', 'text-button', () => goTimeline(d.user_id), 'timeline'));
  detail.append(rawDetails(d));
  return detail;
}
function present(items, index = 0) {
  const item = items[index],
    target = $('results');
  item.tone = toneFor(item);

  const { title, why, next, info } = advice(item);
  const headline = el('h2', 'verdict', title);
  headline.tabIndex = -1;
  const detail = detailsFor(item, info, next, why.slice(3));
  const jump = button(
    'View details',
    'jump',
    () => {
      detail.tabIndex = -1;
      detail.focus({ preventScroll: true });
      detail.scrollIntoView({ block: 'start' });
    },
    'down',
  );
  const summary = box(
    'summary-result',
    scoreBlock(item),
    box(
      'analysis',
      box(
        'split',
        span((item.sample ? 'Example · ' : '') + label(item.type) + '  /  ' + item.title, 'result-subject'),
        jump,
      ),
      headline,
      points(why.slice(0, 3), item.tone),
    ),
  );
  target.replaceChildren();
  if (items.length > 1) {
    const chooser = box('code-picker');
    items.forEach((r, i) => {
      const b = button('QR ' + (i + 1) + ' · ' + r.title, 'secondary', () => present(items, i));
      b.setAttribute('aria-pressed', String(i === index));
      chooser.append(b);
    });
    target.append(chooser);
  }
  target.append(summary, detail);
  target.hidden = false;
  if (route !== 'scan') return;
  headline.focus({ preventScroll: true });
  // On narrow screens keep the beginning of the address visible after entry.
  if (item.type === 'URL') {
    $('url-input').setSelectionRange(0, 0);
    $('url-input').scrollLeft = 0;
  }
  const rect = summary.getBoundingClientRect();
  if (rect.bottom > window.innerHeight - 12 || rect.top < 0)
    summary.scrollIntoView({ block: rect.height > innerHeight - 30 ? 'start' : 'nearest' });
}
function resetResult() {
  $('results').replaceChildren();
  $('results').hidden = true;
}
async function exampleChooser() {
  const trigger = $('examples');
  trigger.disabled = true;
  const requested = mode;
  try {
    sampleData ??= await request('/api/scans/examples');
    if (requested !== mode || route !== 'scan' || scanning) return;
    const options = sampleData
      .filter((r) => r.type === mode)
      .map((r) => {
        const item = { ...scanItem(r.type, r.result), sample: true };
        return button(
          item.title,
          'secondary',
          () => {
            closeDialog();
            setMode(item.type);
            $('url-input').value = item.data.url || '';
            present([item]);
          },
          typeIcon[item.type],
        );
      });
    modal(
      'Example checks',
      el('p', '', 'Choose an example to see its result. Examples stay out of your history.'),
      box('example-options', ...options),
    );
  } catch (err) {
    errorText(message(err));
  } finally {
    trigger.disabled = false;
  }
}
$('examples').onclick = exampleChooser;
$('url-input').oninput = () => {
  resetResult();
  errorText();
};

function openScan(type = 'URL') {
  if (scanning) return;
  setMode(type);
  $('url-input').value = '';
  $('save').checked = false;
  location.hash = 'scan';
}
function errorText(text = '') {
  $('scan-error').textContent = text;
  $('scan-error').hidden = !text;
}
const uploadHint = () => (mode === 'Email' ? 'Choose or drop an .eml file' : 'Choose or drop a QR image');
function setMode(tab) {
  if (scanning) return;
  if (tab !== 'Email') $('save').checked = false;
  mode = tab;
  resetResult();
  errorText();
  picked = null;
  $('file').value = '';

  document
    .querySelectorAll('[data-tab]')
    .forEach((n) => n.setAttribute('aria-pressed', String(mode === n.dataset.tab)));
  $('link-field').hidden = mode !== 'URL';
  $('drop').hidden = mode === 'URL';
  $('save-label').hidden = mode !== 'Email';
  $('hint-text').textContent =
    mode === 'URL'
      ? 'Checked on this device without opening the link.'
      : mode === 'Email'
        ? 'Choose an email saved as an .eml file, up to 10 MB.'
        : 'PNG, JPEG or WebP · Up to 10 MB and 12 megapixels';
  $('file').accept = mode === 'Email' ? '.eml' : '.png,.jpeg,.jpg,.webp';
  $('filename').textContent = uploadHint();
}
document.querySelectorAll('[data-tab]').forEach((b) => {
  b.onclick = () => {
    if (mode !== b.dataset.tab) setMode(b.dataset.tab);
  };
});
$('paste').onclick = async () => {
  try {
    $('url-input').value = (await navigator.clipboard.readText()).trim();
    resetResult();
    errorText();
  } catch {
    errorText('Use Ctrl+V or your device’s paste command in the URL field.');
  }
  $('url-input').focus();
};
function selectFile(file) {
  resetResult();
  picked = null;
  errorText();
  $('filename').textContent = uploadHint();
  if (!file) return;
  if (file.size > 10485760 || !file.size) return errorText('Choose a non-empty file up to 10 MB.');
  if (!(mode === 'Email' ? /\.eml$/i : /\.(png|jpe?g|webp)$/i).test(file.name))
    return errorText(mode === 'Email' ? 'Choose an .eml email file.' : 'Choose a PNG, JPEG or WebP image.');
  picked = file;
  $('filename').textContent = file.name;
}
$('file').required = false;
$('file').onchange = () => selectFile($('file').files[0]);
$('drop').ondragover = (e) => {
  e.preventDefault();
  $('drop').classList.add('active');
};
$('drop').ondragleave = () => $('drop').classList.remove('active');
$('drop').ondrop = (e) => {
  e.preventDefault();
  $('drop').classList.remove('active');
  if (!scanning) selectFile(e.dataTransfer.files[0]);
};
async function scan(e) {
  e.preventDefault();
  if (scanning) return;
  const url = $('url-input').value.trim(),
    file = picked,
    save = mode === 'Email' && $('save').checked;
  if (mode === 'URL' && !url) return errorText('Paste a link first.');
  if (mode !== 'URL' && !file) return errorText(uploadHint() + '.');
  const btn = $('submit-btn'),
    original = Array.from(btn.childNodes);
  scanning = true;
  resetResult();
  errorText();
  $('check-content')
    .querySelectorAll('input,button')
    .forEach((b) => (b.disabled = true));
  btn.textContent = 'Scanning…';
  try {
    let items = [];
    if (mode === 'URL') {
      const result = await fetch('/api/url/analyze', jsonBody({ url })).then(unpack);
      items = [scanItem(mode, result)];
    } else if (mode === 'Email') {
      const result = await request(save ? '/api/emails' : '/api/emails/analyze', {
        method: 'POST',
        body: file,
      });
      items = [{ ...scanItem(mode, result), saved: save }];
    } else {
      const codes = await request('/api/qr/analyze', { method: 'POST', body: file });
      items = codes.map((code) => scanItem(mode, code, file.name, new Date().toISOString()));
    }
    if (!save) {
      tabScans.unshift(...items);
      tabScans.splice(100);
    }
    present(items);
    if (items[0].data.duplicate) toast('Already saved. Showing the previous result.');
    else if (save) toast('Email saved on this device.');
    if (route !== 'scan') toast('Check complete. Open Scanner to see the result.');
  } catch (err) {
    errorText(message(err));
  } finally {
    scanning = false;
    btn.replaceChildren(...original);
    $('check-content')
      .querySelectorAll('input,button')
      .forEach((b) => (b.disabled = false));
  }
}
$('url-form').onsubmit = scan;

function animateLandingText() {
  if (route !== 'scan' || matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const identity = document.querySelector('.hero-stage .identity');
  const words = [];
  for (const line of identity.children) {
    const parts = line.textContent.split(/(\s+)/).map((text) => {
      if (!text.trim()) return text;
      const word = document.createElement('span');
      word.className = 'hero-word';
      word.textContent = text;
      words.push(word);
      return word;
    });
    line.replaceChildren(...parts);
  }

  // Measure after wrapping. Lower rows get a head start so words land in clear space.
  const edge = $('workspace').getBoundingClientRect().top;
  const boxes = words.map((word) => word.getBoundingClientRect());
  const rows = [...new Set(boxes.map((box) => box.top))].sort((a, b) => b - a);
  const left = Math.min(...boxes.map((box) => box.left));
  const width = Math.max(...boxes.map((box) => box.right)) - left;
  // Keep short, wrapped lines moving quickly on narrow screens.
  const sweep = Math.min(680, width * 1.35);
  const starts = boxes.map((box) =>
    sweep * (box.left + box.width / 2 - left) / width + 190 * rows.indexOf(box.top)
  );
  const first = Math.min(...starts);
  words.forEach((word, i) => {
    word.style.setProperty('--fall-from', `-${Math.ceil(boxes[i].bottom - edge)}px`);
    word.style.setProperty('--fall-delay', `${Math.round(starts[i] - first)}ms`);
  });
  identity.classList.add('falling');
  const last = words[starts.indexOf(Math.max(...starts))];
  function finish() {
    identity.classList.remove('falling');
    for (const line of identity.children) line.textContent = line.textContent;
  }
  last.addEventListener('animationend', finish, { once: true });
  last.addEventListener('animationcancel', finish, { once: true });
}

checkHealth();
navigate();
animateLandingText();
