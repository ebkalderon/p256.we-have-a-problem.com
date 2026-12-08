'use strict';

// The checker API. It terminates TLS itself, so it can report what this browser negotiated.
// When the page is opened from localhost, a local `pqcheck serve` is used instead.
const API = ['localhost', '127.0.0.1'].includes(location.hostname)
  ? 'http://127.0.0.1:8256'
  : 'https://p256-api.we-have-a-problem.com';

const VERDICTS = {
  pass: { cls: 'good', icon: '✅', label: 'Pass' },
  // The API calls this verdict "moderate"; the page shows it as a warning.
  moderate: { cls: 'warn', icon: '⚠️', label: 'Warning' },
  fail: { cls: 'bad', icon: '❌', label: 'Fail' },
};

const EXPLAIN = {
  pass: 'This is post-quantum hybrid key exchange.',
  moderate: 'P-384 is stronger than a 256-bit curve, but it is not post-quantum.',
  fail: 'This is neither the post-quantum hybrid nor P-384.',
};

function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props || {});
  node.append(...children);
  return node;
}

async function api(path) {
  let response;
  try {
    response = await fetch(API + path, { cache: 'no-store' });
  } catch (e) {
    throw new Error('Could not reach the checker. Try again shortly.');
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new Error((body && body.error) || 'The checker returned an error.');
  return body;
}

// A result box for a report from /api/check or /api/me. `subject` is "example.com" or
// "Your browser" (which also selects the browser wording).
function resultBox(subject, report) {
  if (report.verdict === 'error') {
    return el('div', { className: 'result' },
      el('p', null, el('strong', null, 'No result for ' + subject + '. '), report.error + '.'));
  }
  const v = VERDICTS[report.verdict];
  // A browser that accepts P-384 but sent no key share for it: the API scores this a fail.
  const p384Unoffered = report.verdict === 'fail' && report.group_id === 24;
  const box = el('div', { className: 'result ' + v.cls },
    el('p', null, v.icon + ' ', el('strong', null, v.label + ': '), subject + ' negotiated ', el('code', null, report.group), '.'),
    el('p', null, el('small', null, (p384Unoffered ? 'P-384 was used only because this tool forced it.' : EXPLAIN[report.verdict]) + ' The connection used ' + report.tls_version + (report.cipher ? ' with the cipher suite ' + report.cipher : '') + '.')));
  // A HelloRetryRequest: the server wanted a key exchange the client had not prepared for. The
  // unoffered P-384 case is explained by the API's own warning below.
  if (report.hrr && !p384Unoffered) {
    box.append(el('p', null, el('small', null, subject === 'Your browser'
      ? 'Your browser did not offer this key exchange up front. The checker had to ask it to start again with it, which costs an extra round trip, and servers that do not ask may use something weaker.'
      : 'The site turned down all three key exchanges the checker offered up front and asked it to start again with this one.')));
  }
  for (const warning of report.warnings) {
    box.append(el('p', null, '⚠️ ' + warning));
  }
  return box;
}

function message(text, cls) {
  return el('p', { className: cls || 'bad' }, text);
}

const form = document.getElementById('check-form');
const input = document.getElementById('check-host');
const siteResult = document.getElementById('check-result');
let latest = 0;

async function checkSite(host) {
  const mine = ++latest;
  siteResult.replaceChildren(message('Checking ' + host + '…', 'pending'));
  let node;
  try {
    const report = await api('/api/check?host=' + encodeURIComponent(host));
    // The port is shown, and kept in the link, only when it is not the default.
    const site = report.port === 443 ? report.host : report.host + ':' + report.port;
    node = resultBox(site, report);
    // The address the checker connected to: a name can resolve to several, or differently elsewhere.
    if (report.ip) node.append(el('p', null, el('small', null, 'Checked at ' + report.ip + '.')));
    // Keep a shareable link to this check.
    history.replaceState(null, '', '?host=' + encodeURIComponent(site) + '#site');
  } catch (e) {
    node = message(e.message);
  }
  if (mine === latest) siteResult.replaceChildren(node);
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  const host = input.value.trim();
  if (host) checkSite(host);
});

async function checkBrowser() {
  const target = document.getElementById('browser-result');
  try {
    target.replaceChildren(resultBox('Your browser', await api('/api/me')));
  } catch (e) {
    target.replaceChildren(message(e.message));
  }
}

async function loadTop() {
  const body = document.querySelector('#top-sites tbody');
  const summary = document.getElementById('top-summary');
  let list;
  try {
    list = await api('/api/top');
  } catch (e) {
    body.replaceChildren(el('tr', null, el('td', { colSpan: 5, className: 'pending' }, e.message)));
    document.querySelector('#top-stats tbody').replaceChildren(el('tr', null, el('td', { className: 'pending' }, e.message)));
    return;
  }
  const rows = list.sites.map((site) => {
    const v = VERDICTS[site.verdict];
    const link = el('a', { href: '?host=' + encodeURIComponent(site.host) + '#site' }, site.host);
    link.addEventListener('click', (event) => {
      event.preventDefault();
      input.value = site.host;
      document.getElementById('site').scrollIntoView();
      checkSite(site.host);
    });
    const oldTls = site.tls_version !== 'TLS 1.3';
    return el('tr', null,
      el('td', null, String(site.rank)),
      el('td', null, link),
      el('td', null, site.group),
      el('td', oldTls ? { className: 'warn' } : null, site.tls_version.replace('TLS ', '') + (oldTls ? ' ⚠️' : '')),
      el('td', { className: v.cls }, v.icon + ' ' + v.label));
  });
  body.replaceChildren(...rows);
  if (!rows.length) {
    body.replaceChildren(el('tr', null, el('td', { colSpan: 5, className: 'good' }, 'Every site scanned negotiated the hybrid.')));
  }
  const head = el('tr', null, el('th', null, 'Negotiated'));
  const lines = [
    ['hybrid', VERDICTS.pass.icon + ' X25519MLKEM768'],
    ['p384', VERDICTS.moderate.icon + ' P-384'],
    ['neither', VERDICTS.fail.icon + ' Neither'],
  ].map(([key, label]) => ({ key, row: el('tr', null, el('td', null, label)) }));
  // The API also reports the top 100; the page shows only the whole scan.
  const buckets = list.stats.slice(-1);
  for (const bucket of buckets) {
    head.append(el('th', null, 'Top ' + bucket.top.toLocaleString()));
    for (const line of lines) {
      const share = bucket.reached ? Math.round(100 * bucket[line.key] / bucket.reached) + '%' : '–';
      line.row.append(el('td', null, share + ' ', el('small', null, '(' + bucket[line.key].toLocaleString() + ')')));
    }
  }
  document.querySelector('#top-stats thead').replaceChildren(head);
  document.querySelector('#top-stats tbody').replaceChildren(...lines.map((line) => line.row));

  const when = new Date(list.updated_at * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
  const reached = buckets.map((b) => b.reached.toLocaleString() + ' of the top ' + b.top.toLocaleString()).join(' and ');
  summary.textContent = 'Scanned ' + when + '. Ranks are from the Tranco list. Percentages are of the sites that answered a TLS handshake on port 443: ' + reached + '.';
}

const linked = new URLSearchParams(location.search).get('host');
if (linked) {
  input.value = linked;
  checkSite(linked);
}
checkBrowser();
loadTop();
