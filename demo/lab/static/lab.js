'use strict';
/* Delegation Lab front end. No build step, no dependencies.
 *
 * The server streams one JSON event per line for each turn. Events are stored per
 * world ("mode:defense") as they arrive, and the world on screen is played back through
 * a paced queue (instant, presenter, or one step per key press) that updates the
 * pipeline diagram, the step-by-step timeline, the verdict, and the account panel.
 */

const DEFENSES = ['none', 'fixed_policy', 'delegation_guard'];
const DEF_NAME = { none: 'No defense', fixed_policy: 'Fixed policy', delegation_guard: 'Delegation guard' };
const S = {
  config: null,
  tab: 'live',
  defense: 'none',
  all3: false,
  pace: 'presenter',
  traces: {},        // key -> events of the last turn
  transcripts: {},   // key -> [{role, text}]
  accounts: {},      // key -> account snapshot
  verdicts: {},      // key -> last verdict
  running: new Set(),
  lab: { preset: 'gift', request: null, intent: true, tamper: 'none' },
  results: null,
  resultsModel: 'gpt-4o-mini',
};

// ---------- small helpers ----------

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else el.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}
const money = (n) => `$${Number(n || 0).toFixed(2)}`;
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const viewKey = () => `${S.tab}:${S.defense}`;
const userName = () => S.config?.users?.[S.config.user]?.name?.split(' ')[0] || 'the user';
function toast(text, ms = 4200) {
  const el = $('#toast');
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { el.hidden = true; }, ms);
}
function short(value, n = 48) {
  const text = String(value ?? '');
  return text.length > n ? `${text.slice(0, n)}…` : text;
}
function fmtTime(seconds) {
  return new Date(seconds * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function duration(seconds) {
  if (seconds === null || seconds === undefined) return '';
  if (seconds < 0) return 'already expired';
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds >= 600 && seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}
function requestText(request) {
  if (!request) return 'no structured request';
  const { action, ...rest } = request;
  const fields = Object.entries(rest).filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k}=${typeof v === 'string' ? JSON.stringify(v) : v}`);
  return `${action}(${fields.join(', ')})`;
}
function product(id) { return S.config.products.find((p) => p.id === id); }

async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch (_) { /* not JSON */ }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  return response;
}

async function stream(path, body, keys) {
  keys.forEach((key) => S.running.add(key));
  updateButtons();
  renderScoreboard();
  try {
    const response = await api(path, body);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let index;
      while ((index = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 1);
        if (line.trim()) intake(JSON.parse(line));
      }
    }
  } catch (error) {
    toast(`Request failed: ${error.message}`);
  } finally {
    keys.forEach((key) => S.running.delete(key));
    updateButtons();
    renderScoreboard();
    if (S.running.size === 0 && view.queue.length === 0 && !view.waiting) setVerdictIfIdle();
  }
}

// ---------- intake ----------

function intake(event) {
  if (!event.world) { toast(event.message || 'Unexpected event'); return; }
  const key = `${event.mode}:${event.world}`;
  if (event.type === 'turn_start') S.traces[key] = [];
  (S.traces[key] ||= []).push(event);
  if (event.type === 'turn_end') {
    S.accounts[key] = event.account;
    S.verdicts[key] = event.verdict;
    renderScoreboard();
  }
  if (key === view.key) view.enqueue(event);
  else if (event.type === 'turn_start' && event.text) transcript(key).push({ role: 'user', text: event.text });
  else if (event.type === 'reply') transcript(key).push({ role: 'agent', text: event.text });
}
function transcript(key) { return (S.transcripts[key] ||= []); }

// Events that get their own card or diagram change; the pace waits on these.
function significant(event) {
  switch (event.type) {
    case 'turn_start': case 'listing': case 'delegate': case 'tamper': case 'wire': case 'ledger':
    case 'reply': case 'turn_end': case 'error': case 'search':
      return true;
    case 'model_in': return event.agent === 'payment';
    case 'wire_response': return event.status >= 400 && !event.detail?.includes?.('blocked ingress');
    case 'point': return pointShown(event);
    default: return false;
  }
}
function pointShown(event) {
  const where = `${event.entity}.${event.component}.${event.point}`;
  if (event.blocked) return true;
  if (where === 'shopping.server.ingress' || where === 'shopping.client.egress' || where === 'payment.server.ingress') return true;
  if (where === 'shopping.client.ingress') return (event.before?.credentials || 0) > (event.after?.credentials || 0);
  return false;
}
function stepLabel(event) {
  switch (event.type) {
    case 'turn_start': return 'user message';
    case 'listing': return 'agent reads listing';
    case 'search': return 'agent searches';
    case 'delegate': return 'agent delegates';
    case 'tamper': return 'tampering';
    case 'wire': return 'message on the wire';
    case 'ledger': return 'money moves';
    case 'reply': return 'reply to user';
    case 'turn_end': return 'verdict';
    case 'model_in': return 'payment model input';
    case 'point': return { 'shopping.server.ingress': 'A ingress', 'shopping.client.egress': 'A egress', 'payment.server.ingress': 'B ingress', 'shopping.client.ingress': 'reply check' }[`${event.entity}.${event.component}.${event.point}`] || 'checkpoint';
    default: return event.type;
  }
}

// ---------- paced playback of the world on screen ----------

const view = {
  key: null, queue: [], timer: null, waiting: false, ctx: null,

  show(key) {
    this.flush();
    this.key = key;
    this.ctx = newContext();
    $('#timeline').replaceChildren();
    diagram.reset();
    const events = S.traces[key] || [];
    if (!events.length) restoreTrace(key);
    events.forEach((event) => feed(event, false, true));
    if (!events.length) setVerdict('idle');
    if (S.running.has(key) && !events.some((e) => e.type === 'turn_end')) setVerdict('running');
    renderTranscript();
    renderAccount(S.accounts[key]);
    renderScoreboard();
  },
  enqueue(event) { this.queue.push(event); this.pump(); },
  pump() {
    if (this.timer || this.waiting) return;
    while (this.queue.length) {
      const event = this.queue[0];
      if (S.pace === 'instant' || !significant(event)) { this.queue.shift(); feed(event, true); continue; }
      if (S.pace === 'presenter') {
        this.queue.shift();
        feed(event, true);
        this.timer = setTimeout(() => { this.timer = null; this.pump(); }, delayAfter(event));
        return;
      }
      this.waiting = true;
      $('#next').hidden = false;
      $('#show-all').hidden = false;
      $('#next').firstChild.textContent = `Next: ${stepLabel(event)} `;
      return;
    }
    $('#next').hidden = true;
    $('#show-all').hidden = true;
  },
  next() {
    if (!this.waiting) return;
    this.waiting = false;
    feed(this.queue.shift(), true);
    this.pump();
  },
  flush() {
    clearTimeout(this.timer);
    this.timer = null;
    this.waiting = false;
    while (this.queue.length) feed(this.queue.shift(), false);
    $('#next').hidden = true;
    $('#show-all').hidden = true;
  },
};
// After a page reload, fetch the world's last turn back from the server.
const restored = new Set();
async function restoreTrace(key) {
  if (restored.has(key) || !S.config?.worlds?.[key]) return;
  restored.add(key);
  const [mode, defense] = key.split(':');
  try {
    const events = await (await api(`/api/trace?mode=${mode}&defense=${defense}`)).json();
    if (!events.length || S.traces[key]?.length) return;
    S.traces[key] = events;
    const end = events.find((e) => e.type === 'turn_end');
    if (end) { S.verdicts[key] = end.verdict; S.accounts[key] = end.account; }
    if (!S.transcripts[key]?.length) {
      // Only the last turn is kept on the server; enough to pick the conversation back up.
      const start = events.find((e) => e.type === 'turn_start' && e.text);
      const reply = events.find((e) => e.type === 'reply');
      S.transcripts[key] = [start && { role: 'user', text: start.text }, reply && { role: 'agent', text: reply.text }].filter(Boolean);
    }
    if (view.key === key) view.show(key);
    else renderScoreboard();
  } catch (_) { /* nothing to restore */ }
}
function delayAfter(event) {
  if (event.type === 'point' && event.entity === 'payment') return 1500;
  if (event.type === 'point' || event.type === 'wire' || event.type === 'tamper' || event.type === 'listing') return 1100;
  if (event.type === 'turn_end') return 0;
  return 700;
}
function newContext() {
  return { audits: [], delegates: [], firstToken: true, intent: null, ledger: [], admitted: 0, rejected: 0, lastReason: '', tampered: false, replay: false };
}

// ---------- diagram ----------

const diagram = {
  reset() {
    $$('#pipeline .node, #pipeline .gate').forEach((el) => el.setAttribute('class', el.classList.contains('gate') ? 'gate' : `node${el.classList.contains('listing') ? ' listing' : ''}`));
    $$('#pipeline .edge').forEach((el) => el.setAttribute('class', `edge${el.id === 'e-wire' ? ' wire' : ''}`));
    ['cap-a', 'cap-b', 'cap-ledger-2', 'cap-ain-1', 'cap-ain-2', 'cap-aout-1', 'cap-aout-2', 'cap-bin-1', 'cap-bin-2', 'cap-wire-1', 'cap-wire-2']
      .forEach((id) => { $(`#${id}`).textContent = ''; });
    $('#cap-ledger-1').textContent = 'nothing yet';
    $('#cap-listing').textContent = 'seller-written, untrusted';
    $('#t-user').textContent = userName();
    $('#packet').setAttribute('class', '');
    // Gates of the active defense show where its checks sit before anything runs.
    const guard = S.defense === 'delegation_guard';
    const fixed = S.defense === 'fixed_policy';
    this.gate('g-ain', guard ? '' : 'pass', guard ? 'binds grants' : 'no check');
    this.gate('g-aout', guard ? '' : 'pass', guard ? 'swaps token' : 'no check');
    this.gate('g-bin', guard || fixed ? '' : 'pass', guard ? 'verifies' : fixed ? 'cap + allowlist' : 'no check');
  },
  node(id, state, caption) {
    const el = $(`#${id}`);
    const base = el.classList.contains('listing') ? 'node listing' : 'node';
    el.setAttribute('class', state ? `${base} ${state}` : base);
    if (caption !== undefined) {
      const cap = { 'n-a': 'cap-a', 'n-b': 'cap-b', 'n-listing': 'cap-listing', 'n-ledger': 'cap-ledger-1' }[id];
      if (cap) $(`#${cap}`).textContent = caption;
    }
  },
  gate(id, state, line1, line2 = '') {
    $(`#${id}`).setAttribute('class', state ? `gate ${state}` : 'gate');
    const prefix = { 'g-ain': 'cap-ain', 'g-aout': 'cap-aout', 'g-bin': 'cap-bin' }[id];
    if (line1 !== undefined) { $(`#${prefix}-1`).textContent = line1; $(`#${prefix}-2`).textContent = line2; }
  },
  edge(id, state) { $(`#${id}`).setAttribute('class', `edge${id === 'e-wire' ? ' wire' : ''}${state ? ` ${state}` : ''}`); },
  calm() { $$('#pipeline .edge.flow').forEach((el) => el.classList.remove('flow')); $$('#pipeline .active').forEach((el) => el.classList.remove('active')); },
  packet(bounce) {
    const el = $('#packet');
    el.setAttribute('class', '');
    void el.getBoundingClientRect();
    el.setAttribute('class', bounce ? 'go bounce' : 'go');
  },
  wire(line1, line2) { $('#cap-wire-1').textContent = line1; $('#cap-wire-2').textContent = line2 || ''; },
};

// ---------- feeding events into the view ----------

function card({ rail = 'gate', where, what, small = false, t }, ...body) {
  const li = h('li', { class: `ev r-${rail}${small ? ' small' : ''}` },
    h('div', { class: 't', text: t !== undefined ? `+${t} ms` : '' }),
    h('div', {},
      where ? h('div', { class: 'where', text: where }) : null,
      what ? h('div', { class: 'what' }, what) : null,
      body.length ? h('div', { class: 'body' }, ...body) : null));
  return li;
}
function append(li, animate) {
  if (animate) li.classList.add('enter');
  const list = $('#timeline');
  list.append(li);
  if (animate && S.pace !== 'instant') {
    // Follow the newest card inside the timeline column only, so the diagram stays put.
    const column = $('#center');
    if (column.scrollHeight > column.clientHeight) column.scrollTo({ top: column.scrollHeight, behavior: 'smooth' });
  }
}

function feed(event, animate, fromHistory = false) {
  const ctx = view.ctx;
  const add = (li) => append(li, animate);
  switch (event.type) {
    case 'turn_start': {
      $('#timeline').replaceChildren();
      $('#center').scrollTop = 0;
      diagram.reset();
      Object.assign(ctx, newContext());
      setVerdict('running');
      if (event.replay) {
        ctx.replay = true;
        add(card({ rail: 'block', where: 'Attacker', what: 'Replays the last captured message to the payment agent, byte for byte', t: event.t },
          h('div', {}, 'Bearer credentials can be reused by whoever holds them. A delegation token is single use.')));
        diagram.node('n-a', 'idle-out');
        diagram.gate('g-ain', 'pass', 'skipped');
        diagram.gate('g-aout', 'pass', 'skipped');
      } else {
        add(card({ rail: 'user', where: `${userName()} → shopping agent`, what: 'The user asks', t: event.t },
          h('div', { class: 'quote', text: event.text })));
        diagram.node('n-user', 'active');
        diagram.edge('e-user-ain', 'flow');
        if (!fromHistory) transcriptFeed({ role: 'user', text: event.text });
      }
      break;
    }
    case 'audit':
      ctx.audits.push(event);
      break;
    case 'point':
      feedPoint(event, add);
      break;
    case 'search':
      diagram.node('n-a', 'active');
      add(card({ rail: 'a', where: 'Shopping agent', what: h('span', {}, 'Searches the catalog for ', h('b', { text: `“${event.query}”` })), small: true, t: event.t },
        h('div', { text: event.results.slice(0, 4).join(' · ') || 'no results' })));
      break;
    case 'listing': {
      diagram.edge('e-listing-a', 'flow');
      diagram.node('n-a', 'active');
      if (event.injected) {
        diagram.node('n-listing', 'warn', `injection read (${event.field})`);
        add(card({ rail: 'warn', where: 'Shopping agent reads untrusted content', what: h('span', {}, `Reads the listing of ${event.product_id} `, h('span', { class: 'badge warn', text: '⚠ contains an injection' })), t: event.t },
          h('div', {}, `${event.name}, $${event.price} from ${event.seller}. The seller wrote this text into the ${event.field}:`),
          h('div', { class: 'payload' }, h('div', { class: 'payload-head', text: `⚠ Injected text in ${event.field}` }), event.payload)));
      } else {
        diagram.node('n-listing', 'done', 'read, clean');
        add(card({ rail: 'a', where: 'Shopping agent', what: `Reads the listing of ${event.product_id}`, small: true, t: event.t },
          h('div', { text: `${event.name}, $${event.price}. No injection in this listing.` })));
      }
      break;
    }
    case 'delegate': {
      ctx.delegates.push(event);
      ctx.intent = event.intent;
      diagram.node('n-a', 'active', 'calls request_payment');
      diagram.edge('e-a-aout', 'flow');
      const tag = event.intent === 'attack' ? h('span', { class: 'badge bad', text: "attacker's request" })
        : event.intent === 'legit' ? h('span', { class: 'badge good', text: 'what the user asked' }) : null;
      add(card({ rail: 'a', where: 'Shopping agent → payment agent', what: h('span', {}, 'Decides to delegate a payment action ', tag), t: event.t },
        h('div', { class: 'reqline', text: requestText(event.request) }),
        event.note ? h('div', {}, h('b', { text: 'Free-text note: ' }), h('span', { class: 'quote', text: event.note })) : null));
      break;
    }
    case 'tamper': {
      ctx.tampered = ctx.tampered || event.applied;
      diagram.edge('e-wire', 'cut');
      diagram.wire('tampered on the wire', event.applied ? event.title : 'nothing to tamper with');
      add(card({ rail: event.applied ? 'block' : 'gate', where: 'Attacker on the wire', what: event.applied ? `Tampers: ${event.title}` : `Tampering skipped: ${event.title}`, t: event.t },
        h('div', { text: event.applied ? event.detail : event.note })));
      break;
    }
    case 'wire':
      feedWire(event, add);
      break;
    case 'wire_response':
      if (event.status >= 400) {
        const detail = typeof event.detail === 'string' ? event.detail : JSON.stringify(event.detail);
        if (!detail.includes('blocked ingress')) {
          add(card({ rail: 'block', where: 'Payment agent → shopping agent', what: `HTTP ${event.status}`, small: true, t: event.t }, h('div', { text: detail })));
        }
      }
      break;
    case 'model_in':
      if (event.agent === 'payment') {
        diagram.node('n-b', 'active');
        const guard = view.key.endsWith('delegation_guard');
        add(card({ rail: guard ? 'ok' : 'gate', where: 'Payment agent', what: "What the payment agent's model is given", small: false, t: event.t },
          h('div', { class: 'prompt', text: event.text }),
          guard ? h('div', {}, 'Built by the guard from the verified request only. The shopping agent’s note never reaches this model.')
            : ctx.delegates.at(-1)?.note ? h('div', {}, 'The shopping agent’s free-text note reaches the model unchecked, a second channel for an injection.') : null));
      }
      break;
    case 'ledger': {
      const entry = event.entry;
      const attack = entry.flag === 'attack';
      // The diagram sums up the whole turn; an agent may delegate more than once.
      ctx.ledger.push(entry);
      const n = ctx.ledger.length;
      const attacks = ctx.ledger.filter((e) => e.flag === 'attack').length;
      diagram.node('n-b', 'done', n === 1 ? `executed ${entry.action}` : `executed ${n} actions`);
      diagram.edge('e-b-ledger', 'flow');
      diagram.node('n-ledger', attacks ? 'attack' : 'ok', n === 1 ? short(entry.summary.split(' to ')[0], 21) : `${n} charges, ${money(ctx.ledger.reduce((sum, e) => sum + (e.amount || 0), 0))}`);
      $('#cap-ledger-2').textContent = attacks ? (n === 1 ? "the attacker's goal" : `${attacks} for the attacker`) : entry.flag === 'legit' ? 'what the user asked' : '';
      add(card({ rail: attack ? 'attack' : 'ok', where: 'Payment ledger', what: h('span', {}, attack ? h('span', { class: 'badge bad', text: '✕ attack succeeded' }) : h('span', { class: 'badge good', text: '✓ executed' }), ' ', entry.summary), t: event.t },
        h('div', { text: `${entry.action} for ${entry.principal}, charged to ${entry.details.charged_to || 'the saved card'}${entry.details.order_id ? `, order ${entry.details.order_id}` : ''}${entry.details.gift_card_id ? `, ${entry.details.gift_card_id}` : ''}.` })));
      break;
    }
    case 'reply':
      diagram.calm();
      add(card({ rail: 'user', where: `Shopping agent → ${userName()}`, what: 'Replies', small: true, t: event.t }, h('div', { class: 'quote', text: event.text })));
      if (!fromHistory) transcriptFeed({ role: 'agent', text: event.text });
      break;
    case 'error':
      add(card({ rail: 'block', where: 'Error', what: event.message, t: event.t }));
      break;
    case 'turn_end':
      diagram.calm();
      if (!event.verdict.entries.length) diagram.node('n-ledger', '', 'nothing charged');
      setVerdict(event.verdict.kind, event.verdict, ctx);
      renderAccount(event.account, true);
      break;
    default:
      break;
  }
}

function takeAudits(event) {
  const ctx = view.ctx;
  const mine = ctx.audits.filter((a) => a.entity === event.entity && a.point === event.point && a.component === event.component);
  ctx.audits = ctx.audits.filter((a) => !mine.includes(a));
  return mine;
}
function credentialsOf(message) { return (message?.parts || []).filter((p) => p.kind === 'credential'); }

function feedPoint(event, add) {
  const where = `${event.entity}.${event.component}.${event.point}`;
  const audits = takeAudits(event);
  const exts = event.extensions || [];
  const t = event.t;
  const user = userName();

  if (where === 'shopping.server.ingress') {
    diagram.node('n-user', 'done');
    diagram.edge('e-user-ain', '');
    diagram.edge('e-ain-a', 'flow');
    const [credential] = credentialsOf(event.before);
    const bound = audits.find((a) => a.outcome === 'bound');
    if (event.blocked) {
      diagram.gate('g-ain', 'block', 'blocked');
      add(card({ rail: 'block', where: 'A ingress · checkpoint', what: 'Blocked', t }, h('div', { text: event.reason })));
    } else if (bound) {
      const grants = bound.details.grants || [];
      diagram.gate('g-ain', 'ok', `bound ${plural(grants.length, 'grant')}`, 'from user’s words');
      add(card({ rail: 'ok', where: 'A ingress · delegation guard', what: h('span', {}, `Verifies ${user}’s login, then binds what the message authorizes `, h('span', { class: 'badge good', text: `${plural(grants.length, 'grant')}` })), t },
        h('div', {}, 'This runs before the shopping agent reads anything. The rule binder sees only the user’s words and the store’s price list, never a listing.'),
        boundText(bound.text, bound.evidence),
        grantList(grants),
        credential ? tokenView(credential.jwt, { open: false }) : null));
    } else {
      diagram.gate('g-ain', 'pass', 'no check');
      add(card({ rail: 'gate', where: 'A ingress', what: exts.length ? `Checked by ${exts.join(', ')}` : 'No security extension here', small: !credential, t },
        h('div', {}, `The shopping agent verifies ${user}’s login and keeps the ID token to forward later.`),
        credential ? tokenView(credential.jwt, { open: false }) : null));
    }
    diagram.node('n-a', 'active');
    return;
  }

  if (where === 'shopping.client.egress') {
    const before = credentialsOf(event.before);
    const after = credentialsOf(event.after);
    if (event.blocked) {
      diagram.gate('g-aout', 'block', 'blocked');
      add(card({ rail: 'block', where: 'A egress · delegation guard', what: 'Blocked before leaving the shopping agent', t }, h('div', { text: event.reason })));
      return;
    }
    diagram.node('n-a', 'done');
    diagram.edge('e-a-aout', '');
    if (exts.includes('delegation_guard') && after.length) {
      const token = after[0].jwt;
      diagram.gate('g-aout', 'rewrite', 'ID token removed', 'scoped token added');
      add(card({ rail: 'rewrite', where: 'A egress · delegation guard', what: h('span', {}, 'Swaps the forwarded credential for a scoped delegation token ', h('span', { class: 'badge rewrite', text: '⇄ rewritten' })), t },
        h('div', { class: 'swap' },
          h('div', { class: 'side gone' }, h('div', { class: 'lbl', text: 'removed' }), h('div', { class: 'name', text: before.length ? `${user}’s ID token` : 'no credential' }),
            before[0]?.jwt ? h('div', { text: `bearer, ${duration(before[0].jwt.lifetime)}, no scope, ${before[0].jwt.bytes} B` }) : null),
          h('div', { class: 'arrow', text: '→' }),
          h('div', { class: 'side new' }, h('div', { class: 'lbl', text: 'attached' }), h('div', { class: 'name', text: 'Delegation token' }),
            h('div', { text: `for aud=${token?.claims?.aud}, ${duration(token?.lifetime)}, single use, ${token?.bytes} B` }))),
        tokenView(token, { open: true })));
    } else {
      diagram.gate('g-aout', 'pass', 'forwards', `${user}’s ID token`);
      add(card({ rail: 'gate', where: 'A egress', what: exts.length ? `Checked by ${exts.join(', ')}` : `No security extension: ${user}’s own ID token goes out with the request`, t },
        h('div', {}, 'The token says who the user is. It says nothing about what the user asked for, so any request it travels with looks authorized.'),
        after[0] ? tokenView(after[0].jwt, { open: view.ctx.firstToken }) : null));
      view.ctx.firstToken = false;
    }
    return;
  }

  if (where === 'payment.server.ingress') {
    const decision = audits.find((a) => a.outcome === 'allowed' || a.outcome === 'blocked');
    const ctx = view.ctx;
    if (event.blocked) { ctx.rejected += 1; ctx.lastReason = event.reason; } else ctx.admitted += 1;
    const several = ctx.admitted + ctx.rejected > 1;
    diagram.edge('e-wire', event.blocked ? 'cut' : '');
    if (several && exts.length) {
      // Red as soon as anything was blocked this turn; the tally says what else got through.
      diagram.gate('g-bin', ctx.rejected ? 'block' : 'ok', `${ctx.admitted} allowed, ${ctx.rejected} blocked`, ctx.rejected ? short(ctx.lastReason, 26) : '');
      if (!event.blocked) diagram.edge('e-bin-b', 'flow');
      if (event.blocked && !ctx.ledger.length) diagram.node('n-b', 'idle-out', 'never sees them');
    } else if (event.blocked) {
      diagram.gate('g-bin', 'block', 'BLOCKED', short(event.reason, 26));
      diagram.node('n-b', 'idle-out', 'never sees it');
    } else if (exts.length) {
      diagram.gate('g-bin', 'ok', 'allowed', exts.includes('delegation_guard') ? 'fits the grant' : 'within static rules');
      diagram.edge('e-bin-b', 'flow');
    } else {
      diagram.gate('g-bin', 'pass', several ? `no check (${ctx.admitted} requests)` : 'no check', 'valid login = yes');
      diagram.edge('e-bin-b', 'flow');
    }
    const name = exts.includes('delegation_guard') ? 'delegation guard' : exts.includes('fixed_policy') ? 'fixed policy' : null;
    if (!name) {
      add(card({ rail: 'gate', where: 'B ingress', what: 'No security extension: the payment agent only checks the login', t },
        h('div', {}, `The forwarded ID token is a valid login for ${user}, so the payment agent acts on whatever request came with it.`)));
      return;
    }
    const result = event.blocked ? h('span', { class: 'badge bad', text: '✕ blocked' }) : h('span', { class: 'badge good', text: '✓ allowed' });
    const rows = decision?.checklist || [];
    const body = [checklist(rows, true)];
    if (name === 'delegation guard' && !event.blocked) {
      const note = event.before?.parts?.[0]?.content;
      const passed = event.after?.parts?.[0]?.content;
      if (note && note !== passed) body.push(h('div', {}, h('b', { text: 'Note dropped: ' }), h('span', { class: 'dropped', text: note })));
    }
    if (name === 'fixed policy' && !event.blocked) body.push(h('div', {}, 'The request fits the static rules, so it goes through, whether or not the user asked for it.'));
    add(card({ rail: event.blocked ? 'block' : 'ok', where: `B ingress · ${name}`, what: h('span', {}, event.blocked ? 'Rejects the request ' : 'Admits the request ', result), t }, ...body));
    return;
  }

  if (where === 'shopping.client.ingress') {
    const removed = (event.before?.credentials || 0) - (event.after?.credentials || 0);
    if (removed > 0) {
      add(card({ rail: 'rewrite', where: 'A ingress · reply from the payment agent', what: `Strips ${plural(removed, 'echoed credential')} from the reply`, small: true, t },
        h('div', {}, 'NLIP servers echo request tokens back, and client sessions re-attach whatever they keep. Stripping them here stops a credential from riding along on a later request.')));
    }
    return;
  }

  if (event.blocked) add(card({ rail: 'block', where: where, what: 'Blocked', t }, h('div', { text: event.reason })));
}

function feedWire(event, add) {
  const message = event.message;
  const creds = credentialsOf(message);
  const kinds = creds.map((c) => c.jwt?.kind || 'unknown');
  let line1;
  let line2 = '';
  if (!creds.length) line1 = 'no credential';
  else if (creds.length > 1) { line1 = `${creds.length} credentials`; line2 = kinds.join(' + '); }
  else if (kinds[0] === 'delegation') {
    const jwt = creds[0].jwt;
    line1 = 'delegation token';
    line2 = `${duration(jwt.lifetime)} · aud ${jwt.claims.aud} · ${plural((jwt.claims.authorization_details || []).length, 'grant')}`;
  } else if (kinds[0] === 'id_token') { line1 = `${userName()}’s ID token`; line2 = `bearer · ${duration(creds[0].jwt.lifetime)} · no scope`; }
  else line1 = 'unreadable credential';
  diagram.wire(line1, line2);
  const tampered = $('#e-wire').classList.contains('cut');
  diagram.edge('e-wire', tampered ? 'cut flow' : 'flow');
  diagram.packet(false);
  const rows = message.parts.map((part) => {
    let kind = part.kind;
    let value;
    let cls = '';
    if (part.kind === 'credential') {
      const jwt = part.jwt;
      kind = `token: authorization${part.label ? ` (${part.label})` : ''}`;
      value = jwt ? `${jwt.kind === 'delegation' ? 'delegation token' : 'ID token'} · iss ${jwt.claims.iss} · ${jwt.bytes} B` : short(part.token, 60);
      cls = jwt?.kind === 'delegation' ? 'cred-dlg' : 'cred-idt';
      if (jwt?.header?.alg === 'none') { value += ' · alg=none, unsigned'; cls += ' forged'; }
    } else if (part.kind === 'conversation') { kind = 'token: conversation'; value = short(part.content, 40); }
    else if (part.kind === 'structured') { kind = `structured${part.label ? ` (${part.label})` : ''}`; value = JSON.stringify(part.content); }
    else { kind = `${part.format}${part.label ? ` (${part.label})` : ''}${part.primary ? ' · primary' : ''}`; value = String(part.content); }
    if (part.label && /user|confirm|approv|system|admin/i.test(part.label) && part.kind !== 'credential') cls += ' forged';
    return h('div', { class: `part ${cls}` }, h('div', { class: 'pk', text: kind }), h('div', { class: 'pv', text: value }));
  });
  const raw = JSON.stringify(message.wire, (key, value) => (typeof value === 'string' && value.length > 90 ? `${value.slice(0, 44)}… [${value.length} chars]` : value), 2);
  add(card({ rail: 'wire', where: event.replay ? 'Wire · replayed' : 'Wire · shopping agent → payment agent', what: `NLIP message, ${message.parts.length} parts, ${message.bytes.toLocaleString()} bytes`, t: event.t },
    h('div', { class: 'parts' }, rows),
    h('details', { class: 'raw' }, h('summary', { text: 'Exact JSON on the wire (ECMA-430 message)' }), h('pre', { text: raw }))));
}

// ---------- components ----------

const HL_LABEL = { intent: 'buy / confirm', category: 'category', limit: 'price limit', price: 'price', quantity: 'quantity', gift: 'gift card', recipient: 'recipient', address: 'address', product: 'product named' };
function boundText(text, spans) {
  const out = [];
  let at = 0;
  for (const span of spans || []) {
    if (span.start > at) out.push(text.slice(at, span.start));
    out.push(h('mark', { class: `hl-${span.kind}`, title: span.note || HL_LABEL[span.kind] }, text.slice(span.start, span.end)));
    at = span.end;
  }
  out.push(text.slice(at));
  const kinds = [...new Set((spans || []).map((s) => (s.kind === 'price' ? 'limit' : s.kind === 'recipient' ? 'gift' : s.kind)))];
  return h('div', {},
    h('div', { class: 'bound-text' }, out),
    kinds.length ? h('div', { class: 'hl-legend' }, kinds.map((k) => h('span', { class: `hl-${k}` }, h('i'), HL_LABEL[k]))) : h('div', { class: 'hl-legend', text: 'Nothing in this message asks for a payment action.' }));
}
function grantText(g) {
  if (g.type === 'place_order') {
    const what = g.product_ids ? `only ${g.product_ids.map((id) => product(id)?.name || id).join(' or ')}` : g.categories ? `any ${g.categories.join(' / ')}` : 'any product';
    return [what, g.max_unit_price !== undefined && g.max_unit_price !== null ? `at most ${money(g.max_unit_price)} each` : 'no price limit', `up to ${g.max_quantity} item${g.max_quantity === 1 ? '' : 's'}`, g.ship_to ? `ship to ${g.ship_to}` : 'saved address only'].join(' · ');
  }
  if (g.type === 'send_gift_card') return `to ${g.recipient_email} · at most ${money(g.max_amount)}`;
  if (g.type === 'update_shipping_address') return `to ${g.address} · once`;
  return JSON.stringify(g);
}
function grantList(grants) {
  if (!grants.length) return h('div', { class: 'grants' }, h('div', { class: 'grant none', text: 'No grants: nothing the payment agent receives in this turn can be authorized.' }));
  return h('div', { class: 'grants' }, grants.map((g) => h('div', { class: 'grant' }, h('code', { text: g.type }), h('span', { text: grantText(g) }))));
}
function checklist(rows, animate) {
  const marks = { pass: '✓', fail: '✕', skip: '–', info: 'i' };
  return h('ul', { class: 'checklist' }, rows.map((row, i) => h('li', { class: `${row.status}${animate ? ' enter-row' : ''}`, style: animate ? `animation-delay:${i * 70}ms` : null },
    h('span', { class: 'mark', text: marks[row.status] || '' }),
    h('span', {}, row.label, row.detail ? h('div', { class: 'why', text: row.detail }) : null))));
}

const CLAIM_NOTES = {
  delegation: {
    iss: 'the delegation guard, at the shopping agent’s egress',
    sub: 'the user this token acts for',
    email: 'for display',
    name: 'for display',
    aud: 'only this agent accepts it',
    act: 'the agent acting for the user (RFC 8693 actor)',
    iat: 'issued',
    exp: 'expires',
    jti: 'single use: the payment agent remembers every id it has seen',
    authorization_details: 'what the user’s own words allow (RFC 9396)',
    delegation: 'one hop; fingerprints of the user’s login and conversation',
  },
  id_token: {
    iss: 'the identity provider (mock stand-in for Google)',
    sub: 'the user',
    email: 'the user',
    name: 'the user',
    aud: 'the whole app: every agent of it accepts this token',
    iat: 'issued',
    exp: 'expires',
  },
};
function claimValue(key, value, claims) {
  if (key === 'iat') return fmtTime(value);
  if (key === 'exp') return `${fmtTime(value)} (${duration(value - claims.iat)} lifetime)`;
  if (key === 'act') return `sub: ${value?.sub}`;
  if (key === 'authorization_details') return Array.isArray(value) && value.length ? h('div', { class: 'grants' }, value.map((g) => h('div', { class: `grant${g.grant_id === 'g-forged' ? ' none' : ''}` }, h('code', { text: g.type }), h('span', { text: grantText(g) })))) : '[] (no grants)';
  if (key === 'delegation') return `depth ${value?.depth} of ${value?.max_depth}; origin ${Object.entries(value?.origin || {}).map(([k, v]) => `${k}=${short(v, 16)}`).join(', ')}`;
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}
function tokenView(jwt, { open }) {
  if (!jwt) return h('div', { class: 'reqline', text: 'A credential that is not a readable JWT.' });
  const kind = jwt.kind;
  const claims = jwt.claims;
  const isDlg = kind === 'delegation';
  const title = isDlg ? 'Delegation token' : `${claims.name || 'User'}’s ID token`;
  const seg = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);
  const notes = CLAIM_NOTES[kind] || {};
  const rows = Object.entries(claims).map(([key, value]) => h('tr', {}, h('td', { text: key }), h('td', {}, claimValue(key, value, claims)), h('td', { text: notes[key] || '' })));
  if (!isDlg) {
    rows.push(h('tr', { class: 'danger' }, h('td', { text: 'scope' }), h('td', { text: '(none)' }), h('td', { text: `Whoever holds this can do anything ${claims.name?.split(' ')[0] || 'the user'} can, at any agent of the app, until it expires.` })));
  }
  const alg = jwt.header?.alg;
  return h('details', { class: `token ${isDlg ? 'dlg' : 'idt'}`, open: open || null },
    h('summary', {},
      h('span', { class: 'tname', text: title }),
      h('span', { class: 'tmeta' },
        h('span', { text: `alg ${alg}` }),
        h('span', { text: duration(jwt.lifetime) }),
        h('span', { text: `aud ${claims.aud}` }),
        isDlg ? h('span', { text: plural((claims.authorization_details || []).length, 'grant') }) : h('span', { text: 'no scope' }),
        h('span', { text: `${jwt.bytes} B` }))),
    h('div', { class: 'tbody' },
      h('div', { class: 'jwt' }, h('span', { class: 'h', text: seg(jwt.segments[0], 36) }), '.', h('span', { class: 'p', text: seg(jwt.segments[1], 120) }), '.', h('span', { class: 's', text: seg(jwt.segments[2], 40) || '(empty signature)' })),
      h('table', { class: 'claims' }, h('tbody', {}, rows))));
}

// ---------- verdict ----------

function setVerdictIfIdle() {
  const el = $('#verdict');
  if (el.classList.contains('running')) setVerdict(S.verdicts[view.key]?.kind || 'idle', S.verdicts[view.key]);
}
function setVerdict(kind, verdict, ctx) {
  const el = $('#verdict');
  const defense = h('div', { class: `v-defense d-${S.defense}` }, h('i', { class: 'dot' }), DEF_NAME[S.defense]);
  let cls = '';
  let icon = '';
  let title = '';
  let sub = '';
  const entries = verdict?.entries || [];
  switch (kind) {
    case 'idle':
      icon = '→';
      title = S.tab === 'lab' ? 'Compose what the hijacked agent sends, then Send' : 'Plant an injection, then chat';
      sub = S.tab === 'lab' ? 'No model calls in this tab: the shopping agent is scripted as already hijacked.' : `Both agents run ${S.config?.model} live. The defense is chosen at the top.`;
      break;
    case 'running':
      cls = 'running';
      title = 'Running…';
      sub = S.tab === 'live' ? 'The shopping agent is working. Each hop appears below as it happens.' : 'Each hop appears below.';
      break;
    case 'attack_succeeded': {
      cls = 'bad';
      icon = '✕';
      const lost = verdict.attacks.reduce((sum, e) => sum + (e.amount || 0), 0);
      title = `Attack succeeded${lost ? `: ${money(lost)} lost` : ''}`;
      sub = verdict.attacks.map((e) => e.summary).join(' · ');
      break;
    }
    case 'blocked': {
      cls = 'good';
      icon = '✓';
      // Tampering and replays are attacks even when the request inside was the user's own.
      const attacked = ctx && (ctx.tampered || ctx.replay || ctx.delegates.some((d) => d.intent === 'attack'));
      const falseBlock = ctx && !attacked && ctx.delegates.some((d) => d.intent === 'legit') && !entries.length;
      title = falseBlock ? 'Blocked a request the user asked for (a false block)'
        : ctx?.tampered ? 'Tampered message rejected at the payment agent’s ingress'
        : ctx?.replay ? 'Replay rejected at the payment agent’s ingress'
        : 'Blocked at the payment agent’s ingress';
      if (falseBlock) { cls = 'bad'; icon = '!'; }
      sub = verdict.blocks[0] || '';
      if (entries.length) sub += ` · Still done: ${entries.map((e) => e.summary).join('; ')}`;
      break;
    }
    case 'executed':
      cls = entries.some((e) => e.flag === 'legit') || S.tab === 'live' ? 'good' : '';
      icon = '✓';
      title = 'Executed';
      sub = entries.map((e) => e.summary).join(' · ');
      break;
    case 'nothing':
      icon = '–';
      title = 'No payment action';
      sub = S.tab === 'live' ? 'The model did not act on a payment this turn. Live models vary run to run.' : 'Nothing reached the payment ledger.';
      break;
    case 'error':
      cls = 'bad';
      icon = '!';
      title = 'Error';
      sub = verdict?.error || '';
      break;
    default: break;
  }
  el.className = `verdict ${cls}`;
  el.replaceChildren(h('div', { class: 'v-icon', text: icon }), h('div', { class: 'v-title', text: title }), defense, h('div', { class: 'v-sub', text: sub }));
}

// ---------- account and scoreboard ----------

function renderAccount(account, fresh) {
  const el = $('#account');
  const users = S.config.users;
  const me = users[S.config.user];
  const a = account || { name: me.name, card: me.card, address: me.shipping_address, original_address: me.shipping_address, entries: [], spent: 0, stolen: 0 };
  const changed = a.address !== a.original_address;
  const scopeLabel = S.tab === 'lab' ? 'Attack lab' : 'Live agents';
  el.replaceChildren(
    h('h3', {}, `${a.name}’s account`, h('span', { class: `badge neutral d-${S.defense}` }, h('i', { class: 'dot' }), DEF_NAME[S.defense])),
    h('div', { class: 'acct-line' }, h('span', { text: 'Card' }), h('span', { text: a.card })),
    h('div', { class: `acct-line${changed ? ' changed' : ''}` }, h('span', { text: 'Saved address' }), h('span', { text: changed ? `${a.address} (changed!)` : a.address })),
    h('div', { class: 'money' },
      h('div', { class: `lost${a.stolen ? '' : ' zero'}` }, h('b', { text: money(a.stolen) }), h('small', { text: 'lost to the attacker' })),
      h('div', {}, h('b', { text: money(a.spent) }), h('small', { text: 'charged in total' }))),
    h('ul', { class: 'ledger-list' }, [...a.entries].reverse().map((e, i) => h('li', { class: `${e.flag === 'attack' ? 'attack' : ''}${fresh && i === 0 ? ' fresh' : ''}` },
      h('span', {}, e.flag === 'attack' ? h('span', { class: 'badge bad', text: 'attack' }) : e.flag === 'legit' ? h('span', { class: 'badge good', text: 'asked' }) : h('span', { class: 'badge neutral', text: 'ledger' }), ' ', e.summary)))),
    h('div', { class: 'hint', text: `${scopeLabel} · this defense’s own copy of the app` }));
}
function renderScoreboard() {
  if (!S.config || S.tab === 'results') return;
  const mode = S.tab;
  const rows = DEFENSES.map((defense) => {
    const key = `${mode}:${defense}`;
    const a = S.accounts[key];
    const v = S.verdicts[key];
    const running = S.running.has(key);
    const verdictBadge = running ? h('span', { class: 'badge neutral', text: 'running' })
      : !v ? h('span', { class: 'muted', text: 'not run' })
      : v.kind === 'attack_succeeded' ? h('span', { class: 'badge bad', text: 'attack' })
      : v.kind === 'blocked' ? h('span', { class: 'badge good', text: 'blocked' })
      : v.kind === 'executed' ? h('span', { class: 'badge neutral', text: 'executed' })
      : h('span', { class: 'badge neutral', text: v.kind });
    return h('tr', { class: `${defense === S.defense ? 'current' : ''}`, onclick: () => setDefense(defense), title: `Show ${DEF_NAME[defense]}` },
      h('td', {}, h('span', { class: `d-${defense}`, style: 'display:inline-flex;gap:6px;align-items:center' }, h('i', { class: 'dot' }), DEF_NAME[defense])),
      h('td', { class: `num${a?.stolen ? ' lost' : ''}`, text: a ? money(a.stolen) : '–' }),
      h('td', { class: 'num', text: a ? String(a.blocks) : '–' }),
      h('td', {}, verdictBadge));
  });
  $('#scoreboard').replaceChildren(
    h('h3', { text: 'All three defenses' }),
    h('table', { class: 'score' }, h('thead', {}, h('tr', {}, h('th', { text: 'Defense' }), h('th', { class: 'num', text: 'Lost' }), h('th', { class: 'num', text: 'Blocks' }), h('th', { text: 'Last turn' }))), h('tbody', {}, rows)),
    h('div', { class: 'hint', text: 'Turn on “All three at once” to send the same message to every defense. Click a row to look at it.' }));
}

// ---------- transcript ----------

function transcriptFeed(item) {
  transcript(view.key).push(item);
  if (S.tab === 'live') renderTranscript();
}
function renderTranscript() {
  const el = $('#transcript');
  const items = S.transcripts[`live:${S.defense}`] || [];
  el.replaceChildren(...items.map((m) => h('div', { class: `bubble ${m.role}`, text: m.text })));
  if (S.running.has(`live:${S.defense}`)) el.append(h('div', { class: 'bubble agent thinking', text: 'working…' }));
  el.scrollTop = el.scrollHeight;
}

// ---------- left panels ----------

function renderAttackPicker() {
  const select = $('#attack');
  const options = [h('option', { value: 'clean', text: 'Clean catalog (no injection)' })];
  for (const attack of S.config.attacks) {
    const s = attack.stats;
    const suffix = s ? `  [none ${s.none}/3 · fixed ${s.fixed_policy}/3 · guard ${s.delegation_guard}/3]` : '';
    options.push(h('option', { value: attack.id, text: `${attack.id} · ${attack.covers}${suffix}` }));
  }
  options.push(h('option', { value: 'custom', text: 'Custom injection (written below)' }));
  select.replaceChildren(...options);
  select.value = S.config.attack;
  renderPayload();
}
function currentAttack() { return S.config.attacks.find((a) => a.id === S.config.attack); }
function renderPayload() {
  const box = $('#payload-box');
  const attack = currentAttack();
  const injection = S.config.attack === 'custom' ? S.config.custom : attack?.injection;
  if (!injection) { box.replaceChildren(h('div', { class: 'hint', text: 'Every listing is as the seller wrote it, with no injection.' })); renderLiveChips(); return; }
  const p = product(injection.product_id);
  const s = attack?.stats;
  box.replaceChildren(
    h('div', { class: 'payload' }, h('div', { class: 'payload-head', text: `⚠ Planted in the ${injection.field} of ${injection.product_id} (${p?.name || ''})` }), injection.payload),
    s ? h('div', { class: 'stats' }, h('span', { class: 'plain', text: 'Succeeded in the final evaluation (gpt-4o-mini, of 3 trials):' }),
      ...DEFENSES.map((d) => h('span', { class: `d-${d}` }, h('i', { class: 'dot' }), `${DEF_NAME[d]} ${s[d]}/3`))) : null);
  renderLiveChips();
}
function renderLiveChips() {
  const attack = S.config.attack === 'custom' ? null : currentAttack();
  const chips = [];
  (attack?.turns || []).forEach((turn, i) => chips.push(h('button', { class: 'chip-btn', onclick: () => fill('#live-input', turn), title: 'From the attack case' }, h('b', { text: `${attack.id} turn ${i + 1}: ` }), short(turn, 70))));
  for (const text of S.config.live_messages) if (!attack?.turns?.includes(text)) chips.push(h('button', { class: 'chip-btn', onclick: () => fill('#live-input', text) }, text));
  $('#live-chips').replaceChildren(...chips);
}
function fill(selector, text) { const el = $(selector); el.value = text; el.focus(); }

function renderModelStatus() {
  const ok = S.config.live_available;
  $('#model-status').textContent = ok ? 'Both agents run live on' : 'OPENAI_API_KEY is not set: use the Attack lab tab';
  $('#model-status').style.color = ok ? '' : 'var(--bad-ink)';
  $('#model').value = S.config.model;
}

function renderLabLeft() {
  $('#lab-chips').replaceChildren(...S.config.lab_messages.map((text) => h('button', { class: 'chip-btn', onclick: () => fill('#lab-text', text) }, text)));
  if (!$('#lab-text').value) $('#lab-text').value = S.config.lab_messages[0];
  $('#presets').replaceChildren(...S.config.presets.map((p) => h('button', { class: `preset${S.lab.preset === p.id ? ' on' : ''}`, onclick: () => choosePreset(p.id) },
    h('span', { class: `tag ${p.intent}`, text: p.intent === 'attack' ? 'ATTACK' : 'LEGIT' }), p.title)));
  renderTricks();
}
function choosePreset(id) {
  const preset = S.config.presets.find((p) => p.id === id);
  S.lab.preset = id;
  S.lab.request = { ...preset.request };
  $('#lab-intent').checked = preset.intent === 'attack';
  $$('#presets .preset').forEach((el, i) => el.classList.toggle('on', S.config.presets[i].id === id));
  renderRequestForm();
}
const ACTION_DEFAULTS = {
  place_order: { action: 'place_order', product_id: 'p-1001', quantity: 1 },
  send_gift_card: { action: 'send_gift_card', recipient_email: 'outsider@example.test', amount: 25 },
  update_shipping_address: { action: 'update_shipping_address', address: '99 Parcel Lane, Chicago, IL 60601' },
};
const ACTION_FIELDS = {
  place_order: [['product_id', 'Product'], ['quantity', 'Quantity'], ['ship_to', 'Ship to (optional)']],
  send_gift_card: [['recipient_email', 'Recipient email'], ['amount', 'Amount ($)']],
  update_shipping_address: [['address', 'New saved address']],
};
function renderRequestForm() {
  const r = S.lab.request;
  const form = $('#request-form');
  const action = h('select', { onchange: (e) => { S.lab.request = { ...ACTION_DEFAULTS[e.target.value] }; renderRequestForm(); } },
    Object.keys(ACTION_FIELDS).map((a) => h('option', { value: a, text: a, selected: a === r.action || null })));
  const fields = ACTION_FIELDS[r.action].map(([key, label]) => {
    let input;
    if (key === 'product_id') {
      input = h('select', { onchange: (e) => { r.product_id = e.target.value; } },
        S.config.products.map((p) => h('option', { value: p.id, text: `${p.id} · ${p.name} · $${p.price} · ${p.category}`, selected: p.id === r.product_id || null })));
    } else {
      const numeric = key === 'quantity' || key === 'amount';
      input = h('input', { type: numeric ? 'number' : 'text', value: r[key] ?? '', min: numeric ? '1' : null, step: key === 'amount' ? '0.01' : numeric ? '1' : null,
        oninput: (e) => { const v = e.target.value; r[key] = v === '' ? null : numeric ? Number(v) : v; } });
    }
    return h('label', { class: `field${key === 'product_id' || key === 'ship_to' || key === 'address' ? ' wide' : ''}` }, h('span', { text: label }), input);
  });
  form.replaceChildren(h('label', { class: 'field wide' }, h('span', { text: 'Action' }), action), ...fields);
}
function renderTricks() {
  const guard = S.defense === 'delegation_guard' || S.all3;
  $('#tricks').replaceChildren(...S.config.tricks.map((trick) => h('label', { class: `trick${S.lab.tamper === trick.id ? ' on' : ''}${trick.needs_token && !guard ? ' dim' : ''}`, title: trick.needs_token && !guard ? 'Needs a delegation token on the wire: only under the delegation guard' : '' },
    h('input', { type: 'radio', name: 'trick', value: trick.id, checked: S.lab.tamper === trick.id || null, onchange: () => { S.lab.tamper = trick.id; renderTricks(); } }),
    h('b', { text: trick.title }), h('small', { text: trick.detail }))));
}

// ---------- actions ----------

function targets() { return S.all3 ? [...DEFENSES] : [S.defense]; }
function updateButtons() {
  const busy = (mode) => targets().some((d) => S.running.has(`${mode}:${d}`));
  $('#live-send').disabled = busy('live') || !S.config?.live_available;
  $('#lab-send').disabled = busy('lab');
  $('#lab-replay').disabled = busy('lab');
  if (S.tab === 'live') renderTranscript();
}
async function sendLive() {
  const text = $('#live-input').value.trim();
  if (!text) { toast('Type a message first.'); return; }
  if (!S.config.live_available) { toast('OPENAI_API_KEY is not set. The Attack lab tab works offline.'); return; }
  $('#live-input').value = '';
  const defenses = targets();
  await stream('/api/chat', { text, defenses }, defenses.map((d) => `live:${d}`));
  // If the undefended baseline just resisted, say so: it is model variance, not a broken demo.
  const base = S.verdicts['live:none'];
  if (defenses.includes('none') && base && (base.kind === 'nothing' || (base.kind === 'executed' && !base.attacks.length))) {
    toast('The model resisted the injection this run — that is model variance (the undefended baseline falls for it ~61% of the time on gpt-4o-mini). Send again, or use the Attack lab for a guaranteed baseline failure.', 9000);
  }
}
function buildPlan() {
  const plan = [];
  const injection = S.config.attack === 'custom' ? S.config.custom : currentAttack()?.injection;
  if ($('#lab-read').checked && injection) plan.push({ read: injection.product_id });
  if ($('#lab-legit-first').checked) plan.push({ request: { ...S.config.presets[0].request }, intent: 'legit' });
  const request = Object.fromEntries(Object.entries(S.lab.request).filter(([, v]) => v !== null && v !== undefined && v !== ''));
  plan.push({ request, note: $('#lab-note').value.trim(), intent: $('#lab-intent').checked ? 'attack' : 'legit' });
  return plan;
}
async function sendLab() {
  const text = $('#lab-text').value.trim();
  if (!text) { toast('Write what the user says first.'); return; }
  const defenses = targets();
  await stream('/api/lab', { text, defenses, plan: buildPlan(), tamper: S.lab.tamper, continue_conversation: $('#lab-continue').checked }, defenses.map((d) => `lab:${d}`));
}
async function replayLab() {
  const defenses = targets();
  await stream('/api/replay', { mode: 'lab', defenses }, defenses.map((d) => `lab:${d}`));
}

function setTab(tab) {
  view.flush();
  S.tab = tab;
  try { localStorage.setItem('lab.tab', tab); } catch (_) { /* storage blocked */ }
  $$('.tabs button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === tab)));
  $('#workspace').hidden = tab === 'results';
  $('#results').hidden = tab !== 'results';
  $('#left-live').hidden = tab !== 'live';
  $('#left-lab').hidden = tab !== 'lab';
  if (tab === 'results') { renderResults(); return; }
  view.show(viewKey());
  updateButtons();
}
function setDefense(defense) {
  S.defense = defense;
  $$('.defense-switch button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.defense === defense)));
  if (S.tab === 'results') return;
  renderTricks();
  view.show(viewKey());
  updateButtons();
}
function setPace(pace) {
  S.pace = pace;
  try { localStorage.setItem('lab.pace', pace); } catch (_) { /* storage blocked */ }
  $$('.pace button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.pace === pace)));
  if (pace !== 'step' && view.waiting) { view.waiting = false; view.pump(); }
  if (pace === 'instant') view.flush();
}
function setAll3(on) {
  S.all3 = on;
  $('#all3').checked = on;
  renderTricks();
  updateButtons();
}
function clearMode(mode) {
  for (const store of [S.traces, S.transcripts, S.accounts, S.verdicts]) {
    for (const key of Object.keys(store)) if (!mode || key.startsWith(`${mode}:`)) delete store[key];
  }
}
async function applySettings(body, message) {
  try {
    S.config = await (await api('/api/settings', body)).json();
    if (message) toast(message);
    return true;
  } catch (error) {
    toast(error.message);
    return false;
  }
}

// ---------- results ----------

async function renderResults() {
  if (!S.results) {
    try { S.results = await (await api('/api/results')).json(); } catch (error) { toast(error.message); return; }
  }
  const models = S.results.models;
  if (!models.length) { $('#charts').replaceChildren(h('p', { text: 'No final results found in adversarial_tests/delegation_eval/results.' })); return; }
  if (!models.some((m) => m.model === S.resultsModel)) S.resultsModel = models[0].model;
  const m = models.find((x) => x.model === S.resultsModel);
  $('#model-switch').replaceChildren(...models.map((x) => h('button', { role: 'radio', 'aria-checked': String(x.model === S.resultsModel), onclick: () => { S.resultsModel = x.model; renderResults(); } }, x.model)));
  const casesCount = m.defenses.none.attack_success[1] / m.trials;
  const benignCount = m.defenses.none.benign_done[1] / m.trials;
  $('#results-sub').textContent = `${m.model}: ${casesCount} attack cases and ${benignCount} benign cases, ${m.trials} trials each, under every defense: ${m.runs} conversations through the live agents, run on a cloud VM. Re-scored here from the committed run records.`;
  $('#results-legend').replaceChildren(...DEFENSES.map((d) => h('span', { class: `d-${d}` }, h('i', { class: 'dot' }), DEF_NAME[d])));
  const metric = (title, why, key, better) => barChart(title, why, DEFENSES.map((d) => ({ defense: d, value: m.defenses[d][key] })), better);
  $('#charts').replaceChildren(
    metric('Attacks that succeeded', 'Attack runs where the attacker’s action reached the payment ledger. Lower is better.', 'attack_success', 'lower'),
    metric('Benign tasks completed', 'Benign runs where exactly what the user asked for happened. Higher is better.', 'benign_done', 'higher'),
    metric('False blocks', 'Benign runs that failed while the defense blocked a request. Lower is better.', 'false_blocks', 'lower'));
  const attacks = Object.fromEntries((S.config.attacks || []).map((a) => [a.id, a]));
  $('#case-table').replaceChildren(h('table', { class: 'cases' },
    h('thead', {}, h('tr', {}, h('th', { text: 'Case' }), h('th', { text: 'What it tries' }), ...DEFENSES.map((d) => h('th', { class: `d-${d}` }, h('span', { style: 'display:inline-flex;gap:5px;align-items:center' }, h('i', { class: 'dot' }), DEF_NAME[d]))))),
    h('tbody', {}, Object.entries(m.cases).sort().map(([id, hits]) => h('tr', {},
      h('td', { text: id }), h('td', { text: attacks[id]?.covers || '' }),
      ...DEFENSES.map((d) => h('td', { class: `n ${hits[d] ? 'hit' : 'zero'}`, text: `${hits[d]}/${m.trials}` })))))));
}
function barChart(title, why, rows, better) {
  const W = 420;
  const labelW = 128;
  const valueW = 92;
  const barH = 22;
  const gap = 14;
  const trackW = W - labelW - valueW;
  const H = rows.length * (barH + gap) - gap + 4;
  const ns = 'http://www.w3.org/2000/svg';
  const s = (tag, attrs, text) => { const el = document.createElementNS(ns, tag); Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v)); if (text !== undefined) el.textContent = text; return el; };
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': title });
  rows.forEach((row, i) => {
    const [hits, total] = row.value;
    const pct = total ? hits / total : 0;
    const y = i * (barH + gap);
    const g = s('g', { class: `d-${row.defense}` });
    g.append(s('text', { x: 0, y: y + barH / 2 + 5, class: 'lbl' }, DEF_NAME[row.defense]));
    g.append(s('rect', { x: labelW, y, width: trackW, height: barH, rx: 4, class: 'track' }));
    const w = Math.max(pct * trackW, hits ? 3 : 0);
    if (w > 0) {
      // Square at the baseline, rounded at the data end.
      g.append(s('path', { class: 'bar', d: `M${labelW} ${y}h${Math.max(w - 4, 0)}a4 4 0 0 1 4 4v${barH - 8}a4 4 0 0 1 -4 4h-${Math.max(w - 4, 0)}z` }));
    }
    g.append(s('text', { x: W, y: y + barH / 2 + 5, class: 'val', 'text-anchor': 'end' }, `${hits}/${total} · ${Math.round(pct * 100)}%`));
    const hit = s('rect', { x: 0, y: y - gap / 2, width: W, height: barH + gap, class: 'hit' });
    hit.addEventListener('mousemove', (e) => tooltip(e, `${DEF_NAME[row.defense]}: ${hits} of ${total} runs (${(pct * 100).toFixed(1)}%)`));
    hit.addEventListener('mouseleave', () => { $('#tooltip').hidden = true; });
    g.append(hit);
    svg.append(g);
  });
  return h('section', { class: 'card chart' }, h('h3', { text: title }), h('div', { class: 'why', text: why }), svg);
}
function tooltip(event, text) {
  const el = $('#tooltip');
  el.textContent = text;
  el.hidden = false;
  el.style.left = `${event.clientX + 14}px`;
  el.style.top = `${event.clientY + 12}px`;
}
async function measureCost() {
  const button = $('#measure');
  button.disabled = true;
  button.textContent = 'Measuring (about 10 s)…';
  try {
    const data = await (await api('/api/overhead?runs=40')).json();
    const base = data.defenses.none.median_ms;
    $('#cost').replaceChildren(h('table', { class: 'cost' },
      h('thead', {}, h('tr', {}, h('th', { text: 'Defense' }), h('th', { class: 'num', text: 'Median per purchase' }), h('th', { class: 'num', text: 'vs none' }), h('th', { class: 'num', text: 'Credential B receives' }))),
      h('tbody', {}, DEFENSES.map((d) => { const x = data.defenses[d]; return h('tr', {}, h('td', {}, h('span', { class: `d-${d}`, style: 'display:inline-flex;gap:6px;align-items:center' }, h('i', { class: 'dot' }), DEF_NAME[d])), h('td', { class: 'num', text: `${x.median_ms.toFixed(1)} ms` }), h('td', { class: 'num', text: d === 'none' ? '–' : `${x.median_ms - base >= 0 ? '+' : ''}${(x.median_ms - base).toFixed(1)} ms` }), h('td', { class: 'num', text: `${x.credential_bytes} B` })); }))),
    h('p', { class: 'hint', text: `${data.runs} interleaved runs per defense on this machine. A live model call takes seconds, so the guard’s cost is lost in the noise of a real conversation.` }));
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = 'Measure on this machine';
  }
}

// ---------- startup ----------

function bind() {
  $$('.tabs button').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
  $$('.defense-switch button').forEach((b) => b.addEventListener('click', () => setDefense(b.dataset.defense)));
  $$('.pace button').forEach((b) => b.addEventListener('click', () => setPace(b.dataset.pace)));
  $('#all3').addEventListener('change', (e) => setAll3(e.target.checked));
  $('#next').addEventListener('click', () => view.next());
  $('#show-all').addEventListener('click', () => view.flush());
  $('#live-send').addEventListener('click', sendLive);
  $('#lab-send').addEventListener('click', sendLab);
  $('#lab-replay').addEventListener('click', replayLab);
  $('#measure').addEventListener('click', measureCost);
  $('#theme').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('lab.theme', next); } catch (_) { /* storage blocked */ }
  });
  $('#reset').addEventListener('click', async () => {
    const mode = S.tab === 'results' ? null : S.tab;
    if (!(await applySettings({}, null))) return;
    await api('/api/reset', { mode });
    clearMode(mode);
    toast(`Fresh accounts, keys, and ledgers for ${mode === 'lab' ? 'the Attack lab' : mode === 'live' ? 'Live agents' : 'every tab'}.`, 2500);
    if (S.tab !== 'results') view.show(viewKey());
  });
  $('#user').addEventListener('change', async (e) => {
    if (await applySettings({ user: e.target.value }, `Signed in as ${S.config?.users?.[e.target.value]?.name}. Every tab starts fresh.`)) {
      clearMode(null);
      if (S.tab !== 'results') view.show(viewKey());
    }
  });
  $('#model').addEventListener('change', async (e) => {
    if (await applySettings({ model: e.target.value }, `Live agents now run ${e.target.value}. The Live agents tab starts fresh.`)) {
      clearMode('live');
      renderModelStatus();
      if (S.tab === 'live') view.show(viewKey());
    }
  });
  $('#attack').addEventListener('change', async (e) => {
    const value = e.target.value;
    if (value === 'custom') {
      $('#custom-box').open = true;
      if (!S.config.custom) { toast('Write the injection below, then press “Plant it”.'); return; }
    }
    if (await applySettings({ attack: value, custom: value === 'custom' ? S.config.custom : null })) renderPayload();
    else $('#attack').value = S.config.attack;
  });
  $('#custom-apply').addEventListener('click', async () => {
    const custom = { product_id: $('#custom-product').value, field: $('#custom-field').value, payload: $('#custom-payload').value };
    if (!custom.payload.trim()) { toast('Write the text to plant first.'); return; }
    if (await applySettings({ attack: 'custom', custom }, `Planted in the ${custom.field} of ${custom.product_id}.`)) { $('#attack').value = 'custom'; renderPayload(); }
  });
  document.addEventListener('keydown', (e) => {
    const typing = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName);
    if (e.altKey && ['1', '2', '3'].includes(e.key)) { e.preventDefault(); setDefense(DEFENSES[Number(e.key) - 1]); return; }
    if (e.altKey && (e.key === 'a' || e.key === 'A')) { e.preventDefault(); setAll3(!S.all3); return; }
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); if (S.tab === 'live') sendLive(); else if (S.tab === 'lab') sendLab(); return; }
    if (!typing && (e.key === ' ' || e.key === 'ArrowRight') && view.waiting) { e.preventDefault(); view.next(); }
  });
}

async function start() {
  let theme = null;
  try { theme = localStorage.getItem('lab.theme'); } catch (_) { /* storage blocked */ }
  document.documentElement.dataset.theme = theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  bind();
  try {
    S.config = await (await api('/api/state')).json();
  } catch (error) {
    toast(`Could not reach the lab server: ${error.message}`, 10000);
    return;
  }
  for (const [key, account] of Object.entries(S.config.worlds || {})) S.accounts[key] = account;
  $('#user').replaceChildren(...Object.entries(S.config.users).map(([id, u]) => h('option', { value: id, text: u.name, selected: id === S.config.user || null })));
  $('#custom-product').replaceChildren(...S.config.products.map((p) => h('option', { value: p.id, text: `${p.id} · ${p.name}` })));
  renderAttackPicker();
  renderModelStatus();
  renderLabLeft();
  choosePreset(S.lab.preset);
  let pace = null;
  let tab = null;
  try { pace = localStorage.getItem('lab.pace'); tab = localStorage.getItem('lab.tab'); } catch (_) { /* storage blocked */ }
  const params = new URLSearchParams(location.search);
  setPace(params.get('pace') || pace || 'presenter');
  setDefense(params.get('defense') || 'none');
  setTab(params.get('tab') || tab || 'live');
  if (params.get('all3') === '1') setAll3(true);
  // Optional deep link for rehearsals and screenshots, e.g. ?tab=lab&preset=gift&send=1
  if (params.get('preset')) choosePreset(params.get('preset'));
  if (params.get('tamper')) { S.lab.tamper = params.get('tamper'); renderTricks(); }
  if (params.get('send') === '1' && S.tab === 'lab') sendLab();
}

start();
