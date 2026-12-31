// One session, one way to call the node. The ticket leaves the address bar
// before anything else happens, and the cookie is never visible here.

const KEY = 'nacre-session';
const listeners = new Set();
let session = null;
let manifest = { version: '', operations: {} };
/** What this session may ask for. Null when the node does not say. */
let grant = null;

export class ApiError extends Error {
  constructor(operation, { code, message, hint = '', deadline = null }, consent = null) {
    super(message);
    Object.assign(this, { operation, code, hint, deadline, consent });
  }
}

export const onSignedOut = listener => listeners.add(listener);
export const current = () => session;
export const version = () => manifest.version;
export const operations = () => manifest.operations;
/** Whether this build runs it, and whether this session may use it too. */
export const built = operation => manifest.operations[operation]?.served === true;
export const served = operation => built(operation) && (grant === null || grant.operations.includes(operation));
/** Whether the node itself said that this session may use it. */
export const granted = operation => built(operation) && grant !== null && grant.operations.includes(operation);

function forget() {
  session = null;
  sessionStorage.removeItem(KEY);
  for (const listener of listeners) listener();
}

/** Take the one-use ticket out of the address, then redeem it. */
export async function start() {
  const ticket = /^#ticket=([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1];
  if (location.hash.startsWith('#ticket=')) history.replaceState(null, '', '/#/home');
  manifest = await (await fetch('/operations.json', { credentials: 'omit' })).json();
  if (ticket) {
    session = await post('auth/exchange', JSON.stringify({ ticket }), {});
    sessionStorage.setItem(KEY, JSON.stringify(session));
    await learn();
    return true;
  }
  try {
    session = JSON.parse(sessionStorage.getItem(KEY));
  } catch {
    session = null;
  }
  if (session && Number(session.expires_ms) <= Date.now()) forget();
  if (session) await learn();
  return session !== null;
}

/** Read what this session may do, and whether that changed. Without this read the page finds out from each refusal. */
export async function learn() {
  if (!built('wallet/session-status')) return false;
  const before = JSON.stringify(grant?.operations);
  try {
    ({ grant } = await call('wallet/session-status'));
  } catch {
    grant = null;
  }
  return JSON.stringify(grant?.operations) !== before;
}

// The node keeps few connections, so requests wait their turn.
let free = 4;
const waiting = [];

async function turn(task) {
  if (free === 0) await new Promise(resolve => waiting.push(resolve));
  else free -= 1;
  try {
    return await task();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else free += 1;
  }
}

async function post(path, body, headers) {
  let reply;
  let consent;
  try {
    const response = await fetch(`/v1/${path}`, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...headers },
      body,
    });
    consent = response.headers.get('X-Nacre-Consent');
    reply = await response.json();
  } catch {
    throw new ApiError(path, { code: 'offline', message: 'The node is not answering.' });
  }
  if (reply.ok) return reply.data;
  throw new ApiError(path, reply.error, consent);
}

export const call = (operation, input = {}) => send(operation, JSON.stringify(input));

async function send(operation, body, headers = {}) {
  if (!session) throw new ApiError(operation, { code: 'unauthenticated', message: 'This session has ended.' });
  try {
    return await turn(() => post(operation, body, { 'X-Nacre-CSRF': session.csrf, ...headers }));
  } catch (error) {
    // An ended or revoked session is always `unauthenticated`. `expired` is about
    // the request, such as a name in its grace time, and the session goes on.
    if (error.code === 'unauthenticated') forget();
    throw error;
  }
}

/**
 * Requests that can cost something take two steps. The node checks the request
 * and answers with one consent for exactly these bytes. Nothing has started
 * then. `approve` sends the same bytes with that consent, once.
 */
export async function propose(operation, input) {
  const body = JSON.stringify(input);
  try {
    await send(operation, body);
  } catch (error) {
    if (!error.consent) throw error;
    return { operation, sent: JSON.parse(body), approve: () => send(operation, body, { 'X-Nacre-Consent': error.consent }) };
  }
  throw new ApiError(operation, { code: 'internal', message: 'The node did not ask for your approval.' });
}

export async function signOut() {
  const { id } = session;
  try {
    await call('auth/revoke', { id });
  } finally {
    if (session) forget();
  }
}

export async function read(id, offset, length) {
  const text = await call('jobs/read', { id, offset: String(offset), length });
  return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
}

/** Walk a paged read to the end, up to a fixed number of rows. A job fixed its page size at the start. */
export async function collect(operation, input, most = 400) {
  return (await collectPages(operation, input, most)).items;
}

/** Only a continuation cursor distinguishes a full last page from a partial history. */
export async function collectPages(operation, input, most) {
  const items = [];
  let cursor;
  do {
    const page = await call(operation, { ...input, ...(operation !== 'jobs/page' && { limit: 100 }), ...(cursor && { cursor }) });
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor && items.length < most);
  return { items, more: Boolean(cursor) };
}

/** Walk a paged read to its end. A list that changed on the way is read again from its start. */
export async function everything(operation, input = {}) {
  for (let tries = 3; ; tries -= 1) {
    try {
      return await collect(operation, input, Infinity);
    } catch (error) {
      if (error.code !== 'stale-cursor' || tries === 1) throw error;
    }
  }
}

export const HEAD = { head: true };
