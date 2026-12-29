// The small part of the binary encoding a page needs: the wallet actions it
// can request and the fixed records it reads.

const HEX = /^[0-9a-f]{64}$/;

export function base64(bytes) {
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export const unbase64 = text => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));

function integer(value, width) {
  let rest = BigInt(value);
  if (rest < 0n || rest >> BigInt(8 * width)) throw new RangeError('number out of range');
  return Array.from({ length: width }, () => {
    const byte = Number(rest & 255n);
    rest >>= 8n;
    return byte;
  });
}

function hash(value) {
  if (!HEX.test(value)) throw new RangeError('expected an ID');
  return Array.from({ length: 32 }, (_, i) => parseInt(value.slice(2 * i, 2 * i + 2), 16));
}

/** A length takes seven bits per byte, low bits first. */
const length = value => (value < 128 ? [value] : [(value & 127) | 128, ...length(value >>> 7)]);
const packed = bytes => [...length(bytes.length), ...bytes];
const maybe = (value, write) => (value ? [1, ...write(value)] : [0]);

/** How each kind of field is written and read back. An absent option is one zero byte. */
const FIELD = {
  hash: [hash, from => from.hash()],
  amount: [value => integer(value, 16), from => from.u128()],
  height: [value => integer(value, 8), from => from.u64()],
  byte: [value => integer(value, 1), from => from.u8()],
  short: [value => integer(value, 2), from => from.u16()],
  word: [value => integer(value, 4), from => from.u32()],
  // A public key says how long it is by its first byte.
  raw: [value => [...value], from => from.span(() => publicKey(from))],
  // Contracts are not enabled, so a session key names no calls.
  none: [() => [0], from => { if (from.size()) throw new RangeError('unknown calls'); return null; }],
  flag: [value => [value ? 1 : 0], from => from.u8() === 1],
  bytes: [packed, from => from.take(from.size())],
  text: [value => packed(new TextEncoder().encode(value)), from => from.text()],
  maybe: [value => maybe(value, hash), from => from.option(() => from.hash())],
  secret: [value => maybe(value, packed), from => from.option(() => from.take(from.size()))],
  outputs: [
    value => [...length(value.length), ...value.flatMap(({ to, amount }) => [...hash(to), ...integer(amount, 16)])],
    from => from.list(() => ({ to: from.hash(), amount: from.u128() }))],
  limits: [
    value => [...length(value.length), ...value.flatMap(({ asset, limit }) => [...hash(asset), ...integer(limit, 16)])],
    from => from.list(() => ({ asset: from.hash(), limit: from.u128() }))],
  accounts: [value => maybe(value, all => [...length(all.length), ...all.flatMap(hash)]), from => from.option(() => from.list(() => from.hash()))],
  // An asset of equal units has decimals. One of single items has none.
  form: [
    ({ single, decimals, most }) => (single ? [1, ...maybe(most, value => integer(value, 8))] : [0, ...integer(decimals, 1), ...maybe(most, value => integer(value, 16))]),
    from => {
      const single = from.u8() === 1;
      return { single, ...(!single && { decimals: from.u8() }), most: from.option(() => (single ? from.u64() : from.u128())) };
    }],
  test: [bytes => [...bytes], from => from.span(() => jobs(from))],
};

/** The texts of a bounty test as token IDs, each with the place where its score starts. */
function jobs(from) {
  if (from.u16() !== 1) throw new RangeError('unknown version');
  return from.list(() => ({ ids: from.list(() => from.u32()), first: from.u32() }));
}
const lock = [['asset', 'hash'], ['amount', 'amount'], ['to', 'hash']];
const object = [['id', 'hash']];

/** Field order is the action registry's. The kind picks the encoding. */
export const ACTIONS = {
  'wallet/send': [0, ['to', 'hash'], ['asset', 'hash'], ['amount', 'amount']],
  'wallet/batch-send': [1, ['asset', 'hash'], ['outputs', 'outputs']],
  'wallet/time-lock': [9, ...lock, ['unlock', 'height']],
  'wallet/hash-lock': [10, ...lock, ['own', 'flag'], ['digest', 'hash'], ['refund', 'height']],
  'wallet/claim': [11, ...object, ['preimage', 'secret']],
  'wallet/refund': [12, ...object],
  'wallet/escrow-open': [13, ...lock, ['arbiter', 'hash'], ['deadline', 'height']],
  'wallet/escrow-release': [14, ...object],
  'wallet/escrow-refund': [15, ...object],
  'wallet/stream-open': [16, ...lock, ['start', 'height'], ['end', 'height'], ['cliff', 'height']],
  'wallet/stream-withdraw': [17, ...object],
  'wallet/stream-cancel': [18, ...object],
  'wallet/schedule-open': [19, ...lock, ['first', 'height'], ['every', 'height'], ['count', 'height']],
  'wallet/schedule-claim': [20, ...object],
  'wallet/schedule-cancel': [21, ...object],
  'bounty/open': [22, ['amount', 'amount'], ['test', 'hash'], ['cost', 'amount'], ['gain', 'height'], ['openUntil', 'height'], ['revealBy', 'height']],
  'bounty/reveal': [23, ...object, ['test', 'test']],
  'bounty/settle': [24, ...object],
  'wallet/session-key-add': [3, ['key', 'raw'], ['co', 'maybe'], ['expiry', 'height'], ['limits', 'limits'], ['recipients', 'accounts'], ['actions', 'height'], ['lane', 'short'], ['calls', 'none']],
  'wallet/session-key-revoke': [4, ['account', 'hash'], ['key', 'word']],
  'wallet/recovery-cancel': [6],
  'wallet/recovery-finish': [7, ['account', 'hash']],
  'wallet/close-account': [8, ['to', 'hash']],
  'wallet/stake': [25, ['provider', 'flag'], ['amount', 'amount'], ['delay', 'height']],
  'wallet/unstake': [26, ...object],
  'wallet/withdraw': [27, ...object],
  'wallet/name-register': [28, ['name', 'text'], ['years', 'byte']],
  'wallet/name-renew': [29, ['name', 'text'], ['years', 'byte']],
  'wallet/name-transfer': [30, ['name', 'text'], ['to', 'hash']],
  'wallet/name-set-target': [31, ['name', 'text'], ['to', 'hash']],
  'wallet/asset-create': [32, ['form', 'form'], ['authority', 'maybe'], ['metadata', 'hash']],
  'wallet/asset-mint': [33, ...object, ['to', 'hash'], ['amount', 'amount'], ['metadata', 'maybe']],
  'wallet/asset-burn': [34, ...object, ['amount', 'amount']],
  'wallet/asset-set-authority': [35, ...object, ['authority', 'maybe']],
  'wallet/tab-open': [36, ['provider', 'hash'], ['amount', 'amount'], ['expiry', 'height'], ['key', 'bytes']],
  'wallet/tab-top-up': [37, ...object, ['amount', 'amount']],
  'wallet/tab-close': [39, ...object],
};
export const TAGS = new Map(Object.entries(ACTIONS).map(([operation, [tag]]) => [tag, operation]));

/** An amount as it stands in an action. */
export const wide = value => integer(value, 16);

export const actionTag = operation => ACTIONS[operation][0];

/** The bytes of one action. */
export function actionBytes(operation, values) {
  const [tag, ...fields] = ACTIONS[operation];
  return [tag, ...fields.flatMap(([name, kind]) => FIELD[kind][0](values[name]))];
}

export const encodeAction = (operation, values) => base64(actionBytes(operation, values));

const fieldsOf = (operation, from) => Object.fromEntries(ACTIONS[operation].slice(1).map(([name, kind]) => [name, FIELD[kind][1](from)]));

/** Read an action back, so a review shows what is really in the request. */
export function decodeAction(operation, text) {
  const from = new Cursor(unbase64(text));
  if (from.u8() !== actionTag(operation)) throw new RangeError('another action');
  const out = fieldsOf(operation, from);
  if (from.left) throw new RangeError('trailing bytes');
  return out;
}

/** Mode03 tag 0, greedy output. */
export const GREEDY = base64([0]);
/** Slice tag 0, the full model. */
export const FULL_SLICE = base64([0]);

/** Reads fields in order. Wide numbers are BigInt. */
class Cursor {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.at = 0;
  }

  get left() {
    return this.bytes.length - this.at;
  }

  skip(length) {
    if (length > this.left) throw new RangeError('short record');
    this.at += length;
    return this.at - length;
  }

  peek() { return this.bytes[this.at]; }
  u8() { return this.bytes[this.skip(1)]; }
  u16() { return this.view.getUint16(this.skip(2), true); }
  u32() { return this.view.getUint32(this.skip(4), true); }
  u64() { return this.view.getBigUint64(this.skip(8), true); }
  i64() { return this.view.getBigInt64(this.skip(8), true); }

  u128() {
    const low = this.u64();
    return (this.u64() << 64n) | low;
  }

  hash() {
    const from = this.skip(32);
    return Array.from(this.bytes.subarray(from, from + 32), byte => byte.toString(16).padStart(2, '0')).join('');
  }

  size() {
    let value = 0;
    for (let shift = 1; ; shift *= 128) {
      const byte = this.u8();
      value += (byte & 127) * shift;
      if (byte < 128) return value;
      if (shift > 2 ** 40) throw new RangeError('long count');
    }
  }

  take(length) {
    const from = this.skip(length);
    return this.bytes.slice(from, from + length);
  }

  /** The bytes that `read` goes over. */
  span(read) {
    const from = this.at;
    read();
    return this.bytes.slice(from, this.at);
  }

  text() { return new TextDecoder('utf-8', { fatal: true }).decode(this.take(this.size())); }

  list(item) { return Array.from({ length: this.size() }, item); }
  option(item) { return this.u8() ? item() : null; }
}

/** A damaged or newer record reads as null, and the page shows its ID only. */
const record = parse => input => {
  try {
    return parse(new Cursor(typeof input === 'string' ? unbase64(input) : input));
  } catch (error) {
    if (error instanceof RangeError || error instanceof TypeError) return null;
    throw error;
  }
};

/** The fixed header prefix through the bond. */
export const header = record(from => {
  if (from.left < 574) return null;
  const at = (offset, read) => {
    from.at = offset;
    return from[read]();
  };
  return {
    height: String(at(42, 'u64')), time: String(at(82, 'u64')), work: String(at(90, 'u64')), producer: at(98, 'hash'), model: at(258, 'hash'),
    transactions: at(322, 'u32'), gain: String(at(462, 'u64')), improvements: String(at(478, 'u64')), size: String(at(518, 'u64')),
  };
});

const release = from => {
  from.u16();
  return { network: from.u32(), fork: from.u32(), block: from.hash(), height: String(from.u64()), model: from.hash() };
};

/** The release a selection names. */
export const releaseOf = record(release);

/** TabOpen starts with provider, deposit and expiry. */
export const tab = record(from => ({ provider: from.hash(), deposit: from.u128(), expiry: from.u64() }));

/** The first byte of a public key says what kind it is. The second kind is a hybrid as well, with other signatures. */
const KEYS = [1984, 64, 33];
export const HYBRID = 0;
export const PASSKEY = 2;
const publicKey = from => from.skip(KEYS[from.u8()] ?? Infinity);

/** A public key as someone pasted it. Returns null for anything else. */
export function pastedKey(text) {
  try {
    const bytes = unbase64(text.replace(/\s/g, ''));
    return bytes.length === 1 + KEYS[bytes[0]] ? bytes : null;
  } catch {
    return null;
  }
}

function rule(from) {
  const kind = from.u8();
  if (kind === 0) publicKey(from);
  else if (kind === 1) {
    from.u16();
    from.list(() => { publicKey(from); from.u16(); });
  } else if (kind === 2) {
    rule(from);
    rule(from);
    from.u32();
  } else throw new RangeError('unknown rule');
}

/**
 * The account inside a balance proof, with the next number of each lane.
 * `open` is false until its first signature shows the chain who may sign.
 */
export const proven = record(from => {
  // The proof version, its block and the state up to its base price.
  from.skip(2 + 32 + 2 + 32 + 16 + 16 + 16 + 1);
  const rate = from.u128();
  from.skip(32 + 2 + 32);
  return from.option(() => {
    from.size();
    from.u16();
    const open = from.option(() => { rule(from); return true; }) ?? false;
    from.skip(32);
    const lanes = Array.from({ length: 16 }, () => from.u64());
    return { rate, open, lanes, keys: from.u32(), epoch: from.u64() };
  });
});

/** A session key with its limits, what it spent in each block and the storage price it was made at. */
export const sessionKey = record(from => {
  from.skip(2 + 32);
  const rate = from.u128();
  from.skip(16);
  const epoch = from.u64();
  publicKey(from);
  from.option(() => publicKey(from));
  const expiry = from.u64();
  const limits = from.list(() => ({ asset: from.hash(), limit: from.u128() }));
  const recipients = from.option(() => from.list(() => from.hash()));
  const actions = from.u64();
  const lane = from.u16();
  from.list(() => { from.hash(); from.text(); from.hash(); from.u128(); });
  const spent = from.list(() => Array.from({ length: 144 }, () => [from.u64(), from.u128()]));
  return { rate, epoch, expiry, limits, recipients, actions, lane, spent };
});

export const receipt = record(from => {
  from.u16();
  const tx = from.hash();
  const status = from.u8();
  return { tx, status, failed: from.option(() => from.u16()), units: from.u64(), burned: from.u128(), tip: from.u128() };
});

/** The signed part of a transaction, up to the first action this page does not know. */
function core(from) {
  from.skip(10);
  const [sender, lane, nonce] = [from.hash(), from.u16(), from.u64()];
  const signer = from.u8();
  if (signer === 1) from.u32();
  else if (signer === 3) {
    from.take(from.size());
    from.take(from.size());
  } else if (signer > 3) throw new RangeError('unknown signer');
  from.option(() => rule(from));
  const [rate, tip, units, until] = [from.u128(), from.u128(), from.u64(), from.u64()];
  const sponsor = from.option(() => {
    const account = from.hash();
    from.skip(10);
    from.option(() => rule(from));
    return account;
  });
  const total = from.size();
  const actions = [];
  while (actions.length < total && TAGS.has(from.peek())) {
    const operation = TAGS.get(from.u8());
    actions.push({ operation, ...fieldsOf(operation, from) });
  }
  return { sender, lane, nonce, session: signer === 1, rate, tip, units, until, sponsor, total, actions };
}

export const transaction = record(core);
/** The network puts a version and the signatures around the signed part. */
export const signedTx = record(from => {
  from.skip(2);
  return core(from);
});

/** The questions a trial used: the task pool and the opened posts in order. */
export const view = record(from => {
  if (from.u16() !== 1) return null;
  return { base: from.hash(), posts: from.list(() => from.hash()) };
});

export const proposal = record(from => {
  from.u16();
  const kind = from.u8();
  const title = from.text();
  const [spec, base, next] = [from.hash(), from.hash(), from.hash()];
  from.option(() => from.hash());
  from.list(() => from.hash());
  return { kind, title, spec, base, next, bit: from.u8(), start: from.u64(), timeout: from.u64(), delay: from.u32() };
});

/** An edit tagged for a bounty names its block, place, ID, author, the model before and after it, and the rules. */
export const bounty = record(from => {
  from.skip(2 + 32 + 16);
  const deposit = from.u128();
  const terms = { creator: from.hash(), amount: from.u128(), test: from.hash(), cost: from.u128(), gain: from.u64(), openUntil: from.u64(), revealBy: from.u64() };
  const tags = from.list(() => {
    const tag = { height: from.u64(), position: from.u64(), commit: from.hash(), author: from.hash() };
    from.skip(3 * 32);
    return tag;
  });
  return { deposit, ...terms, tags, revealed: from.u8() === 1, gains: from.list(() => from.i64()) };
});

const LAST = 128;
const VOCABULARY = 154880;

/** The bytes of a bounty test. `texts` are lists of token IDs. The last 128 of each are scored. */
const testBytes = texts => Uint8Array.from([1, 0, ...length(texts.length), ...texts.flatMap(ids => [...length(ids.length), ...ids.flatMap(id => integer(id, 4)), ...integer(ids.length - LAST, 4)])]);

/** The most token IDs and texts of one test, and the fewest IDs of a text. */
export const TEST = { ids: 4096, texts: 16, least: LAST + 1 };

/**
 * A bounty test from a file: the network's own encoding, or JSON with one list
 * of token IDs for each text. It throws the first rule the test breaks. The
 * chain keeps the hash of the exact bytes, so an encoded file has to be the one form it takes.
 */
export function bountyTest(raw) {
  const encoded = record(from => { const all = jobs(from); if (from.left) throw new RangeError('trailing bytes'); return all.map(({ ids }) => ids); })(raw);
  let texts = encoded;
  if (!texts) {
    try {
      texts = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    } catch {
      texts = null;
    }
  }
  if (!Array.isArray(texts) || !texts.every(ids => Array.isArray(ids) && ids.every(id => Number.isInteger(id) && id >= 0 && id < VOCABULARY))) throw new Error('This is not a bounty test. Use a JSON file with one list of token IDs for each text.');
  if (texts.length < 1 || texts.length > TEST.texts) throw new Error('A test has 1 to 16 texts.');
  if (texts.some(ids => ids.length < TEST.least)) throw new Error('Each text needs at least 129 tokens. The last 128 are scored.');
  const tokens = texts.reduce((sum, ids) => sum + ids.length, 0);
  if (tokens > TEST.ids) throw new Error(`All texts together can have 4,096 tokens. These have ${tokens}.`);
  const bytes = testBytes(texts);
  if (encoded && (bytes.length !== raw.length || bytes.some((byte, i) => byte !== raw[i]))) throw new Error('The network would refuse this file. Each text has to be scored from the 128th token before its end.');
  return { bytes, texts: texts.length, tokens };
}

export const offer = record(from => {
  from.skip(10);
  const account = from.hash();
  const epoch = from.u64();
  const peer = from.hash();
  const models = from.list(() => release(from));
  const terms = { account, epoch, peer, models, input: from.u128(), output: from.u128(), context: from.u32(), longest: from.u32(), capacity: from.u32(), until: from.u64() };
  // The ID of an offer covers everything before its signature.
  return { ...terms, core: from.at };
});

/** A question to a provider, as the client's program wrote it. */
export const question = record(from => {
  from.skip(2 + 8);
  const [tab, sequence, provider, epoch, anchor, model, quote] = [from.hash(), from.u64(), from.hash(), from.u64(), from.hash(), release(from), from.hash()];
  const prompt = from.list(() => from.u32()).length;
  from.option(() => from.hash());
  const terms = { tab, sequence, provider, epoch, anchor, model, quote, prompt, longest: from.u32(), input: from.u128(), output: from.u128() };
  return from.left ? null : terms;
});

/** The block a proof file names. A chain of blocks names the one before it. */
export const blockOf = (type, bytes) => record(from => {
  from.skip(type === 'ReceiptProof' ? 4 : 2);
  return { block: from.hash(), after: type === 'Ancestry' ? from.size() : 0 };
})(bytes);

/** A pending recovery is the new rule, then the block it can finish at. */
export const recovery = record(from => {
  rule(from);
  return { finish: from.u64() };
});
