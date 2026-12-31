// Numbers and names as people read them. Amounts stay exact: every value is a
// BigInt until it becomes text.

export const NACRE = '0'.repeat(64);
const COIN = 100000000n;
const HRP = { 1: 'nacre', 2: 'tnacre', 3: 'dnacre' };
export const BLOCKS_PER_DAY = 144;

export const big = value => BigInt(value ?? 0);

/** Base charge for `units` of work at `rate` units per million work, rounded up once. */
export function baseFee(rate, units) {
  const product = BigInt(rate) * BigInt(units);
  return product / 1000000n + (product % 1000000n ? 1n : 0n);
}

export function count(value) {
  return BigInt(value).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function amount(units, asset = NACRE) {
  let value = big(units);
  if (asset !== NACRE) return count(value);
  const sign = value < 0n ? '-' : '';
  if (value < 0n) value = -value;
  const rest = (value % COIN).toString().padStart(8, '0').replace(/0+$/, '');
  return sign + count(value / COIN) + (rest ? `.${rest}` : '');
}

export const symbol = asset => (asset === NACRE ? 'NACRE' : `units of ${short(asset)}`);
export const money = (units, asset = NACRE) => `${amount(units, asset)} ${symbol(asset)}`;

/**
 * An amount cut to what a person reads at a glance: two decimals, or the first
 * three digits of anything below one coin. It never says more than there is.
 */
export function rounded(units, asset = NACRE) {
  const value = big(units);
  if (asset !== NACRE) return amount(value, asset);
  const small = value > -COIN && value < COIN;
  const step = 10n ** BigInt(small ? Math.max(0, String(value).replace('-', '').length - 3) : 6);
  return amount((value / step) * step, asset);
}

/**
 * A whole number as digits, with commas only between groups of three as
 * `count` writes them. `1,50` is a decimal comma, not 150, so it is null.
 */
export function digits(text, most = 30) {
  const clean = text.trim();
  if (!new RegExp(`^(?:\\d{1,${most}}|\\d{1,3}(?:,\\d{3})+)$`).test(clean)) return null;
  const plain = clean.replaceAll(',', '');
  return plain.length <= most ? plain : null;
}

/** Text to base units. Returns null for anything that is not an exact amount. */
export function parseAmount(text, asset = NACRE) {
  const match = /^([\d,]+)(?:\.(\d{1,8}))?$/.exec(text.trim());
  const whole = match && digits(match[1]);
  if (whole === null || (asset !== NACRE && match[2])) return null;
  if (asset !== NACRE) return BigInt(whole);
  return BigInt(whole) * COIN + BigInt((match[2] ?? '').padEnd(8, '0'));
}

export const short = id => `${id.slice(0, 6)}…${id.slice(-4)}`;

/** Seconds per block follow the 144 blocks a day the rules aim for. */
export function blocks(value) {
  const number = Number(value);
  const minutes = Math.round((number * 1440) / BLOCKS_PER_DAY);
  const time = minutes < 90 ? `${minutes} min` : minutes < 2880 ? `${Math.round(minutes / 60)} h` : `${Math.round(minutes / 1440)} days`;
  return `${count(value)} ${number === 1 ? 'block' : 'blocks'}, about ${time}`;
}

export function until(height, head) {
  const left = big(height) - big(head);
  if (left === 0n) return 'at this block';
  return left > 0n ? `in ${blocks(left)}` : `${count(-left)} ${left === -1n ? 'block' : 'blocks'} ago`;
}

/** The day a coming block should arrive. An estimate from the same 144 blocks a day. */
export const day = (height, head) => new Date(Date.now() + (Number(big(height) - big(head)) * 86400000) / BLOCKS_PER_DAY).toLocaleDateString([], { dateStyle: 'medium' });

export function size(bytes) {
  let value = Number(bytes);
  for (const unit of ['B', 'KB', 'MB', 'GB', 'TB']) {
    if (value < 1000 || unit === 'TB') return `${value < 10 && unit !== 'B' ? value.toFixed(1) : Math.round(value)} ${unit}`;
    value /= 1000;
  }
}

/** Large counts for axes and tiles. The exact value stays in the tooltip. */
export function compact(value) {
  let number = Number(value);
  if (Math.abs(number) < 10000) return Number.isInteger(number) ? count(number) : String(+number.toPrecision(3));
  for (const unit of ['', 'K', 'M', 'B', 'T']) {
    if (Math.abs(number) < 1000) return `${+number.toPrecision(3)}${unit}`;
    number /= 1000;
  }
  return `${number.toPrecision(3)}e15`;
}

export const clock = ms => new Date(Number(ms)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const date = ms => new Date(Number(ms)).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

/** A day as a date field writes it, in the time zone of this computer, and the last second of such a day. */
export const dayOf = ms => {
  const day = new Date(Number(ms));
  return [String(day.getFullYear()).padStart(4, '0'), day.getMonth() + 1, day.getDate()].map(part => String(part).padStart(2, '0')).join('-');
};
export function endOfDay(text) {
  const [, year, month, day] = /^(\d{4})-(\d\d)-(\d\d)$/.exec(text) ?? [];
  return year ? BigInt(new Date(Number(year), Number(month) - 1, Number(day) + 1).getTime() - 1000) : null;
}

/** How long ago, in the largest unit that fits. */
export function ago(ms) {
  const seconds = Math.max(0, Math.floor((Date.now() - Number(ms)) / 1000));
  if (seconds < 60) return 'just now';
  const [value, unit] = seconds < 3600 ? [seconds / 60, 'min'] : seconds < 172800 ? [seconds / 3600, 'h'] : [seconds / 86400, 'days'];
  return `${count(Math.floor(value))} ${unit} ago`;
}

/** A point in time to the second, for lists that can go over midnight. */
export const stamp = ms => new Date(Number(ms)).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });

export const words = label => {
  const text = label.replaceAll('-', ' ').replaceAll('_', ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
};

// Account addresses: bech32m over the 32-byte account ID.
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M = 0x2bc830a3;

function polymod(values) {
  let check = 1;
  for (const value of values) {
    const top = check >>> 25;
    check = ((check & 0x1ffffff) << 5) ^ value;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((term, bit) => {
      if ((top >>> bit) & 1) check ^= term;
    });
  }
  return check >>> 0;
}

const expand = hrp => [...[...hrp].map(c => c.charCodeAt(0) >> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31)];
export const prefix = network => HRP[network] ?? 'pnacre';

export function address(account, network) {
  const hrp = prefix(network);
  const words = [];
  let held = 0;
  let bits = 0;
  for (let i = 0; i < 64; i += 2) {
    held = ((held << 8) | parseInt(account.slice(i, i + 2), 16)) & 0xfff;
    bits += 8;
    while (bits >= 5) words.push((held >> (bits -= 5)) & 31);
  }
  if (bits) words.push((held << (5 - bits)) & 31);
  const check = polymod([...expand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ BECH32M;
  const sum = [0, 1, 2, 3, 4, 5].map(i => (check >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...sum].map(i => CHARSET[i]).join('')}`;
}

/** Address or 64-digit account ID to account ID. Returns null when neither. */
export function parseAccount(text, network) {
  const clean = text.trim();
  if (/^[0-9a-f]{64}$/.test(clean)) return clean;
  if (clean !== clean.toLowerCase() && clean !== clean.toUpperCase()) return null;
  const lower = clean.toLowerCase();
  const hrp = prefix(network);
  if (!lower.startsWith(`${hrp}1`)) return null;
  const words = [...lower.slice(hrp.length + 1)].map(c => CHARSET.indexOf(c));
  if (words.length !== 58 || words.includes(-1) || polymod([...expand(hrp), ...words]) !== BECH32M) return null;
  let held = 0;
  let bits = 0;
  let id = '';
  for (const word of words.slice(0, 52)) {
    held = ((held << 5) | word) & 0xfff;
    bits += 5;
    if (bits >= 8) id += ((held >> (bits -= 8)) & 255).toString(16).padStart(2, '0');
  }
  return held & ((1 << bits) - 1) ? null : id;
}

/** A registered name. A mistyped address is never taken for one. */
export const parseName = (text, network) =>
  (/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(text) && !text.startsWith(`${prefix(network)}1`) ? { name: text } : null);
