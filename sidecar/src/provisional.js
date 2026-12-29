// Spec 11 §3.1. The caller supplies the requested context and byte quota
// for its separately arranged opt-in exchange.
import b4a from 'b4a';
import { Reader, Writer, invalid } from './nbe-wire.js';

const VERSION = 1;
const OFFER_BYTES = 146;

function checkOffer(offer, expected) {
  if (!offer.network || offer.network !== expected.network || offer.fork !== expected.fork ||
      !b4a.equals(offer.genesis, expected.genesis) || !b4a.equals(offer.rules, expected.rules) ||
      !b4a.equals(offer.before, expected.before) || typeof offer.manifestBytes !== 'bigint' ||
      typeof expected.maxManifestBytes !== 'bigint' ||
      offer.manifestBytes <= 0n || offer.manifestBytes > expected.maxManifestBytes) throw invalid();
}

export function encodeProvisionalOffer(offer, expected) {
  checkOffer(offer, expected);
  const w = new Writer();
  w.u16(VERSION);
  w.u32(offer.network);
  w.u32(offer.fork);
  w.hash(offer.genesis);
  w.hash(offer.rules);
  w.hash(offer.before);
  w.hash(offer.after);
  w.u64(offer.manifestBytes);
  return w.finish();
}

export function decodeProvisionalOffer(bytes, expected) {
  const r = new Reader(bytes);
  if (bytes.length !== OFFER_BYTES || r.u16() !== VERSION) throw invalid();
  const offer = {
    network: r.u32(), fork: r.u32(), genesis: r.hash(), rules: r.hash(),
    before: r.hash(), after: r.hash(), manifestBytes: r.u64(),
  };
  checkOffer(offer, expected);
  return offer;
}
