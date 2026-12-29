// Run under Node to compare the adapter against the original trac-wallet.
import DHT from 'hyperdht';
import Wallet from 'trac-wallet';
import PeerWallet from '../src/peer-wallet.js';
import b4a from 'b4a';

const pair = DHT.keyPair();
try {
  const original = await Wallet.fromKeyPair(pair);
  const adapter = new PeerWallet(pair);
  const message = b4a.from('B6 Intercom signed message compatibility');
  const expected = original.sign(message);
  const actual = adapter.sign(message);
  if (!b4a.equals(expected, actual) || !Wallet.verify(actual, message, pair.publicKey) ||
      !PeerWallet.verify(expected, message, pair.publicKey)) throw new Error('Signature interoperability failed');
  console.log('Original trac-wallet and Bare transport adapter signatures match');
} finally { pair.secretKey.fill(0); }
