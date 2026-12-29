// The only trac-wallet operations Intercom sidechannels use. trac-wallet's
// top-level import pulls in an unavailable Bare util shim for unrelated wallet
// functionality. Keep its exact Ed25519 detached-signature format via the same
// libsodium dependency (trac-crypto-api/modules/signature.js).
import b4a from 'b4a';
import sodium from 'sodium-universal';

export default class PeerWallet {
  constructor({ publicKey, secretKey }) {
    this.publicKey = publicKey;
    this.secretKey = secretKey;
  }

  sign(message) {
    const signature = b4a.alloc(64);
    sodium.crypto_sign_detached(signature, message, this.secretKey);
    return signature;
  }

  static verify(signature, message, publicKey) {
    if (!b4a.isBuffer(signature) || signature.length !== 64 ||
        !b4a.isBuffer(message) || message.length === 0 ||
        !b4a.isBuffer(publicKey) || publicKey.length !== 32) return false;
    return sodium.crypto_sign_verify_detached(signature, message, publicKey);
  }
}
