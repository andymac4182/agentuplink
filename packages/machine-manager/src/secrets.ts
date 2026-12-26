/** A customer's provider key, as it is kept. */

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

const SALT = 'agentuplink machine-manager provider key v1';

export class Vault {
  readonly #secret: Buffer;

  /** `secret` is at least 32 random bytes, from a file only the server reads. */
  constructor(secret: Buffer) {
    if (secret.length < 32) {
      throw new Error('the secret must be at least 32 bytes');
    }
    this.#secret = secret;
  }

  #keyOf(tenant: string): Buffer {
    return Buffer.from(hkdfSync('sha256', this.#secret, SALT, tenant, 32));
  }

  seal(tenant: string, provider: string, key: string): string {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#keyOf(tenant), nonce);
    cipher.setAAD(Buffer.from(`${tenant}\0${provider}`));
    const sealed = Buffer.concat([cipher.update(key, 'utf8'), cipher.final()]);
    return Buffer.concat([nonce, cipher.getAuthTag(), sealed]).toString('base64url');
  }

  /** Fails for another customer's, another provider's or a changed one. */
  open(tenant: string, provider: string, sealed: string): string {
    const bytes = Buffer.from(sealed, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', this.#keyOf(tenant), bytes.subarray(0, 12));
    decipher.setAAD(Buffer.from(`${tenant}\0${provider}`));
    decipher.setAuthTag(bytes.subarray(12, 28));
    return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
  }
}
