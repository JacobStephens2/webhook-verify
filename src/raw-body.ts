import { createHmac } from 'node:crypto';
import { safeEqual } from './safe-equal.js';

export type HmacAlgorithm = 'sha1' | 'sha256' | 'sha512';
export type SignatureEncoding = 'hex' | 'base64';

export interface BodySignatureOptions {
  /** HMAC hash. Default `'sha256'`. */
  algorithm?: HmacAlgorithm;
  /** Digest encoding of the signature string. Default `'hex'`. */
  encoding?: SignatureEncoding;
}

function rawBodyDigest(
  rawBody: string | Buffer,
  secret: string,
  options: BodySignatureOptions,
): string {
  const { algorithm = 'sha256', encoding = 'hex' } = options;
  return createHmac(algorithm, secret).update(rawBody).digest(encoding);
}

function matchesRawBodyDigest(
  rawBody: string | Buffer,
  signature: string | null | undefined,
  secret: string,
  options: BodySignatureOptions,
): boolean {
  if (!signature) return false;
  // An empty secret is a misconfiguration, not a key: anyone can compute
  // the HMAC of an empty-key signature, so accepting it would verify
  // forgeries. Fail closed.
  if (!secret) return false;
  return safeEqual(rawBodyDigest(rawBody, secret, options), signature);
}

/**
 * Raw-body dialect, producer side: HMAC over the exact bytes you send.
 * Pair with `verifyBody` on the receiving service.
 */
export function signBody(
  rawBody: string | Buffer,
  secret: string,
  options: BodySignatureOptions = {},
): string {
  return rawBodyDigest(rawBody, secret, options);
}

/**
 * Raw-body dialect, receiver side. `rawBody` must be the unparsed request
 * bytes — verifying a re-serialized parse is the classic way this fails.
 * Returns `false` when `secret` is empty.
 */
export function verifyBody(
  rawBody: string | Buffer,
  signature: string | null | undefined,
  secret: string,
  options: BodySignatureOptions = {},
): boolean {
  return matchesRawBodyDigest(rawBody, signature, secret, options);
}

/**
 * GitHub's `X-Hub-Signature-256` header: `sha256=` + hex HMAC-SHA256 of the
 * raw body, keyed with the webhook secret. Returns `false` when `secret`
 * is empty.
 */
export function verifyGitHub(
  rawBody: string | Buffer,
  header: string | null | undefined,
  secret: string,
): boolean {
  const prefix = 'sha256=';
  if (!header || !header.startsWith(prefix)) return false;
  const profile: Required<BodySignatureOptions> = { algorithm: 'sha256', encoding: 'hex' };
  return matchesRawBodyDigest(rawBody, header.slice(prefix.length), secret, profile);
}
