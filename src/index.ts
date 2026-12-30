import { createHmac } from 'node:crypto';
import { safeEqual } from './safe-equal.js';

export {
  signBody,
  verifyBody,
  verifyGitHub,
  type BodySignatureOptions,
  type HmacAlgorithm,
  type SignatureEncoding,
} from './raw-body.js';
export { safeEqual } from './safe-equal.js';
export {
  constructStripeEvent,
  signTimestamped,
  verifyStripe,
  verifyTimestamped,
  WebhookSignatureError,
  type TimestampedVerifyOptions,
} from './timestamped-webhook.js';

/**
 * URL + sorted params verification: HMAC-SHA1/base64 over the exact public
 * URL followed by each own enumerable param's key and value in default
 * JavaScript lexicographic key order, without separators. Returns `false`
 * when any parameter value is not a string: a parsed form body can carry
 * arrays or objects for a key even though the type promises strings, and
 * coercing one into the signing base would let a value the provider never
 * signed as a string verify - or throw during coercion.
 */
function verifyUrlParams(
  url: string,
  params: Record<string, string>,
  header: string | null | undefined,
  secret: string,
): boolean {
  if (!header) return false;
  // An empty secret is a misconfiguration, not a key: anyone can compute
  // the HMAC of an empty-key signature, so accepting it would verify
  // forgeries. Fail closed.
  if (!secret) return false;
  let data = url;
  for (const key of Object.keys(params).sort()) {
    const value: unknown = params[key];
    if (typeof value !== 'string') return false;
    data += key + value;
  }
  const expected = createHmac('sha1', secret).update(data).digest('base64');
  return safeEqual(expected, header);
}

/**
 * Twilio's `X-Twilio-Signature`: base64 HMAC-SHA1 over the URL + sorted
 * params base, keyed with the account's auth token. `url` must be the
 * public URL Twilio called, query string included — not what your app
 * sees behind a proxy. Returns `false` when `authToken` is empty.
 */
export function verifyTwilio(
  url: string,
  params: Record<string, string>,
  header: string | null | undefined,
  authToken: string,
): boolean {
  return verifyUrlParams(url, params, header, authToken);
}

/**
 * Mandrill's `X-Mandrill-Signature`: same construction as Twilio's, keyed
 * with the webhook key from the Mandrill webhook settings page. The signed
 * URL is the webhook URL exactly as configured in Mandrill. Returns `false`
 * when `webhookKey` is empty.
 */
export function verifyMandrill(
  url: string,
  params: Record<string, string>,
  header: string | null | undefined,
  webhookKey: string,
): boolean {
  return verifyUrlParams(url, params, header, webhookKey);
}
