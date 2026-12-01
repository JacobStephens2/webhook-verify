import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  safeEqual,
  signBody,
  verifyBody,
  verifyGitHub,
  verifyMandrill,
  verifyTwilio,
} from './index.js';

const SECRET = 'whsec_test_4f8a2b';

describe('safeEqual', () => {
  it('matches equal strings', () => {
    expect(safeEqual('abc123', 'abc123')).toBe(true);
  });

  it('rejects differing strings of equal length', () => {
    expect(safeEqual('abc123', 'abc124')).toBe(false);
  });

  it('rejects strings of different length', () => {
    expect(safeEqual('abc', 'abcd')).toBe(false);
  });

  it('matches empty strings', () => {
    expect(safeEqual('', '')).toBe(true);
  });
});

describe('signBody / verifyBody', () => {
  const body = '{"event":"settlement.complete","amount":1250}';

  it('round-trips with defaults (sha256 hex)', () => {
    const sig = signBody(body, SECRET);
    expect(sig).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyBody(body, sig, SECRET)).toBe(true);
  });

  it('round-trips sha1 base64', () => {
    const opts = { algorithm: 'sha1', encoding: 'base64' } as const;
    const sig = signBody(body, SECRET, opts);
    expect(verifyBody(body, sig, SECRET, opts)).toBe(true);
  });

  it('treats Buffer and string bodies identically', () => {
    expect(signBody(Buffer.from(body, 'utf8'), SECRET)).toBe(signBody(body, SECRET));
  });

  it('signs multi-byte UTF-8 consistently', () => {
    const utf8 = '{"name":"Sébastien — naïve"}';
    expect(verifyBody(utf8, signBody(utf8, SECRET), SECRET)).toBe(true);
  });

  it('rejects a tampered body', () => {
    const sig = signBody(body, SECRET);
    expect(verifyBody(body.replace('1250', '9250'), sig, SECRET)).toBe(false);
  });

  it('rejects the wrong secret', () => {
    expect(verifyBody(body, signBody(body, SECRET), 'other-secret')).toBe(false);
  });

  it('rejects a missing signature', () => {
    expect(verifyBody(body, undefined, SECRET)).toBe(false);
    expect(verifyBody(body, null, SECRET)).toBe(false);
    expect(verifyBody(body, '', SECRET)).toBe(false);
  });
});

describe('verifyGitHub', () => {
  const body = '{"action":"opened","number":7}';
  const header = 'sha256=' + createHmac('sha256', SECRET).update(body).digest('hex');

  it('accepts a valid X-Hub-Signature-256 header', () => {
    expect(verifyGitHub(body, header, SECRET)).toBe(true);
  });

  it('rejects a header without the sha256= prefix', () => {
    expect(verifyGitHub(body, header.slice('sha256='.length), SECRET)).toBe(false);
  });

  it('rejects a tampered body and a missing header', () => {
    expect(verifyGitHub(body + ' ', header, SECRET)).toBe(false);
    expect(verifyGitHub(body, undefined, SECRET)).toBe(false);
  });
});

describe.each([
  { name: 'verifyTwilio', verify: verifyTwilio },
  { name: 'verifyMandrill', verify: verifyMandrill },
])('$name — URL + sorted params', ({ verify }) => {
  const url = 'https://app.example.com/sms/status?source=twilio';
  const params = { MessageSid: 'SM1234', MessageStatus: 'delivered', To: '+15551230000' };
  const secret = 'twilio-auth-token';
  const signingBase = url + 'MessageSidSM1234MessageStatusdeliveredTo+15551230000';
  const header = createHmac('sha1', secret).update(signingBase).digest('base64');

  it.each<{
    name: string;
    url: string;
    params: Record<string, string>;
    secret: string;
    signingBase: string;
  }>([
    {
      name: 'the Twilio status fixture',
      url,
      params,
      secret,
      signingBase,
    },
    {
      name: 'the Twilio fixture with reversed insertion order',
      url,
      params: { To: '+15551230000', MessageStatus: 'delivered', MessageSid: 'SM1234' },
      secret,
      signingBase,
    },
    {
      name: 'the Mandrill events fixture',
      url: 'https://app.example.com/webhooks/mandrill',
      params: { mandrill_events: '[{"event":"open","_id":"abc123"}]' },
      secret: 'mandrill-webhook-key',
      signingBase: 'https://app.example.com/webhooks/mandrillmandrill_events[{"event":"open","_id":"abc123"}]',
    },
    {
      name: 'lexicographic key order including numeric-looking keys',
      url,
      params: { '2': 'two', '10': 'ten', a: 'lower', Z: 'upper' },
      secret,
      signingBase: url + '10ten2twoZupperalower',
    },
    {
      name: 'an exact URL with query order and escaping preserved',
      url: 'https://APP.example.com:443/a/../hook?z=%2f&a=hello+world&a=',
      params: { value: 'a+b & c=%2F' },
      secret,
      signingBase: 'https://APP.example.com:443/a/../hook?z=%2f&a=hello+world&a=valuea+b & c=%2F',
    },
    {
      name: 'UTF-8 keys and values',
      url,
      params: { 'é': 'Sébastien — naïve 🚀', a: '日本語' },
      secret,
      signingBase: url + 'a日本語éSébastien — naïve 🚀',
    },
    { name: 'empty params', url, params: {}, secret, signingBase: url },
    {
      name: 'empty keys and values without separators',
      url,
      params: { z: '', '': 'first', a: '' },
      secret,
      signingBase: url + 'firstaz',
    },
  ])('accepts $name', ({ url, params, secret, signingBase }) => {
    const expectedHeader = createHmac('sha1', secret).update(signingBase).digest('base64');
    expect(verify(url, params, expectedHeader, secret)).toBe(true);
  });

  it('rejects a changed URL, including a changed or omitted query string', () => {
    for (const changedUrl of [
      'http://internal:8080/sms/status?source=twilio',
      'https://app.example.com/sms/status?source=mandrill',
      'https://app.example.com/sms/status',
    ]) {
      expect(verify(changedUrl, params, header, secret)).toBe(false);
    }
  });

  it('rejects a changed parameter', () => {
    expect(verify(url, { ...params, MessageStatus: 'failed' }, header, secret)).toBe(false);
  });

  it('rejects the wrong secret', () => {
    expect(verify(url, params, header, 'wrong-secret')).toBe(false);
  });

  it.each([
    'not-a-signature',
    '!',
    'A'.repeat(27) + '=',
    header.slice(0, -1),
    header + '\n',
    ' ' + header,
    header.toLowerCase(),
  ])('rejects malformed, mismatching or noncanonical header %j', (invalidHeader) => {
    expect(verify(url, params, invalidHeader, secret)).toBe(false);
  });

  it.each([undefined, null, ''])('rejects missing header %j before reading params', (missingHeader) => {
    const unreadableParams = new Proxy({}, {
      ownKeys() { throw new Error('Params must not be enumerated'); },
      get() { throw new Error('Params must not be read'); },
    });
    expect(verify(url, unreadableParams, missingHeader, secret)).toBe(false);
  });

  it.each(['', ' secret with whitespace\n', 'clé🔑'])('uses the entire secret %j', (secret) => {
    const expectedHeader = createHmac('sha1', secret).update(signingBase).digest('base64');
    expect(verify(url, params, expectedHeader, secret)).toBe(true);
  });

  it('uses only own enumerable string keys without mutating params', () => {
    const ownParams: Record<string, string> = Object.create({ inherited: 'ignored' });
    ownParams.visible = 'included';
    Object.defineProperty(ownParams, 'hidden', { value: 'ignored' });
    Object.defineProperty(ownParams, Symbol('symbol'), { value: 'ignored', enumerable: true });
    Object.freeze(ownParams);
    const expectedHeader = createHmac('sha1', secret).update(url + 'visibleincluded').digest('base64');
    expect(verify(url, ownParams, expectedHeader, secret)).toBe(true);
    expect(Object.keys(ownParams)).toEqual(['visible']);
    expect(ownParams.visible).toBe('included');
  });

  it('reads each parameter value once in sorted key order', () => {
    const reads: string[] = [];
    const accessorParams = {
      get b() { reads.push('b'); return 'second'; },
      get a() { reads.push('a'); return 'first'; },
    };
    const expectedHeader = createHmac('sha1', secret).update(url + 'afirstbsecond').digest('base64');
    expect(verify(url, accessorParams, expectedHeader, secret)).toBe(true);
    expect(reads).toEqual(['a', 'b']);
  });
});
