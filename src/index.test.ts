import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { safeEqual, verifyMandrill, verifyTwilio } from './index.js';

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

  // Parsed form bodies (for example an extended urlencoded parser) can hand
  // a verifier values that are not strings even though the type says
  // `Record<string, string>`. Each header below is valid for the signing
  // base the old coercive concatenation produced (`key + value`), so these
  // fail only if the verifier still coerces instead of rejecting.
  it.each<{
    name: string;
    value: unknown;
    coerced: string;
  }>([
    { name: 'a number', value: 42, coerced: '42' },
    { name: 'a boolean', value: true, coerced: 'true' },
    { name: 'null', value: null, coerced: 'null' },
    { name: 'undefined', value: undefined, coerced: 'undefined' },
    { name: 'a bigint', value: 42n, coerced: '42' },
    { name: 'a single-element array', value: ['delivered'], coerced: 'delivered' },
    { name: 'a multi-element array', value: ['a', 'b'], coerced: 'a,b' },
    { name: 'a plain object', value: {}, coerced: '[object Object]' },
    {
      name: 'an object with a custom toString',
      value: { toString: () => 'delivered' },
      coerced: 'delivered',
    },
    { name: 'a String object', value: new String('delivered'), coerced: 'delivered' },
  ])('rejects $name parameter value even when the header matches its coercion', ({ value, coerced }) => {
    const coercedHeader = createHmac('sha1', secret).update(url + 'value' + coerced).digest('base64');
    const nonStringParams = { value } as unknown as Record<string, string>;
    expect(verify(url, nonStringParams, coercedHeader, secret)).toBe(false);
  });

  it('rejects a non-string value alongside string values', () => {
    const coercedBase = url + 'MessageSidSM1234MessageStatusdelivered';
    const coercedHeader = createHmac('sha1', secret).update(coercedBase).digest('base64');
    const mixedParams = {
      MessageSid: 'SM1234',
      MessageStatus: ['delivered'],
    } as unknown as Record<string, string>;
    expect(verify(url, mixedParams, coercedHeader, secret)).toBe(false);
  });

  it.each<{
    name: string;
    value: unknown;
  }>([
    { name: 'a symbol', value: Symbol('value') },
    { name: 'a null-prototype object', value: Object.create(null) },
    {
      name: 'an object whose toString throws',
      value: {
        toString() { throw new Error('toString must not be called'); },
        valueOf() { throw new Error('valueOf must not be called'); },
      },
    },
  ])('rejects $name parameter value without throwing', ({ value }) => {
    const nonStringParams = { value } as unknown as Record<string, string>;
    expect(() => verify(url, nonStringParams, header, secret)).not.toThrow();
    expect(verify(url, nonStringParams, header, secret)).toBe(false);
  });

  it('rejects a non-string value without coercing it', () => {
    let coercions = 0;
    const value = {
      [Symbol.toPrimitive]() { coercions += 1; return 'delivered'; },
      toString() { coercions += 1; return 'delivered'; },
      valueOf() { coercions += 1; return 'delivered'; },
    };
    const coercedHeader = createHmac('sha1', secret).update(url + 'valuedelivered').digest('base64');
    const nonStringParams = { value } as unknown as Record<string, string>;
    expect(verify(url, nonStringParams, coercedHeader, secret)).toBe(false);
    expect(coercions).toBe(0);
  });

  it('reads a non-string parameter value once before rejecting it', () => {
    let reads = 0;
    const accessorParams = {
      get value() { reads += 1; return 42; },
    } as unknown as Record<string, string>;
    const coercedHeader = createHmac('sha1', secret).update(url + 'value42').digest('base64');
    expect(verify(url, accessorParams, coercedHeader, secret)).toBe(false);
    expect(reads).toBe(1);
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

  it.each([' secret with whitespace\n', 'clé🔑'])('uses the entire secret %j', (secret) => {
    const expectedHeader = createHmac('sha1', secret).update(signingBase).digest('base64');
    expect(verify(url, params, expectedHeader, secret)).toBe(true);
  });

  it('rejects a header signed with the empty secret when the secret is empty', () => {
    const emptyHeader = createHmac('sha1', '').update(signingBase).digest('base64');
    expect(verify(url, params, emptyHeader, '')).toBe(false);
  });

  it('rejects a correctly signed header when the secret is empty', () => {
    expect(verify(url, params, header, '')).toBe(false);
  });

  it('accepts a header signed with a whitespace-only secret', () => {
    const whitespaceHeader = createHmac('sha1', ' ').update(signingBase).digest('base64');
    expect(verify(url, params, whitespaceHeader, ' ')).toBe(true);
  });

  it('rejects an empty secret before reading params', () => {
    const unreadableParams = new Proxy({}, {
      ownKeys() { throw new Error('Params must not be enumerated'); },
      get() { throw new Error('Params must not be read'); },
    });
    expect(verify(url, unreadableParams, header, '')).toBe(false);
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
