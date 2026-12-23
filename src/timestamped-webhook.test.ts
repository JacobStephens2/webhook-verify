import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  constructStripeEvent,
  signTimestamped,
  verifyStripe,
  verifyTimestamped,
  WebhookSignatureError,
  type TimestampedVerifyOptions,
} from './index.js';

const SECRET = 'whsec_test_chart35_endpoint_secret';
const NOW = 1_750_000_000;
const TIMESTAMP = String(NOW);
const EVENT_BODY = '{"id":"evt_test","object":"event","type":"invoice.paid"}';
const UTF8_BODY = Buffer.from('{"id":"evt_🚀","text":"Sébastien","nul":"\\u0000"}', 'utf8');
const INVALID_SIGNATURE = 'Invalid Stripe signature or timestamp outside tolerance';

function independentTimestampedHeader(
  body: string | Buffer,
  signedTimestamp: string,
  presentedTimestamp = signedTimestamp,
): string {
  const signingBase = Buffer.concat([
    Buffer.from(`${signedTimestamp}.`, 'utf8'),
    typeof body === 'string' ? Buffer.from(body, 'utf8') : body,
  ]);
  const digest = createHmac('sha256', SECRET).update(signingBase).digest('hex');
  return `t=${presentedTimestamp},v1=${digest}`;
}

type ReceiverOutcome =
  | { verified: true; event: object }
  | { verified: false; error: string };

type ReceiverCase = {
  name: string;
  header: string;
  body?: string | Buffer;
  secret?: string;
  options?: TimestampedVerifyOptions;
  expected: ReceiverOutcome;
};

const acceptedEvent = {
  verified: true,
  event: { id: 'evt_test', object: 'event', type: 'invoice.paid' },
} as const;
const rejectedSignature = { verified: false, error: INVALID_SIGNATURE } as const;

const eventHeader = independentTimestampedHeader(EVENT_BODY, TIMESTAMP);
const [, eventSignatureField] = eventHeader.split(',');
const wrongSignatureField = `v1=${'0'.repeat(64)}`;
const exactTimestamp = '9007199254740993'; // 2^53 + 1, which Number rounds down.
const exactTimestampOptions = { nowSeconds: 9_007_199_254_740_992 };
const utf8Header = independentTimestampedHeader(UTF8_BODY, TIMESTAMP);

const receiverCases: ReceiverCase[] = [
  { name: 'a canonical timestamp at the current time', header: eventHeader, expected: acceptedEvent },
  ...['0', '1', '-1', '-100'].map((timestamp) => ({
    name: `canonical timestamp ${timestamp}`,
    header: independentTimestampedHeader(EVENT_BODY, timestamp),
    options: { nowSeconds: Number(timestamp) },
    expected: acceptedEvent,
  })),
  {
    name: 'a large canonical timestamp signed as its exact text',
    header: independentTimestampedHeader(EVENT_BODY, exactTimestamp),
    options: exactTimestampOptions,
    expected: acceptedEvent,
  },
  {
    name: 'a large canonical timestamp signed as its rounded number',
    header: independentTimestampedHeader(EVENT_BODY, '9007199254740992', exactTimestamp),
    options: exactTimestampOptions,
    expected: rejectedSignature,
  },
  ...[
    '1.75e9', '1750000000.0', '1750000000.', '+1750000000', '01750000000', '1750000000e0',
    '', '-0', '0x10', '-1e2', '-0100', '00', '+0', '0.0',
    ` ${TIMESTAMP}`, `${TIMESTAMP} `, `${TIMESTAMP}\n`, `\t${TIMESTAMP}`,
  ].map((spelling) => {
    const timestamp = Number(spelling);
    return {
      name: `noncanonical timestamp ${JSON.stringify(spelling)} signed as a normalized integer`,
      header: independentTimestampedHeader(EVENT_BODY, String(timestamp), spelling),
      options: { nowSeconds: timestamp },
      expected: rejectedSignature,
    };
  }),
  ...[
    { signed: '1750000000.5', presented: '1750000000.5' },
    { signed: '1750000000.5', presented: '1.7500000005e+9' },
    { signed: 'NaN', presented: 'NaN' },
    { signed: 'Infinity', presented: 'Infinity' },
  ].map(({ signed, presented }) => ({
    name: `non-integer timestamp ${presented}`,
    header: independentTimestampedHeader(EVENT_BODY, signed, presented),
    options: { nowSeconds: NOW, toleranceSeconds: Infinity },
    expected: rejectedSignature,
  })),
  {
    name: 'duplicate timestamps with a stale first value and a matching last value',
    header: `t=0,${eventHeader}`,
    expected: acceptedEvent,
  },
  {
    name: 'duplicate timestamps with a matching first value and a noncanonical last value',
    header: `${eventHeader},t=1.75e9`,
    expected: rejectedSignature,
  },
  {
    name: 'duplicate canonical timestamps with only the first value signed',
    header: `${eventHeader},t=${NOW + 1}`,
    expected: rejectedSignature,
  },
  { name: 'a header with no key-value fields', header: 'not-a-signature', expected: rejectedSignature },
  { name: 'a signature with no timestamp field', header: eventSignatureField, expected: rejectedSignature },
  {
    name: 'a timestamp containing text',
    header: independentTimestampedHeader(EVENT_BODY, 'soon'),
    expected: rejectedSignature,
  },
  { name: 'a timestamp with no v1 field', header: `t=${TIMESTAMP}`, expected: rejectedSignature },
  { name: 'an empty v1 field', header: `t=${TIMESTAMP},v1=`, expected: rejectedSignature },
  { name: 'a malformed v1 digest', header: `t=${TIMESTAMP},v1=not-hex`, expected: rejectedSignature },
  {
    name: 'multiple v1 candidates with the matching digest first',
    header: `${eventHeader},${wrongSignatureField}`,
    expected: acceptedEvent,
  },
  {
    name: 'multiple v1 candidates with the matching digest last',
    header: `t=${TIMESTAMP},${wrongSignatureField},${eventSignatureField}`,
    expected: acceptedEvent,
  },
  {
    name: 'multiple v1 candidates with no matching digest',
    header: `t=${TIMESTAMP},${wrongSignatureField},v1=${'f'.repeat(64)}`,
    expected: rejectedSignature,
  },
  ...[
    { name: '299 seconds in the past', offset: -299, expected: acceptedEvent },
    { name: '300 seconds in the past', offset: -300, expected: acceptedEvent },
    { name: '301 seconds in the past', offset: -301, expected: rejectedSignature },
    { name: '299 seconds in the future', offset: 299, expected: acceptedEvent },
    { name: '300 seconds in the future', offset: 300, expected: acceptedEvent },
    { name: '301 seconds in the future', offset: 301, expected: rejectedSignature },
  ].map(({ name, offset, expected }) => ({
    name: `${name} with the default tolerance`,
    header: independentTimestampedHeader(EVENT_BODY, String(NOW + offset)),
    expected,
  })),
  {
    name: '500 seconds in the past with a 600-second tolerance',
    header: independentTimestampedHeader(EVENT_BODY, String(NOW - 500)),
    options: { nowSeconds: NOW, toleranceSeconds: 600 },
    expected: acceptedEvent,
  },
  {
    name: '61 seconds in the future with a 60-second tolerance',
    header: independentTimestampedHeader(EVENT_BODY, String(NOW + 61)),
    options: { nowSeconds: NOW, toleranceSeconds: 60 },
    expected: rejectedSignature,
  },
  {
    name: 'a valid signature with a NaN toleranceSeconds',
    header: eventHeader,
    options: { nowSeconds: NOW, toleranceSeconds: NaN },
    expected: rejectedSignature,
  },
  {
    name: 'a valid signature with a NaN nowSeconds',
    header: eventHeader,
    options: { nowSeconds: NaN },
    expected: rejectedSignature,
  },
  {
    name: 'exact UTF-8 JSON Buffer bytes',
    body: UTF8_BODY,
    header: utf8Header,
    expected: { verified: true, event: { id: 'evt_🚀', text: 'Sébastien', nul: '\0' } },
  },
  {
    name: 're-serialized UTF-8 JSON Buffer bytes',
    body: Buffer.from(JSON.stringify(JSON.parse(UTF8_BODY.toString('utf8')), null, 2), 'utf8'),
    header: utf8Header,
    expected: rejectedSignature,
  },
  {
    name: 'a re-serialized JSON string',
    body: JSON.stringify(JSON.parse(EVENT_BODY), null, 2),
    header: eventHeader,
    expected: rejectedSignature,
  },
  {
    name: 'a changed timestamp',
    header: independentTimestampedHeader(EVENT_BODY, TIMESTAMP, String(NOW + 10)),
    expected: rejectedSignature,
  },
  {
    name: 'the wrong secret',
    header: eventHeader,
    secret: 'whsec_wrong',
    expected: rejectedSignature,
  },
];

const receiverTests = receiverCases.map(({
  name, header, expected, body = EVENT_BODY, secret = SECRET, options = { nowSeconds: NOW },
}) => ({
  name: `${expected.verified ? 'accepts' : 'rejects'} ${name}`,
  args: [body, header, secret, options] as const,
  expected,
}));

const byteVectors = ['80', '81', 'efbfbd'];

describe('signTimestamped', () => {
  it.each([
    { seconds: 0, timestamp: '0' },
    { seconds: -1, timestamp: '-1' },
    { seconds: NOW, timestamp: TIMESTAMP },
    { seconds: 1e21, timestamp: '1000000000000000000000' },
  ])('emits a canonical t value and matching hex digest for $seconds', ({ seconds, timestamp }) => {
    expect(signTimestamped(EVENT_BODY, SECRET, seconds))
      .toBe(independentTimestampedHeader(EVENT_BODY, timestamp));
  });

  it.each([NOW + 0.5, -1.5, NaN, Infinity, -Infinity])(
    'rejects non-integer timestampSeconds %s',
    (seconds) => {
      expect(() => signTimestamped(EVENT_BODY, SECRET, seconds)).toThrow(Error);
    },
  );

  it('signs distinct Buffer bytes against independent HMAC vectors', () => {
    const bodies = byteVectors.map((hex) => Buffer.from(hex, 'hex'));
    const headers = bodies.map((body) => signTimestamped(body, SECRET, NOW));
    expect(headers).toEqual(bodies.map((body) => independentTimestampedHeader(body, TIMESTAMP)));
    expect(new Set(headers).size).toBe(bodies.length);
  });

  it.each(['', 'ASCII body', 'Sébastien — naïve 🚀', 'before\0after'])(
    'signs and verifies UTF-8 string and Buffer vectors for %j',
    (body) => {
      const header = independentTimestampedHeader(body, TIMESTAMP);
      for (const input of [body, Buffer.from(body, 'utf8')]) {
        expect(signTimestamped(input, SECRET, NOW)).toBe(header);
        expect(verifyTimestamped(input, header, SECRET, { nowSeconds: NOW })).toBe(true);
      }
    },
  );
});

const missingHeaders = [
  { name: 'undefined', header: undefined, booleanOptionReads: [] },
  { name: 'null', header: null, booleanOptionReads: [] },
  { name: 'empty', header: '', booleanOptionReads: [] },
  { name: 'whitespace-only', header: ' \t\r\n', booleanOptionReads: ['toleranceSeconds', 'nowSeconds'] },
];

function observeOptionReads() {
  const reads: string[] = [];
  const options = {
    get toleranceSeconds() {
      reads.push('toleranceSeconds');
      return 300;
    },
    get nowSeconds() {
      reads.push('nowSeconds');
      return NOW;
    },
  };
  return { options, reads };
}

function expectStripeError(construct: () => unknown, message: string): void {
  try {
    construct();
  } catch (error) {
    expect(error).toBeInstanceOf(WebhookSignatureError);
    expect(error).toHaveProperty('message', message);
    return;
  }
  expect.fail(`Expected WebhookSignatureError with message "${message}"`);
}

describe.each([
  { name: 'verifyTimestamped', verify: verifyTimestamped },
  { name: 'verifyStripe', verify: verifyStripe },
])('$name — Timestamped webhook', ({ verify }) => {
  it.each(receiverTests)('$name', ({ args, expected }) => {
    expect(verify(...args)).toBe(expected.verified);
  });

  it.each(byteVectors)('verifies a Buffer signed as hex %s only against the same bytes', (signedHex) => {
    const signedBody = Buffer.from(signedHex, 'hex');
    const header = independentTimestampedHeader(signedBody, TIMESTAMP);
    for (const receivedHex of byteVectors) {
      const body = Buffer.from(receivedHex, 'hex');
      expect(verify(body, header, SECRET, { nowSeconds: NOW }), `received hex ${receivedHex}`)
        .toBe(receivedHex === signedHex);
    }
  });

  it.each(missingHeaders)(
    'returns false for a $name header with the expected option reads',
    ({ header, booleanOptionReads }) => {
      const { options, reads } = observeOptionReads();
      expect(verify(EVENT_BODY, header, SECRET, options)).toBe(false);
      expect(reads).toEqual(booleanOptionReads);
    },
  );

  it('round-trips a signed JSON body as a string and a Buffer within tolerance', () => {
    const header = signTimestamped(EVENT_BODY, SECRET, NOW);
    for (const body of [EVENT_BODY, Buffer.from(EVENT_BODY, 'utf8')]) {
      expect(verify(body, header, SECRET, { nowSeconds: NOW + 60 })).toBe(true);
    }
  });

  it('round-trips a large integer timestamp', () => {
    const seconds = 1e21;
    const header = signTimestamped(EVENT_BODY, SECRET, seconds);
    expect(verify(EVENT_BODY, header, SECRET, { nowSeconds: seconds, toleranceSeconds: 0 })).toBe(true);
  });
});

describe('constructStripeEvent — Timestamped webhook', () => {
  it.each(receiverTests)('$name', ({ args, expected }) => {
    const construct = () => constructStripeEvent(...args);
    if ('event' in expected) {
      expect(construct()).toStrictEqual(expected.event);
    } else {
      expectStripeError(construct, expected.error);
    }
  });

  it.each(missingHeaders)(
    'reports a $name header as missing before reading options',
    ({ header }) => {
      const { options, reads } = observeOptionReads();
      expectStripeError(
        () => constructStripeEvent(EVENT_BODY, header, SECRET, options),
        'Missing Stripe-Signature header',
      );
      expect(reads).toEqual([]);
    },
  );

  it('round-trips a signed JSON string to the parsed event', () => {
    const header = signTimestamped(EVENT_BODY, SECRET, NOW);
    expect(constructStripeEvent(EVENT_BODY, header, SECRET, { nowSeconds: NOW }))
      .toStrictEqual(acceptedEvent.event);
  });

  it('authenticates exact Buffer bytes before parsing JSON', () => {
    const body = Buffer.from('80', 'hex');
    const header = independentTimestampedHeader(body, TIMESTAMP);
    const options = { nowSeconds: NOW };
    expectStripeError(
      () => constructStripeEvent(body, header, 'whsec_wrong', options),
      INVALID_SIGNATURE,
    );
    expectStripeError(
      () => constructStripeEvent(body, header, SECRET, options),
      'Webhook body is not valid JSON',
    );
  });
});

describe('empty secret — Timestamped webhook', () => {
  function headerSignedWith(secret: string, body: string | Buffer = EVENT_BODY): string {
    const signingBase = Buffer.concat([
      Buffer.from(`${TIMESTAMP}.`, 'utf8'),
      typeof body === 'string' ? Buffer.from(body, 'utf8') : body,
    ]);
    const digest = createHmac('sha256', secret).update(signingBase).digest('hex');
    return `t=${TIMESTAMP},v1=${digest}`;
  }

  const emptySecretHeader = headerSignedWith('');

  it.each([
    { name: 'verifyTimestamped', verify: verifyTimestamped },
    { name: 'verifyStripe', verify: verifyStripe },
  ])('$name rejects a header signed with the empty secret', ({ verify }) => {
    expect(verify(EVENT_BODY, emptySecretHeader, '', { nowSeconds: NOW })).toBe(false);
  });

  it('constructStripeEvent rejects a header signed with the empty secret', () => {
    expectStripeError(
      () => constructStripeEvent(EVENT_BODY, emptySecretHeader, '', { nowSeconds: NOW }),
      INVALID_SIGNATURE,
    );
  });

  it.each([
    { name: 'verifyTimestamped', verify: verifyTimestamped },
    { name: 'verifyStripe', verify: verifyStripe },
  ])('$name rejects every header when the secret is empty', ({ verify }) => {
    expect(verify(EVENT_BODY, eventHeader, '', { nowSeconds: NOW })).toBe(false);
    expect(verify(EVENT_BODY, signTimestamped(EVENT_BODY, '', NOW), '', { nowSeconds: NOW }))
      .toBe(false);
  });

  it('constructStripeEvent rejects a validly signed header when the secret is empty', () => {
    expectStripeError(
      () => constructStripeEvent(EVENT_BODY, eventHeader, '', { nowSeconds: NOW }),
      INVALID_SIGNATURE,
    );
  });

  it.each([
    { name: 'verifyTimestamped', verify: verifyTimestamped },
    { name: 'verifyStripe', verify: verifyStripe },
  ])('$name still verifies a whitespace-only secret', ({ verify }) => {
    const header = headerSignedWith(' ');
    expect(verify(EVENT_BODY, header, ' ', { nowSeconds: NOW })).toBe(true);
  });

  it('constructStripeEvent still verifies a whitespace-only secret', () => {
    const header = headerSignedWith(' ');
    expect(constructStripeEvent(EVENT_BODY, header, ' ', { nowSeconds: NOW }))
      .toStrictEqual(acceptedEvent.event);
  });

  it('constructStripeEvent still reports a missing header when the secret is empty', () => {
    expectStripeError(
      () => constructStripeEvent(EVENT_BODY, undefined, '', { nowSeconds: NOW }),
      'Missing Stripe-Signature header',
    );
  });
});
