import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  signBody,
  verifyBody,
  verifyGitHub,
  type BodySignatureOptions,
  type HmacAlgorithm,
  type SignatureEncoding,
} from './index.js';

const SECRET = 'whsec_test_4f8a2b';
const settlement = {
  name: 'an ASCII settlement event',
  body: '{"event":"settlement.complete","amount":1250}',
  bytes: Buffer.from('7b226576656e74223a22736574746c656d656e742e636f6d706c657465222c22616d6f756e74223a313235307d', 'hex'),
};
const githubEvent = {
  name: 'the GitHub pull request event',
  body: '{"action":"opened","number":7}',
  bytes: Buffer.from('7b22616374696f6e223a226f70656e6564222c226e756d626572223a377d', 'hex'),
};
const utf8Bytes = Buffer.from('7b226e616d65223a2253c3a96261737469656e20e28094206e61c3af7665227d', 'hex');
const opaqueBytes = Buffer.from([0x80, 0xff, 0x00, 0xc3, 0x28]);

describe('Raw body', () => {
  describe.each([
    settlement,
    githubEvent,
    { name: 'an empty string', body: '', bytes: Buffer.alloc(0) },
    { name: 'an embedded NUL', body: 'A\0B', bytes: Buffer.from([0x41, 0x00, 0x42]) },
    { name: 'a multibyte UTF-8 string', body: '{"name":"Sébastien — naïve"}', bytes: utf8Bytes },
    { name: 'a multibyte UTF-8 Buffer', body: Buffer.from(utf8Bytes), bytes: utf8Bytes },
    { name: 'an opaque Buffer', body: Buffer.from(opaqueBytes), bytes: opaqueBytes },
  ])('$name', ({ body, bytes }) => {
    const digest = createHmac('sha256', SECRET).update(bytes).digest('hex');
    const incorrectDigest = '0'.repeat(64);

    it('signs the exact bytes as SHA-256 hex by default', () => {
      expect(signBody(body, SECRET)).toBe(digest);
    });

    describe.each([
      { name: 'verifyBody', verify: verifyBody, signature: digest, incorrectSignature: incorrectDigest },
      {
        name: 'verifyGitHub',
        verify: verifyGitHub,
        signature: `sha256=${digest}`,
        incorrectSignature: `sha256=${incorrectDigest}`,
      },
    ])('$name', ({ verify, signature, incorrectSignature }) => {
      it('accepts the expected signature', () => {
        expect(verify(body, signature, SECRET)).toBe(true);
      });

      it('rejects a changed body', () => {
        const changedBody = typeof body === 'string'
          ? body + ' '
          : Buffer.concat([body, Buffer.from([0x20])]);
        expect(verify(changedBody, signature, SECRET)).toBe(false);
      });

      it('rejects a wrong secret', () => {
        expect(verify(body, signature, 'other-secret')).toBe(false);
      });

      it('rejects an incorrect digest of the expected length', () => {
        expect(verify(body, incorrectSignature, SECRET)).toBe(false);
      });

      it.each([undefined, null, ''])('rejects a missing signature %j', (missing) => {
        expect(verify(body, missing, SECRET)).toBe(false);
      });
    });
  });

  describe('generic options', () => {
    const { body, bytes } = settlement;
    const algorithms: HmacAlgorithm[] = ['sha1', 'sha256', 'sha512'];
    const encodings: SignatureEncoding[] = ['hex', 'base64'];
    const explicitOptions = algorithms.flatMap((algorithm) => encodings.map((encoding) => ({
      name: `explicit ${algorithm} and ${encoding}`,
      options: { algorithm, encoding },
      algorithm,
      encoding,
    })));

    describe.each<{
      name: string;
      options: BodySignatureOptions;
      algorithm: HmacAlgorithm;
      encoding: SignatureEncoding;
    }>([
      ...explicitOptions,
      { name: 'empty options', options: {}, algorithm: 'sha256', encoding: 'hex' },
      { name: 'only sha512', options: { algorithm: 'sha512' }, algorithm: 'sha512', encoding: 'hex' },
      { name: 'only base64', options: { encoding: 'base64' }, algorithm: 'sha256', encoding: 'base64' },
      {
        name: 'explicitly undefined algorithm with base64',
        options: { algorithm: undefined, encoding: 'base64' },
        algorithm: 'sha256',
        encoding: 'base64',
      },
      {
        name: 'sha512 with explicitly undefined encoding',
        options: { algorithm: 'sha512', encoding: undefined },
        algorithm: 'sha512',
        encoding: 'hex',
      },
    ])('$name', ({ options, algorithm, encoding }) => {
      const digest = createHmac(algorithm, SECRET).update(bytes).digest(encoding);

      it(`signBody produces ${algorithm} ${encoding}`, () => {
        expect(signBody(body, SECRET, options)).toBe(digest);
      });

      it(`verifyBody accepts ${algorithm} ${encoding}`, () => {
        expect(verifyBody(body, digest, SECRET, options)).toBe(true);
      });
    });

    describe('verification option reads', () => {
      const digest = createHmac('sha512', SECRET).update(bytes).digest('base64');

      it.each([
        { name: 'an undefined signature', signature: undefined, verified: false, expectedReads: [] },
        { name: 'a null signature', signature: null, verified: false, expectedReads: [] },
        { name: 'an empty signature', signature: '', verified: false, expectedReads: [] },
        { name: 'a present signature', signature: digest, verified: true, expectedReads: ['algorithm', 'encoding'] },
      ])('reads options in the expected order for $name', ({ signature, verified, expectedReads }) => {
        const reads: string[] = [];
        const options: BodySignatureOptions = {
          get algorithm() {
            reads.push('algorithm');
            return 'sha512';
          },
          get encoding() {
            reads.push('encoding');
            return 'base64';
          },
        };

        expect(verifyBody(body, signature, SECRET, options)).toBe(verified);
        expect(reads).toEqual(expectedReads);
      });
    });
  });

  describe('GitHub digest format', () => {
    const { body, bytes } = githubEvent;

    it.each([
      { algorithm: 'sha256', encoding: 'hex', verified: true },
      { algorithm: 'sha1', encoding: 'hex', verified: false },
      { algorithm: 'sha512', encoding: 'hex', verified: false },
      { algorithm: 'sha256', encoding: 'base64', verified: false },
    ] as const)('returns $verified for a $algorithm $encoding digest', ({ algorithm, encoding, verified }) => {
      const digest = createHmac(algorithm, SECRET).update(bytes).digest(encoding);
      expect(verifyGitHub(body, `sha256=${digest}`, SECRET)).toBe(verified);
    });
  });

  describe('GitHub header syntax', () => {
    const { body, bytes } = githubEvent;
    const digest = createHmac('sha256', SECRET).update(bytes).digest('hex');

    it.each([
      { name: 'no prefix', header: digest },
      { name: 'a mismatching prefix', header: `sha1=${digest}` },
      { name: 'an empty digest', header: 'sha256=' },
    ])('rejects $name', ({ header }) => {
      expect(verifyGitHub(body, header, SECRET)).toBe(false);
    });
  });

  describe('empty secret', () => {
    const { body, bytes } = settlement;
    const digestFor = (secret: string) =>
      createHmac('sha256', secret).update(bytes).digest('hex');

    describe.each([
      { name: 'verifyBody', verify: verifyBody, format: (digest: string) => digest },
      {
        name: 'verifyGitHub',
        verify: verifyGitHub,
        format: (digest: string) => `sha256=${digest}`,
      },
    ])('$name', ({ verify, format }) => {
      it('rejects a signature signed with the empty secret when the secret is empty', () => {
        expect(verify(body, format(digestFor('')), '')).toBe(false);
      });

      it('rejects a correctly signed signature when the secret is empty', () => {
        expect(verify(body, format(digestFor(SECRET)), '')).toBe(false);
      });

      it('accepts a signature signed with a whitespace-only secret', () => {
        expect(verify(body, format(digestFor(' ')), ' ')).toBe(true);
      });
    });

    it('verifyBody rejects a signature signed by signBody with the empty secret when the secret is empty', () => {
      expect(verifyBody(body, signBody(body, ''), '')).toBe(false);
    });

    it('verifyGitHub rejects a signature signed by signBody with the empty secret when the secret is empty', () => {
      expect(verifyGitHub(body, `sha256=${signBody(body, '')}`, '')).toBe(false);
    });

    it('verifyBody rejects an empty secret before reading options', () => {
      const reads: string[] = [];
      const options: BodySignatureOptions = {
        get algorithm() {
          reads.push('algorithm');
          return 'sha256';
        },
        get encoding() {
          reads.push('encoding');
          return 'hex';
        },
      };

      expect(verifyBody(body, digestFor(''), '', options)).toBe(false);
      expect(reads).toEqual([]);
    });
  });
});
