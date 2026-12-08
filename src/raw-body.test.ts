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
    const header = `sha256=${digest}`;

    it('signs the exact bytes as SHA-256 hex by default', () => {
      expect(signBody(body, SECRET)).toBe(digest);
    });

    it('accepts the expected signature and GitHub header', () => {
      expect(verifyBody(body, digest, SECRET)).toBe(true);
      expect(verifyGitHub(body, header, SECRET)).toBe(true);
    });

    it('rejects a changed body', () => {
      const changedBody = typeof body === 'string'
        ? body + ' '
        : Buffer.concat([body, Buffer.from([0x20])]);
      expect(verifyBody(changedBody, digest, SECRET)).toBe(false);
      expect(verifyGitHub(changedBody, header, SECRET)).toBe(false);
    });

    it('rejects a wrong secret', () => {
      expect(verifyBody(body, digest, 'other-secret')).toBe(false);
      expect(verifyGitHub(body, header, 'other-secret')).toBe(false);
    });

    it('rejects an incorrect digest of the expected length', () => {
      const incorrectDigest = '0'.repeat(64);
      expect(verifyBody(body, incorrectDigest, SECRET)).toBe(false);
      expect(verifyGitHub(body, `sha256=${incorrectDigest}`, SECRET)).toBe(false);
    });

    it.each([undefined, null, ''])('rejects a missing signature or header %j', (missing) => {
      expect(verifyBody(body, missing, SECRET)).toBe(false);
      expect(verifyGitHub(body, missing, SECRET)).toBe(false);
    });
  });

  describe('generic options', () => {
    const { body, bytes } = settlement;

    it.each<{ algorithm: HmacAlgorithm; encoding: SignatureEncoding }>([
      { algorithm: 'sha1', encoding: 'hex' },
      { algorithm: 'sha1', encoding: 'base64' },
      { algorithm: 'sha256', encoding: 'hex' },
      { algorithm: 'sha256', encoding: 'base64' },
      { algorithm: 'sha512', encoding: 'hex' },
      { algorithm: 'sha512', encoding: 'base64' },
    ])('uses explicit $algorithm and $encoding options', ({ algorithm, encoding }) => {
      const options = { algorithm, encoding };
      const digest = createHmac(algorithm, SECRET).update(bytes).digest(encoding);
      expect(signBody(body, SECRET, options)).toBe(digest);
      expect(verifyBody(body, digest, SECRET, options)).toBe(true);
    });

    it.each<{
      name: string;
      options: BodySignatureOptions;
      algorithm: HmacAlgorithm;
      encoding: SignatureEncoding;
    }>([
      { name: 'empty options', options: {}, algorithm: 'sha256', encoding: 'hex' },
      { name: 'only an algorithm', options: { algorithm: 'sha512' }, algorithm: 'sha512', encoding: 'hex' },
      { name: 'only an encoding', options: { encoding: 'base64' }, algorithm: 'sha256', encoding: 'base64' },
    ])('uses the defaults with $name', ({ options, algorithm, encoding }) => {
      const digest = createHmac(algorithm, SECRET).update(bytes).digest(encoding);
      expect(signBody(body, SECRET, options)).toBe(digest);
      expect(verifyBody(body, digest, SECRET, options)).toBe(true);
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
});
