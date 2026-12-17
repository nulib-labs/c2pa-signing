/// <reference types="jest" />
'use strict';

import { describe, it, expect, jest } from '@jest/globals';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { Tag } from 'cbor-x';
import {
  claimVersion,
  decodeCbor as decode,
  encodeCbor as encode,
  padToSize,
  pemToDerCertificates,
  signClaim,
  signPayload,
  type CoseSignOptions
} from '../src/cose';

type CborValue = unknown;

const CERT_A = Buffer.from('certificate-a');
const CERT_B = Buffer.from('certificate-b');
const pem = (der: Buffer) =>
  `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/(.{4})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;

const CLAIM_V2 = encode(new Map<CborValue, CborValue>([
  ['instanceID', 'xmp:iid:1234'],
  ['created_assertions', [new Map([['url', 'self#jumbf=c2pa.assertions/c2pa.actions.v2']])]]
]));
const CLAIM_V1 = encode(new Map<CborValue, CborValue>([['assertions', []]]));

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function options(overrides: Partial<CoseSignOptions> = {}): CoseSignOptions {
  return {
    alg: 'es256',
    certificates: [CERT_A, CERT_B],
    sign: (tbs) => sign('sha256', tbs, { key: privateKey, dsaEncoding: 'ieee-p1363' }),
    reserveSize: 4_000,
    ...overrides
  };
}

/** Decodes a COSE_Sign1 into its four parts. */
function parseSign1(bytes: Buffer) {
  const tagged = decode(bytes) as Tag;
  expect(tagged).toBeInstanceOf(Tag);
  expect(tagged.tag).toBe(18);
  const [protectedBytes, unprotected, payload, signature] = tagged.value as [
    Buffer, Map<CborValue, CborValue>, null, Buffer
  ];
  return { protectedBytes, protectedHeader: decode(protectedBytes) as Map<CborValue, CborValue>, unprotected, payload, signature };
}

describe('pemToDerCertificates', () => {
  it('splits a PEM bundle into DER certificates in order', () => {
    expect(pemToDerCertificates(pem(CERT_A) + pem(CERT_B))).toEqual([CERT_A, CERT_B]);
  });

  it('returns nothing for input without certificates', () => {
    expect(pemToDerCertificates('not a pem')).toEqual([]);
  });
});

describe('claimVersion', () => {
  it('detects claim v2 by created_assertions', () => {
    expect(claimVersion(CLAIM_V2)).toBe(2);
    expect(claimVersion(CLAIM_V1)).toBe(1);
  });
});

describe('padToSize', () => {
  const protectedBytes = encode(new Map([[1, -7]]));
  const signature = Buffer.alloc(64, 7);

  it('hits every target size exactly, including across length-prefix boundaries', () => {
    // Every size from the smallest that fits upward must be reachable: the
    // first 400 cover the 24- and 256-byte prefix jumps, then sample to 70k.
    let fits = false;
    for (let size = 80; size < 70_000; size += size < 480 ? 1 : 997) {
      let padded: Buffer | undefined;
      try {
        padded = padToSize(protectedBytes, [], signature, size);
      } catch (err) {
        expect(fits).toBe(false); // only sizes below the minimum may fail
        expect((err as Error).message).toMatch(/does not fit/);
        continue;
      }
      fits = true;
      expect(padded.length).toBe(size);
      expect(parseSign1(padded).signature).toEqual(signature);
    }
    expect(fits).toBe(true);
  });

  it('needs pad2 when a single pad cannot land exactly', () => {
    // Search for a size that only works with the second pad.
    const sizes = Array.from({ length: 400 }, (_, i) => 100 + i);
    const withPad2 = sizes
      .map((size) => { try { return parseSign1(padToSize(protectedBytes, [], signature, size)); } catch { return null; } })
      .filter((parsed) => parsed?.unprotected.has('pad2'));
    expect(withPad2.length).toBeGreaterThan(0);
  });

  it('throws when the signature cannot fit', () => {
    expect(() => padToSize(protectedBytes, [], signature, 50)).toThrow(/does not fit/);
  });
});

describe('signClaim', () => {
  it('produces a detached, verifiable COSE_Sign1 of exactly reserveSize bytes', async () => {
    const cose = await signClaim(CLAIM_V2, options());
    expect(cose.length).toBe(4_000);

    const { protectedBytes, protectedHeader, unprotected, payload, signature } = parseSign1(cose);
    expect(protectedHeader).toEqual(new Map<CborValue, CborValue>([[1, -7], [33, [CERT_A, CERT_B]]]));
    expect([...protectedHeader.keys()]).toEqual([1, 33]);
    expect(payload).toBeNull();
    expect(unprotected.has('sigTst2')).toBe(false);
    expect(unprotected.has('pad')).toBe(true);

    const tbs = encode(['Signature1', protectedBytes, Buffer.alloc(0), CLAIM_V2]);
    expect(verify('sha256', tbs, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
  });

  it('uses a bare byte string for a single-certificate x5chain', async () => {
    const { protectedHeader } = parseSign1(await signClaim(CLAIM_V2, options({ certificates: [CERT_A] })));
    expect(protectedHeader.get(33)).toEqual(CERT_A);
  });

  it('time-stamps the signature into sigTst2', async () => {
    const token = Buffer.from('opaque-timestamp-token');
    const fetchToken = jest.fn(async () => token);

    const cose = await signClaim(CLAIM_V2, options({ tsaUrl: 'https://tsa.example.com', fetchToken }));

    expect(cose.length).toBe(4_000);
    const { protectedBytes, unprotected, signature } = parseSign1(cose);
    expect([...unprotected.keys()]).toEqual(['sigTst2', 'pad']);
    expect(unprotected.get('sigTst2')).toEqual(new Map([['tstTokens', [new Map([['val', token]])]]]));

    // C2PA claim v2: the token covers the CounterSignature structure of the
    // CBOR-encoded signature, not the claim.
    const expected = encode(['CounterSignature', protectedBytes, Buffer.alloc(0), encode(signature)]);
    expect(fetchToken).toHaveBeenCalledWith('https://tsa.example.com', expected);
  });

  it('propagates time-stamp failures instead of signing without one', async () => {
    const fetchToken = async () => { throw new Error('TSA down'); };
    await expect(signClaim(CLAIM_V2, options({ tsaUrl: 'https://tsa.example.com', fetchToken }))).rejects.toThrow('TSA down');
  });

  it('rejects claim v1', async () => {
    await expect(signClaim(CLAIM_V1, options())).rejects.toThrow(/claim v2/);
  });

  it('rejects an empty certificate chain', async () => {
    await expect(signClaim(CLAIM_V2, options({ certificates: [] }))).rejects.toThrow(/no signing certificates/);
  });

  it('rejects a reserveSize too small for the signature', async () => {
    await expect(signClaim(CLAIM_V2, options({ reserveSize: 100 }))).rejects.toThrow(/does not fit/);
  });
});

describe('signPayload', () => {
  const PAYLOAD = Buffer.from('any bytes, not a claim');

  it('produces a detached, verifiable, unpadded COSE_Sign1 over arbitrary bytes', async () => {
    const { protectedBytes, protectedHeader, unprotected, payload, signature } = parseSign1(await signPayload(PAYLOAD, options()));

    expect(protectedHeader).toEqual(new Map<CborValue, CborValue>([[1, -7], [33, [CERT_A, CERT_B]]]));
    expect(payload).toBeNull();
    expect(unprotected.size).toBe(0);

    const tbs = encode(['Signature1', protectedBytes, Buffer.alloc(0), PAYLOAD]);
    expect(verify('sha256', tbs, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
  });

  it('time-stamps the signature into sigTst2, still unpadded', async () => {
    const token = Buffer.from('opaque-timestamp-token');
    const { unprotected } = parseSign1(
      await signPayload(PAYLOAD, options({ tsaUrl: 'https://tsa.example.com', fetchToken: async () => token }))
    );
    expect(unprotected).toEqual(new Map([['sigTst2', new Map([['tstTokens', [new Map([['val', token]])]]])]]));
  });
});
