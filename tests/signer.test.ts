/// <reference types="jest" />
'use strict';

import { describe, it, expect, jest } from '@jest/globals';
import { generateKeyPairSync } from 'node:crypto';
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import { PKIStatus, PKIStatusInfo, TimeStampResp, TimeStampToken } from '@peculiar/asn1-tsp';
import { encodeCbor } from '../src/cose';
import { createSigner } from '../src/signer';
import type { C2paNodeModule } from '../src/c2pa-node';

const CERTIFICATE = '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----';
const CLAIM = encodeCbor(new Map([['created_assertions', []]]));
const TSA_RESPONSE = Buffer.from(AsnConvert.serialize(new TimeStampResp({
  status: new PKIStatusInfo({ status: PKIStatus.granted }),
  timeStampToken: new TimeStampToken({ contentType: '1.2.840.113549.1.7.2', content: AsnConvert.serialize(new OctetString(4)) })
})));

type SignCallback = (claim: Buffer) => Promise<Buffer>;

/** Runs createSigner against a stand-in c2pa-node and returns the COSE callback it registers. */
function signCallback(credentials: Parameters<typeof createSigner>[1]): SignCallback {
  const newSigner = jest.fn((_config: unknown, callback: SignCallback) => ({ callback }));
  createSigner({ CallbackSigner: { newSigner } } as unknown as C2paNodeModule, credentials);
  return newSigner.mock.calls[0]![1];
}

describe('createSigner', () => {
  const { privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' }
  });

  it('authenticates time-stamp requests with tsaHeaders through tsaFetch', async () => {
    const tsaFetch = jest.fn(async (_url: string | URL | Request, _init?: RequestInit) =>
      new Response(new Uint8Array(TSA_RESPONSE)));

    await signCallback({
      certificate: CERTIFICATE,
      key: privateKey,
      tsaUrl: 'https://tsa.example.com',
      tsaHeaders: { Authorization: 'Bearer secret-token' },
      tsaFetch: tsaFetch as unknown as typeof fetch
    })(CLAIM);

    expect(tsaFetch).toHaveBeenCalledTimes(1);
    const [url, init] = tsaFetch.mock.calls[0]!;
    expect(url).toBe('https://tsa.example.com');
    expect(new Headers(init!.headers).get('authorization')).toBe('Bearer secret-token');
  });

  it('makes no time-stamp request without a tsaUrl, even with credentials configured', async () => {
    const tsaFetch = jest.fn(async () => new Response(new Uint8Array(TSA_RESPONSE)));

    await signCallback({
      certificate: CERTIFICATE,
      key: privateKey,
      tsaHeaders: { Authorization: 'Bearer secret-token' },
      tsaFetch: tsaFetch as unknown as typeof fetch
    })(CLAIM);

    expect(tsaFetch).not.toHaveBeenCalled();
  });
});
