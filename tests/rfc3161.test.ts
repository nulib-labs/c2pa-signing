/// <reference types="jest" />
'use strict';

import { describe, it, expect, afterEach, jest } from '@jest/globals';
import { createHash } from 'node:crypto';
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import { PKIFreeText, PKIStatus, PKIStatusInfo, TimeStampReq, TimeStampResp, TimeStampToken } from '@peculiar/asn1-tsp';
import { buildTimeStampRequest, extractTimeStampToken, fetchTimeStampToken } from '../src/rfc3161';

// A stand-in token: its contents are opaque to us; only its bytes matter.
const TOKEN = new TimeStampToken({
  contentType: '1.2.840.113549.1.7.2',
  content: AsnConvert.serialize(new OctetString(4))
});
const TOKEN_DER = Buffer.from(AsnConvert.serialize(TOKEN));

function timeStampResp(status: PKIStatus, token?: TimeStampToken, statusString?: string[]) {
  const statusInfo = new PKIStatusInfo({ status, statusString: statusString && new PKIFreeText(statusString) });
  return Buffer.from(AsnConvert.serialize(new TimeStampResp({ status: statusInfo, timeStampToken: token })));
}

afterEach(() => {
  jest.restoreAllMocks();
});

describe('buildTimeStampRequest', () => {
  it('builds a TimeStampReq with a SHA-256 imprint, nonce, and certReq', () => {
    const message = Buffer.from('message');
    const nonce = Buffer.from('0102030405060708', 'hex');

    const request = AsnConvert.parse(buildTimeStampRequest(message, nonce), TimeStampReq);

    expect(request.version).toBe(1);
    expect(request.messageImprint.hashAlgorithm.algorithm).toBe('2.16.840.1.101.3.4.2.1');
    expect(Buffer.from(request.messageImprint.hashedMessage.buffer)).toEqual(
      createHash('sha256').update(message).digest()
    );
    expect(Buffer.from(request.nonce!)).toEqual(nonce);
    expect(request.certReq).toBe(true);
  });

  it('generates a positive, minimally encoded 64-bit nonce by default', () => {
    for (let i = 0; i < 50; i++) {
      const nonce = Buffer.from(AsnConvert.parse(buildTimeStampRequest(Buffer.from('m')), TimeStampReq).nonce!);
      expect(nonce.length).toBe(8);
      expect(nonce[0]).toBeGreaterThan(0);
      expect(nonce[0]).toBeLessThan(0x80);
    }
  });
});

describe('extractTimeStampToken', () => {
  it('returns the token bytes from a granted response', () => {
    expect(extractTimeStampToken(timeStampResp(PKIStatus.granted, TOKEN))).toEqual(TOKEN_DER);
    expect(extractTimeStampToken(timeStampResp(PKIStatus.grantedWithMods, TOKEN))).toEqual(TOKEN_DER);
  });

  it('rejects a response the TSA refused, with its reason', () => {
    expect(() => extractTimeStampToken(timeStampResp(PKIStatus.rejection, undefined, ['bad alg']))).toThrow(
      'TSA rejected the request (PKIStatus 2: bad alg)'
    );
  });

  it('rejects a granted response with no token', () => {
    expect(() => extractTimeStampToken(timeStampResp(PKIStatus.granted))).toThrow(/no time-stamp token/);
  });

  it('rejects something that is not a TimeStampResp', () => {
    expect(() => extractTimeStampToken(Buffer.from('0403010203', 'hex'))).toThrow();
  });
});

describe('fetchTimeStampToken', () => {
  it('POSTs a timestamp query and returns the token', async () => {
    const fetchMock = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(new Uint8Array(timeStampResp(PKIStatus.granted, TOKEN))));

    const token = await fetchTimeStampToken('https://tsa.example.com', Buffer.from('message'));

    expect(token).toEqual(TOKEN_DER);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://tsa.example.com');
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ 'Content-Type': 'application/timestamp-query' });
    expect(() => AsnConvert.parse(Buffer.from(init.body as Uint8Array), TimeStampReq)).not.toThrow();
  });

  it('throws on an HTTP error', async () => {
    jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 503 }));

    await expect(fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'))).rejects.toThrow(/HTTP 503/);
  });
});
