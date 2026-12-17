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
    expect(new Headers(init.headers).get('content-type')).toBe('application/timestamp-query');
    expect(() => AsnConvert.parse(Buffer.from(init.body as Uint8Array), TimeStampReq)).not.toThrow();
  });

  it('throws on an HTTP error', async () => {
    jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 503 }));

    await expect(fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'))).rejects.toThrow(/HTTP 503/);
  });

  describe('authentication', () => {
    const granted = () => new Response(new Uint8Array(timeStampResp(PKIStatus.granted, TOKEN)));
    const sentHeaders = (fetchMock: { mock: { calls: unknown[][] } }, call = 0) =>
      new Headers((fetchMock.mock.calls[call]![1] as RequestInit).headers);

    it('sends static headers, e.g. an API key', async () => {
      const fetchMock = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => granted());

      await fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), {
        headers: { Authorization: 'Bearer secret-token', 'X-Api-Key': 'abc123' }
      });

      const headers = sentHeaders(fetchMock);
      expect(headers.get('authorization')).toBe('Bearer secret-token');
      expect(headers.get('x-api-key')).toBe('abc123');
      expect(headers.get('content-type')).toBe('application/timestamp-query');
    });

    it('calls a header function for every request, so credentials can be refreshed', async () => {
      const fetchMock = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => granted());
      let n = 0;
      const headers = jest.fn(async () => ({ Authorization: `Bearer token-${++n}` }));

      await fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), { headers });
      await fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), { headers });

      expect(headers).toHaveBeenCalledTimes(2);
      expect(sentHeaders(fetchMock, 0).get('authorization')).toBe('Bearer token-1');
      expect(sentHeaders(fetchMock, 1).get('authorization')).toBe('Bearer token-2');
    });

    it('never lets caller headers override the RFC 3161 content type', async () => {
      const fetchMock = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => granted());

      await fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), {
        headers: { 'content-type': 'application/json' }
      });

      expect(sentHeaders(fetchMock).get('content-type')).toBe('application/timestamp-query');
    });

    it('uses a caller-supplied fetch instead of the global one, e.g. for mutual TLS', async () => {
      const globalFetch = jest.spyOn(globalThis, 'fetch');
      const customFetch = jest.fn(async (_url: string | URL | Request, _init?: RequestInit) => granted());

      const token = await fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), {
        fetch: customFetch as unknown as typeof fetch
      });

      expect(token).toEqual(TOKEN_DER);
      expect(customFetch).toHaveBeenCalledTimes(1);
      expect(globalFetch).not.toHaveBeenCalled();
    });

    it('reports a rejected credential without echoing it', async () => {
      jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('denied', { status: 401 }));

      const failure = fetchTimeStampToken('https://tsa.example.com', Buffer.from('m'), {
        headers: { Authorization: 'Bearer secret-token' }
      });

      await expect(failure).rejects.toThrow('TSA request to https://tsa.example.com failed: HTTP 401');
      await expect(failure).rejects.not.toThrow(/secret-token/);
    });
  });
});
