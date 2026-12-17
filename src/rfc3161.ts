// RFC 3161 client: request a time-stamp token for a message from a TSA.
// The token itself is opaque here; c2pa validates it on read.
import { createHash, randomBytes } from 'node:crypto';
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import { MessageImprint, PKIStatus, TimeStampReq, TimeStampResp } from '@peculiar/asn1-tsp';
import { AlgorithmIdentifier } from '@peculiar/asn1-x509';

const SHA256_OID = '2.16.840.1.101.3.4.2.1';
const DEFAULT_TIMEOUT_MS = 10_000;

/** A random 64-bit nonce whose first byte keeps the DER INTEGER positive and minimal. */
function randomNonce(): Buffer {
  const nonce = randomBytes(8);
  nonce[0] = nonce[0] & 0x7f || 1;
  return nonce;
}

/** DER TimeStampReq with a SHA-256 imprint and certReq, as c2pa-rs sends by default. */
export function buildTimeStampRequest(message: Buffer, nonce = randomNonce()): Buffer {
  const request = new TimeStampReq({
    messageImprint: new MessageImprint({
      hashAlgorithm: new AlgorithmIdentifier({ algorithm: SHA256_OID }),
      hashedMessage: new OctetString(createHash('sha256').update(message).digest())
    }),
    nonce: new Uint8Array(nonce).buffer,
    certReq: true
  });
  return Buffer.from(AsnConvert.serialize(request));
}

/** Returns the DER TimeStampToken (a CMS ContentInfo) from a DER TimeStampResp. */
export function extractTimeStampToken(response: Buffer): Buffer {
  const { status, timeStampToken } = AsnConvert.parse(response, TimeStampResp);
  if (status.status !== PKIStatus.granted && status.status !== PKIStatus.grantedWithMods) {
    const detail = status.statusString?.join('; ');
    throw new Error(`TSA rejected the request (PKIStatus ${status.status}${detail ? `: ${detail}` : ''})`);
  }
  if (!timeStampToken) throw new Error('TSA response has no time-stamp token');
  return Buffer.from(AsnConvert.serialize(timeStampToken));
}

export type TimeStampHeaders = Record<string, string>;

export type TimeStampRequestOptions = {
  /**
   * Extra HTTP headers for the TSA request, typically to authenticate it
   * (`Authorization`, an API-key header, ...). A function is called for every
   * request, so it can supply short-lived or rotated credentials.
   * `Content-Type` is always `application/timestamp-query` and can't be
   * overridden.
   */
  headers?: TimeStampHeaders | (() => TimeStampHeaders | Promise<TimeStampHeaders>);
  /**
   * Replaces the global `fetch` for the TSA request -- e.g. one bound to an
   * undici `Agent` carrying a client certificate, for TSAs that use mutual TLS.
   */
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
};

async function requestHeaders(headers: TimeStampRequestOptions['headers']): Promise<Headers> {
  const result = new Headers(typeof headers === 'function' ? await headers() : headers);
  result.set('Content-Type', 'application/timestamp-query');
  return result;
}

/** Requests an RFC 3161 time-stamp token over `message` from `tsaUrl`. */
export async function fetchTimeStampToken(
  tsaUrl: string,
  message: Buffer,
  { headers, fetch = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS }: TimeStampRequestOptions = {}
): Promise<Buffer> {
  const response = await fetch(tsaUrl, {
    method: 'POST',
    headers: await requestHeaders(headers),
    body: new Uint8Array(buildTimeStampRequest(message)),
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!response.ok) {
    // Deliberately omits the request headers, which may carry credentials.
    throw new Error(`TSA request to ${tsaUrl} failed: HTTP ${response.status}`);
  }
  return extractTimeStampToken(Buffer.from(await response.arrayBuffer()));
}
