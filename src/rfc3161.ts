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

/** Requests an RFC 3161 time-stamp token over `message` from `tsaUrl`. */
export async function fetchTimeStampToken(
  tsaUrl: string,
  message: Buffer,
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<Buffer> {
  const response = await fetch(tsaUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/timestamp-query' },
    body: new Uint8Array(buildTimeStampRequest(message)),
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!response.ok) {
    throw new Error(`TSA request to ${tsaUrl} failed: HTTP ${response.status}`);
  }
  return extractTimeStampToken(Buffer.from(await response.arrayBuffer()));
}
