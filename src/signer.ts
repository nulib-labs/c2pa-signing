import { sign as signRaw } from 'node:crypto';
import type { C2paNodeModule } from './c2pa-node';
import { pemToDerCertificates, signClaim, type CoseSignOptions } from './cose';
import { fetchTimeStampToken, type TimeStampRequestOptions } from './rfc3161';

export const DEFAULT_RESERVE_SIZE = 20_000;

export type SigningCredentials = {
  /** PEM certificate chain, end-entity first. Must be EC P-256 (es256). */
  certificate: string;
  /** PEM private key matching `certificate`. */
  key: string;
  /** RFC 3161 time-stamp authority. Omit to sign without a time-stamp. */
  tsaUrl?: string;
  /**
   * Headers for authenticating to the TSA, or a function returning them for
   * each request. See {@link TimeStampRequestOptions.headers}.
   */
  tsaHeaders?: TimeStampRequestOptions['headers'];
  /** A `fetch` to make TSA requests with, e.g. for mutual TLS. */
  tsaFetch?: TimeStampRequestOptions['fetch'];
  /** Bytes reserved for the COSE signature, including any time-stamp token. */
  reserveSize?: number;
};

/** The COSE signing inputs shared by the claim and identity signatures. */
export function coseOptions(credentials: SigningCredentials): Omit<CoseSignOptions, 'reserveSize'> {
  const { certificate, key, tsaUrl, tsaHeaders, tsaFetch } = credentials;
  return {
    alg: 'es256',
    certificates: pemToDerCertificates(certificate),
    tsaUrl: tsaUrl || undefined,
    fetchToken: (url, message) => fetchTimeStampToken(url, message, { headers: tsaHeaders, fetch: tsaFetch }),
    sign: (toBeSigned) => signRaw('sha256', toBeSigned, { key, dsaEncoding: 'ieee-p1363' })
  };
}

/**
 * A c2pa-node CallbackSigner using direct COSE handling: c2pa-node hands us
 * the serialized claim and we return the finished COSE_Sign1, so the RFC 3161
 * time-stamp request (headers, fetch) stays under our control. See cose.ts.
 */
export function createSigner(c2pa: C2paNodeModule, credentials: SigningCredentials) {
  const { certificate, reserveSize = DEFAULT_RESERVE_SIZE } = credentials;
  const options = { ...coseOptions(credentials), reserveSize };
  return c2pa.CallbackSigner.newSigner(
    { alg: 'es256', certs: [Buffer.from(certificate)], reserveSize, directCoseHandling: true },
    async (claim: Buffer) => signClaim(claim, options)
  );
}
