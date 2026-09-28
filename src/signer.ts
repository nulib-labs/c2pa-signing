import { sign as signRaw } from 'node:crypto';
import type { C2paNodeModule } from './c2pa-node';
import { pemToDerCertificates, signClaim } from './cose';

export const DEFAULT_RESERVE_SIZE = 20_000;

export type SigningCredentials = {
  /** PEM certificate chain, end-entity first. Must be EC P-256 (es256). */
  certificate: string;
  /** PEM private key matching `certificate`. */
  key: string;
  /** RFC 3161 time-stamp authority. Omit to sign without a time-stamp. */
  tsaUrl?: string;
  /** Bytes reserved for the COSE signature, including any time-stamp token. */
  reserveSize?: number;
};

/**
 * A c2pa-node CallbackSigner using direct COSE handling: c2pa-node hands us
 * the serialized claim and we return the finished COSE_Sign1. This is how the
 * RFC 3161 time-stamp gets in -- c2pa-node 0.9.x drops a CallbackSigner's
 * tsaUrl before it reaches c2pa-rs, so without direct handling signatures are
 * never time-stamped. See cose.ts.
 */
export function createSigner(c2pa: C2paNodeModule, credentials: SigningCredentials) {
  const { certificate, key, tsaUrl, reserveSize = DEFAULT_RESERVE_SIZE } = credentials;
  const certificates = pemToDerCertificates(certificate);
  return c2pa.CallbackSigner.newSigner(
    { alg: 'es256', certs: [Buffer.from(certificate)], reserveSize, directCoseHandling: true },
    async (claim: Buffer) =>
      signClaim(claim, {
        alg: 'es256',
        certificates,
        reserveSize,
        tsaUrl: tsaUrl || undefined,
        sign: (toBeSigned) => signRaw('sha256', toBeSigned, { key, dsaEncoding: 'ieee-p1363' })
      })
  );
}
