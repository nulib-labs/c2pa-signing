// COSE_Sign1 construction for C2PA claims, used with c2pa-node's
// `directCoseHandling` so we control the RFC 3161 time-stamp ourselves.
//
// Building it here keeps the time-stamp request ours, so it can carry TSA
// credentials c2pa-node's signer config can't express (see the README). In
// direct mode c2pa-rs passes us the serialized claim and embeds whatever we return
// verbatim, skipping its own post-sign verification -- so this mirrors
// c2pa-rs's `sign_v2_embedded` (sdk/src/crypto/cose/sign.rs) closely:
//
//   COSE_Sign1 = 18([
//     protected:   bstr .cbor { 1: alg, 33: x5chain },
//     unprotected: { "sigTst2": { "tstTokens": [{ "val": token }] }, "pad": bstr },
//     payload:     nil,                          ; detached: the claim
//     signature:   bstr
//   ])
//
// The result must be exactly `reserveSize` bytes: c2pa-rs hashes the asset
// with a placeholder of that size before it asks for the signature.
import { Decoder, Encoder, Tag } from 'cbor-x';
import { fetchTimeStampToken } from './rfc3161';

// Plain RFC 8949 only: no cbor-x record/typed-array extensions, minimal map
// headers, and Maps (not objects) so header key order is exactly as written.
const encoder = new Encoder({ useRecords: false, mapsAsObjects: false, variableMapSize: true, tagUint8Array: false });
const decoder = new Decoder({ useRecords: false, mapsAsObjects: false });

type CborValue = unknown;
export const encodeCbor = (value: CborValue): Buffer => encoder.encode(value);
export const decodeCbor = (bytes: Buffer): CborValue => decoder.decode(bytes);

export type CoseAlgorithm = 'es256' | 'es384' | 'es512' | 'ps256' | 'ps384' | 'ps512' | 'ed25519';

// IANA COSE algorithm identifiers.
const COSE_ALGORITHM_IDS: Record<CoseAlgorithm, number> = {
  es256: -7,
  es384: -35,
  es512: -36,
  ps256: -37,
  ps384: -38,
  ps512: -39,
  ed25519: -8
};

const COSE_SIGN1_TAG = 18;
const HEADER_ALG = 1;
const HEADER_X5CHAIN = 33;

export type CoseSignOptions = {
  alg: CoseAlgorithm;
  /** DER certificates, end-entity first. */
  certificates: Buffer[];
  /** Signs the COSE Sig_structure; must return a raw (P1363 for ECDSA) signature. */
  sign: (toBeSigned: Buffer) => Buffer | Promise<Buffer>;
  /** Pads the COSE_Sign1 to exactly this many bytes. */
  reserveSize: number;
  tsaUrl?: string;
  fetchToken?: (tsaUrl: string, message: Buffer) => Promise<Buffer>;
};

/** Splits a PEM bundle into DER certificates, preserving order. */
export function pemToDerCertificates(pem: string): Buffer[] {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  return blocks.map((block) =>
    Buffer.from(block.replace(/-----(BEGIN|END) CERTIFICATE-----|\s+/g, ''), 'base64')
  );
}

/** Returns 2 for claims with `created_assertions` (claim v2), 1 otherwise. */
export function claimVersion(claim: Buffer): number {
  const value = decodeCbor(claim);
  return value instanceof Map && value.has('created_assertions') ? 2 : 1;
}

function protectedHeader(alg: CoseAlgorithm, certificates: Buffer[]): Buffer {
  if (certificates.length === 0) throw new Error('COSE: no signing certificates');
  const x5chain = certificates.length === 1 ? certificates[0] : certificates;
  return encodeCbor(new Map<CborValue, CborValue>([
    [HEADER_ALG, COSE_ALGORITHM_IDS[alg]],
    [HEADER_X5CHAIN, x5chain]
  ]));
}

/** RFC 9052 Sig_structure (or countersignature structure) with empty external AAD. */
function sigStructure(context: string, protectedBytes: Buffer, payload: Buffer): Buffer {
  return encodeCbor([context, protectedBytes, Buffer.alloc(0), payload]);
}

/**
 * The claim v2 time-stamp (C2PA "sigTst2") is an RFC 3161 token over the
 * CounterSignature structure of the CBOR-encoded signature bytes.
 */
async function sigTst2Header(opts: Pick<CoseSignOptions, 'tsaUrl' | 'fetchToken'>, protectedBytes: Buffer, signature: Buffer) {
  if (!opts.tsaUrl) return [];
  const message = sigStructure('CounterSignature', protectedBytes, encodeCbor(signature));
  const token = await (opts.fetchToken || fetchTimeStampToken)(opts.tsaUrl, message);
  const container = new Map([['tstTokens', [new Map([['val', token]])]]]);
  return [['sigTst2', container]] as [CborValue, CborValue][];
}

function encodeSign1(protectedBytes: Buffer, unprotected: [CborValue, CborValue][], signature: Buffer) {
  return encodeCbor(new Tag([protectedBytes, new Map(unprotected), null, signature], COSE_SIGN1_TAG));
}

/**
 * Adds zero-filled "pad" (and if needed "pad2") byte strings to the
 * unprotected header so the encoded COSE_Sign1 is exactly `size` bytes.
 * A byte string's CBOR length prefix is 1, 2, 3 or 5 bytes, so growing the pad
 * by `n` grows the output by `n` plus 0, 1, 2 or 4; try each. Some totals
 * fall between prefix widths; a second, empty pad shifts past them.
 */
export function padToSize(
  protectedBytes: Buffer,
  unprotected: [CborValue, CborValue][],
  signature: Buffer,
  size: number
): Buffer {
  for (const extra of [[], [['pad2', Buffer.alloc(0)]]] as [CborValue, CborValue][][]) {
    const withPad = (length: number) =>
      encodeSign1(protectedBytes, [...unprotected, ...extra, ['pad', Buffer.alloc(length)]], signature);
    const room = size - withPad(0).length;
    for (const prefixGrowth of [0, 1, 2, 4]) {
      if (room - prefixGrowth < 0) break;
      const padded = withPad(room - prefixGrowth);
      if (padded.length === size) return padded;
    }
  }
  throw new Error(`COSE signature does not fit in reserveSize (${size} bytes)`);
}

async function signDetached(payload: Buffer, opts: Omit<CoseSignOptions, 'reserveSize'>) {
  const protectedBytes = protectedHeader(opts.alg, opts.certificates);
  const signature = await opts.sign(sigStructure('Signature1', protectedBytes, payload));
  const unprotected = await sigTst2Header(opts, protectedBytes, signature);
  return { protectedBytes, unprotected, signature };
}

/** Produces the complete, padded COSE_Sign1 that c2pa embeds for `claim`. */
export async function signClaim(claim: Buffer, opts: CoseSignOptions): Promise<Buffer> {
  if (claimVersion(claim) !== 2) {
    throw new Error('COSE: only C2PA claim v2 is supported for direct signing');
  }
  const { protectedBytes, unprotected, signature } = await signDetached(claim, opts);
  return padToSize(protectedBytes, unprotected, signature, opts.reserveSize);
}

/**
 * Produces an unpadded COSE_Sign1 over `payload`, detached. This is the
 * `cawg.x509.cose` signature of a CAWG identity assertion, where `payload` is
 * the CBOR signer payload -- the same structure as a claim signature, but
 * c2pa-rs pads the assertion around it rather than expecting an exact size.
 */
export async function signPayload(payload: Buffer, opts: Omit<CoseSignOptions, 'reserveSize'>): Promise<Buffer> {
  const { protectedBytes, unprotected, signature } = await signDetached(payload, opts);
  return encodeSign1(protectedBytes, unprotected, signature);
}
