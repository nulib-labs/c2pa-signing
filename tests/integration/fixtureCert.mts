/**
 * Signing material for the C2PA integration test.
 *
 * The public sample ES256 credentials from c2pa-rs -- a well-known test cert
 * with no trust anchor, published for exactly this purpose (so signatures
 * validate structurally while reporting signingCredential.untrusted). Fetched on
 * first use and cached under tests/.fixture-cache, which is gitignored, so only
 * the first run needs network access.
 */
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const BASE =
  'https://raw.githubusercontent.com/contentauth/c2pa-rs/refs/heads/main/cli/sample';
const CACHE_DIR = path.resolve(import.meta.dirname, '..', '.fixture-cache');
const CERT_FILE = 'es256_certs.pem';
const KEY_FILE = 'es256_private.key';

export type SigningPair = { certificate: string; key: string };

async function fetchOrCache(filename: string): Promise<string> {
  const cached = path.join(CACHE_DIR, filename);
  try {
    return await readFile(cached, 'utf8');
  } catch {
    // not cached yet
  }

  const url = `${BASE}/${filename}`;
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!response.ok) {
    throw new Error(`${url} responded ${response.status} ${response.statusText}`);
  }
  const body = await response.text();
  if (!body.includes('-----BEGIN')) {
    throw new Error(`${url} did not return PEM content`);
  }

  await mkdir(CACHE_DIR, { recursive: true });
  await writeFile(cached, body, 'utf8');
  return body;
}

export async function loadFixtureSigningPair(): Promise<SigningPair> {
  try {
    const [certificate, key] = await Promise.all([
      fetchOrCache(CERT_FILE),
      fetchOrCache(KEY_FILE)
    ]);
    return { certificate, key };
  } catch (err) {
    throw new Error(
      `Could not obtain the c2pa-rs sample signing credentials ` +
        `(${(err as Error).message}). The first run needs network access; ` +
        `they are cached in tests/.fixture-cache afterwards.`
    );
  }
}

const EC_P256 = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-sha256', '-days', '2'];
const addext = (extensions: string[]) => extensions.flatMap((extension) => ['-addext', extension]);
const CA_EXTENSIONS = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign'];
// What C2PA's certificate profile asks of a signing certificate.
const SIGNER_EXTENSIONS = [
  'basicConstraints=critical,CA:FALSE',
  'keyUsage=critical,digitalSignature',
  'extendedKeyUsage=emailProtection',
  'subjectKeyIdentifier=hash',
  'authorityKeyIdentifier=keyid'
];

/**
 * A fresh ES256 credential naming `commonName`, made with the `openssl` CLI,
 * for signing an identity assertion with a different credential from the
 * claim's. Like the sample cert, it chains to no trust anchor.
 *
 * It is issued by a throwaway CA made alongside it rather than self-signed:
 * c2pa-rs's certificate profile rejects a signing certificate whose issuer is
 * its own subject (reported as `cawg.x509.credential.invalid`).
 */
export async function generateSigningPair(commonName: string): Promise<SigningPair> {
  const dir = await mkdtemp(path.join(tmpdir(), 'c2pa-signing-'));
  const file = (name: string) => path.join(dir, name);
  const openssl = (args: string[]) => promisify(execFile)('openssl', args);
  try {
    await openssl([
      'req', '-x509', '-new', ...EC_P256, '-subj', '/O=c2pa-signing tests/CN=Test Identity CA',
      ...addext(CA_EXTENSIONS), '-keyout', file('ca.key'), '-out', file('ca.pem')
    ]);
    await openssl([
      'req', '-x509', '-new', ...EC_P256, '-subj', `/O=c2pa-signing tests/CN=${commonName}`,
      '-CA', file('ca.pem'), '-CAkey', file('ca.key'),
      ...addext(SIGNER_EXTENSIONS), '-keyout', file('signer.key'), '-out', file('signer.pem')
    ]);
    const [signer, ca, key] = await Promise.all(
      ['signer.pem', 'ca.pem', 'signer.key'].map((name) => readFile(file(name), 'utf8'))
    );
    return { certificate: signer + ca, key: key! };
  } catch (err) {
    throw new Error(`Could not generate a signing certificate with openssl (${(err as Error).message})`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
