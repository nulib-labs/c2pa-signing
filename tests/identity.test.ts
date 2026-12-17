/// <reference types="jest" />
'use strict';

import { describe, it, expect, jest } from '@jest/globals';
import { generateKeyPairSync, verify } from 'node:crypto';
import { Tag } from 'cbor-x';
import { decodeCbor, encodeCbor } from '../src/cose';
import { createCredentialHolder, withIdentity } from '../src/identity';
import type { C2paNodeModule } from '../src/c2pa-node';

const DER = Buffer.from('certificate');
const CERTIFICATE = `-----BEGIN CERTIFICATE-----\n${DER.toString('base64')}\n-----END CERTIFICATE-----`;
const ENCODED_PAYLOAD = Buffer.from('canonical signer payload');
const PAYLOAD = { referencedAssertions: [], sigType: 'cawg.x509.cose', roles: [] };

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const key = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

type HolderCallback = (payload: typeof PAYLOAD) => Promise<Buffer>;

/** A stand-in c2pa-node that records what the identity code hands it. */
function fakeC2pa() {
  const assertion = { addReferencedAssertions: jest.fn(), addRoles: jest.fn() };
  const identitySigner = { addIdentityAssertion: jest.fn() };
  const fake = {
    encodeSignerPayload: jest.fn((_payload: unknown) => new Uint8Array(ENCODED_PAYLOAD)),
    CallbackCredentialHolder: {
      newCallbackCredentialHolder: jest.fn((reserveSize: number, sigType: string, callback: HolderCallback) =>
        ({ reserveSize, sigType, callback }))
    },
    IdentityAssertionBuilder: { identityBuilderForCredentialHolder: jest.fn(async (_holder: unknown) => assertion) },
    IdentityAssertionSigner: { new: jest.fn((_handle: unknown) => identitySigner) }
  };
  return { c2pa: fake as unknown as C2paNodeModule, fake, assertion, identitySigner };
}

function holderFor(credentials: Parameters<typeof createCredentialHolder>[1]) {
  const { c2pa, fake } = fakeC2pa();
  createCredentialHolder(c2pa, credentials);
  const [reserveSize, sigType, callback] = fake.CallbackCredentialHolder.newCallbackCredentialHolder.mock.calls[0]!;
  return { fake, reserveSize, sigType, callback };
}

describe('createCredentialHolder', () => {
  it('signs the encoded signer payload as a cawg.x509.cose COSE_Sign1', async () => {
    const { fake, reserveSize, sigType, callback } = holderFor({ certificate: CERTIFICATE, key });
    expect(sigType).toBe('cawg.x509.cose');
    expect(reserveSize).toBe(20_000);

    const cose = await callback(PAYLOAD);
    expect(fake.encodeSignerPayload).toHaveBeenCalledWith(PAYLOAD);

    const tagged = decodeCbor(cose) as Tag;
    expect(tagged.tag).toBe(18);
    const [protectedBytes, unprotected, payload, signature] = tagged.value as [Buffer, Map<unknown, unknown>, null, Buffer];
    expect(decodeCbor(protectedBytes)).toEqual(new Map<unknown, unknown>([[1, -7], [33, DER]]));
    expect(unprotected.size).toBe(0);
    expect(payload).toBeNull();
    const tbs = encodeCbor(['Signature1', protectedBytes, Buffer.alloc(0), ENCODED_PAYLOAD]);
    expect(verify('sha256', tbs, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
  });

  it('rejects a signature larger than reserveSize rather than letting c2pa truncate or fail obscurely', async () => {
    const { callback } = holderFor({ certificate: CERTIFICATE, key, reserveSize: 50 });
    await expect(callback(PAYLOAD)).rejects.toThrow(/does not fit in reserveSize \(50 bytes\)/);
  });
});

describe('withIdentity', () => {
  const claimSigner = { getHandle: () => 'claim-signer-handle' } as unknown as Parameters<typeof withIdentity>[1];
  const credentials = { certificate: CERTIFICATE, key };

  it('wraps the claim signer with an assertion over the actions by default', async () => {
    const { c2pa, fake, assertion, identitySigner } = fakeC2pa();

    const signer = await withIdentity(c2pa, claimSigner, { credentials });

    expect(signer).toBe(identitySigner);
    expect(fake.IdentityAssertionSigner.new).toHaveBeenCalledWith('claim-signer-handle');
    expect(identitySigner.addIdentityAssertion).toHaveBeenCalledWith(assertion);
    expect(assertion.addReferencedAssertions).toHaveBeenCalledWith(['c2pa.actions', 'c2pa.actions.v2']);
    expect(assertion.addRoles).not.toHaveBeenCalled();
  });

  it('passes through roles and referenced assertions', async () => {
    const { c2pa, assertion } = fakeC2pa();

    await withIdentity(c2pa, claimSigner, { credentials, roles: ['cawg.publisher'], referencedAssertions: ['c2pa.thumbnail.claim'] });

    expect(assertion.addRoles).toHaveBeenCalledWith(['cawg.publisher']);
    expect(assertion.addReferencedAssertions).toHaveBeenCalledWith(['c2pa.thumbnail.claim']);
  });
});
