// CAWG identity assertions (https://cawg.io/identity/), X.509 flavor: a second
// signature, by a credential naming an actor (e.g. the publisher), over the
// assertions that actor vouches for. It lives in a `cawg.identity` assertion
// inside the manifest, which the C2PA claim signature then covers.
//
// c2pa-rs builds the assertion and tells us what to sign (the signer payload:
// the referenced assertions' hashed URIs, always including the hard binding to
// the asset); we return the `cawg.x509.cose` COSE_Sign1 over it.
import type { C2paNodeModule } from './c2pa-node';
import { signPayload } from './cose';
import { coseOptions, DEFAULT_RESERVE_SIZE, type SigningCredentials } from './signer';

export const CAWG_X509_SIG_TYPE = 'cawg.x509.cose';

// signAsset() adds its actions as `c2pa.actions`, which c2pa-rs stores as
// `c2pa.actions.v2` in a v2 claim. Labels that match nothing are ignored.
const DEFAULT_REFERENCED_ASSERTIONS = ['c2pa.actions', 'c2pa.actions.v2'];

export type IdentityOptions = {
  /**
   * The named actor's X.509 credential. `tsaUrl` time-stamps the identity
   * signature; `reserveSize` bounds its size, time-stamp included.
   */
  credentials: SigningCredentials;
  /** The actor's roles, e.g. `cawg.publisher`. See CAWG identity §5.1.2. */
  roles?: string[];
  /**
   * Labels of the assertions the actor vouches for, in addition to the hard
   * binding to the asset, which is always included. Defaults to the actions.
   */
  referencedAssertions?: string[];
};

type ClaimSigner = ReturnType<C2paNodeModule['CallbackSigner']['newSigner']>;
type SignerPayload = Parameters<C2paNodeModule['encodeSignerPayload']>[0];

/** A c2pa-node credential holder that signs identity assertions with `credentials`. */
export function createCredentialHolder(c2pa: C2paNodeModule, credentials: SigningCredentials) {
  const { reserveSize = DEFAULT_RESERVE_SIZE } = credentials;
  const options = coseOptions(credentials);
  return c2pa.CallbackCredentialHolder.newCallbackCredentialHolder(
    reserveSize,
    CAWG_X509_SIG_TYPE,
    async (payload: SignerPayload) => {
      const signature = await signPayload(Buffer.from(c2pa.encodeSignerPayload(payload)), options);
      if (signature.length > reserveSize) {
        throw new Error(`CAWG identity signature (${signature.length} bytes) does not fit in reserveSize (${reserveSize} bytes)`);
      }
      return signature;
    }
  );
}

/**
 * Wraps `signer` so that signing with it also adds a CAWG identity assertion.
 * The result is good for one signature: c2pa-node consumes the assertion.
 */
export async function withIdentity(c2pa: C2paNodeModule, signer: ClaimSigner, identity: IdentityOptions) {
  const { credentials, roles = [], referencedAssertions = DEFAULT_REFERENCED_ASSERTIONS } = identity;
  const assertion = await c2pa.IdentityAssertionBuilder.identityBuilderForCredentialHolder(
    createCredentialHolder(c2pa, credentials)
  );
  assertion.addReferencedAssertions(referencedAssertions);
  if (roles.length) assertion.addRoles(roles);

  const identitySigner = c2pa.IdentityAssertionSigner.new(signer.getHandle());
  identitySigner.addIdentityAssertion(assertion);
  return identitySigner;
}
