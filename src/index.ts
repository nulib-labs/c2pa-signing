export { signAsset, type SignAssetOptions, type SignAssetResult } from './sign';
export type { ParentAsset } from './ingredient';
export { createSigner, DEFAULT_RESERVE_SIZE, type SigningCredentials } from './signer';
export { loadC2paNode, type C2paNodeModule } from './c2pa-node';
export { createCredentialHolder, withIdentity, CAWG_X509_SIG_TYPE, type IdentityOptions } from './identity';
export { signClaim, signPayload, pemToDerCertificates, type CoseAlgorithm, type CoseSignOptions } from './cose';
export { fetchTimeStampToken, type TimeStampHeaders, type TimeStampRequestOptions } from './rfc3161';
