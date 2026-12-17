# @nulib/c2pa-signing

[C2PA](https://c2pa.org/) content-credential signing as used by Northwestern University Libraries — by
[Meadow](https://github.com/nulib/meadow) for preservation and pyramid TIFFs, and by
[iiif-processor](https://github.com/samvera/node-iiif) for derivatives generated on the fly. It's public so
iiif-processor can depend on it, but it's maintained for those uses; it isn't a general-purpose C2PA library.

It wraps [`@contentauth/c2pa-node`](https://github.com/contentauth/c2pa-js) and adds:

- **RFC 3161 time-stamps from TSAs that need authentication.** This package signs with `directCoseHandling` and
  builds the COSE_Sign1 (including the `sigTst2` time-stamp) itself, so the time-stamp request can carry rotating
  credentials or a client certificate.
- **CAWG identity assertions,** naming an actor (such as the publisher) with a second X.509 signature.
- **Provenance chains that don't skip generations.** `addIngredientFromReader()` attaches the parent's *own*
  first ingredient rather than the parent, so the parentOf ingredient is built by hand.
- **Sidecar manifests,** both producing them and chaining a derivative to a parent that has one.
- **Thumbnails generated with sharp,** since c2pa-rs can't decode JPEG-compressed (YCbCr) TIFFs to make its own.

## Installation

`@contentauth/c2pa-node` and `sharp` are peer dependencies:

```sh
npm install @nulib/c2pa-signing @contentauth/c2pa-node sharp
```

c2pa-node is pinned to a narrow range (`~0.12.3`) because the direct COSE signing depends on c2pa-rs's claim v2
format. Versions before 0.12 can't combine direct COSE signing with an identity assertion.

## Usage

```ts
import { signAsset } from '@nulib/c2pa-signing';

const credentials = {
  certificate,          // PEM chain, end-entity first; EC P-256
  key,                  // PEM private key
  tsaUrl: 'http://timestamp.digicert.com', // optional
  reserveSize: 20_000   // optional; must fit the cert chain and time-stamp token
};

// A preservation master: sidecar output leaves the asset byte-for-byte unchanged.
const { manifest: sidecar } = await signAsset({
  asset: master, mimeType: 'image/tiff',
  title: 'Cat on a Blue Couch', // optional; recorded as the manifest's dc:title
  intent: { create: 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture' },
  actions: [{ action: 'c2pa.created', digitalSourceType: 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture' }],
  output: 'sidecar',
  credentials
});

// A derivative of it, with the manifest embedded and chained to the master via its sidecar.
const { asset: pyramid } = await signAsset({
  asset: pyramidTiff, mimeType: 'image/tiff',
  intent: 'edit',
  actions: [{ action: 'c2pa.transcoded', softwareAgent: 'Meadow' }],
  parent: { asset: master, mimeType: 'image/tiff', manifest: sidecar },
  output: 'embedded',
  credentials
});
```

For a parent with an embedded manifest, omit `parent.manifest`; the chain is read from the parent's bytes.

A derivative's ingredient takes its title from the parent's manifest, falling back to `parent.title`.

`signAsset()` throws on any failure — including an unreachable or refusing TSA, so a time-stamp is never silently
dropped. Whether to fall back to an unsigned asset is the caller's decision. Everything is buffers in, buffers out;
reading from and writing to storage is up to the caller.

### CAWG identity assertions

Pass `identity` to add a [CAWG identity assertion](https://cawg.io/identity/): a second signature, by an X.509
credential naming an actor, over the manifest's actions and its binding to the asset. The C2PA claim signature
says which system produced the manifest; the identity assertion says who stands behind the content.

```ts
await signAsset({
  // ...as above
  credentials,
  identity: {
    credentials: { certificate: identityCertificate, key: identityKey }, // same shape as `credentials`
    roles: ['cawg.publisher'],                 // optional
    referencedAssertions: ['c2pa.actions']     // optional; this is the default
  }
});
```

The hard binding to the asset is always among the referenced assertions. Give `identity.credentials` a `tsaUrl` to
time-stamp the identity signature as well. Only the `cawg.x509.cose` signature type is supported, not identity
claims aggregation.

Validators check the identity credential against a CAWG trust list, separate from the C2PA one, and report
`cawg.x509.credential.untrusted` for a certificate that isn't on it. Reusing the claim-signing certificate works
but says nothing the claim signature doesn't. A self-signed identity certificate is rejected outright
(`cawg.x509.credential.invalid`); it must be issued by a CA, with the chain in `certificate`.

### Authenticating to the TSA

Public TSAs such as `timestamp.digicert.com` take anonymous requests. For one that requires credentials, add them
to `credentials`:

```ts
const credentials = {
  certificate, key,
  tsaUrl: 'https://tsa.example.com',

  // Sent with every time-stamp request: an API key, a bearer token, HTTP Basic...
  tsaHeaders: { Authorization: `Bearer ${token}` },

  // ...or a function, called for every request, for short-lived or rotated credentials.
  tsaHeaders: async () => ({ Authorization: `Bearer ${await getToken()}` })
};
```

Put HTTP Basic credentials in an `Authorization` header rather than in `tsaUrl`; `fetch` refuses URLs that
contain credentials. `Content-Type` is always `application/timestamp-query`, and `tsaHeaders` can't override it.
Error messages include the TSA's URL and HTTP status, never the request headers.

For anything headers can't express, such as a TSA that requires a client certificate (mutual TLS), pass `tsaFetch`, a
replacement for the global `fetch` used for time-stamp requests. For mutual TLS, use
[undici](https://github.com/nodejs/undici)'s own `fetch` with an `Agent` carrying the certificate:

```ts
import { Agent, fetch } from 'undici';

const dispatcher = new Agent({ connect: { cert: clientCertPem, key: clientKeyPem } });
const credentials = {
  certificate, key,
  tsaUrl: 'https://tsa.example.com',
  tsaFetch: (url, init) => fetch(url, { ...init, dispatcher })
};
```

Use undici's `fetch`, not Node's global one: Node bundles its own copy of undici, and an `Agent` from the npm package
generally doesn't work with it (`invalid onRequestStart method`).

The same options are available on `fetchTimeStampToken(tsaUrl, message, { headers, fetch, timeoutMs })`.

## Why we build our own COSE signature

This package sets `directCoseHandling: true` and builds the claim signature itself in `src/cose.ts` (COSE structure,
`sigTst2` time-stamp, padding to `reserveSize`) and `src/rfc3161.ts` (the TSA request). That code closely follows
c2pa-rs's `sdk/src/crypto/cose/sign.rs` (`sign_v2_embedded`) and `sigtst.rs` (`add_sigtst_header`). In direct mode
c2pa-rs embeds our bytes as-is and skips its own verify-after-sign check, so the integration tests' read-back is the
only check that they're correct.

It started as a workaround: in `@contentauth/c2pa-node` 0.9.x a `CallbackSigner` never passed its `tsaUrl` to
c2pa-rs, so signatures silently came out without a time-stamp. That is fixed in 0.12.3, where non-direct signing
with `tsaUrl` passes this package's time-stamp integration tests. Direct signing remains for two reasons:

- **TSA authentication.** c2pa-node's `CallbackSigner` takes only a static list of `tsaHeaders`. `tsaHeaders` as a
  function and `tsaFetch` (mutual TLS) need the request to be ours.
- **Identity assertions.** A c2pa-node credential holder must return a finished COSE_Sign1 whichever way the claim
  is signed, so `src/cose.ts` is needed for `identity` regardless.

If neither matters any more, set `directCoseHandling: false` in `src/signer.ts`, pass `tsaUrl` in the signer
config, return the raw signature from the callback, and run `npm run test:integration`.

Direct signing ties us to c2pa-rs's claim v2 signature format, which is why `@contentauth/c2pa-node` is pinned to
`~0.12.3`. If a c2pa-node upgrade breaks the integration tests, check that c2pa-rs changes to `sign.rs` /
`sigtst.rs` haven't drifted from what `src/cose.ts` builds.

## Caveats

- **Embedded TIFFs** carry the manifest in a trailing, manifest-only IFD
  ([c2pa-rs#1894](https://github.com/contentauth/c2pa-rs/issues/1894)). libvips/sharp (0.35) tolerates it and
  decodes every pyramid level, including from a stream, and the integration tests check that. Strict libtiff tools
  such as `tiffinfo` report `MissingRequired: ImageLength`.
- **Only C2PA claim v2** is supported, which is what c2pa-node's `Builder` produces.
- Only **es256** signing is wired up, for the claim and the identity signature alike.

## Development

```sh
npm test                  # unit tests (jest)
npm run test:integration  # real c2pa-node addon; the time-stamp test calls a live TSA
```

Set `C2PA_TEST_TSA_URL` to use a different TSA, or to an empty string to skip that test offline.

## License

[MIT](LICENSE)
