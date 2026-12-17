/**
 * Integration tests: signAsset() against the real @contentauth/c2pa-node addon.
 *
 * Direct COSE signing skips c2pa-rs's own post-sign verification, and the
 * provenance-chain behavior is exactly what mocks can't show, so everything
 * here is proven by reading the signed result back.
 *
 * The time-stamp test talks to a live TSA. Override it with C2PA_TEST_TSA_URL,
 * or set that to an empty string to skip it offline.
 */
import { before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import sharp, { type Metadata } from 'sharp';
import { signAsset, type ParentAsset, type SignAssetOptions } from '../../src/index.ts';
import { generateSigningPair, loadFixtureSigningPair, type SigningPair } from './fixtureCert.mts';

type C2paNodeModule = typeof import('@contentauth/c2pa-node');

const JPEG = 'image/jpeg';
const TIFF = 'image/tiff';
const CAPTURE = 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture';
const TSA_URL = process.env.C2PA_TEST_TSA_URL ?? 'http://timestamp.digicert.com';
// The fixture cert has no trust anchor; that's the one expected failure.
const EXPECTED_FAILURES = ['signingCredential.untrusted'];

const jpeg = (size: number, r: number) =>
  sharp({ create: { width: size, height: size, channels: 3, background: { r, g: 90, b: 140 } } }).jpeg().toBuffer();
const pyramidTiff = (source: Buffer) =>
  sharp(source)
    .tiff({ compression: 'jpeg', quality: 75, tile: true, tileWidth: 256, tileHeight: 256, pyramid: true })
    .toBuffer();

const image = (width: number, height: number, r: number) =>
  sharp({ create: { width, height, channels: 3, background: { r, g: 90, b: 140 } } }).jpeg().toBuffer();

const codes = (entries: { code: string }[]) => entries.map((entry) => entry.code);

type Reader = NonNullable<Awaited<ReturnType<C2paNodeModule['Reader']['fromAsset']>>>;

/**
 * Pulls the thumbnail resource `identifier` out of `reader` and checks it is
 * a real picture of `source`: a decodable JPEG, fit within 1024px with the
 * source's aspect ratio, and the source's color (test images are solid fills,
 * so a thumbnail of anything else -- or a blank one -- fails).
 */
async function assertThumbnailOf(reader: Reader, identifier: string | undefined, source: Buffer) {
  assert.ok(identifier, 'manifest has no thumbnail');
  const { buffer } = (await reader.resourceToAsset(identifier, { buffer: null })) as { buffer: Buffer | null };
  assert.ok(buffer?.length, `thumbnail ${identifier} has no data`);

  const [thumb, original] = await Promise.all([sharp(buffer).metadata(), sharp(source).metadata()]);
  assert.equal(thumb.format, 'jpeg');
  assert.ok(Math.max(thumb.width!, thumb.height!) <= 1024, `thumbnail is ${thumb.width}x${thumb.height}`);
  const aspect = (m: Metadata) => m.width! / m.height!;
  assert.ok(Math.abs(aspect(thumb) - aspect(original)) < 0.01, 'thumbnail must keep the aspect ratio');

  const [thumbStats, sourceStats] = await Promise.all([sharp(buffer).stats(), sharp(source).stats()]);
  thumbStats.channels.slice(0, 3).forEach((channel, i) => {
    assert.ok(Math.abs(channel.mean - sourceStats.channels[i]!.mean) < 8, `thumbnail channel ${i} doesn't match the source`);
  });
  return thumb;
}

describe('signAsset', () => {
  let c2pa: C2paNodeModule;
  let pair: SigningPair;

  before(async () => {
    c2pa = await import('@contentauth/c2pa-node');
    pair = await loadFixtureSigningPair();
  });

  const sign = (options: Omit<SignAssetOptions, 'credentials'>, tsaUrl?: string) =>
    signAsset({ ...options, credentials: { ...pair, tsaUrl } });

  const original = (asset: Buffer, mimeType: string, output: SignAssetOptions['output'], tsaUrl?: string) =>
    sign({
      asset,
      mimeType,
      intent: { create: CAPTURE },
      actions: [{ action: 'c2pa.created', digitalSourceType: CAPTURE, softwareAgent: 'test' }],
      output
    }, tsaUrl);

  const derive = (asset: Buffer, mimeType: string, parent: ParentAsset, tsaUrl?: string) =>
    sign({
      asset,
      mimeType,
      intent: 'edit',
      actions: [{ action: 'c2pa.transcoded', softwareAgent: 'test' }],
      parent,
      output: 'embedded'
    }, tsaUrl);

  const titleless = (asset: Buffer): Omit<SignAssetOptions, 'credentials'> => ({
    asset,
    mimeType: JPEG,
    intent: { create: CAPTURE },
    actions: [{ action: 'c2pa.created', digitalSourceType: CAPTURE, softwareAgent: 'test' }],
    output: 'embedded'
  });

  async function storeOf(asset: Buffer, mimeType: string, manifest?: Buffer) {
    const source = { buffer: asset, mimeType };
    const reader = manifest
      ? await c2pa.Reader.fromManifestDataAndAsset(manifest, source)
      : await c2pa.Reader.fromAsset(source);
    assert.ok(reader, 'asset has no manifest');
    const store = reader.json();
    return { reader, store, active: store.manifests![store.active_manifest!]!, results: store.validation_results!.activeManifest! };
  }

  describe('embedded output', () => {
    it('inherits the full chain from an already-derived parent, pointing at the immediate parent', async () => {
      const gen1 = (await original(await jpeg(600, 10), JPEG, 'embedded')).asset;
      const gen2 = (await derive(await jpeg(300, 120), JPEG, { asset: gen1, mimeType: JPEG })).asset;
      const gen2Label = (await storeOf(gen2, JPEG)).store.active_manifest;

      const { store, active } = await storeOf(
        (await derive(await jpeg(150, 200), JPEG, { asset: gen2, mimeType: JPEG })).asset,
        JPEG
      );

      assert.equal(Object.keys(store.manifests ?? {}).length, 3, 'all three generations must be in the store');
      assert.equal(active.ingredients![0].active_manifest, gen2Label, 'must chain to gen2, not skip to gen1');
      assert.equal(store.validation_state, 'Valid');
    });

    it('signs a derivative of an unsigned parent without inventing provenance', async () => {
      const { store, active } = await storeOf(
        (await derive(await jpeg(160, 70), JPEG, { asset: await jpeg(320, 70), mimeType: JPEG, title: 'raw.jpg' })).asset,
        JPEG
      );

      assert.equal(Object.keys(store.manifests ?? {}).length, 1);
      assert.equal(active.ingredients![0].title, 'raw.jpg');
      assert.equal(active.ingredients![0].active_manifest, undefined);
    });

    it('embeds a thumbnail of the signed image, scaled down to fit 1024px', async () => {
      const derived = await image(1600, 900, 220);
      const { reader, active } = await storeOf(
        (await derive(derived, JPEG, { asset: await image(400, 225, 220), mimeType: JPEG })).asset,
        JPEG
      );
      const thumb = await assertThumbnailOf(reader, active.thumbnail?.identifier, derived);
      assert.deepEqual([thumb.width, thumb.height], [1024, 576]);
    });

    it('embeds a validated RFC 3161 time-stamp', { skip: !TSA_URL && 'C2PA_TEST_TSA_URL is empty' }, async () => {
      const parent = { asset: await jpeg(320, 30), mimeType: JPEG };
      const { store, active, results } = await storeOf((await derive(await jpeg(160, 30), JPEG, parent, TSA_URL)).asset, JPEG);

      assert.equal(store.validation_state, 'Valid');
      assert.deepEqual(codes(results.failure), EXPECTED_FAILURES);
      assert.ok(codes(results.success).includes('timeStamp.validated'), `no timeStamp.validated in ${codes(results.success)}`);
      assert.ok(active.signature_info?.time, 'signature_info.time must come from the time-stamp');
    });

    it('omits the time-stamp when no TSA is configured', async () => {
      const { active, results } = await storeOf(
        (await derive(await jpeg(160, 50), JPEG, { asset: await jpeg(320, 50), mimeType: JPEG })).asset,
        JPEG
      );
      assert.equal(active.signature_info?.time, undefined);
      assert.ok(codes(results.success).includes('assertion.dataHash.match'), 'padding must match reserveSize');
    });
  });

  describe('title', () => {
    it('records the title in the manifest', async () => {
      const { active } = await storeOf(
        (await sign({ ...titleless(await jpeg(160, 110)), title: 'Cat on a Blue Couch' })).asset,
        JPEG
      );
      assert.equal(active.title, 'Cat on a Blue Couch');
    });

    it('carries the parent manifest title into the ingredient', async () => {
      const parent = (await sign({ ...titleless(await jpeg(320, 130)), title: 'Original master' })).asset;
      const { active } = await storeOf((await derive(await jpeg(160, 130), JPEG, { asset: parent, mimeType: JPEG })).asset, JPEG);
      assert.equal(active.ingredients![0].title, 'Original master');
    });

    it('leaves the title unset when none is given', async () => {
      const { active } = await storeOf((await sign(titleless(await jpeg(160, 140)))).asset, JPEG);
      assert.equal(active.title, undefined);
    });
  });

  describe('sidecar output', () => {
    it('leaves the asset byte-for-byte unchanged and validates with the returned manifest', async () => {
      const master = await sharp(await jpeg(800, 90)).tiff({ compression: 'jpeg', quality: 90 }).toBuffer();
      const { asset, manifest } = await original(master, TIFF, 'sidecar');

      assert.ok(asset.equals(master), 'sidecar signing must not modify the asset');
      assert.equal(await c2pa.Reader.fromAsset({ buffer: asset, mimeType: TIFF }), null, 'nothing embedded');
      const { store, results } = await storeOf(asset, TIFF, manifest);
      assert.equal(store.validation_state, 'Valid');
      assert.deepEqual(codes(results.failure), EXPECTED_FAILURES);
    });

    it('carries a real thumbnail of a JPEG-compressed TIFF', async () => {
      // c2pa-rs can't decode YCbCr TIFFs to make its own thumbnail, so this
      // proves ours is the one that made it into the sidecar.
      const master = await sharp(await image(900, 600, 40)).tiff({ compression: 'jpeg', quality: 90 }).toBuffer();
      const { manifest } = await original(master, TIFF, 'sidecar');

      const { reader, active } = await storeOf(master, TIFF, manifest);
      const thumb = await assertThumbnailOf(reader, active.thumbnail?.identifier, master);
      assert.deepEqual([thumb.width, thumb.height], [900, 600], 'smaller images are not enlarged');
    });

    it('carries a validated RFC 3161 time-stamp', { skip: !TSA_URL && 'C2PA_TEST_TSA_URL is empty' }, async () => {
      const master = await sharp(await image(640, 480, 60)).tiff({ compression: 'jpeg', quality: 90 }).toBuffer();
      const { asset, manifest } = await original(master, TIFF, 'sidecar', TSA_URL);

      assert.ok(asset.equals(master), 'time-stamping must not touch the asset either');
      const { store, active, results } = await storeOf(asset, TIFF, manifest);
      assert.equal(store.validation_state, 'Valid');
      assert.deepEqual(codes(results.failure), EXPECTED_FAILURES);
      assert.ok(codes(results.success).includes('timeStamp.validated'), `no timeStamp.validated in ${codes(results.success)}`);
      assert.ok(active.signature_info?.time, 'signature_info.time must come from the time-stamp');
    });
  });

  describe('CAWG identity assertion', () => {
    // The fixture cert stands in for the identity credential too, so it is
    // untrusted in both roles.
    const EXPECTED_IDENTITY_FAILURES = [...EXPECTED_FAILURES, 'cawg.x509.credential.untrusted'];
    const withIdentity = (asset: Buffer, mimeType: string, output: SignAssetOptions['output'], tsaUrl?: string) =>
      signAsset({
        asset,
        mimeType,
        intent: { create: CAPTURE },
        actions: [{ action: 'c2pa.created', digitalSourceType: CAPTURE, softwareAgent: 'test' }],
        output,
        credentials: { ...pair, tsaUrl },
        identity: { credentials: { ...pair, tsaUrl }, roles: ['cawg.publisher'] }
      });

    type IdentityAssertion = {
      signer_payload: { referenced_assertions: { url: string }[]; sig_type: string; role?: string[] };
      signature_info: { common_name?: string };
    };
    const identityOf = (active: { assertions?: { label: string; data: unknown }[] }) =>
      active.assertions!.find(({ label }) => label === 'cawg.identity')?.data as IdentityAssertion | undefined;

    function assertValidIdentity(active: Parameters<typeof identityOf>[0], results: { success: { code: string }[]; failure: { code: string }[] }) {
      assert.deepEqual(codes(results.failure).sort(), [...EXPECTED_IDENTITY_FAILURES].sort());
      for (const code of ['cawg.x509.signature.validated', 'cawg.identity.well-formed']) {
        assert.ok(codes(results.success).includes(code), `no ${code} in ${codes(results.success)}`);
      }
      const identity = identityOf(active);
      assert.ok(identity, 'manifest has no cawg.identity assertion');
      assert.equal(identity.signer_payload.sig_type, 'cawg.x509.cose');
      assert.deepEqual(identity.signer_payload.role, ['cawg.publisher']);
      assert.deepEqual(
        identity.signer_payload.referenced_assertions.map(({ url }) => url.split('/').pop()).sort(),
        ['c2pa.actions.v2', 'c2pa.hash.data'],
        'identity must cover the actions and the hard binding to the asset'
      );
      assert.ok(identity.signature_info.common_name, 'identity signature names no signer');
    }

    it('embeds a validated identity assertion over the actions and the asset binding', async () => {
      const { store, active, results } = await storeOf((await withIdentity(await jpeg(200, 40), JPEG, 'embedded')).asset, JPEG);
      assertValidIdentity(active, results);
      assert.equal(store.validation_state, 'Valid');
    });

    it('carries a validated identity assertion in a sidecar manifest', async () => {
      const source = await pyramidTiff(await jpeg(400, 60));
      const { asset, manifest } = await withIdentity(source, TIFF, 'sidecar');
      assert.ok(asset.equals(source), 'sidecar output must not modify the asset');
      const { active, results } = await storeOf(asset, TIFF, manifest);
      assertValidIdentity(active, results);
    });

    it('keeps the claim time-stamp, and validates with a time-stamped identity signature',
      { skip: !TSA_URL && 'C2PA_TEST_TSA_URL is empty' }, async () => {
        const { active, results } = await storeOf((await withIdentity(await jpeg(200, 80), JPEG, 'embedded', TSA_URL)).asset, JPEG);
        assertValidIdentity(active, results);
        assert.ok(codes(results.success).includes('timeStamp.validated'), `no timeStamp.validated in ${codes(results.success)}`);
        assert.ok(active.signature_info?.time, 'claim signature has no time-stamp');
      });

    it('signs the identity with a different credential from the claim', async () => {
      const identityPair = await generateSigningPair('Test Publisher');
      const { asset } = await signAsset({
        asset: await jpeg(200, 90),
        mimeType: JPEG,
        intent: { create: CAPTURE },
        actions: [{ action: 'c2pa.created', digitalSourceType: CAPTURE, softwareAgent: 'test' }],
        output: 'embedded',
        credentials: pair,
        identity: { credentials: identityPair, roles: ['cawg.publisher'] }
      });

      const { store, active, results } = await storeOf(asset, JPEG);
      assertValidIdentity(active, results);
      assert.equal(store.validation_state, 'Valid');
      assert.equal(identityOf(active)!.signature_info.common_name, 'Test Publisher');
      assert.equal(active.signature_info?.common_name, 'C2PA Signer', 'the claim must still be signed by the claim credential');
    });

    it('adds no identity assertion unless asked', async () => {
      const { active } = await storeOf((await original(await jpeg(200, 100), JPEG, 'embedded')).asset, JPEG);
      assert.equal(identityOf(active), undefined);
    });
  });

  describe('Meadow pyramid: sidecar-signed master -> embedded pyramid TIFF', () => {
    let master: Buffer;
    let masterManifest: Buffer;
    let pyramid: Buffer;

    before(async () => {
      master = await sharp(await image(1600, 1200, 160)).tiff({ compression: 'jpeg', quality: 90 }).toBuffer();
      masterManifest = (await original(master, TIFF, 'sidecar')).manifest;
      pyramid = (await derive(await pyramidTiff(master), TIFF, { asset: master, mimeType: TIFF, manifest: masterManifest })).asset;
    });

    it('chains to the master through its sidecar manifest, with a validated ingredient', async () => {
      const masterLabel = (await storeOf(master, TIFF, masterManifest)).store.active_manifest;
      const { store, active } = await storeOf(pyramid, TIFF);

      assert.equal(Object.keys(store.manifests ?? {}).length, 2);
      const ingredient = active.ingredients![0];
      assert.equal(ingredient.relationship, 'parentOf');
      assert.equal(ingredient.active_manifest, masterLabel);
      assert.deepEqual(codes(ingredient.validation_results!.activeManifest!.failure), EXPECTED_FAILURES);
      assert.equal(store.validation_state, 'Valid');
    });

    it("gives the pyramid its own thumbnail and the ingredient the master's", async () => {
      const masterLabel = (await storeOf(master, TIFF, masterManifest)).store.active_manifest!;
      const { reader, active } = await storeOf(pyramid, TIFF);

      const thumb = await assertThumbnailOf(reader, active.thumbnail?.identifier, pyramid);
      assert.deepEqual([thumb.width, thumb.height], [1024, 768]);

      // c2pa-rs either points the ingredient's thumbnail into the master's own
      // claim or stores a copy as c2pa.thumbnail.ingredient in the pyramid's
      // claim -- both have been observed for sidecar parents (the latter with
      // these synthetic TIFFs, the former with a real Photoshop-produced one).
      // Either way it must be a real picture of the master.
      const ingredientThumbnail = active.ingredients![0].thumbnail?.identifier;
      assert.ok(
        [masterLabel, active.label!].some((label) => ingredientThumbnail?.includes(label)),
        `unexpected ingredient thumbnail ${ingredientThumbnail}`
      );
      await assertThumbnailOf(reader, ingredientThumbnail, master);
    });

    it('carries the chain forward to a JPEG derived from the pyramid', async () => {
      const { store } = await storeOf(
        (await derive(await jpeg(200, 20), JPEG, { asset: pyramid, mimeType: TIFF })).asset,
        JPEG
      );
      assert.equal(Object.keys(store.manifests ?? {}).length, 3, 'master, pyramid, and derivative');
      assert.equal(store.validation_state, 'Valid');
    });

    it('produces a pyramid whose every level sharp can decode from a stream (c2pa-rs#1894)', async () => {
      // c2pa-rs chains a manifest-only IFD after the image pages, which strict
      // libtiff readers (e.g. tiffinfo) reject. libvips tolerates it as long as
      // it doesn't count the manifest as a page -- the IIIF server reads
      // pyramid levels by page, from a stream, so check each one.
      const { pages } = await sharp(pyramid).metadata();
      assert.equal(pages, 4, 'the manifest IFD must not be counted as an image page'); // 1600, 800, 400, 200
      for (let page = 0; page < pages!; page++) {
        const decoded = await Promise.race([
          new Promise<Buffer>((resolve, reject) => {
            const pipeline = sharp({ page, sequentialRead: true }).resize(32).png();
            pipeline.toBuffer().then(resolve, reject);
            Readable.from([pyramid]).pipe(pipeline);
          }),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`streamed decode of page ${page} hung`)), 10_000))
        ]);
        assert.ok(decoded.length > 0);
      }
    });
  });
});
