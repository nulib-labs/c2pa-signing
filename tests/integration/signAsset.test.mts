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
import sharp from 'sharp';
import { signAsset, type ParentAsset, type SignAssetOptions } from '../../src/index.ts';
import { loadFixtureSigningPair, type SigningPair } from './fixtureCert.mts';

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

const codes = (entries: { code: string }[]) => entries.map((entry) => entry.code);

describe('signAsset', () => {
  let c2pa: C2paNodeModule;
  let pair: SigningPair;

  before(async () => {
    c2pa = await import('@contentauth/c2pa-node');
    pair = await loadFixtureSigningPair();
  });

  const sign = (options: Omit<SignAssetOptions, 'credentials'>, tsaUrl?: string) =>
    signAsset({ ...options, credentials: { ...pair, tsaUrl } });

  const original = (asset: Buffer, mimeType: string, output: SignAssetOptions['output']) =>
    sign({
      asset,
      mimeType,
      intent: { create: CAPTURE },
      actions: [{ action: 'c2pa.created', digitalSourceType: CAPTURE, softwareAgent: 'test' }],
      output
    });

  const derive = (asset: Buffer, mimeType: string, parent: ParentAsset, tsaUrl?: string) =>
    sign({
      asset,
      mimeType,
      intent: 'edit',
      actions: [{ action: 'c2pa.transcoded', softwareAgent: 'test' }],
      parent,
      output: 'embedded'
    }, tsaUrl);

  async function storeOf(asset: Buffer, mimeType: string, manifest?: Buffer) {
    const source = { buffer: asset, mimeType };
    const reader = manifest
      ? await c2pa.Reader.fromManifestDataAndAsset(manifest, source)
      : await c2pa.Reader.fromAsset(source);
    assert.ok(reader, 'asset has no manifest');
    const store = reader.json();
    return { store, active: store.manifests![store.active_manifest!]!, results: store.validation_results!.activeManifest! };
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
  });

  describe('Meadow pyramid: sidecar-signed master -> embedded pyramid TIFF', () => {
    let master: Buffer;
    let masterManifest: Buffer;
    let pyramid: Buffer;

    before(async () => {
      master = await sharp(await jpeg(1200, 160)).tiff({ compression: 'jpeg', quality: 90 }).toBuffer();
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
      assert.equal(pages, 4, 'the manifest IFD must not be counted as an image page');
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
