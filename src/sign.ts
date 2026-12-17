import { randomUUID } from 'node:crypto';
import type { Action, BuilderIntent } from '@contentauth/c2pa-types';
import sharp from 'sharp';
import { loadC2paNode, type Builder, type C2paNodeModule } from './c2pa-node';
import { withIdentity, type IdentityOptions } from './identity';
import { addParentIngredient, type ParentAsset } from './ingredient';
import { createSigner, type SigningCredentials } from './signer';

export type SignAssetOptions = {
  /** The bytes being signed. */
  asset: Buffer;
  mimeType: string;
  /** The manifest's `dc:title`, a human-readable name for the asset. */
  title?: string;
  intent: BuilderIntent;
  /** Recorded in the claim's c2pa.actions assertion. */
  actions: Action[];
  /** The asset this one was derived from, if any. */
  parent?: ParentAsset;
  /**
   * `embedded` writes the manifest into the returned asset. `sidecar` leaves
   * the asset byte-for-byte unchanged and returns the manifest to store
   * alongside it (e.g. as `<asset>.c2pa`).
   */
  output: 'embedded' | 'sidecar';
  credentials: SigningCredentials;
  /**
   * Adds a CAWG identity assertion: a named actor's own signature over the
   * manifest's actions and its binding to the asset. Omit for C2PA alone.
   */
  identity?: IdentityOptions;
};

export type SignAssetResult = {
  /** The signed asset (`embedded`) or the unchanged input (`sidecar`). */
  asset: Buffer;
  /** The manifest store bytes. For `sidecar` output, this is the sidecar. */
  manifest: Buffer;
};

// c2pa-rs derives thumbnails by decoding the asset itself, which fails
// silently for JPEG-compressed (YCbCr) TIFFs among others, so always supply
// our own.
async function addThumbnail(builder: Builder, identifier: string, asset: Buffer) {
  const thumbnail = await sharp(asset)
    .resize({ width: 1024, height: 1024, fit: 'inside', withoutEnlargement: true })
    .jpeg({ quality: 80 })
    .toBuffer();
  await builder.addResource(identifier, { buffer: thumbnail, mimeType: 'image/jpeg' });
}

async function signerFor(c2pa: C2paNodeModule, credentials: SigningCredentials, identity?: IdentityOptions) {
  const claimSigner = createSigner(c2pa, credentials);
  return identity ? withIdentity(c2pa, claimSigner, identity) : claimSigner;
}

/** Builds and signs a C2PA manifest for `asset`. Throws on any failure. */
export async function signAsset(options: SignAssetOptions): Promise<SignAssetResult> {
  const { asset, mimeType, title, intent, actions, parent, output, credentials, identity } = options;
  const c2pa = await loadC2paNode();

  const thumbnailIdentifier = `urn:uuid:${randomUUID()}`;
  const builder = await c2pa.Builder.withJsonAsync({
    ...(title ? { title } : {}),
    thumbnail: { identifier: thumbnailIdentifier, format: 'image/jpeg' }
  });
  await addThumbnail(builder, thumbnailIdentifier, asset);
  builder.setIntent(intent);
  if (parent) await addParentIngredient(c2pa, builder, parent);
  builder.addAssertion('c2pa.actions', { actions }, 'Cbor');
  if (output === 'sidecar') builder.setNoEmbed(true);

  const destination: { buffer: Buffer | null } = { buffer: null };
  const manifest = await builder.signAsync(
    await signerFor(c2pa, credentials, identity),
    { buffer: asset, mimeType },
    destination
  );
  const signed = output === 'sidecar' ? asset : destination.buffer;
  if (!signed) throw new Error('C2PA signing produced no output');
  return { asset: signed, manifest };
}
