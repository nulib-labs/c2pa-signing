import type { Builder, C2paNodeModule } from './c2pa-node';

export type ParentAsset = {
  /** The parent's bytes. */
  asset: Buffer;
  mimeType: string;
  /** The parent's sidecar (detached) manifest store, if it has one. */
  manifest?: Buffer;
  /** Ingredient title to use when the parent's manifest doesn't supply one. */
  title?: string;
};

const PARENT_MANIFEST_RESOURCE = 'parent-manifest';

async function readParent(c2pa: C2paNodeModule, parent: ParentAsset) {
  const asset = { buffer: parent.asset, mimeType: parent.mimeType };
  return parent.manifest
    ? c2pa.Reader.fromManifestDataAndAsset(parent.manifest, asset)
    : c2pa.Reader.fromAsset(asset);
}

type ParentManifest = ReturnType<InstanceType<C2paNodeModule['Reader']>['getActive']>;

function ingredientFor(manifest: ParentManifest | undefined, parent: ParentAsset): Record<string, unknown> {
  const { title, format, instance_id } = manifest ?? {};
  const ingredient: Record<string, unknown> = {
    title: title || parent.title,
    format: format || parent.mimeType,
    relationship: 'parentOf'
  };
  // A manifest read back from an asset commonly reports instance_id as "".
  // Passing that through gives the ingredient an empty effective id, which
  // drops it from the builder's ingredient map -- losing the parentOf link and
  // failing the sign with "Must have ParentOf ingredient for an Edit or Update
  // intent". Omit it and let c2pa mint one.
  if (instance_id) ingredient.instance_id = instance_id;
  return ingredient;
}

/**
 * Adds `parent` to `builder` as its parentOf ingredient, carrying forward the
 * parent's full provenance chain whether that lives embedded in the parent or
 * in a sidecar manifest.
 *
 * The ingredient is built by hand rather than with addIngredientFromReader().
 * That helper delegates to Rust Ingredient::to_ingredient(), which promotes the
 * *reader's own first ingredient* instead of the reader's asset. For a source
 * with no provenance of its own it throws IngredientNotFound, but for a source
 * that already carries an ingredient it silently succeeds and attaches the
 * grandparent -- so a derivative of an already-derived image loses a whole
 * generation, with no error and a manifest that still validates.
 */
export async function addParentIngredient(c2pa: C2paNodeModule, builder: Builder, parent: ParentAsset) {
  const reader = await readParent(c2pa, parent);
  const ingredient = ingredientFor(reader?.getActive(), parent);

  // An embedded manifest store is found by c2pa in the parent's own bytes
  // (passed below). A sidecar one isn't, so attach it explicitly. c2pa-rs
  // 0.91 rejects manifest_data without validation_results ("Ingredient v3
  // activeManifest requires validationResults to be present"), so pass the
  // parent's, as validated when we read it.
  if (parent.manifest && reader) {
    await builder.addResource(PARENT_MANIFEST_RESOURCE, {
      buffer: parent.manifest,
      mimeType: 'application/c2pa'
    });
    ingredient.manifest_data = { identifier: PARENT_MANIFEST_RESOURCE, format: 'application/c2pa' };
    ingredient.validation_results = reader.json().validation_results;
  }

  await builder.addIngredient(JSON.stringify(ingredient), {
    buffer: parent.asset,
    mimeType: parent.mimeType
  });
}
