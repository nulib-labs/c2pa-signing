// @contentauth/c2pa-node is a peer dependency: it bundles a native addon, is
// ESM-only, and consumers pin and ship it themselves (node-iiif as an optional
// dependency, Meadow's lambda alongside the downloaded binary). It's imported
// lazily so this package can be loaded -- and its pure COSE/TSA helpers used --
// without it.
export type C2paNodeModule = typeof import('@contentauth/c2pa-node');
export type Builder = InstanceType<C2paNodeModule['Builder']>;

let c2paNode: Promise<C2paNodeModule> | undefined;

export function loadC2paNode(): Promise<C2paNodeModule> {
  if (!c2paNode) {
    c2paNode = import('@contentauth/c2pa-node').catch((err) => {
      c2paNode = undefined; // allow a later retry, e.g. after C2PA_LIBRARY_PATH is set
      throw new Error(`@contentauth/c2pa-node is not available (${err.message})`);
    });
  }
  return c2paNode;
}
