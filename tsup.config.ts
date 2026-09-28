import { defineConfig } from 'tsup';

export default defineConfig({
  format: ['cjs', 'esm'],
  entry: ['src/index.ts'],
  dts: true,
  sourcemap: true,
  clean: true,
  // c2pa-node is ESM-only and loads a native addon; it must stay a lazy,
  // external import() in both builds.
  external: ['@contentauth/c2pa-node', 'sharp']
});
