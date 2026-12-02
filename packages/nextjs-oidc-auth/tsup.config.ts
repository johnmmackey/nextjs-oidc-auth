import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["cjs", "esm"],
  dts: true,
  external: ["server-only", "next"],
  // Bundle @johnmmackey/oidc-core into this package's dist.
  //
  // Workaround for a core packaging gap: oidc-core's package.json
  // `exports` map declares only an "import" condition, so a CommonJS
  // consumer cannot require() it (ERR_PACKAGE_PATH_NOT_EXPORTED).
  // Bundling keeps the adapter's dual CJS/ESM output working unchanged.
  // Remove this once oidc-core's exports gain a "default"/"require"
  // condition.
  noExternal: ["@johnmmackey/oidc-core"],
});
