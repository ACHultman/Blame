// The built engine, as the parity tests import it. Types come from the source it was built from.
declare module "*/.build/engine.mjs" {
  export * from "../../src/parity-entry.js";
}
