import * as namespace from "../../node_modules/zod/index.js";

// Bun's Vitest loader leaves the named `z` export undefined. Zod 4's package
// entry exports that name as a module namespace, and the loader drops it.
// The namespace itself has the schema builders (`z.string` is a function).
const schema = typeof namespace.string === "function" ? namespace : namespace.z;

export const z = schema;
export default schema;
export * from "../../node_modules/zod/index.js";
