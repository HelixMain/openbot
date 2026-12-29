import { fileURLToPath } from "node:url";
import solidPlugin from "@solidjs/vite-plugin";
import { configDefaults, defineConfig } from "vitest/config";
import { DOM_TESTS, EXCLUDED_TESTS, FULL_RUN_INPUTS, NODE_TESTS, RENDERER_TESTS } from "./tools/vitest/test-files";

const TEST_TIMEOUT_MS = 20_000;

const zodNamedExport = fileURLToPath(new URL("./tools/vitest/zod-named-export.ts", import.meta.url));

export default defineConfig({
  plugins: [solidPlugin()],
  resolve: {
    alias: {
      zod: zodNamedExport,
    },
  },
  test: {
    execArgv: ["--disable-warning=ExperimentalWarning"],
    restoreMocks: true,
    vmMemoryLimit: "1GiB",
    globalSetup: ["./tools/vitest/work-slot-global-setup.ts"],
    forceRerunTriggers: process.env.CI ? FULL_RUN_INPUTS : [],
    onConsoleLog(log) {
      if (log.includes("[STRICT_READ_UNTRACKED]")) return false;
    },
    projects: [
      {
        extends: true,
        test: {
          name: "node",
          environment: "node",
          testTimeout: TEST_TIMEOUT_MS,
          setupFiles: ["./tools/vitest/hermetic-setup.ts"],
          include: NODE_TESTS,
          exclude: [...configDefaults.exclude, ...DOM_TESTS],
        },
      },
      {
        extends: true,
        test: {
          name: "renderer",
          pool: "vmThreads",
          environment: "jsdom",
          testTimeout: TEST_TIMEOUT_MS,
          include: [...RENDERER_TESTS, ...DOM_TESTS],
          globalSetup: ["./tools/vitest/hermetic-global-setup.ts"],
          setupFiles: ["./tools/vitest/hermetic-setup.ts", "./src/renderer/src/setupTests.ts"],
        },
      },
    ],
    exclude: [...configDefaults.exclude, ...EXCLUDED_TESTS],
  },
});
