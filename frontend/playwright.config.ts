import { defineConfig } from "@playwright/test";

// The tests read a recording of real runs, so they need neither the lab nor Docker.
const recording = process.env.RECORDING ?? "recordings/demo";
const port = process.env.E2E_PORT ?? "8702"; // two parts of the tests can run side by side on two ports
export default defineConfig({
  testDir: "e2e", testMatch: "*.spec.ts", timeout: 60_000, workers: 1, reporter: [["list"]],
  use: { baseURL: `http://127.0.0.1:${port}`, viewport: { width: 1440, height: 900 } },
  webServer: { command: `uv run python scripts/serve_recording.py ${recording} ${port}`, cwd: "..", url: `http://127.0.0.1:${port}/api/lab`, reuseExistingServer: false },
});
