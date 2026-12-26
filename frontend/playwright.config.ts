import { defineConfig } from "@playwright/test";

// The tests read a recording of real runs, so they need neither the lab nor Docker.
const recording = process.env.RECORDING ?? "recordings/demo";
export default defineConfig({
  testDir: "e2e", testMatch: "*.spec.ts", timeout: 60_000, workers: 1, reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:8702", viewport: { width: 1440, height: 900 } },
  webServer: { command: `uv run python scripts/serve_recording.py ${recording} 8702`, cwd: "..", url: "http://127.0.0.1:8702/api/lab", reuseExistingServer: false },
});
