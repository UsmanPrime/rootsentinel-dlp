// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

const path = "../../../vite.config"; // outside src, so the type check does not follow it

async function input(value?: string): Promise<unknown> {
  vi.stubEnv("ROOTSENTINEL_ENTERPRISE_FRONTEND", value);
  const { default: config } = await import(/* @vite-ignore */ path);
  return config.build.rollupOptions?.input;
}

it.each(["true", "True", "TRUE"])("builds the workspace for %s", async (on) => {
  expect(await input(on)).toMatch(/enterprise\.html$/);
});

it.each([undefined, "false", "False"])(
  "builds the default pages for %s",
  async (off) => {
    expect(await input(off)).toBeUndefined();
  },
);

it.each(["", "1", "yes", "true "])("refuses to build for %j", async (bad) => {
  await expect(input(bad)).rejects.toThrow("ROOTSENTINEL_ENTERPRISE_FRONTEND");
});
