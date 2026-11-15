import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  fixture,
  jsonBody,
  SYNTHETIC_CANARY_TOKEN,
  sourceSample,
} from "./api";
import { errorMessage } from "./lib/errors";
afterEach(() => vi.unstubAllGlobals());
describe("HTTP boundary", () => {
  it("sends same-origin cookies and CSRF only in the request header", async () => {
    const fetcher = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ valid: true })));
    vi.stubGlobal("fetch", fetcher);
    expect(
      await api("/integrity/verify", jsonBody({ proof: {} }), "synthetic-csrf"),
    ).toEqual({ valid: true });
    const [path, init] = fetcher.mock.calls[0];
    expect(path).toBe("/api/v1/integrity/verify");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("X-CSRF-Token")).toBe(
      "synthetic-csrf",
    );
    expect(localStorage.length).toBe(0);
  });
  it.each([400, 403, 409, 413, 429, 503])(
    "does not expose arbitrary server error text (%s)",
    async (status) => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response(
            JSON.stringify({
              error: { code: "<script>private payload</script>" },
            }),
            { status },
          ),
        ),
      );
      try {
        await api("/scans");
        throw new Error("expected failure");
      } catch (error) {
        expect(error).toBeInstanceOf(ApiError);
        expect(errorMessage(error)).not.toContain("private payload");
      }
    },
  );
  it("clears authenticated state on 401 but not invalid-login errors", async () => {
    const listener = vi.fn();
    window.addEventListener("rootsentinel:session-expired", listener);
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockImplementation(() =>
          Promise.resolve(new Response("{}", { status: 401 })),
        ),
    );
    await expect(api("/auth/login")).rejects.toBeInstanceOf(ApiError);
    expect(listener).not.toHaveBeenCalled();
    await expect(api("/transfers")).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledOnce();
    window.removeEventListener("rootsentinel:session-expired", listener);
  });
  it("accepts empty logout responses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(null, { status: 204 })),
    );
    expect(await api("/auth/logout")).toBeUndefined();
  });
  it("keeps renamed fixtures byte-identical and uneven fixtures genuinely uneven", () => {
    expect(fixture("protected")).toEqual(fixture("renamed"));
    expect(fixture("odd").byteLength).toBe(2049);
    expect(fixture("empty").byteLength).toBe(0);
  });
  it("builds the synthetic canary sample byte for byte as the server's fixture", () => {
    // The same bytes as backend/app/canaries.synthetic_decoy() and fixtures/canary/synthetic-canary-v1.txt.
    const sample = fixture("canary");
    expect(sample.byteLength).toBe(202);
    expect(createHash("sha256").update(sample).digest("hex")).toBe(
      "49379e5d43af3a504d87dcc2906cf7b4d78e548abe11e774267d9e67988d537d",
    );
    expect(new TextDecoder().decode(sample)).toContain(
      `Reference: ${SYNTHETIC_CANARY_TOKEN}\n`,
    );
    // Same format as the server's tokens: RSC1- and 26 base32 characters.
    expect(SYNTHETIC_CANARY_TOKEN).toMatch(/^RSC1-[A-Z2-7]{26}$/);
  });
  it("builds the source sample byte for byte as the server's seed asset", () => {
    // The same constant as SOURCE_SAMPLE_SHA256 in backend/app/synthetic.py.
    const source = fixture("source");
    expect(source.byteLength).toBe(6954);
    expect(createHash("sha256").update(source).digest("hex")).toBe(
      "80d5bd83e3aedc3f3c183f950d7e8233b13c511bb0e1202080cde6747713939e",
    );
    expect(fixture("source_shifted").byteLength).toBe(6955);
    expect(fixture("source_shifted").slice(1)).toEqual(source);
    const inserted = new TextDecoder().decode(fixture("source_inserted"));
    expect(inserted.length).toBe(6954 + 16);
    expect(inserted.replace("# inserted line\n", "")).toBe(sourceSample());
    expect(inserted.indexOf("# inserted line\n")).toBeLessThan(1024);
  });
});
