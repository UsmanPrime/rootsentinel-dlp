import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  fixture,
  gatewayFixture,
  jsonBody,
  mimeBase64,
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
    expect(fixture("protected").byteLength).toBe(8192);
    expect(
      createHash("sha256").update(fixture("protected")).digest("hex"),
    ).toBe("1b329c7adc4531cda13b42ce9981c2ae1e247e1618dde3c28baa94888e99b31d");
    expect(fixture("odd").byteLength).toBe(2049);
    expect(fixture("empty").byteLength).toBe(0);
  });
  it("uses registered marker bytes for the gateway and retains the teaching copies", () => {
    const marker = gatewayFixture("protected");
    expect(marker.byteLength).toBe(2560);
    expect(createHash("sha256").update(marker).digest("hex")).toBe(
      "514e87ddc847ecd1ca779d0ccbb2e7cd85cafe0aaa1d59d7e0a8101b9d8bfb64",
    );
    expect(gatewayFixture("renamed")).toEqual(marker);
    expect(gatewayFixture("partial")).toEqual(marker.slice(0, 2048));
    expect(gatewayFixture("modified")[0]).toBe(33);
    expect(gatewayFixture("modified").slice(1)).toEqual(marker.slice(1));
    expect(gatewayFixture("shifted")[0]).toBe(33);
    expect(gatewayFixture("shifted").slice(1)).toEqual(marker);
    expect(gatewayFixture("teaching_renamed")).toEqual(fixture("protected"));
    expect(gatewayFixture("teaching_partial")).toEqual(fixture("partial"));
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
  it("builds the encoded fixtures byte for byte as fixtures/base64 and the server's generator", () => {
    // scripts/base64_fixtures.py: base64 wrapped at 76 characters with LF. The first is the visitor fixture file.
    const source = fixture("source_base64");
    expect(source.byteLength).toBe(9394);
    expect(createHash("sha256").update(source).digest("hex")).toBe(
      "4fd0f27e7bcd2422a338f51d971246c80100db98f6de67734e227520ac974391",
    );
    const canary = fixture("canary_base64");
    expect(canary.byteLength).toBe(276);
    expect(createHash("sha256").update(canary).digest("hex")).toBe(
      "d972ac2425361adb5085fa1b0d617da8cbadc0ed1692c9907b6ac8749cf9e837",
    );
    // Decoding gives back the plain fixtures, and no token appears in the encoded text.
    expect(
      Buffer.from(new TextDecoder().decode(canary), "base64").equals(
        Buffer.from(fixture("canary")),
      ),
    ).toBe(true);
    expect(new TextDecoder().decode(canary)).not.toContain(
      SYNTHETIC_CANARY_TOKEN,
    );
    expect(mimeBase64("A".repeat(57))).toBe("QUFB".repeat(19) + "\n");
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
