export class ApiError extends Error {
  constructor(
    public code: string,
    public status: number,
  ) {
    super(code);
  }
}

export async function request(
  path: string,
  options: RequestInit = {},
  csrf?: string,
): Promise<Response> {
  const headers = new Headers(options.headers);
  if (csrf) headers.set("X-CSRF-Token", csrf);
  const response = await fetch(`/api/v1${path}`, {
    ...options,
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    if (response.status === 401 && path !== "/auth/login")
      window.dispatchEvent(new Event("rootsentinel:session-expired"));
    const code =
      typeof body?.error?.code === "string" &&
      /^[A-Z_]{1,64}$/.test(body.error.code)
        ? body.error.code
        : "REQUEST_FAILED";
    throw new ApiError(code, response.status);
  }
  return response;
}

export async function api<T>(
  path: string,
  options: RequestInit = {},
  csrf?: string,
): Promise<T> {
  const response = await request(path, options, csrf);
  return response.status === 204
    ? (undefined as T)
    : (response.json() as Promise<T>);
}

export function jsonBody(body: unknown): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

/**
 * Source-shaped synthetic text with enough variety for content-defined chunking. The same bytes as
 * `app.synthetic.source_sample()` on the server (the hosted seed "synthetic-source-sample"); a test on each
 * side pins one SHA-256, so the two generators cannot drift apart.
 */
export function sourceSample(): string {
  const lines = [
    "# SYNTHETIC RootSentinel demo source sample: pricing/quote_engine.py\n",
    "# Generated deterministically. Not real intellectual property.\n",
  ];
  let state = 0x52535344;
  const word = () => {
    state = (state ^ (state << 13)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ (state << 5)) >>> 0;
    return state.toString(16).padStart(8, "0");
  };
  for (let step = 0; step < 56; step++) {
    const [rule, factor, offset, modulus] = [word(), word(), word(), word()];
    lines.push(
      `\ndef quote_engine_step_${step}(value):\n    # synthetic rule ${rule}\n` +
        `    return (value * 0x${factor} + 0x${offset}) % 0x${modulus}\n`,
    );
  }
  return lines.join("");
}

/**
 * The synthetic canary sample: the same bytes as `app.canaries.synthetic_decoy()` and fixtures/canary/
 * synthetic-canary-v1.txt. The token is public test data, registered on the server as the synthetic canary that
 * visitor scans match. A test pins the SHA-256 of these bytes, as for the source sample.
 */
export const SYNTHETIC_CANARY_TOKEN = "RSC1-JI5F6XUJIFQDG4KSGQCXWEFMIY";
export function canarySample(): string {
  return (
    "SYNTHETIC RootSentinel canary sample. Not a real document.\n" +
    "Vendor reconciliation worksheet, internal use only (synthetic).\n" +
    `Reference: ${SYNTHETIC_CANARY_TOKEN}\n` +
    "End of the synthetic canary sample.\n"
  );
}

/**
 * Base64 of an ASCII text, wrapped at 76 characters with LF and a final LF: the same bytes as the generator's
 * `wrapped` function in scripts/base64_fixtures.py, which writes fixtures/base64/. A test on each side pins the
 * SHA-256.
 */
export function mimeBase64(text: string): string {
  return (btoa(text).match(/.{1,76}/g) ?? []).join("\n") + "\n";
}

/** Synthetic byte fixtures only; all fingerprints and decisions come from the server. */
export function fixture(name: string): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const blocks = Array.from({ length: 8 }, (_, i) => {
    const line = `# synthetic RootSentinel fixture block ${i}; no proprietary source\n`;
    return line.repeat(Math.floor(1024 / line.length) + 1).slice(0, 1024);
  });
  const protectedText = blocks.join("");
  const source = sourceSample();
  const header = source.indexOf("\n\n") + 1;
  const fixtures: Record<string, string> = {
    source,
    canary: canarySample(),
    source_base64: mimeBase64(source),
    canary_base64: mimeBase64(canarySample()),
    source_shifted: "!" + source,
    source_inserted:
      source.slice(0, header) + "# inserted line\n" + source.slice(header),
    protected: protectedText,
    renamed: protectedText,
    partial: blocks[2] + blocks[3],
    shifted: "!" + protectedText,
    modified: "!" + protectedText.slice(1),
    benign: "# unrelated synthetic public note\n".repeat(80),
    empty: "",
    odd: "A".repeat(1024) + "B".repeat(1024) + "C",
  };
  if (!(name in fixtures)) throw new Error("UNKNOWN_FIXTURE");
  return encoder.encode(fixtures[name]);
}

/** Gateway examples based on the registered demo seed, separate from the eight-block teaching fixture. */
export function gatewayFixture(name: string): Uint8Array<ArrayBuffer> {
  const marker = "SYNTHETIC-PROTECTED-".repeat(128);
  const samples: Record<string, string> = {
    protected: marker,
    renamed: marker,
    partial: marker.slice(0, 2048),
    modified: "!" + marker.slice(1),
    shifted: "!" + marker,
  };
  if (Object.hasOwn(samples, name)) {
    return new TextEncoder().encode(samples[name]);
  }
  if (name === "teaching_renamed") return fixture("renamed");
  if (name === "teaching_partial") return fixture("partial");
  return fixture(name);
}
