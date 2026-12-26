import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeEach, expect, it, vi } from "vitest";

const folder = resolve(process.cwd(), "../connectors/chromium");
const secret = "s".repeat(43);
const id = "11111111-1111-4111-8111-111111111111";
const text = "Synthetic public text";
let fetcher: ReturnType<typeof vi.fn>;
let run: (name: string) => Promise<string>;

const field = (name: string) =>
  document.getElementById(name) as HTMLInputElement;

beforeEach(async () => {
  const markup = readFileSync(resolve(folder, "delivery.html"), "utf8");
  document.body.innerHTML = markup.replace(/<script[\s\S]*<\/script>/, "");
  fetcher = vi.fn();
  vi.stubGlobal("fetch", fetcher);
  vi.stubGlobal("AbortSignal", { timeout: () => undefined });
  const script = readFileSync(resolve(folder, "delivery.js"), "utf8");
  new Function("gateway", script.replace(/^import .*$/m, ""))(
    "https://gateway.example.test",
  );
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  field("grant").value = JSON.stringify({
    id,
    connector_id: id,
    grant: secret,
    operation: "BROWSER_PUBLISH",
    size: text.length,
    sha256: Buffer.from(hash).toString("hex"),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
  });
  run = async (name) => {
    field("credential").value = secret;
    if (name === "publish") {
      field("text").value = text;
      document
        .querySelector("form")!
        .dispatchEvent(new Event("submit", { cancelable: true }));
    } else field("receipt").click();
    await vi.waitFor(() =>
      expect(field("credential").hasAttribute("disabled")).toBe(false),
    );
    return field("result").textContent!;
  };
});

const answer = (state: string) =>
  new Response(JSON.stringify({ state }), { status: 200 });

it.each(["publish", "receipt"])(
  "clears a used grant after %s",
  async (name) => {
    fetcher.mockResolvedValue(answer("PUBLISHED"));
    expect(await run(name)).toBe("Publication observed.");
    expect(field("grant").value).toBe("");
    expect(field("credential").value).toBe("");
  },
);

it("keeps the grant while the outcome is not known, because the receipt check needs it", async () => {
  const grant = field("grant").value;
  fetcher.mockRejectedValueOnce(new TypeError("lost"));
  expect(await run("publish")).toContain("Check the receipt");
  expect(field("grant").value).toBe(grant);
  fetcher.mockResolvedValueOnce(answer("STARTED_UNCONFIRMED"));
  expect(await run("receipt")).toContain("unconfirmed");
  expect(field("grant").value).toBe(grant);
  fetcher.mockResolvedValueOnce(answer("PUBLISHED"));
  await run("receipt");
  expect(fetcher.mock.calls.map(([, init]) => init.method)).toEqual([
    "POST",
    "GET",
    "GET",
  ]);
  expect(field("grant").value).toBe("");
});
