import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { saveBlob } from "../../lib/files";
import { ReceiptActions } from "./Gateway";

vi.mock(import("../../lib/files"), async (load) => ({
  ...(await load()),
  saveBlob: vi.fn(),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

it("downloads the authenticated attachment from the selected transfer", async () => {
  const blob = new Blob(["{}"], { type: "application/json" });
  const fetch = vi.fn().mockResolvedValue({ ok: true, blob: async () => blob });
  vi.stubGlobal("fetch", fetch);
  render(<ReceiptActions id="record" state="STREAM_FINISHED" csrf="csrf" />);
  fireEvent.click(screen.getByRole("button", { name: "Download receipt" }));
  await waitFor(() =>
    expect(saveBlob).toHaveBeenCalledWith(
      blob,
      "rootsentinel-receipt-record.json",
    ),
  );
  expect(fetch).toHaveBeenCalledWith(
    "/api/v1/transfers/record/receipt",
    expect.objectContaining({ credentials: "same-origin" }),
  );
});

it.each([true, false])(
  "displays verification result %s for the original file",
  async (valid) => {
    const file = new File(['{"payload":{},"mac":""}'], "receipt.json", {
      type: "application/json",
    });
    const fetch = vi
      .fn()
      .mockResolvedValue({ ok: true, json: async () => ({ valid }) });
    vi.stubGlobal("fetch", fetch);
    render(<ReceiptActions id="record" state="EXPIRED" csrf="csrf" />);
    expect(
      screen.queryByRole("button", { name: "Download receipt" }),
    ).toBeNull();
    fireEvent.change(screen.getByLabelText("Receipt JSON file"), {
      target: { files: [file] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify receipt" }));
    await screen.findByText(
      valid ? /Receipt verified against/ : /Receipt verification failed/,
    );
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe("/api/v1/transfers/record/receipt/verify");
    expect(options).toMatchObject({
      method: "POST",
      body: file,
      credentials: "same-origin",
    });
    expect(options.headers.get("X-CSRF-Token")).toBe("csrf");
  },
);

it("keeps an oversized file out of the verification request", () => {
  const file = new File([" ".repeat(4097)], "receipt.json");
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  render(<ReceiptActions id="record" state="ALLOWED" csrf="csrf" />);
  fireEvent.change(screen.getByLabelText("Receipt JSON file"), {
    target: { files: [file] },
  });
  const verify = screen.getByRole<HTMLButtonElement>("button", {
    name: "Verify receipt",
  });
  expect(verify.disabled).toBe(true);
  expect(screen.getByText("Choose a receipt up to 4 KiB.")).toBeTruthy();
  expect(fetch).not.toHaveBeenCalled();
});
