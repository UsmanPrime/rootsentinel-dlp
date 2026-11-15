import type { ReactNode } from "react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Canaries, { labelProblem } from "./Canaries";
import { SessionProvider, useSession } from "../../lib/session";
import { ToastProvider } from "../../lib/toast";
import type { CanaryCreated, CanaryView } from "../../lib/contracts";

// jsdom has no modal dialog; the page's Dialog only needs the open attribute to follow showModal and close.
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const TOKEN = "RSC1-JI5F6XUJIFQDG4KSGQCXWEFMIY";
const active: CanaryView = {
  id: "11111111-1111-4111-8111-111111111111",
  label: "finance-decoy",
  created_at: "2026-11-11T10:00:00Z",
  revoked_at: null,
  synthetic: false,
};
const revoked: CanaryView = {
  ...active,
  id: "22222222-2222-4222-8222-222222222222",
  label: "old-decoy",
  revoked_at: "2026-11-12T10:00:00Z",
};
const sample: CanaryView = {
  ...active,
  id: "33333333-3333-4333-8333-333333333333",
  label: "synthetic-canary-sample",
  synthetic: true,
};

type Call = { url: string; method: string; body: string | null };

function serve(role: "ADMIN" | "ANALYST", calls: Call[]) {
  let items = [active, revoked, sample];
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      calls.push({
        url: String(url),
        method,
        body: (init.body as string) ?? null,
      });
      const reply = (body: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (String(url).endsWith("/auth/session"))
        return reply({
          user: { id: "u", username: role, role },
          csrf_token: "csrf",
        });
      if (String(url).endsWith("/canaries") && method === "POST") {
        const label = JSON.parse(String(init.body)).label;
        const made: CanaryCreated = {
          id: "44444444-4444-4444-8444-444444444444",
          label,
          created_at: "2026-11-13T10:00:00Z",
          revoked_at: null,
          synthetic: false,
          token: TOKEN,
          decoy: `Reference: ${TOKEN}\n`,
        };
        items = [
          ...items,
          {
            ...made,
            token: undefined,
            decoy: undefined,
          } as unknown as CanaryView,
        ];
        return reply(made, 201);
      }
      if (String(url).endsWith("/canaries")) return reply({ items });
      if (String(url).endsWith("/revoke")) {
        items = items.map((i) =>
          String(url).includes(i.id)
            ? { ...i, revoked_at: "2026-11-13T11:00:00Z" }
            : i,
        );
        return reply({ ...active, revoked_at: "2026-11-13T11:00:00Z" });
      }
      return reply({}, 404);
    }),
  );
}

function Ready({ children }: { children: ReactNode }) {
  // The app renders pages only once the session is known.
  return useSession().auth ? <>{children}</> : null;
}

function open() {
  render(
    <SessionProvider>
      <ToastProvider>
        <MemoryRouter>
          <Ready>
            <Canaries />
          </Ready>
        </MemoryRouter>
      </ToastProvider>
    </SessionProvider>,
  );
}

describe("label rule", () => {
  it("matches the server's rule and refuses any form of the token prefix", () => {
    expect(labelProblem("finance-decoy")).toBe("");
    expect(labelProblem("a.b_c-1")).toBe("");
    expect(labelProblem("two words")).not.toBe("");
    expect(labelProblem("x".repeat(65))).not.toBe("");
    expect(labelProblem("")).not.toBe("");
    for (const label of ["RSC1", "rsc1", "my-RsC1-x"])
      expect(labelProblem(label)).toContain("RSC1");
  });
});

describe("the Canaries page", () => {
  it("lists canaries without any token or hash, and offers revoke for active ones only", async () => {
    const calls: Call[] = [];
    serve("ADMIN", calls);
    open();
    await waitFor(() => expect(screen.getByText("finance-decoy")).toBeTruthy());
    const text = document.body.textContent ?? "";
    expect(text).toContain("old-decoy");
    expect(text).toContain("Synthetic sample");
    expect(text).not.toContain("RSC1-");
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(2);
    expect(screen.getByRole("button", { name: /Create canary/ })).toBeTruthy();
  });

  it("is read only for an analyst", async () => {
    serve("ANALYST", []);
    open();
    await waitFor(() => expect(screen.getByText("finance-decoy")).toBeTruthy());
    expect(screen.queryByRole("button", { name: /Create canary/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
  });

  it("refuses a bad label locally, then shows the token once and forgets it when closed", async () => {
    const calls: Call[] = [];
    serve("ADMIN", calls);
    open();
    await waitFor(() => expect(screen.getByText("finance-decoy")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /Create canary/ }));
    const label = screen.getByLabelText("Label");
    fireEvent.change(label, { target: { value: "my-rsc1-label" } });
    fireEvent.submit(label.closest("form")!);
    await waitFor(() =>
      expect(document.body.textContent).toContain("cannot contain RSC1"),
    );
    expect(calls.some((c) => c.method === "POST")).toBe(false);

    fireEvent.change(label, { target: { value: "hr-payroll" } });
    fireEvent.submit(label.closest("form")!);
    // The heading of a closed dialog is always in the page, so wait for the dialog's own content.
    const copy = await screen.findByRole("button", { name: /Copy token/ });
    const post = calls.find((c) => c.method === "POST")!;
    expect(JSON.parse(post.body!)).toEqual({ label: "hr-payroll" });
    expect((screen.getByLabelText("Token") as HTMLInputElement).value).toBe(
      TOKEN,
    );
    expect(document.body.textContent).toContain("only time the token is shown");
    expect(copy).toBeTruthy();
    expect(screen.getByRole("button", { name: /Download decoy/ })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByLabelText("Token")).toBeNull());
    await waitFor(() => expect(screen.getByText("hr-payroll")).toBeTruthy());
    expect(document.body.textContent).not.toContain(TOKEN);
  });

  it("asks before revoking and does nothing on Cancel", async () => {
    const calls: Call[] = [];
    serve("ADMIN", calls);
    open();
    await waitFor(() => expect(screen.getByText("finance-decoy")).toBeTruthy());
    fireEvent.click(screen.getAllByRole("button", { name: "Revoke" })[0]);
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("cannot be undone");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(calls.some((c) => c.url.endsWith("/revoke"))).toBe(false);

    fireEvent.click(screen.getAllByRole("button", { name: "Revoke" })[0]);
    const again = await screen.findByRole("dialog");
    fireEvent.click(
      within(again).getByRole("button", { name: "Revoke canary" }),
    );
    await waitFor(() =>
      expect(
        calls.some(
          (c) => c.url.endsWith(`${active.id}/revoke`) && c.method === "POST",
        ),
      ).toBe(true),
    );
  });
});
