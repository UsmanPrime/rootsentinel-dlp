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
import Policies from "./Policies";
import { SessionProvider, useSession } from "../../lib/session";
import { ToastProvider } from "../../lib/toast";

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

const PUBLIC = [1, 2, 3, 4, 5, 6].map((n) => `rs-policy-v${n}`);
const ALL = [...PUBLIC, "rs-policy-v7", "rs-policy-v8"];

type Options = { rule_sets: string[]; unindexed_assets: number | null };

function serve(ruleSet: string, options: Options | null, refusal?: string) {
  const sent: Record<string, unknown>[] = [];
  const asked: string[] = [];
  const winnowing = Number(ruleSet.slice(-1)) >= 5;
  const active = {
    id: "p1",
    number: 4,
    threshold: 1500,
    block_enabled: true,
    actor_id: "u",
    created_at: "2026-12-20T10:00:00Z",
    rule_set: ruleSet,
    cdc_threshold: ruleSet === "rs-policy-v1" ? null : 3000,
    ...(winnowing ? { winnowing_threshold: 4000 } : {}),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((url: string, init: RequestInit = {}) => {
      const reply = (body: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      asked.push(String(url));
      if (String(url).endsWith("/auth/session"))
        return reply({
          user: { id: "u", username: "admin", role: "ADMIN" },
          csrf_token: "csrf",
        });
      if (String(url).endsWith("/policies/active")) return reply(active);
      if (String(url).includes("/policies/history"))
        return reply({ items: [active], offset: 0, limit: 10 });
      if (String(url).endsWith("/policies/options"))
        return options ? reply(options) : reply({}, 503);
      if (String(url).endsWith("/policies") && init.method === "POST") {
        sent.push(JSON.parse(String(init.body)));
        return refusal
          ? reply({ error: { code: refusal } }, 409)
          : reply({ ...active, number: 5, unindexed_assets: 3 }, 201);
      }
      return reply({}, 404);
    }),
  );
  return { sent, asked };
}

/** The page is only shown to a signed-in person. */
function Ready() {
  const { auth } = useSession();
  return auth ? <Policies /> : null;
}

async function open() {
  render(
    <MemoryRouter>
      <ToastProvider>
        <SessionProvider>
          <Ready />
        </SessionProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
  fireEvent.click(
    await screen.findByRole("button", { name: /Create policy version/ }),
  );
  const dialog = await screen.findByRole("dialog");
  await waitFor(() =>
    expect(
      within(dialog).queryByText("Loading available rule sets"),
    ).toBeNull(),
  );
  const list = within(dialog).getByLabelText(/^Rule set/) as HTMLSelectElement;
  const confirm = () =>
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm new version" }),
    );
  return { dialog, list, confirm };
}

const values = (list: HTMLSelectElement) =>
  [...list.options].map((option) => option.value);

describe("policy page rule sets", () => {
  it("offers v7 and v8 only when the server does", async () => {
    serve("rs-policy-v6", { rule_sets: PUBLIC, unindexed_assets: null });
    expect(values((await open()).list)).toEqual(PUBLIC);
    cleanup();
    serve("rs-policy-v6", { rule_sets: ALL, unindexed_assets: 0 });
    expect(values((await open()).list)).toEqual(ALL);
    cleanup();
    serve("rs-policy-v6", null);
    expect(values((await open()).list)).toEqual(PUBLIC);
  });

  it.each(["rs-policy-v7", "rs-policy-v8"])(
    "keeps an active %s when only a threshold changes",
    async (ruleSet) => {
      const { sent } = serve(ruleSet, {
        rule_sets: ALL,
        unindexed_assets: 0,
      });
      const { dialog, list, confirm } = await open();
      expect(list.value).toBe(ruleSet);
      fireEvent.change(
        within(dialog).getByLabelText("Minimum matched outbound bytes"),
        { target: { value: "1600" } },
      );
      confirm();
      await waitFor(() => expect(sent).toHaveLength(1));
      expect(sent[0]).toEqual({
        expected_version: "p1",
        block_enabled: true,
        threshold: 1600,
        rule_set: ruleSet,
        cdc_threshold: 3000,
        winnowing_threshold: 4000,
      });
    },
  );

  it.each([
    ["rs-policy-v9", ALL],
    ["rs-policy-v7", PUBLIC],
  ])(
    "shows an active %s that is not on offer and never replaces it silently",
    async (ruleSet, offered) => {
      const { sent } = serve(ruleSet, {
        rule_sets: offered,
        unindexed_assets: null,
      });
      const { dialog, list, confirm } = await open();
      expect(list.value).toBe(ruleSet);
      expect(within(dialog).getByText(/stays as it is/)).toBeTruthy();
      confirm();
      await waitFor(() => expect(sent).toHaveLength(1));
      expect(sent[0]).toEqual({
        expected_version: "p1",
        block_enabled: true,
        threshold: 1500,
      });
      cleanup();
      const again = serve(ruleSet, {
        rule_sets: offered,
        unindexed_assets: null,
      });
      const second = await open();
      fireEvent.change(second.list, { target: { value: "rs-policy-v6" } });
      second.confirm();
      await waitFor(() => expect(again.sent).toHaveLength(1));
      expect(again.sent[0].rule_set).toBe("rs-policy-v6");
    },
  );

  it("shows how many assets v8 cannot compare and needs a confirmation", async () => {
    const { sent } = serve("rs-policy-v6", {
      rule_sets: ALL,
      unindexed_assets: 3,
    });
    const { dialog, list, confirm } = await open();
    expect(within(dialog).queryByText(/no source profile/)).toBeNull();
    fireEvent.change(list, { target: { value: "rs-policy-v8" } });
    expect(
      within(dialog).getByText(/3 current assets have no source profile/),
    ).toBeTruthy();
    confirm();
    expect(
      await within(dialog).findByText(/Confirm the number of assets/),
    ).toBeTruthy();
    expect(sent).toHaveLength(0);
    fireEvent.click(within(dialog).getByLabelText(/I understand/));
    confirm();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      rule_set: "rs-policy-v8",
      confirm_unindexed_assets: 3,
    });
    expect(
      await screen.findByText(/3 current assets are not compared as source/),
    ).toBeTruthy();
  });

  it("asks again when the number changed on the server", async () => {
    const { sent, asked } = serve(
      "rs-policy-v6",
      { rule_sets: ALL, unindexed_assets: 3 },
      "SOURCE_UNINDEXED_CONFIRMATION_REQUIRED",
    );
    const { dialog, list, confirm } = await open();
    fireEvent.change(list, { target: { value: "rs-policy-v8" } });
    fireEvent.click(within(dialog).getByLabelText(/I understand/));
    const before = asked.filter((url) => url.endsWith("/options")).length;
    confirm();
    await waitFor(() => expect(sent).toHaveLength(1));
    await waitFor(() =>
      expect(asked.filter((url) => url.endsWith("/options")).length).toBe(
        before + 1,
      ),
    );
    await waitFor(() =>
      expect(
        (within(dialog).getByLabelText(/I understand/) as HTMLInputElement)
          .checked,
      ).toBe(false),
    );
  });
});
