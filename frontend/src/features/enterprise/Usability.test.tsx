import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { page } from "./api";
import { SettingsPanel } from "./Panels";
import { EnterpriseWorkspace } from "./Workspace";

beforeEach(() => {
  vi.spyOn(page, "reload").mockImplementation(() => undefined);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/enterprise");
});

const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status });
const refuse = (status: number, code: string) =>
  reply({ error: { code } }, status);

const analyst = {
  user_id: "u3",
  username: "analyst",
  role: "ANALYST",
  enabled: true,
};
const policy = {
  revision: 2,
  allow: false,
  newest_action: 7,
  since_approval: { total: 0, hidden_members: 0, changes: [] },
  changes: [
    {
      id: "peer",
      requested_by: "u2",
      allow: true,
      status: "PENDING",
      base_revision: 2,
      expires_at: "2026-12-14T00:00:00Z",
    },
  ],
};

function open(
  answers: Record<string, (init?: RequestInit) => Response> = {},
  session = {},
) {
  const fixed: Record<string, unknown> = {
    session: {
      user_id: "u1",
      role: "TENANT_ADMIN",
      csrf_token: "synthetic",
      tenant_release: true,
      managed_connectors: true,
      ...session,
    },
    organization: {
      name: "Synthetic company",
      registry_revision: 3,
      profile: "rs-enterprise-exact-v1",
    },
    assets: [{ id: "a1", label: "Payroll", size: 7, retired: false }],
    jobs: [],
    members: [analyst],
    incidents: [],
    connectors: [
      { id: "c1", label: "Browser one", state: "ENROLLED", last_seen: null },
    ],
    "release-policy": policy,
  };
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
    const name = path.split("/").at(-1)!;
    return answers[name]?.(init) ?? reply(fixed[name] ?? {});
  });
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  return fetcher;
}

const changes = (fetcher: ReturnType<typeof open>) =>
  fetcher.mock.calls
    .filter(([, init]) => init?.method && init.method !== "GET")
    .map(([path, init]) => [
      path.replace("/api/v1/enterprise", ""),
      init!.body ? JSON.parse(String(init!.body)) : null,
    ]);
const idle = () =>
  waitFor(() =>
    expect(screen.getByRole("main").getAttribute("aria-busy")).toBe("false"),
  );
const button = (name: string) => screen.findByRole("button", { name });

it("saves a role only with its button", async () => {
  const user = userEvent.setup();
  const fetcher = open();
  const menu = await screen.findByLabelText("Role for analyst");
  const save = await button("Save role for analyst");
  expect(save.hasAttribute("disabled")).toBe(true);
  await user.selectOptions(menu, "OPERATOR");
  expect(changes(fetcher)).toEqual([]);
  expect(screen.getByText(/analyst · ANALYST/)).toBeTruthy();
  await user.click(save);
  await waitFor(() =>
    expect(changes(fetcher)).toEqual([
      ["/members/u3", { role: "OPERATOR", enabled: true }],
    ]),
  );
});

it("asks before a member becomes an administrator", async () => {
  const user = userEvent.setup();
  const fetcher = open();
  await user.selectOptions(
    await screen.findByLabelText("Role for analyst"),
    "TENANT_ADMIN",
  );
  const save = await button("Save role for analyst");
  save.focus();
  await user.keyboard("{Enter}");
  const question = screen.getByRole("group", { name: /administrator/ });
  // A second press of the same key must not confirm.
  expect(document.activeElement?.textContent).toBe("Cancel");
  await user.keyboard("{Enter}");
  expect(changes(fetcher)).toEqual([]);
  expect(question.isConnected).toBe(false);
  expect(document.activeElement).toBe(save);
  await user.click(save);
  await user.click(await button("Make administrator"));
  await waitFor(() =>
    expect(changes(fetcher)).toEqual([
      ["/members/u3", { role: "TENANT_ADMIN", enabled: true }],
    ]),
  );
});

it("asks again when the chosen role changed while the question was open", async () => {
  const user = userEvent.setup();
  open();
  const menu = await screen.findByLabelText("Role for analyst");
  await user.selectOptions(menu, "TENANT_ADMIN");
  await user.click(await button("Save role for analyst"));
  await user.selectOptions(menu, "OPERATOR");
  expect(screen.queryByRole("group")).toBeNull();
});

it.each([
  ["Retire Payroll", "Retire file", "/assets/a1/retire"],
  ["Revoke analyst", "Revoke access", "/members/u3"],
  ["Revoke connector Browser one", "Revoke", "/connectors/c1/revoke"],
])("asks before %s", async (name, confirm, path) => {
  const user = userEvent.setup();
  const fetcher = open();
  await user.click(await button(name));
  expect(changes(fetcher)).toEqual([]);
  await user.click(
    within(screen.getByRole("group")).getByRole("button", { name: confirm }),
  );
  await waitFor(() =>
    expect(changes(fetcher).map(([where]) => where)).toEqual([path]),
  );
});

it("asks before a disabled administrator is restored", async () => {
  const user = userEvent.setup();
  const fetcher = open({
    members: () =>
      reply([{ ...analyst, role: "TENANT_ADMIN", enabled: false }]),
  });
  await user.click(await button("Restore analyst"));
  expect(screen.getByRole("group").textContent).toContain("administrator");
  expect(changes(fetcher)).toEqual([]);
});

it.each([
  ["Propose enabling delivery", "proposals"],
  ["Approve proposal", "decision"],
  ["Reject proposal", "decision"],
])(
  "shows and announces the reason beside %s and keeps the focus",
  async (name, route) => {
    const user = userEvent.setup();
    open({ [route]: () => refuse(409, "CHANGES_NOT_SEEN") });
    const used = await button(name);
    used.focus();
    await user.keyboard("{Enter}");
    const alert = await screen.findByRole("alert");
    expect(
      screen.getByRole("region", { name: "Release policy" }).contains(alert),
    ).toBe(true);
    expect(used.parentElement!.contains(alert)).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(used));
  },
);

it("keeps the reason of a retired file beside its button", async () => {
  const user = userEvent.setup();
  open({ retire: () => refuse(409, "HOLD_RELEASE_BEFORE_ASSET_RETIREMENT") });
  const used = await button("Retire Payroll");
  await user.click(used);
  await user.click(await button("Retire file"));
  const alert = await screen.findByRole("alert");
  expect(alert.closest("li")!.textContent).toContain("Payroll");
  await waitFor(() => expect(document.activeElement).toBe(used));
});

it("moves the focus to the section when the used button is gone", async () => {
  const user = userEvent.setup();
  let retired = false;
  open({
    assets: () => reply([{ id: "a1", label: "Payroll", size: 7, retired }]),
    retire: () => {
      retired = true;
      return reply({});
    },
  });
  await user.click(await button("Retire Payroll"));
  await user.click(await button("Retire file"));
  await waitFor(() =>
    expect(document.activeElement?.textContent).toBe("Protected assets"),
  );
});

it("shows the reason at the top when its place is gone", async () => {
  let gone = false;
  open({
    "release-policy": () =>
      reply({ ...policy, changes: gone ? [] : policy.changes }),
    decision: () => {
      gone = true;
      return refuse(409, "POLICY_PROPOSAL_CLOSED");
    },
  });
  fireEvent.click(await button("Approve proposal"));
  expect((await screen.findByRole("alert")).textContent).toContain(
    "already decided",
  );
});

it("keeps the reason of a panel beside the button that was used", async () => {
  const user = userEvent.setup();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => reply({}, 503)),
  );
  render(
    <SettingsPanel
      csrf="c"
      name="Old"
      onExpired={() => undefined}
      onChanged={async () => undefined}
    />,
  );
  const used = await button("Check dependencies");
  await user.click(used);
  const alert = await screen.findByRole("alert");
  expect(
    used.compareDocumentPosition(alert) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(used));
});

it("does not say that nothing happened after an unknown failure", async () => {
  open({ proposals: () => refuse(503, "WITNESS_CONFLICT") });
  fireEvent.click(await button("Propose enabling delivery"));
  const text = (await screen.findByRole("alert")).textContent;
  expect(text).toContain("Check the transfer before you try again");
  expect(text).not.toMatch(/nothing was/i);
});

it("says to reload the page when the missed change could not be loaded", async () => {
  let refused = false;
  open({
    organization: () =>
      refused
        ? refuse(503, "SERVICE_UNAVAILABLE")
        : reply({ name: "Synthetic company", registry_revision: 3 }),
    decision: () => {
      refused = true;
      return refuse(409, "CHANGES_NOT_SEEN");
    },
  });
  fireEvent.click(await button("Approve proposal"));
  const text = (await screen.findByRole("alert")).textContent;
  expect(text).toContain("Reload the page");
  expect(text).not.toContain("now shows it");
});

it.each([
  ["not_a_member", "not a member"],
  ["busy", "Too many"],
  ["unavailable", "not available"],
  ["failed", "did not succeed"],
])("explains a failed sign in: %s", async (word, text) => {
  window.history.replaceState(null, "", `/enterprise?sign_in=${word}`);
  open({ session: () => refuse(401, "AUTHENTICATION_REQUIRED") });
  await button("Sign in with your organization");
  expect(screen.getByRole("alert").textContent).toContain(text);
  expect(window.location.search).toBe("");
});

it.each(["<img src=x>", "constructor", "https://outside.example/"])(
  "shows nothing for an unknown word: %s",
  async (word) => {
    window.history.replaceState(
      null,
      "",
      `/enterprise?sign_in=${encodeURIComponent(word)}`,
    );
    open({ session: () => refuse(401, "AUTHENTICATION_REQUIRED") });
    await button("Sign in with your organization");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(window.location.pathname + window.location.search).toBe(
      "/enterprise",
    );
  },
);

it("shows the finished state in the list after a check", async () => {
  let state = "PENDING";
  const decision = () => (state === "PENDING" ? null : "ALLOW");
  open({
    jobs: () => reply([{ id: "job-a", state, decision: decision() }]),
    "job-a": () =>
      reply({
        id: "job-a",
        state,
        decision: decision(),
        release_started: false,
        expired: false,
      }),
  });
  await button("Cancel job job-a");
  fireEvent.change(screen.getByLabelText(/Transfer ID/), {
    target: { value: "job-a" },
  });
  state = "SUCCEEDED";
  fireEvent.click(await button("Check transfer"));
  await waitFor(() =>
    expect(
      screen.queryByRole("button", { name: "Cancel job job-a" }),
    ).toBeNull(),
  );
  await idle();
});

it.each(["Refresh", "Propose enabling delivery"])(
  "loads the page again after %s when another account signed in",
  async (name) => {
    let who = "u1";
    open({
      session: () =>
        reply({
          user_id: who,
          role: "TENANT_ADMIN",
          csrf_token: who,
          tenant_release: true,
        }),
      proposals: () => refuse(403, "CSRF_INVALID"),
    });
    const used = await button(name);
    await idle();
    who = "u2";
    fireEvent.click(used);
    await waitFor(() => expect(page.reload).toHaveBeenCalled());
    expect(screen.queryByText("Payroll")).toBeNull();
  },
);

it("loads the page again when another tab signed in as another account", async () => {
  open();
  await button("Refresh");
  await idle();
  const other = new BroadcastChannel("rootsentinel-enterprise-account");
  other.postMessage("u1");
  await new Promise((done) => setTimeout(done, 50));
  expect(page.reload).not.toHaveBeenCalled();
  other.postMessage("u2");
  await waitFor(() => expect(page.reload).toHaveBeenCalled());
  other.close();
});
