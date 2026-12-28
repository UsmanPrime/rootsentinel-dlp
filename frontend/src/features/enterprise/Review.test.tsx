import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EnterpriseWorkspace } from "./Workspace";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const reply = (body: unknown, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers });
const refuse = (status: number, code: string) =>
  reply({ error: { code } }, status);
const press = async (name: string) => {
  const button = await screen.findByRole("button", { name });
  await vi.waitFor(() =>
    expect(button.hasAttribute("disabled"), name).toBe(false),
  );
  fireEvent.click(button);
};

const row = {
  id: "a1",
  action: "ASSET_RETIRED",
  actor: "u2",
  actor_name: "second",
  target: "asset-a",
  target_name: "Synthetic payroll",
  detail: {},
  occurred_at: "2026-12-14T00:00:00Z",
};
const promotion = {
  ...row,
  id: "a2",
  action: "MEMBER_CHANGED",
  target: "u3",
  target_name: "third",
  detail: {
    role: "TENANT_ADMIN",
    enabled: true,
    previous_role: "ANALYST",
    previous_enabled: true,
  },
};

function open(
  answers: Record<string, () => Response> = {},
  session = {},
  organization = {},
  policy = {},
) {
  const fixed: Record<string, unknown> = {
    session: {
      user_id: "u1",
      role: "TENANT_ADMIN",
      csrf_token: "synthetic",
      tenant_release: true,
      ...session,
    },
    organization: {
      name: "Synthetic company",
      registry_revision: 3,
      profile: "rs-enterprise-exact-v1",
      ...organization,
    },
    assets: [],
    jobs: [],
    members: [],
    incidents: [],
    "release-policy": {
      revision: 2,
      allow: false,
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
      newest_action: 7,
      since_approval: {
        total: 2,
        hidden_members: 0,
        changes: [row, promotion],
      },
      ...policy,
    },
  };
  const fetcher = vi.fn(async (path: string, _init?: RequestInit) => {
    const name = path.split("/").at(-1)!;
    return answers[name]?.() ?? reply(fixed[name]);
  });
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  return fetcher;
}

it("warns while only exact copies are blocked, and not under structured inspection", async () => {
  open();
  expect(
    await screen.findByText("Only exact copies are blocked."),
  ).toBeTruthy();
  cleanup();
  open({}, {}, { profile: "rs-enterprise-structured-v2" });
  await screen.findByRole("heading", { name: "Synthetic company" });
  expect(screen.queryByText("Only exact copies are blocked.")).toBeNull();
});

it("shows what changed since the last approval before the second administrator decides", async () => {
  open();
  const list = await screen.findByRole("list", {
    name: "Changes since the last approval",
  });
  const rows = within(list).getAllByRole("listitem");
  expect(rows.map((item) => item.textContent)).toEqual([
    expect.stringContaining(
      "second retired the protected file Synthetic payroll",
    ),
    expect.stringContaining(
      "second changed the member third from ANALYST to TENANT_ADMIN",
    ),
  ]);
  const approve = screen.getByRole("button", { name: "Approve proposal" });
  expect(
    list.compareDocumentPosition(approve) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  expect(
    screen.getByText(/does not prove that two people agreed/),
  ).toBeTruthy();
});

it("says why a change was refused, not only a number", async () => {
  open({ decision: () => refuse(409, "CHANGES_SINCE_PROPOSAL") });
  await press("Approve proposal");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("changed after the proposal was made");
  expect(alert.textContent).not.toContain("409");
});

const sent = (fetcher: ReturnType<typeof open>, end: string) =>
  fetcher.mock.calls
    .filter(([path, init]) => path.endsWith(end) && init?.method === "POST")
    .map(([, init]) => JSON.parse(String(init!.body)));

it("sends the number of the newest change that it showed", async () => {
  const fetcher = open({ proposals: () => reply({ id: "new" }, 201) });
  await press("Propose enabling delivery");
  await press("Approve proposal");
  await press("Reject proposal");
  await vi.waitFor(() => expect(sent(fetcher, "/decision")).toHaveLength(2));
  expect(sent(fetcher, "/proposals")).toEqual([
    { allow: true, base_revision: 2, seen_action: 7 },
  ]);
  expect(sent(fetcher, "/decision")).toEqual([
    { approved: true, seen_action: 7 },
    { approved: false, seen_action: 7 },
  ]);
});

it.each([
  ["Propose enabling delivery", "proposals"],
  ["Approve proposal", "decision"],
])(
  "loads the missed change after a refused %s and says why",
  async (button, name) => {
    let missed = false;
    const page = () =>
      reply({
        revision: 2,
        allow: false,
        newest_action: missed ? 8 : 7,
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
        since_approval: {
          total: missed ? 1 : 0,
          hidden_members: 0,
          changes: missed ? [row] : [],
        },
      });
    const fetcher = open({
      "release-policy": page,
      [name]: () => {
        if (missed) return reply({ id: "new" });
        missed = true;
        return refuse(409, "CHANGES_NOT_SEEN");
      },
    });
    await press(button);
    expect(
      await screen.findByText(/retired the protected file Synthetic payroll/),
    ).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain(
      "changed after this page was loaded",
    );
    await press(button);
    await vi.waitFor(() =>
      expect(sent(fetcher, name).map((body) => body.seen_action)).toEqual([
        7, 8,
      ]),
    );
  },
);

it("keeps the reason when the page cannot be loaded again", async () => {
  let refused = false;
  open({
    organization: () =>
      refused
        ? refuse(503, "SERVICE_UNAVAILABLE")
        : reply({
            name: "Synthetic company",
            registry_revision: 3,
            profile: "rs-enterprise-exact-v1",
          }),
    decision: () => {
      refused = true;
      return refuse(409, "CHANGES_NOT_SEEN");
    },
  });
  await press("Approve proposal");
  expect((await screen.findByRole("alert")).textContent).toContain(
    "changed after this page was loaded",
  );
});

it("says how many member changes are hidden", async () => {
  const shown = (hidden_members: number) =>
    open(
      {},
      {},
      {},
      {
        since_approval: {
          total: 2 + hidden_members,
          hidden_members,
          changes: [row, promotion],
        },
      },
    );
  shown(40);
  expect(
    await screen.findByText(/40 older member changes are not listed/),
  ).toBeTruthy();
  cleanup();
  shown(1);
  expect(
    await screen.findByText(/1 older member change is not listed/),
  ).toBeTruthy();
  cleanup();
  shown(0);
  await screen.findByRole("list", { name: "Changes since the last approval" });
  expect(screen.queryByText(/not listed/)).toBeNull();
});

it("names an unknown code and survives an answer without a body", async () => {
  open({ decision: () => refuse(409, "SOMETHING_NEW") });
  await press("Approve proposal");
  expect((await screen.findByRole("alert")).textContent).toContain(
    "(SOMETHING_NEW)",
  );
  cleanup();
  open({ decision: () => new Response("<html>", { status: 502 }) });
  await press("Approve proposal");
  expect((await screen.findByRole("alert")).textContent).toBe(
    "Request failed (502).",
  );
});

it("lists administrator actions for an analyst, page by page", async () => {
  const fetcher = open(
    {
      "admin-actions": () => reply([row], 200, { "X-Next-Cursor": "7" }),
      "admin-actions?cursor=7": () => reply([promotion]),
    },
    { role: "ANALYST" },
  );
  await press("Load administrator actions");
  await press("Load older administrator actions");
  const list = await screen.findByRole("list", {
    name: "Administrator actions",
  });
  await vi.waitFor(() =>
    expect(within(list).getAllByRole("listitem")).toHaveLength(2),
  );
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/enterprise/admin-actions?cursor=7",
    undefined,
  );
  expect(
    screen.queryByRole("button", { name: "Load older administrator actions" }),
  ).toBeNull();
});

it("offers no list of administrator actions to an operator", async () => {
  open({}, { role: "OPERATOR" });
  await screen.findByRole("heading", { name: "Synthetic company" });
  expect(
    screen.queryByRole("button", { name: "Load administrator actions" }),
  ).toBeNull();
});

it("says that a lost grant means submitting the file again", async () => {
  open({
    "job-a": () =>
      reply({
        id: "job-a",
        state: "SUCCEEDED",
        decision: "ALLOW",
        release_started: false,
        expired: false,
        delegated: true,
      }),
  });
  fireEvent.change(await screen.findByLabelText(/Transfer ID/), {
    target: { value: "job-a" },
  });
  await press("Check transfer");
  expect(
    await screen.findByText(/If it is lost or expires, submit the file again/),
  ).toBeTruthy();
});
