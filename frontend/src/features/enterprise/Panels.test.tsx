import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CloudTransferPanel,
  HistoricalProfilePanel,
  NotificationsPanel,
  SettingsPanel,
} from "./Panels";
import { EnterpriseWorkspace } from "./Workspace";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const reply = (body: unknown, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers });
const click = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));
const type = (label: RegExp | string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const id = "11111111-1111-4111-8111-111111111111";
const done = async () => undefined;

const panels: Record<
  string,
  { show: (expired: () => void) => void; act: () => void }
> = {
  settings: {
    show: (expired) =>
      render(
        <SettingsPanel
          csrf="c"
          name="Old"
          onExpired={expired}
          onChanged={done}
        />,
      ),
    act: () => {
      type(/Organization name/, "New");
      click("Save name");
    },
  },
  notifications: {
    show: (expired) => render(<NotificationsPanel onExpired={expired} />),
    act: () => click("Load notifications"),
  },
  "cloud transfer": {
    show: (expired) =>
      render(
        <CloudTransferPanel
          csrf="c"
          structured
          onExpired={expired}
          onAdmitted={done}
        />,
      ),
    act: () => {
      type(/Object ID/, id);
      type(/Object version/, "v1");
      type(/Size in bytes/, "7");
      type(/SHA-256/, "a".repeat(64));
      click("Inspect cloud object");
    },
  },
  "historical profile": {
    show: (expired) =>
      render(
        <HistoricalProfilePanel
          csrf="c"
          assets={[{ id, label: "Payroll", retired: false }]}
          onExpired={expired}
          onChanged={done}
        />,
      ),
    act: () => {
      type(/Asset with archived history/, id);
      type(/Archived version ID/, id);
      click("Turn on historical matching");
    },
  },
};

describe.each(Object.entries(panels))("%s", (_, panel) => {
  it("shows loading, then a readable failure that can be repeated", async () => {
    let answer: (value: Response) => void = () => undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise<Response>((resolve) => (answer = resolve))),
    );
    const expired = vi.fn();
    panel.show(expired);
    panel.act();
    expect((await screen.findByRole("status")).textContent).toBe("Loading");
    answer(reply({}, 503));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "A required service is unavailable",
    );
    expect(screen.queryByRole("status")).toBeNull();
    expect(expired).not.toHaveBeenCalled();
  });

  it("hands an ended session to the workspace", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => reply({}, 401)),
    );
    const expired = vi.fn();
    panel.show(expired);
    panel.act();
    await waitFor(() => expect(expired).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("reports a lost connection without details", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("x")));
    panel.show(vi.fn());
    panel.act();
    expect((await screen.findByRole("alert")).textContent).toBe(
      "The service could not be reached.",
    );
  });
});

it("renames the organization and shows the dependency check on request only", async () => {
  const fetcher = vi.fn(async (path: string, _init?: RequestInit) =>
    path.endsWith("/dependencies")
      ? reply({ healthy: false, checks: { witness: "WITNESS_UNAVAILABLE" } })
      : reply({ name: "New" }),
  );
  vi.stubGlobal("fetch", fetcher);
  const changed = vi.fn(done);
  render(
    <SettingsPanel
      csrf="synthetic"
      name="Old"
      onExpired={vi.fn()}
      onChanged={changed}
    />,
  );
  expect(fetcher).not.toHaveBeenCalled();
  type(/Organization name/, "  New ");
  click("Save name");
  await screen.findByText("Organization name saved.");
  expect(changed).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls[0]).toEqual([
    "/api/v1/enterprise/organization",
    {
      method: "PATCH",
      headers: {
        "X-CSRF-Token": "synthetic",
        "Content-Type": "application/json",
      },
      body: '{"name":"New"}',
    },
  ]);
  click("Check dependencies");
  expect(await screen.findByText("Needs attention")).toBeTruthy();
  expect(screen.getByText("WITNESS_UNAVAILABLE")).toBeTruthy();
});

it("shows an empty notification list and pages without repeating a row", async () => {
  const notice = (sequence: number) => ({
    job_id: "job",
    sequence,
    state: "OPEN",
    action: "CLEAR_ESCALATION",
    escalated: false,
    occurred_at: "2026-12-23T00:00:00Z",
  });
  const first = Array.from({ length: 50 }, (_, n) => notice(100 - n));
  const answers = [[], first, [notice(51), notice(50)]];
  const fetcher = vi.fn(async (_path: string) => reply(answers.shift()));
  vi.stubGlobal("fetch", fetcher);
  render(<NotificationsPanel onExpired={vi.fn()} />);
  click("Load notifications");
  expect(
    await screen.findByText("No incident has been recorded yet."),
  ).toBeTruthy();
  click("Reload notifications");
  await waitFor(() => expect(screen.getAllByRole("listitem")).toHaveLength(50));
  click("Load older notifications");
  await waitFor(() => expect(screen.getAllByRole("listitem")).toHaveLength(51));
  expect(fetcher.mock.calls.at(-1)?.[0]).toBe(
    "/api/v1/enterprise/notifications?offset=50",
  );
  expect(
    screen.queryByRole("button", { name: "Load older notifications" }),
  ).toBeNull();
});

it("keeps the request key for a repeat and changes it with the values", async () => {
  const keys: string[] = [];
  let status = 503;
  const fetcher = vi.fn(async (_path: string, init: RequestInit) => {
    keys.push((init.headers as Record<string, string>)["Idempotency-Key"]);
    return reply({ id }, status);
  });
  vi.stubGlobal("fetch", fetcher);
  const admitted = vi.fn(done);
  render(
    <CloudTransferPanel
      csrf="c"
      structured={false}
      onExpired={vi.fn()}
      onAdmitted={admitted}
    />,
  );
  expect(screen.queryByLabelText(/Document type/)).toBeNull();
  panels["cloud transfer"].act();
  await screen.findByRole("alert");
  click("Inspect cloud object");
  await waitFor(() => expect(keys).toHaveLength(2));
  await screen.findByRole("alert");
  type(/Object version/, "v2");
  status = 202;
  click("Inspect cloud object");
  await screen.findByText(/Nothing has been released/);
  expect(keys[0]).toBe(keys[1]);
  expect(keys[2]).not.toBe(keys[1]);
  expect(admitted).toHaveBeenCalledWith(id);
  expect(JSON.parse(String(fetcher.mock.calls[2][1].body))).toEqual({
    object_id: id,
    version: "v2",
    size: 7,
    sha256: "a".repeat(64),
  });
});

it("explains why historical matching has nothing to offer", () => {
  render(
    <HistoricalProfilePanel
      csrf="c"
      assets={[{ id, label: "Old", retired: true }]}
      onExpired={vi.fn()}
      onChanged={done}
    />,
  );
  expect(screen.getByText("Register a protected asset first.")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

it("loads older jobs with the cursor the service returned", async () => {
  const session = { user_id: "u", role: "OPERATOR", csrf_token: "c" };
  const job = (name: string, images: number | null) => ({
    id: name,
    state: "SUCCEEDED",
    decision: "ALLOW",
    matched_asset: null,
    uninspected_images: images,
  });
  const fetcher = vi.fn(async (path: string) => {
    if (path.endsWith("/session")) return reply(session);
    if (path.endsWith("/organization")) return reply({ name: "Synthetic" });
    if (path.endsWith("/jobs"))
      return reply([job("newest", 2)], 200, { "X-Next-Cursor": "a+b" });
    if (path.endsWith("/jobs?cursor=a%2Bb"))
      return reply([job("newest", 2), job("oldest", null)]);
    return reply([]);
  });
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Load older jobs" }),
  );
  expect(await screen.findByText("oldest")).toBeTruthy();
  expect(screen.getAllByText("newest")).toHaveLength(1);
  expect(screen.getByText(/2 picture\(s\) matched by bytes only/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Load older jobs" })).toBeNull();
  // An operator sees none of the panels for administrators and analysts.
  expect(screen.queryByRole("heading", { name: "Notifications" })).toBeNull();
  expect(
    screen.queryByRole("heading", { name: "Organization settings" }),
  ).toBeNull();
});
