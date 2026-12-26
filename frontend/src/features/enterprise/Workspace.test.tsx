import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EnterpriseWorkspace } from "./Workspace";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("applies a saved investigation filter and submits escalation with its revision", async () => {
  const incident = {
    job_id: "job-a",
    revision: 4,
    state: "OPEN",
    assignee: null,
  };
  const data: Record<string, unknown> = {
    session: { user_id: "u1", role: "ANALYST", csrf_token: "synthetic" },
    organization: { name: "Synthetic organization" },
    assets: [],
    jobs: [],
    incidents: [incident],
    "incident-filters": [
      { name: "Open", state: "OPEN", mine: false, escalated: false },
    ],
    "incidents?saved=Open": [incident],
    "job-a": { ...incident, escalated: true },
  };
  const fetcher = vi.fn(async (path: string, _init?: RequestInit) => ({
    ok: true,
    json: async () => data[path.split("/").at(-1)!],
  }));
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  fireEvent.click(
    await screen.findByRole("button", {
      name: "Load saved investigation filters",
    }),
  );
  await screen.findByRole("option", { name: "Open" });
  fireEvent.change(
    screen.getByRole("combobox", { name: "Saved investigation filter" }),
    {
      target: { value: "Open" },
    },
  );
  const escalate = await screen.findByRole("button", {
    name: "Escalate incident",
  });
  await waitFor(() => expect(escalate.hasAttribute("disabled")).toBe(false));
  fireEvent.click(escalate);
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/enterprise/incidents/job-a",
    expect.objectContaining({
      method: "PATCH",
      body: JSON.stringify({ expected_revision: 4, escalation: true }),
    }),
  );
});

it("offers authenticated historical downloads only after loading the inventory", async () => {
  const data: Record<string, unknown> = {
    session: {
      user_id: "u1",
      role: "ANALYST",
      csrf_token: "synthetic",
      historical_archive: true,
    },
    organization: { name: "Synthetic organization" },
    assets: [],
    jobs: [],
    incidents: [],
    archive: {
      manifest: {
        id: "archive-id",
        artifacts: [{ id: "audit-id", kind: "audit-events", size: 31 }],
      },
    },
  };
  const fetcher = vi.fn(async (path: string) => ({
    ok: true,
    json: async () => data[path.split("/").at(-1)!],
  }));
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  const load = await screen.findByRole("button", {
    name: "Load archive inventory",
  });
  expect(fetcher).not.toHaveBeenCalledWith(
    "/api/v1/enterprise/history/archive",
    undefined,
  );
  fireEvent.click(load);
  const download = await screen.findByRole("link", {
    name: "Download audit events audit-id",
  });
  expect(download.getAttribute("href")).toBe(
    "/api/v1/enterprise/history/archive/audit-id",
  );
});

it("shows a sign-in action without tenant data when the session is absent", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401 }));
  render(<EnterpriseWorkspace />);
  expect(
    await screen.findByRole("button", {
      name: "Sign in with your organization",
    }),
  ).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Scan jobs" })).toBeNull();
});

it("shows scoped findings and clears the workspace after session revocation", async () => {
  const data: Record<string, unknown> = {
    session: { user_id: "u1", role: "ANALYST", csrf_token: "synthetic" },
    organization: {
      name: "Synthetic company",
      registry_revision: 3,
      profile: "rs-enterprise-exact-v1",
    },
    jobs: [
      {
        id: "job-a",
        state: "SUCCEEDED",
        decision: "BLOCK",
        matched_asset: "asset-a",
      },
    ],
    assets: [
      { id: "asset-a", label: "Synthetic payroll", size: 23, retired: false },
    ],
    incidents: [
      { job_id: "job-a", revision: 1, state: "OPEN", assignee: null },
    ],
  };
  const fetcher = vi.fn(async (path: string) => ({
    ok: true,
    json: async () => data[path.split("/").at(-1)!],
    status: 200,
  }));
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  expect(
    await screen.findByRole("heading", { name: "Synthetic company" }),
  ).toBeTruthy();
  expect(screen.getByText(/Synthetic payroll/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "View timeline" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Register asset" })).toBeNull();
  fetcher.mockResolvedValueOnce({
    ok: false,
    json: async () => undefined,
    status: 401,
  });
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByRole("alert")).toHaveProperty(
    "textContent",
    "Your session ended. Sign in again.",
  );
  expect(screen.queryByText(/Synthetic payroll/)).toBeNull();
});

it("only offers approval for a current proposal submitted by another administrator", async () => {
  const proposal = {
    allow: true,
    status: "PENDING",
    base_revision: 0,
    expires_at: "2026-12-14T00:00:00Z",
  };
  const data: Record<string, unknown> = {
    session: {
      user_id: "u1",
      role: "TENANT_ADMIN",
      csrf_token: "synthetic",
      tenant_release: true,
    },
    organization: {
      name: "Synthetic company",
      registry_revision: 1,
      profile: "rs-enterprise-exact-v1",
    },
    jobs: [],
    assets: [],
    members: [],
    incidents: [],
    "release-policy": {
      revision: 0,
      allow: false,
      newest_action: 4,
      changes: [
        { ...proposal, id: "self", requested_by: "u1" },
        { ...proposal, id: "peer", requested_by: "u2" },
      ],
    },
    decision: { ...proposal, status: "APPROVED" },
  };
  const fetcher = vi.fn(async (path: string, _init?: RequestInit) => ({
    ok: true,
    json: async () => data[path.split("/").at(-1)!],
  }));
  vi.stubGlobal("fetch", fetcher);
  render(<EnterpriseWorkspace />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Approve proposal" }),
  );
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/enterprise/release-policy/proposals/peer/decision",
    expect.objectContaining({
      method: "POST",
      body: '{"approved":true,"seen_action":4}',
    }),
  );
});
