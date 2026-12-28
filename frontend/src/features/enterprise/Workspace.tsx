import { useEffect, useState } from "react";
import { ConfirmButton, TOP, useAction } from "./action";
import { RequestFailure, call, callPage, page, prefix, send } from "./api";
import { signInReason } from "./reasons";
import {
  AdminActionsPanel,
  ApprovalReview,
  CloudTransferPanel,
  HistoricalProfilePanel,
  NotificationsPanel,
  SettingsPanel,
  type Review,
} from "./Panels";

type Listing = "assets" | "jobs" | "members" | "incidents";
const noCursors: Record<Listing, string | null> = {
  assets: null,
  jobs: null,
  members: null,
  incidents: null,
};
type Session = {
  user_id: string;
  role: string;
  csrf_token: string;
  tenant_release?: boolean;
  managed_connectors?: boolean;
  historical_archive?: boolean;
  structured_inspection?: boolean;
  connector_delivery?: boolean;
  cloud_intake?: boolean;
};
type Organization = {
  name: string;
  registry_revision: number;
  profile: string;
};
type Asset = { id: string; label: string; size: number; retired: boolean };
type Job = {
  id: string;
  state: string;
  decision: string | null;
  matched_asset: string | null;
  legacy_version?: string | null;
  view_id?: string | null;
  created_at?: string | null;
  uninspected_images?: number | null;
  view_lineage?: Array<{
    id: string;
    transform: string | null;
    ordinal: number | null;
    size: number;
  }>;
};
type Member = {
  user_id: string;
  username: string;
  role: string;
  enabled: boolean;
};
type Incident = {
  job_id: string;
  revision: number;
  state: "OPEN" | "INVESTIGATING" | "RESOLVED";
  assignee: string | null;
  escalated?: boolean;
  opened_at?: string | null;
};
type Event = {
  sequence: number;
  state: string;
  occurred_at: string;
  action?: string;
};
type ActivityPage = {
  cursor: number;
  more: boolean;
  events: Array<Event & { cursor: number; job_id: string }>;
};
type InvestigationFilter = {
  name: string;
  state: Incident["state"] | null;
  mine: boolean;
  escalated: boolean;
};
const blankFilter: InvestigationFilter = {
  name: "",
  state: null,
  mine: false,
  escalated: false,
};
type Policy = {
  revision: number;
  allow: boolean;
  newest_action?: number;
  since_approval?: Review;
  changes: Array<{
    id: string;
    requested_by: string;
    allow: boolean;
    status: string;
    base_revision: number;
    expires_at: string;
  }>;
};
type Witness = {
  state: "MATCHED" | "BEHIND" | "CONFLICT";
  local_size: number;
  acknowledged_size: number;
  witness_epoch: number;
};
type Transfer = {
  id: string;
  state: string;
  decision: string | null;
  release_started: boolean;
  expired: boolean;
  delegated?: boolean;
};
type DeliveryOption = {
  connector_id: string;
  label: string;
  destination: string;
  operation: string;
};
type DeliveryGrant = { expires_at: string; grant: string };
type Operations = {
  job_states: Record<string, number>;
  scan_outcomes: Record<string, number>;
  expired_leases: number;
  incident_states: Record<string, number>;
};
type ProcessMetrics = {
  measurements: Array<{
    operation: string;
    result: string;
    count: number;
    duration_sum_ms: number;
  }>;
};
type Connector = {
  id: string;
  label: string;
  kind: string;
  state: string;
  last_seen: string | null;
};
type ConnectorInvite = Connector & {
  enrollment_code: string;
  expires_in: number;
};
type HistoricalArchive = {
  manifest: {
    id: string;
    artifacts: Array<{
      id: string;
      kind: string;
      size: number;
      sha256: string;
    }>;
  };
};
const connectorKinds = {
  BROWSER: "Browser",
  WINDOWS_STAGING: "Windows staging",
  SMTP: "SMTP",
  OBJECT: "Object storage",
  DEVELOPER: "Developer",
};

/** Rows by identity, so a row that moved between two pages is shown once and in its newest state. */
function joined<T>(known: T[], page: T[], id: (row: T) => string): T[] {
  const fresh = new Set(page.map(id));
  return [...known.filter((row) => !fresh.has(id(row))), ...page];
}

export function EnterpriseWorkspace() {
  const [session, setSession] = useState<Session | null>(null);
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [members, setMembers] = useState<Member[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [filters, setFilters] = useState<InvestigationFilter[]>([]);
  const [draftFilter, setDraftFilter] = useState(blankFilter);
  const [savedFilter, setSavedFilter] = useState("");
  const [timeline, setTimeline] = useState<{ job: string; events: Event[] }>();
  const [cursors, setCursors] = useState(noCursors);
  const [error, setError] = useState(() =>
    signInReason(window.location.search),
  );
  const [roles, setRoles] = useState<Record<string, string>>({});
  const [jobFile, setJobFile] = useState<File>();
  const [jobKey, setJobKey] = useState("");
  const [assetFile, setAssetFile] = useState<File>();
  const [label, setLabel] = useState("");
  const [policy, setPolicy] = useState<Policy>();
  const [witness, setWitness] = useState<Witness>();
  const [transferMode, setTransferMode] = useState(false);
  const [transferId, setTransferId] = useState("");
  const [transfer, setTransfer] = useState<Transfer>();
  const [operations, setOperations] = useState<Operations>();
  const [processMetrics, setProcessMetrics] = useState<ProcessMetrics>();
  const [activity, setActivity] = useState<ActivityPage>({
    cursor: 0,
    more: false,
    events: [],
  });
  const [indicatorAsset, setIndicatorAsset] = useState("");
  const [indicatorKind, setIndicatorKind] = useState("python");
  const [indicatorFile, setIndicatorFile] = useState<File>();
  const [deliveryOptions, setDeliveryOptions] = useState<DeliveryOption[]>([]);
  const [deliveryTarget, setDeliveryTarget] = useState("");
  const [deliveryGrant, setDeliveryGrant] = useState<DeliveryGrant>();
  const [receiptState, setReceiptState] = useState("");
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [connectorLabel, setConnectorLabel] = useState("");
  const [connectorKind, setConnectorKind] = useState("BROWSER");
  const [invite, setInvite] = useState<ConnectorInvite>();
  const [historyArchive, setHistoryArchive] = useState<HistoricalArchive>();

  function clearSession() {
    setSession(null);
    setOrganization(null);
    setJobs([]);
    setAssets([]);
    setMembers([]);
    setRoles({});
    setIncidents([]);
    setCursors(noCursors);
    setFilters([]);
    setDraftFilter(blankFilter);
    setSavedFilter("");
    setTimeline(undefined);
    setJobFile(undefined);
    setJobKey("");
    setAssetFile(undefined);
    setLabel("");
    setPolicy(undefined);
    setWitness(undefined);
    setTransferMode(false);
    setTransferId("");
    setTransfer(undefined);
    setOperations(undefined);
    setProcessMetrics(undefined);
    setActivity({ cursor: 0, more: false, events: [] });
    setIndicatorAsset("");
    setIndicatorKind("python");
    setIndicatorFile(undefined);
    setDeliveryOptions([]);
    setDeliveryTarget("");
    setDeliveryGrant(undefined);
    setReceiptState("");
    setConnectors([]);
    setConnectorLabel("");
    setConnectorKind("BROWSER");
    setInvite(undefined);
    setHistoryArchive(undefined);
  }

  /** Loads everything again. If another account signed in in this browser, the page starts from the beginning. */
  async function refresh() {
    const active = await call<Session>("/session");
    if (session && session.user_id !== active.user_id) {
      clearSession();
      page.reload();
      return;
    }
    setSession(active);
    const org = await call<Organization>("/organization");
    const none = { rows: [], next: null };
    const scopedAssets = await callPage<Asset>("/assets");
    const scopedJobs = await callPage<Job>("/jobs");
    const scopedMembers =
      active.role === "TENANT_ADMIN"
        ? await callPage<Member>("/members")
        : none;
    const scopedIncidents =
      active.role === "OPERATOR"
        ? none
        : await callPage<Incident>(incidentPath(savedFilter));
    const releasePolicy = active.tenant_release
      ? await call<Policy>("/release-policy")
      : undefined;
    const inventory =
      active.managed_connectors && active.role !== "OPERATOR"
        ? await call<Connector[]>("/connectors")
        : [];
    setOrganization(org);
    setAssets(scopedAssets.rows);
    setJobs(scopedJobs.rows);
    setMembers(scopedMembers.rows);
    setIncidents(scopedIncidents.rows);
    setCursors({
      assets: scopedAssets.next,
      jobs: scopedJobs.next,
      members: scopedMembers.next,
      incidents: scopedIncidents.next,
    });
    setPolicy(releasePolicy);
    setConnectors(inventory);
  }

  useEffect(() => {
    if (window.location.search)
      window.history.replaceState(null, "", window.location.pathname);
    void refresh().catch((failure: Error) => {
      if (failure instanceof RequestFailure && failure.status === 401)
        clearSession();
      else setError(failure.message);
    });
  }, []);

  const account = session?.user_id;
  useEffect(() => {
    if (!account || typeof BroadcastChannel === "undefined") return;
    // Tabs of one browser share the session. This tells the others who it belongs to, without a request.
    const tabs = new BroadcastChannel("rootsentinel-enterprise-account");
    tabs.onmessage = (event) => {
      if (event.data === account) return;
      clearSession();
      page.reload();
    };
    tabs.postMessage(account);
    return () => tabs.close();
  }, [account]);

  useEffect(() => {
    if (!invite) return;
    const timer = setTimeout(
      () => setInvite(undefined),
      invite.expires_in * 1000,
    );
    return () => clearTimeout(timer);
  }, [invite]);

  useEffect(() => {
    if (!deliveryGrant) return;
    const expiry = Date.parse(deliveryGrant.expires_at);
    const timer = setTimeout(
      () => setDeliveryGrant(undefined),
      Math.max(0, Math.min(300_000, expiry - Date.now())),
    );
    return () => clearTimeout(timer);
  }, [deliveryGrant]);

  const { busy, run, problem } = useAction(expire, refresh);

  function action(at: string, operation: () => Promise<void>) {
    setError("");
    return run(at, operation);
  }

  /** Sends the newest action that this page showed. If something newer exists, the page loads it and keeps the reason. */
  async function decideRelease(path: string, choice: object) {
    try {
      await call(`/release-policy/proposals${path}`, {
        method: "POST",
        headers: changeHeaders,
        body: JSON.stringify({
          ...choice,
          seen_action: policy?.newest_action,
        }),
      });
    } catch (failure) {
      if (!(failure instanceof RequestFailure) || failure.status !== 409)
        throw failure;
      let advice = "";
      try {
        await refresh();
        if (failure.code === "CHANGES_NOT_SEEN")
          advice = " The page now shows it. Read it before you decide again.";
      } catch (again) {
        if (again instanceof RequestFailure && again.status === 401)
          throw again;
        advice =
          " The change could not be loaded. Reload the page before you decide again.";
      }
      throw new RequestFailure(failure.status, failure.code, advice);
    }
    await refresh();
  }

  const mutation = { "X-CSRF-Token": session?.csrf_token ?? "" };
  const admin = session?.role === "TENANT_ADMIN";
  const changeHeaders = { ...mutation, "Content-Type": "application/json" };

  async function changeMember(member: Member, change: Partial<Member>) {
    const { role, enabled } = { ...member, ...change };
    await call(`/members/${member.user_id}`, {
      method: "PATCH",
      headers: changeHeaders,
      body: JSON.stringify({ role, enabled }),
    });
    if (change.role)
      setRoles(({ [member.user_id]: _saved, ...others }) => others);
    await refresh();
  }

  function inspectionHeaders(file: File): Record<string, string> {
    if (organization?.profile !== "rs-enterprise-structured-v2") return {};
    const suffix = file.name.split(".").at(-1)?.toLowerCase();
    return suffix && ["pdf", "docx", "png", "py"].includes(suffix)
      ? { "X-Inspection-Format": suffix }
      : {};
  }

  function incidentPath(name: string) {
    return name ? `/incidents?saved=${encodeURIComponent(name)}` : "/incidents";
  }

  async function applyFilter(name: string) {
    const page = await callPage<Incident>(incidentPath(name));
    setIncidents(page.rows);
    setCursors((known) => ({ ...known, incidents: page.next }));
    setSavedFilter(name);
    setTimeline(undefined);
  }

  async function loadMore(which: Listing) {
    const next = async <T,>(
      path: string,
      add: (rows: T[]) => void,
    ): Promise<void> => {
      const page = await callPage<T>(path, cursors[which]);
      add(page.rows);
      setCursors((known) => ({ ...known, [which]: page.next }));
    };
    if (which === "assets")
      await next<Asset>("/assets", (rows) =>
        setAssets((known) => joined(known, rows, (row) => row.id)),
      );
    else if (which === "jobs")
      await next<Job>("/jobs", (rows) =>
        setJobs((known) => joined(known, rows, (row) => row.id)),
      );
    else if (which === "members")
      await next<Member>("/members", (rows) =>
        setMembers((known) => joined(known, rows, (row) => row.user_id)),
      );
    else
      await next<Incident>(incidentPath(savedFilter), (rows) =>
        setIncidents((known) => joined(known, rows, (row) => row.job_id)),
      );
  }

  function moreButton(which: Listing) {
    return (
      cursors[which] && (
        <>
          <button
            type="button"
            disabled={busy}
            onClick={() => void action(`more/${which}`, () => loadMore(which))}
          >
            Load older {which}
          </button>
          {problem(`more/${which}`)}
        </>
      )
    );
  }

  function expire() {
    clearSession();
    setError("Your session ended. Sign in again.");
  }

  async function saveFilter(remove: boolean) {
    await call("/incident-filters", {
      method: "POST",
      headers: changeHeaders,
      body: JSON.stringify({ ...draftFilter, remove }),
    });
    setFilters(await call<InvestigationFilter[]>("/incident-filters"));
    await applyFilter(remove ? "" : draftFilter.name);
  }

  async function checkTransfer(id: string) {
    setDeliveryOptions([]);
    setDeliveryTarget("");
    setDeliveryGrant(undefined);
    setReceiptState("");
    setTransfer(undefined);
    const checked = await call<Transfer>(
      `/transfers/${encodeURIComponent(id)}`,
    );
    setTransfer(checked);
    const listed = jobs.find((job) => job.id === checked.id);
    if (listed && listed.state !== checked.state) await refresh();
  }

  return (
    <main className="workspace" aria-busy={busy}>
      <h1>{organization?.name ?? "Enterprise workspace"}</h1>
      {error && <p role="alert">{error}</p>}
      {problem(TOP)}
      {session ? (
        <>
          <p>
            {session.role} · {organization?.profile} · Registry revision{" "}
            {organization?.registry_revision}
          </p>
          {organization?.profile === "rs-enterprise-exact-v1" && (
            <p role="note">
              <strong>Only exact copies are blocked.</strong> A file that
              differs from a protected file by a single byte, or that contains
              one, is allowed.
              {admin &&
                (session.structured_inspection
                  ? " Enable structured inspection under Protected assets to look inside files."
                  : " Structured inspection is not enabled for this service.")}
            </p>
          )}
          <button
            disabled={busy}
            onClick={() => void action("page", () => refresh())}
          >
            Refresh
          </button>{" "}
          <button
            disabled={busy}
            onClick={() =>
              void action("page", async () => {
                await call("/logout", { method: "POST", headers: mutation });
                clearSession();
              })
            }
          >
            Sign out
          </button>
          {problem("page")}
          {admin && organization && (
            <SettingsPanel
              csrf={session.csrf_token}
              onOutdated={refresh}
              name={organization.name}
              onExpired={expire}
              onChanged={refresh}
            />
          )}
          {session.role !== "OPERATOR" && (
            <>
              <NotificationsPanel onExpired={expire} />
              <AdminActionsPanel onExpired={expire} />
            </>
          )}
          {session.cloud_intake && (admin || session.role === "OPERATOR") && (
            <CloudTransferPanel
              csrf={session.csrf_token}
              onOutdated={refresh}
              structured={
                organization?.profile === "rs-enterprise-structured-v2"
              }
              onExpired={expire}
              onAdmitted={async (id) => {
                setTransferId(id);
                await checkTransfer(id);
                await refresh();
              }}
            />
          )}
          {session.historical_archive && admin && (
            <HistoricalProfilePanel
              csrf={session.csrf_token}
              onOutdated={refresh}
              assets={assets}
              onExpired={expire}
              onChanged={refresh}
            />
          )}
          {session.managed_connectors && session.role !== "OPERATOR" && (
            <section aria-labelledby="enterprise-connectors">
              <h2 id="enterprise-connectors">Connector inventory</h2>
              {admin && (
                <form
                  onSubmit={(event) => {
                    event.preventDefault();
                    void action("connectors", async () => {
                      setInvite(undefined);
                      setInvite(
                        await call<ConnectorInvite>("/connectors", {
                          method: "POST",
                          headers: changeHeaders,
                          body: JSON.stringify({
                            label: connectorLabel,
                            kind: connectorKind,
                          }),
                        }),
                      );
                      setConnectorLabel("");
                      await refresh();
                    });
                  }}
                >
                  <label>
                    Connector name{" "}
                    <input
                      required
                      maxLength={120}
                      value={connectorLabel}
                      onChange={(event) =>
                        setConnectorLabel(event.target.value)
                      }
                    />
                  </label>
                  <label>
                    Connector type{" "}
                    <select
                      value={connectorKind}
                      onChange={(event) => setConnectorKind(event.target.value)}
                    >
                      {Object.entries(connectorKinds).map(([key, name]) => (
                        <option key={key} value={key}>
                          {name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button disabled={busy}>Create enrollment code</button>
                  {problem("connectors")}
                </form>
              )}
              {invite && (
                <div>
                  <p>
                    Enrollment for {invite.label} expires after{" "}
                    {invite.expires_in} seconds.
                  </p>
                  <p>
                    Connector ID <code>{invite.id}</code>
                  </p>
                  <code>{invite.enrollment_code}</code>{" "}
                  <button onClick={() => setInvite(undefined)}>
                    Hide enrollment code
                  </button>
                </div>
              )}
              <ul>
                {connectors.map((connector) => (
                  <li key={connector.id}>
                    {connector.label} · {connector.state}
                    {connector.last_seen &&
                      ` · Last heartbeat ${new Date(connector.last_seen).toLocaleString()}`}{" "}
                    {admin && connector.state !== "REVOKED" && (
                      <>
                        <button
                          disabled={busy}
                          onClick={() =>
                            void action(
                              `connector/${connector.id}`,
                              async () => {
                                setInvite(undefined);
                                setInvite(
                                  await call<ConnectorInvite>(
                                    `/connectors/${connector.id}/rotate`,
                                    { method: "POST", headers: mutation },
                                  ),
                                );
                                await refresh();
                              },
                            )
                          }
                        >
                          Rotate enrollment
                        </button>
                        <ConfirmButton
                          label="Revoke connector"
                          name={`Revoke connector ${connector.label}`}
                          question={`Revoke ${connector.label}? It cannot be enrolled again.`}
                          confirm="Revoke"
                          disabled={busy}
                          onConfirm={() =>
                            void action(
                              `connector/${connector.id}`,
                              async () => {
                                setInvite(undefined);
                                await call(
                                  `/connectors/${connector.id}/revoke`,
                                  {
                                    method: "POST",
                                    headers: mutation,
                                  },
                                );
                                await refresh();
                              },
                            )
                          }
                        />
                        {problem(`connector/${connector.id}`)}
                      </>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}
          {session.role !== "OPERATOR" && (
            <section aria-labelledby="enterprise-operations">
              <h2 id="enterprise-operations">Activity</h2>
              {admin && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void action("metrics", async () => {
                      setProcessMetrics(
                        await call<ProcessMetrics>("/operations/metrics"),
                      );
                    })
                  }
                >
                  Load API process metrics
                </button>
              )}
              {problem("metrics")}
              {processMetrics && (
                <table>
                  <caption>API process measurements</caption>
                  <thead>
                    <tr>
                      <th>Operation</th>
                      <th>Result</th>
                      <th>Count</th>
                      <th>Total milliseconds</th>
                    </tr>
                  </thead>
                  <tbody>
                    {processMetrics.measurements.map((metric) => (
                      <tr key={`${metric.operation}/${metric.result}`}>
                        <td>{metric.operation}</td>
                        <td>{metric.result}</td>
                        <td>{metric.count}</td>
                        <td>{metric.duration_sum_ms}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              <button
                disabled={busy}
                onClick={() =>
                  void action("activity", async () => {
                    const page = await call<ActivityPage>(
                      `/notifications/replay?after=${activity.cursor}`,
                    );
                    setActivity({
                      ...page,
                      events: [...activity.events, ...page.events].slice(-100),
                    });
                  })
                }
              >
                {activity.more
                  ? "Load next activity page"
                  : "Check for new activity"}
              </button>
              {problem("activity")}
              <ul aria-label="Incident activity">
                {activity.events.map((event) => (
                  <li key={event.cursor}>
                    {event.job_id} · {event.action} · {event.state}
                  </li>
                ))}
              </ul>
              <button
                disabled={busy}
                onClick={() =>
                  void action("counts", async () => {
                    setOperations(await call<Operations>("/operations"));
                  })
                }
              >
                Load activity counts
              </button>
              {problem("counts")}
              {operations && (
                <dl aria-live="polite">
                  <dt>Pending jobs</dt>
                  <dd>{operations.job_states.PENDING ?? 0}</dd>
                  <dt>Expired leases</dt>
                  <dd>{operations.expired_leases}</dd>
                  <dt>Blocked scans</dt>
                  <dd>{operations.scan_outcomes.BLOCK ?? 0}</dd>
                  <dt>Incomplete scans</dt>
                  <dd>{operations.scan_outcomes.INDETERMINATE ?? 0}</dd>
                  <dt>Open incidents</dt>
                  <dd>{operations.incident_states.OPEN ?? 0}</dd>
                </dl>
              )}
            </section>
          )}
          {session.historical_archive && (
            <section aria-labelledby="enterprise-history">
              <h2 id="enterprise-history">Historical evidence</h2>
              <button
                disabled={busy}
                onClick={() =>
                  void action("history", async () => {
                    setHistoryArchive(
                      await call<HistoricalArchive>("/history/archive"),
                    );
                  })
                }
              >
                Load archive inventory
              </button>
              {problem("history")}
              {historyArchive && (
                <ul aria-label="Historical artifacts">
                  {historyArchive.manifest.artifacts.map((item) => (
                    <li key={item.id}>
                      <a
                        href={`${prefix}/history/archive/${encodeURIComponent(item.id)}`}
                      >
                        Download {item.kind.replaceAll("-", " ")} {item.id}
                      </a>{" "}
                      ({item.size} bytes)
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
          {session.tenant_release && policy && (
            <section aria-labelledby="enterprise-release-policy">
              <h2 id="enterprise-release-policy">Release policy</h2>
              <p>
                Revision {policy.revision} ·{" "}
                {policy.allow ? "Delivery enabled after inspection" : "Hold"}
              </p>
              {policy.since_approval && (
                <ApprovalReview
                  review={policy.since_approval}
                  allowed={policy.allow}
                />
              )}
              {admin && (
                <p>
                  A change needs two administrator accounts. That does not prove
                  that two people agreed.
                </p>
              )}
              {admin && (
                <button
                  disabled={busy}
                  onClick={() =>
                    void action("propose", () =>
                      decideRelease("", {
                        allow: !policy.allow,
                        base_revision: policy.revision,
                      }),
                    )
                  }
                >
                  {policy.allow
                    ? "Propose holding delivery"
                    : "Propose enabling delivery"}
                </button>
              )}
              {problem("propose")}
              <ul>
                {policy.changes.map((change) => (
                  <li key={change.id}>
                    {change.allow ? "Enable delivery" : "Hold delivery"} ·{" "}
                    {change.status} · Based on revision {change.base_revision}{" "}
                    {admin &&
                      change.status === "PENDING" &&
                      change.requested_by !== session.user_id &&
                      [true, false].map((approved) => (
                        <button
                          key={String(approved)}
                          disabled={
                            busy ||
                            (approved &&
                              change.base_revision !== policy.revision)
                          }
                          onClick={() =>
                            void action(`decide/${change.id}`, () =>
                              decideRelease(`/${change.id}/decision`, {
                                approved,
                              }),
                            )
                          }
                        >
                          {approved ? "Approve proposal" : "Reject proposal"}
                        </button>
                      ))}
                    {problem(`decide/${change.id}`)}
                  </li>
                ))}
              </ul>
              {session.role !== "OPERATOR" && (
                <>
                  <button
                    disabled={busy}
                    onClick={() =>
                      void action("witness", async () => {
                        setWitness(undefined);
                        setWitness(await call<Witness>("/release-witness"));
                      })
                    }
                  >
                    Check independent witness
                  </button>
                  {problem("witness")}
                  {witness && (
                    <p role="status">
                      {witness.state} · Local checkpoint {witness.local_size}.
                      Witness acknowledged {witness.acknowledged_size}, epoch{" "}
                      {witness.witness_epoch}.
                    </p>
                  )}
                </>
              )}
            </section>
          )}
          <section aria-labelledby="enterprise-jobs">
            <h2 id="enterprise-jobs">Scan jobs</h2>
            <p>Exact-byte decisions do not authorize delivery.</p>
            {(admin || session.role === "OPERATOR") && (
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!jobFile) return;
                  void action("scan", async () => {
                    const admitted = await call<Job>(
                      transferMode ? "/transfers" : "/jobs",
                      {
                        method: "POST",
                        headers: {
                          ...mutation,
                          "Content-Type": "application/octet-stream",
                          "Idempotency-Key": jobKey,
                          ...inspectionHeaders(jobFile),
                        },
                        body: jobFile,
                      },
                    );
                    if (transferMode) {
                      setTransferId(admitted.id);
                      await checkTransfer(admitted.id);
                    }
                    await refresh();
                    setJobFile(undefined);
                  });
                }}
              >
                <label>
                  File to scan{" "}
                  <input
                    type="file"
                    onChange={(event) => {
                      setJobFile(event.target.files?.[0]);
                      setJobKey(crypto.randomUUID());
                    }}
                  />
                </label>{" "}
                {session.tenant_release && (
                  <label>
                    <input
                      type="checkbox"
                      checked={transferMode}
                      onChange={(event) => {
                        setTransferMode(event.target.checked);
                        setJobKey(crypto.randomUUID());
                      }}
                    />
                    Request a single-use file release after inspection
                  </label>
                )}
                <button disabled={busy || !jobFile}>Submit scan</button>
                {problem("scan")}
              </form>
            )}
            {session.tenant_release &&
              (admin || session.role === "OPERATOR") && (
                <form
                  onSubmit={(event) => {
                    event.preventDefault();
                    void action("check", () => checkTransfer(transferId));
                  }}
                >
                  <label>
                    Transfer ID{" "}
                    <input
                      value={transferId}
                      onChange={(event) => {
                        setTransferId(event.target.value);
                        setTransfer(undefined);
                        setDeliveryOptions([]);
                        setDeliveryTarget("");
                        setDeliveryGrant(undefined);
                        setReceiptState("");
                      }}
                    />
                  </label>{" "}
                  <button disabled={busy || !transferId}>Check transfer</button>
                  {problem("check")}
                  {transfer && (
                    <p role="status">
                      {transfer.state} {transfer.decision}
                      {transfer.release_started &&
                        " · Release attempt recorded"}
                      {transfer.expired && " · Expired"}
                    </p>
                  )}
                  {transfer?.decision === "ALLOW" &&
                    !transfer.release_started &&
                    !transfer.delegated &&
                    !transfer.expired && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void action("release", async () => {
                            const response = await send(
                              `/transfers/${transfer.id}/release`,
                              {
                                method: "POST",
                                headers: mutation,
                              },
                            ).catch((failure: unknown) => {
                              setTransfer(undefined);
                              throw failure;
                            });
                            const url = URL.createObjectURL(
                              await response.blob(),
                            );
                            const link = document.createElement("a");
                            link.href = url;
                            link.download = "rootsentinel-transfer.bin";
                            link.click();
                            setTimeout(() => URL.revokeObjectURL(url), 1000);
                            await checkTransfer(transfer.id);
                          })
                        }
                      >
                        Request verified download
                      </button>
                    )}
                  {problem("release")}
                  {session.connector_delivery &&
                    transfer &&
                    !transfer.expired &&
                    transfer.decision === "ALLOW" &&
                    !transfer.delegated &&
                    !transfer.release_started && (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void action("delegate", async () => {
                              setDeliveryOptions(
                                await call<DeliveryOption[]>(
                                  `/transfers/${transfer.id}/connector-options`,
                                  {
                                    method: "POST",
                                    headers: mutation,
                                  },
                                ),
                              );
                            })
                          }
                        >
                          Find enrolled destinations
                        </button>
                        {deliveryOptions.length > 0 && (
                          <>
                            <label>
                              Delivery destination
                              <select
                                value={deliveryTarget}
                                onChange={(event) =>
                                  setDeliveryTarget(event.target.value)
                                }
                              >
                                <option value="">Choose a destination</option>
                                {deliveryOptions.map((option) => (
                                  <option
                                    key={option.connector_id}
                                    value={option.connector_id}
                                  >
                                    {option.label} · {option.destination}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <button
                              type="button"
                              disabled={busy || !deliveryTarget}
                              onClick={() =>
                                void action("delegate", async () => {
                                  const route = deliveryOptions.find(
                                    (option) =>
                                      option.connector_id === deliveryTarget,
                                  );
                                  if (!route) return;
                                  const {
                                    connector_id,
                                    destination,
                                    operation,
                                  } = route;
                                  const grant = await call<DeliveryGrant>(
                                    `/transfers/${transfer.id}/delegate`,
                                    {
                                      method: "POST",
                                      headers: changeHeaders,
                                      body: JSON.stringify({
                                        connector_id,
                                        destination,
                                        operation,
                                      }),
                                    },
                                  );
                                  setTransfer({ ...transfer, delegated: true });
                                  setDeliveryOptions([]);
                                  setDeliveryTarget("");
                                  setDeliveryGrant(grant);
                                })
                              }
                            >
                              Delegate delivery
                            </button>
                          </>
                        )}
                      </>
                    )}
                  {problem("delegate")}
                  {deliveryGrant && (
                    <label>
                      Short-lived delivery grant
                      <textarea
                        readOnly
                        value={JSON.stringify(deliveryGrant)}
                      />
                    </label>
                  )}
                  {transfer?.delegated && !transfer.release_started && (
                    <p role="note">
                      The delivery grant is shown once and cannot be issued
                      again. If it is lost or expires, submit the file again.
                    </p>
                  )}
                  {session.connector_delivery && transfer?.delegated && (
                    <>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void action("receipt", async () => {
                            const receipt = await call<{ state: string }>(
                              `/transfers/${transfer.id}/reconcile`,
                              {
                                method: "POST",
                                headers: mutation,
                              },
                            );
                            setReceiptState(receipt.state);
                          })
                        }
                      >
                        Check connector receipt
                      </button>
                      {problem("receipt")}
                      {receiptState && <p role="status">{receiptState}</p>}
                    </>
                  )}
                </form>
              )}
            <ul>
              {jobs.map((job) => (
                <li key={job.id}>
                  <code>{job.id}</code> · {job.state}
                  {job.decision && ` · ${job.decision}`}
                  {job.created_at &&
                    ` · ${new Date(job.created_at).toLocaleString()}`}
                  {(job.uninspected_images ?? 0) > 0 &&
                    ` · ${job.uninspected_images} picture(s) matched by bytes only, content not inspected`}
                  {job.matched_asset && ` · Asset ${job.matched_asset}`}{" "}
                  {job.legacy_version &&
                    ` · Historical version ${job.legacy_version}`}{" "}
                  {job.view_id && (
                    <details>
                      <summary>Derived detection evidence</summary>
                      <code>{job.view_id}</code>
                      <ol>
                        {job.view_lineage?.map((view) => (
                          <li key={view.id}>
                            {view.transform ?? "Original content"} · {view.size}{" "}
                            bytes
                          </li>
                        ))}
                      </ol>
                    </details>
                  )}
                  {(admin || session.role === "OPERATOR") &&
                    ["PENDING", "LEASED"].includes(job.state) && (
                      <button
                        disabled={busy}
                        aria-label={`Cancel job ${job.id}`}
                        onClick={() =>
                          void action(`cancel/${job.id}`, async () => {
                            await call(`/jobs/${job.id}/cancel`, {
                              method: "POST",
                              headers: mutation,
                            });
                            await refresh();
                          })
                        }
                      >
                        Cancel
                      </button>
                    )}
                  {problem(`cancel/${job.id}`)}
                </li>
              ))}
            </ul>
            {moreButton("jobs")}
          </section>
          <section aria-labelledby="enterprise-assets">
            <h2 id="enterprise-assets">Protected assets</h2>
            {admin && session.structured_inspection && organization && (
              <section aria-label="Structured inspection">
                <p>Current inspection profile: {organization.profile}</p>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void action("inspection", async () => {
                      const profile =
                        organization.profile === "rs-enterprise-structured-v2"
                          ? "rs-enterprise-exact-v1"
                          : "rs-enterprise-structured-v2";
                      await call("/organization/inspection", {
                        method: "POST",
                        headers: changeHeaders,
                        body: JSON.stringify({
                          profile,
                          expected_revision: organization.registry_revision,
                        }),
                      });
                      await refresh();
                    })
                  }
                >
                  {organization.profile === "rs-enterprise-structured-v2"
                    ? "Select exact inspection"
                    : "Enable structured inspection"}
                </button>
                {problem("inspection")}
                <form
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (!indicatorAsset || !indicatorFile) return;
                    void action("indicator", async () => {
                      await call(
                        `/assets/${encodeURIComponent(indicatorAsset)}/indicator/${indicatorKind}`,
                        {
                          method: "POST",
                          headers: {
                            ...mutation,
                            "Content-Type": "application/octet-stream",
                          },
                          body: indicatorFile,
                        },
                      );
                      setIndicatorFile(undefined);
                      await refresh();
                    });
                  }}
                >
                  <label>
                    Protected asset{" "}
                    <select
                      required
                      value={indicatorAsset}
                      onChange={(event) =>
                        setIndicatorAsset(event.target.value)
                      }
                    >
                      <option value="">Choose an asset</option>
                      {assets
                        .filter((asset) => !asset.retired)
                        .map((asset) => (
                          <option key={asset.id} value={asset.id}>
                            {asset.label}
                          </option>
                        ))}
                    </select>
                  </label>
                  <label>
                    Indicator type{" "}
                    <select
                      value={indicatorKind}
                      onChange={(event) => setIndicatorKind(event.target.value)}
                    >
                      <option value="python">Python source</option>
                      <option value="winnowing">Shifted or edited bytes</option>
                      <option value="cdc">Content-defined chunks</option>
                      <option value="canary">Canary token</option>
                    </select>
                  </label>
                  <label>
                    Original indicator bytes{" "}
                    <input
                      type="file"
                      onChange={(event) =>
                        setIndicatorFile(event.target.files?.[0])
                      }
                    />
                  </label>
                  <button disabled={busy || !indicatorFile || !indicatorAsset}>
                    Verify and backfill
                  </button>
                  {problem("indicator")}
                </form>
              </section>
            )}
            {admin && (
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!assetFile) return;
                  void action("asset", async () => {
                    await call(`/assets?label=${encodeURIComponent(label)}`, {
                      method: "POST",
                      headers: {
                        ...mutation,
                        "Content-Type": "application/octet-stream",
                      },
                      body: assetFile,
                    });
                    await refresh();
                  });
                }}
              >
                <label>
                  Asset label{" "}
                  <input
                    value={label}
                    required
                    maxLength={120}
                    onChange={(event) => setLabel(event.target.value)}
                  />
                </label>{" "}
                <label>
                  Original file{" "}
                  <input
                    type="file"
                    onChange={(event) => setAssetFile(event.target.files?.[0])}
                  />
                </label>{" "}
                <button disabled={busy || !assetFile || !label}>
                  Register asset
                </button>
                {problem("asset")}
              </form>
            )}
            <ul>
              {assets.map((asset) => (
                <li key={asset.id}>
                  {asset.label} · {asset.size} bytes
                  {asset.retired && " · Retired"}{" "}
                  {admin && !asset.retired && (
                    <ConfirmButton
                      label="Retire"
                      name={`Retire ${asset.label}`}
                      question={`Stop protecting ${asset.label}? This cannot be undone.`}
                      confirm="Retire file"
                      disabled={busy}
                      onConfirm={() =>
                        void action(`retire/${asset.id}`, async () => {
                          await call(`/assets/${asset.id}/retire`, {
                            method: "POST",
                            headers: mutation,
                          });
                          await refresh();
                        })
                      }
                    />
                  )}
                  {problem(`retire/${asset.id}`)}
                </li>
              ))}
            </ul>
            {moreButton("assets")}
          </section>
          {session.role !== "OPERATOR" && (
            <section aria-labelledby="enterprise-incidents">
              <h2 id="enterprise-incidents">Incidents</h2>
              <button
                disabled={busy}
                onClick={() =>
                  void action("filters", async () => {
                    setFilters(
                      await call<InvestigationFilter[]>("/incident-filters"),
                    );
                  })
                }
              >
                Load saved investigation filters
              </button>
              {problem("filters")}
              <label>
                Saved investigation filter
                <select
                  value={savedFilter}
                  disabled={busy}
                  onChange={(event) => {
                    const name = event.target.value;
                    setDraftFilter(
                      filters.find((item) => item.name === name) ?? blankFilter,
                    );
                    void action("saved-filter", () => applyFilter(name));
                  }}
                >
                  <option value="">All incidents</option>
                  {filters.map((item) => (
                    <option key={item.name}>{item.name}</option>
                  ))}
                </select>
              </label>
              {problem("saved-filter")}
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  void action("filter", () => saveFilter(false));
                }}
              >
                <label>
                  Filter name
                  <input
                    value={draftFilter.name}
                    maxLength={60}
                    required
                    onChange={(event) =>
                      setDraftFilter({
                        ...draftFilter,
                        name: event.target.value,
                      })
                    }
                  />
                </label>
                <label>
                  Incident state
                  <select
                    value={draftFilter.state ?? ""}
                    onChange={(event) => {
                      const state = event.target.value as
                        | Incident["state"]
                        | "";
                      setDraftFilter({ ...draftFilter, state: state || null });
                    }}
                  >
                    <option value="">Any state</option>
                    <option value="OPEN">Open</option>
                    <option value="INVESTIGATING">Investigating</option>
                    <option value="RESOLVED">Resolved</option>
                  </select>
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={draftFilter.mine}
                    onChange={(event) =>
                      setDraftFilter({
                        ...draftFilter,
                        mine: event.target.checked,
                      })
                    }
                  />
                  Assigned to me
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={draftFilter.escalated}
                    onChange={(event) =>
                      setDraftFilter({
                        ...draftFilter,
                        escalated: event.target.checked,
                      })
                    }
                  />
                  Escalated only
                </label>
                <button disabled={busy}>Save investigation filter</button>
                {filters.some((item) => item.name === draftFilter.name) && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void action("filter", () => saveFilter(true))
                    }
                  >
                    Delete investigation filter
                  </button>
                )}
                {problem("filter")}
              </form>
              <a href="/api/v1/enterprise/exports/incidents">
                Export incident events
              </a>{" "}
              <a href="/api/v1/enterprise/exports/incidents/ecs">
                Export ECS events
              </a>
              <ul>
                {incidents.map((incident) => (
                  <li key={incident.job_id}>
                    <code>{incident.job_id}</code> · {incident.state}{" "}
                    {incident.assignee && `· Assigned to ${incident.assignee} `}
                    {incident.escalated && "· Escalated "}
                    {incident.opened_at &&
                      `· Opened ${new Date(incident.opened_at).toLocaleString()} `}
                    {incident.state !== "RESOLVED" &&
                      (!incident.escalated || admin) && (
                        <button
                          disabled={busy}
                          onClick={() =>
                            void action(
                              `incident/${incident.job_id}`,
                              async () => {
                                await call(`/incidents/${incident.job_id}`, {
                                  method: "PATCH",
                                  headers: changeHeaders,
                                  body: JSON.stringify({
                                    expected_revision: incident.revision,
                                    escalation: !incident.escalated,
                                  }),
                                });
                                await applyFilter(savedFilter);
                              },
                            )
                          }
                        >
                          {incident.escalated
                            ? "Clear escalation"
                            : "Escalate incident"}
                        </button>
                      )}
                    <button
                      disabled={busy}
                      onClick={() =>
                        void action(`incident/${incident.job_id}`, async () =>
                          setTimeline({
                            job: incident.job_id,
                            events: await call<Event[]>(
                              `/incidents/${incident.job_id}/timeline`,
                            ),
                          }),
                        )
                      }
                    >
                      View timeline
                    </button>{" "}
                    <button
                      disabled={busy}
                      onClick={() =>
                        void action(`incident/${incident.job_id}`, async () => {
                          await call(`/incidents/${incident.job_id}`, {
                            method: "PATCH",
                            headers: {
                              ...mutation,
                              "Content-Type": "application/json",
                            },
                            body: JSON.stringify({
                              expected_revision: incident.revision,
                              state:
                                incident.state === "INVESTIGATING"
                                  ? "RESOLVED"
                                  : "INVESTIGATING",
                            }),
                          });
                          setTimeline(undefined);
                          await refresh();
                        })
                      }
                    >
                      {incident.state === "INVESTIGATING"
                        ? "Resolve"
                        : "Investigate"}
                    </button>{" "}
                    <button
                      disabled={busy || incident.assignee === session.user_id}
                      onClick={() =>
                        void action(`incident/${incident.job_id}`, async () => {
                          await call(`/incidents/${incident.job_id}`, {
                            method: "PATCH",
                            headers: {
                              ...mutation,
                              "Content-Type": "application/json",
                            },
                            body: JSON.stringify({
                              expected_revision: incident.revision,
                              assignee: session.user_id,
                            }),
                          });
                          setTimeline(undefined);
                          await refresh();
                        })
                      }
                    >
                      Assign to me
                    </button>
                    {problem(`incident/${incident.job_id}`)}
                  </li>
                ))}
              </ul>
              {moreButton("incidents")}
              {timeline && (
                <>
                  <h3>Timeline for {timeline.job}</h3>
                  <ol>
                    {timeline.events.map((event) => (
                      <li key={event.sequence}>
                        <time dateTime={event.occurred_at}>
                          {event.occurred_at}
                        </time>{" "}
                        · {event.state}{" "}
                        {event.action === "ESCALATE" && "· Escalated"}
                        {event.action === "CLEAR_ESCALATION" &&
                          "· Escalation cleared"}
                      </li>
                    ))}
                  </ol>
                </>
              )}
            </section>
          )}
          {admin && (
            <section aria-labelledby="enterprise-members">
              <h2 id="enterprise-members">Members</h2>
              <ul>
                {members.map((member) => (
                  <li key={member.user_id}>
                    {member.username} · {member.role} ·{" "}
                    {member.enabled ? "Enabled" : "Revoked"}{" "}
                    {member.user_id !== session.user_id && (
                      <>
                        <label>
                          Role for {member.username}{" "}
                          <select
                            disabled={busy}
                            value={roles[member.user_id] ?? member.role}
                            onChange={(event) =>
                              setRoles({
                                ...roles,
                                [member.user_id]: event.target.value,
                              })
                            }
                          >
                            <option>TENANT_ADMIN</option>
                            <option>ANALYST</option>
                            <option>OPERATOR</option>
                          </select>
                        </label>{" "}
                        <ConfirmButton
                          label="Save role"
                          name={`Save role for ${member.username}`}
                          question={`Make ${member.username} an administrator?`}
                          confirm="Make administrator"
                          when={roles[member.user_id] === "TENANT_ADMIN"}
                          disabled={
                            busy ||
                            (roles[member.user_id] ?? member.role) ===
                              member.role
                          }
                          onConfirm={() =>
                            void action(`member/${member.user_id}`, () =>
                              changeMember(member, {
                                role: roles[member.user_id],
                              }),
                            )
                          }
                        />{" "}
                        <ConfirmButton
                          label={member.enabled ? "Revoke" : "Restore"}
                          name={`${member.enabled ? "Revoke" : "Restore"} ${member.username}`}
                          question={
                            member.enabled
                              ? `Take all access from ${member.username}?`
                              : `Restore ${member.username} as an administrator?`
                          }
                          confirm={
                            member.enabled ? "Revoke access" : "Restore access"
                          }
                          when={
                            member.enabled || member.role === "TENANT_ADMIN"
                          }
                          disabled={busy}
                          onConfirm={() =>
                            void action(`member/${member.user_id}`, () =>
                              changeMember(member, {
                                enabled: !member.enabled,
                              }),
                            )
                          }
                        />
                        {problem(`member/${member.user_id}`)}
                      </>
                    )}
                  </li>
                ))}
              </ul>
              {moreButton("members")}
            </section>
          )}
        </>
      ) : (
        <>
          <button
            disabled={busy}
            onClick={() =>
              void action("sign-in", async () => {
                const start = await call<{ authorization_url: string }>(
                  "/auth/oidc/start",
                  { method: "POST" },
                );
                window.location.assign(start.authorization_url);
              })
            }
          >
            Sign in with your organization
          </button>
          {problem("sign-in")}
        </>
      )}
    </main>
  );
}
