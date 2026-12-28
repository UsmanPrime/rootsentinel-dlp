import { useId, useState, type FormEvent, type ReactNode } from "react";
import { TOP, useAction } from "./action";
import { call, callPage } from "./api";

const MAX_CLOUD_BYTES = 2 * 1024 * 1024;
const NOTIFICATION_PAGE = 50;

type Shared = {
  csrf: string;
  onExpired: () => void;
  onOutdated?: () => Promise<void>;
};
type Actions = ReturnType<typeof useAction>;

function Panel(props: {
  title: string;
  actions: Actions;
  children: ReactNode;
}) {
  const heading = useId();
  return (
    <section
      aria-labelledby={heading}
      aria-busy={props.actions.busy || undefined}
    >
      <h2 id={heading}>{props.title}</h2>
      {props.actions.busy && <p role="status">Loading</p>}
      {props.actions.problem(TOP)}
      {props.children}
    </section>
  );
}

type Dependencies = { healthy: boolean; checks: Record<string, string> };

export function SettingsPanel(
  props: Shared & { name: string; onChanged: () => Promise<void> },
) {
  const requests = useAction(props.onExpired, props.onOutdated);
  const { problem, busy, run } = requests;
  const [name, setName] = useState(props.name);
  const [saved, setSaved] = useState(false);
  const [checked, setChecked] = useState<Dependencies>();

  function rename(event: FormEvent) {
    event.preventDefault();
    setSaved(false);
    void run("name", async () => {
      await call("/organization", {
        method: "PATCH",
        headers: {
          "X-CSRF-Token": props.csrf,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: name.trim() }),
      });
      await props.onChanged();
      setSaved(true);
    });
  }

  return (
    <Panel title="Organization settings" actions={requests}>
      <form onSubmit={rename}>
        <label>
          Organization name{" "}
          <input
            required
            maxLength={120}
            value={name}
            onChange={(event) => {
              setName(event.target.value);
              setSaved(false);
            }}
          />
        </label>{" "}
        <button disabled={busy || !name.trim() || name.trim() === props.name}>
          Save name
        </button>
        {problem("name")}
      </form>
      {saved && <p role="status">Organization name saved.</p>}
      <button
        type="button"
        disabled={busy}
        onClick={() =>
          void run("check", async () => {
            setChecked(undefined);
            setChecked(await call<Dependencies>("/operations/dependencies"));
          })
        }
      >
        Check dependencies
      </button>
      {problem("check")}
      {checked && (
        <dl aria-label="Dependency check">
          <dt>result</dt>
          <dd>{checked.healthy ? "Healthy" : "Needs attention"}</dd>
          {Object.entries(checked.checks).map(([key, value]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </Panel>
  );
}

export type AdminAction = {
  id: string;
  action: string;
  actor: string;
  actor_name: string | null;
  target: string;
  target_name: string | null;
  detail: Record<string, unknown>;
  occurred_at: string;
};

const actionNames: Record<string, string> = {
  ASSET_PROTECTED: "registered the protected file",
  ASSET_RETIRED: "retired the protected file",
  MEMBER_CHANGED: "changed the member",
  INSPECTION_SELECTED: "changed how files are inspected",
  HISTORY_PROFILE_ENABLED: "turned on historical matching for",
  HISTORY_PROFILE_DISABLED: "turned off historical matching for",
  ORGANIZATION_RENAMED: "renamed the organization",
  RELEASE_PROPOSED: "proposed a delivery policy",
  RELEASE_ALLOWED: "approved enabling delivery",
  RELEASE_HELD: "approved holding delivery",
  PROPOSAL_REJECTED: "rejected a proposal",
  CONNECTOR_REGISTERED: "registered the connector",
  CONNECTOR_ROTATED: "issued a new enrollment for the connector",
  CONNECTOR_REVOKED: "revoked the connector",
};

function actionResult({ action, detail }: AdminAction): string {
  const access = (role: unknown, enabled: unknown) =>
    enabled ? String(role) : "disabled";
  if (action === "MEMBER_CHANGED")
    return ` from ${access(detail.previous_role, detail.previous_enabled)} to ${access(detail.role, detail.enabled)}`;
  if (action === "INSPECTION_SELECTED")
    return ` from ${String(detail.previous_profile)} to ${String(detail.profile)}`;
  if (action === "ORGANIZATION_RENAMED")
    return ` from ${String(detail.previous_name)} to ${String(detail.name)}`;
  if (action === "RELEASE_PROPOSED")
    return detail.allow ? " that enables delivery" : " that holds delivery";
  return "";
}

const unnamed = /^(INSPECTION|ORGANIZATION|RELEASE|PROPOSAL)_/;

export function ActionList(props: { label: string; actions: AdminAction[] }) {
  return (
    <ul aria-label={props.label}>
      {props.actions.map((row) => (
        <li key={row.id}>
          <time dateTime={row.occurred_at}>
            {new Date(row.occurred_at).toLocaleString()}
          </time>{" "}
          · {row.actor_name ?? row.actor}{" "}
          {actionNames[row.action] ??
            row.action.toLowerCase().replaceAll("_", " ")}
          {!unnamed.test(row.action) &&
            ` ${row.target_name ?? String(row.detail.label ?? row.target)}`}
          {actionResult(row)}
        </li>
      ))}
    </ul>
  );
}

export type Review = {
  total: number;
  hidden_members: number;
  changes: AdminAction[];
};

/** What an approval would also cover. The second administrator reads this before deciding. */
export function ApprovalReview(props: { review: Review; allowed: boolean }) {
  const { total, hidden_members: hidden, changes } = props.review;
  if (total === 0)
    return (
      <p>
        No protected file was retired, and no member or inspection setting
        changed, since delivery was last enabled.
      </p>
    );
  return (
    <div role="note">
      <p>
        <strong>
          {total} {total === 1 ? "change" : "changes"} since delivery was last
          enabled.
        </strong>{" "}
        {!props.allowed &&
          "Approving delivery accepts all of them. Check that you know about each one."}
      </p>
      <ActionList label="Changes since the last approval" actions={changes} />
      {hidden > 0 && (
        <p>
          <strong>
            {hidden} older member {hidden === 1 ? "change is" : "changes are"}{" "}
            not listed.
          </strong>{" "}
          Read them under Administrator actions before you decide. Every retired
          file and every inspection change is listed above.
        </p>
      )}
    </div>
  );
}

export function AdminActionsPanel(props: Omit<Shared, "csrf">) {
  const requests = useAction(props.onExpired, props.onOutdated);
  const { problem, busy, run } = requests;
  const [actions, setActions] = useState<AdminAction[]>();
  const [next, setNext] = useState<string | null>(null);

  function load(cursor: string | null) {
    void run(cursor ? "older" : "list", async () => {
      const page = await callPage<AdminAction>("/admin-actions", cursor);
      setActions([...(cursor ? (actions ?? []) : []), ...page.rows]);
      setNext(page.next);
    });
  }

  return (
    <Panel title="Administrator actions" actions={requests}>
      <button type="button" disabled={busy} onClick={() => load(null)}>
        {actions
          ? "Reload administrator actions"
          : "Load administrator actions"}
      </button>
      {problem("list")}
      {actions?.length === 0 && <p>No administrator action is recorded yet.</p>}
      {actions && actions.length > 0 && (
        <ActionList label="Administrator actions" actions={actions} />
      )}
      {next && (
        <button type="button" disabled={busy} onClick={() => load(next)}>
          Load older administrator actions
        </button>
      )}
      {problem("older")}
    </Panel>
  );
}

type Notice = {
  job_id: string;
  sequence: number;
  state: string;
  action: string;
  escalated: boolean;
  occurred_at: string;
};

export function NotificationsPanel(props: Omit<Shared, "csrf">) {
  const requests = useAction(props.onExpired, props.onOutdated);
  const { problem, busy, run } = requests;
  const [notices, setNotices] = useState<Notice[]>();
  const [more, setMore] = useState(false);

  function load(offset: number) {
    void run(offset ? "older" : "list", async () => {
      const page = await call<Notice[]>(`/notifications?offset=${offset}`);
      const known = offset ? (notices ?? []) : [];
      const seen = new Set(known.map((n) => `${n.job_id}/${n.sequence}`));
      // A notice that arrives between two pages shifts the older ones, so the same one can be sent twice.
      setNotices([
        ...known,
        ...page.filter((n) => !seen.has(`${n.job_id}/${n.sequence}`)),
      ]);
      setMore(page.length === NOTIFICATION_PAGE);
    });
  }

  return (
    <Panel title="Notifications" actions={requests}>
      <button type="button" disabled={busy} onClick={() => load(0)}>
        {notices ? "Reload notifications" : "Load notifications"}
      </button>
      {problem("list")}
      {notices?.length === 0 && <p>No incident has been recorded yet.</p>}
      {notices && notices.length > 0 && (
        <ul aria-label="Notifications">
          {notices.map((notice) => (
            <li key={`${notice.job_id}/${notice.sequence}`}>
              <time dateTime={notice.occurred_at}>
                {new Date(notice.occurred_at).toLocaleString()}
              </time>{" "}
              · {notice.action.toLowerCase().replaceAll("_", " ")} ·{" "}
              {notice.state}
              {notice.escalated && " · Escalated"} ·{" "}
              <code>{notice.job_id}</code>
            </li>
          ))}
        </ul>
      )}
      {more && (
        <button
          type="button"
          disabled={busy}
          onClick={() => load(notices?.length ?? 0)}
        >
          Load older notifications
        </button>
      )}
      {problem("older")}
    </Panel>
  );
}

const blankObject = {
  object_id: "",
  version: "",
  size: "",
  sha256: "",
  inspection_format: "",
};

export function CloudTransferPanel(
  props: Shared & {
    structured: boolean;
    onAdmitted: (id: string) => Promise<void>;
  },
) {
  const requests = useAction(props.onExpired, props.onOutdated);
  const { problem, busy, run } = requests;
  const [object, setObject] = useState(blankObject);
  const [key, setKey] = useState(() => crypto.randomUUID());
  const [admitted, setAdmitted] = useState("");

  function change(field: keyof typeof blankObject, value: string) {
    setObject({ ...object, [field]: value });
    setKey(crypto.randomUUID()); // other values are another request
    setAdmitted("");
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    void run("cloud", async () => {
      const { inspection_format: format, ...source } = object;
      const job = await call<{ id: string }>("/transfers/cloud", {
        method: "POST",
        headers: {
          "X-CSRF-Token": props.csrf,
          "Content-Type": "application/json",
          "Idempotency-Key": key,
        },
        body: JSON.stringify({
          ...source,
          size: Number(source.size),
          ...(props.structured && format ? { inspection_format: format } : {}),
        }),
      });
      setAdmitted(job.id);
      setObject(blankObject);
      setKey(crypto.randomUUID());
      await props.onAdmitted(job.id);
    });
  }

  const field = (
    name: "object_id" | "version" | "sha256",
    label: string,
    limits: { pattern?: string; maxLength: number },
  ) => (
    <label>
      {label}{" "}
      <input
        required
        autoComplete="off"
        spellCheck={false}
        {...limits}
        value={object[name]}
        onChange={(event) => change(name, event.target.value.trim())}
      />
    </label>
  );

  return (
    <Panel title="Transfer from cloud storage" actions={requests}>
      <p>
        Names one exact version in the quarantine container. It is inspected
        before any release.
      </p>
      <form onSubmit={submit}>
        {field("object_id", "Object ID", {
          pattern: "[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
          maxLength: 36,
        })}
        {field("version", "Object version", { maxLength: 32 })}
        <label>
          Size in bytes{" "}
          <input
            required
            type="number"
            min={1}
            max={MAX_CLOUD_BYTES}
            value={object.size}
            onChange={(event) => change("size", event.target.value)}
          />
        </label>
        {field("sha256", "SHA-256 of the object", {
          pattern: "[0-9a-f]{64}",
          maxLength: 64,
        })}
        {props.structured && (
          <label>
            Document type{" "}
            <select
              value={object.inspection_format}
              onChange={(event) =>
                change("inspection_format", event.target.value)
              }
            >
              <option value="">Not a document</option>
              <option value="pdf">PDF</option>
              <option value="docx">Word</option>
              <option value="png">PNG image</option>
              <option value="py">Python source</option>
            </select>
          </label>
        )}
        <button disabled={busy}>Inspect cloud object</button>
        {problem("cloud")}
      </form>
      {admitted && (
        <p role="status">
          Admitted for inspection as <code>{admitted}</code>. Nothing has been
          released.
        </p>
      )}
    </Panel>
  );
}

export function HistoricalProfilePanel(
  props: Shared & {
    assets: Array<{ id: string; label: string; retired: boolean }>;
    onChanged: () => Promise<void>;
  },
) {
  const requests = useAction(props.onExpired, props.onOutdated);
  const { problem, busy, run } = requests;
  const [asset, setAsset] = useState("");
  const [version, setVersion] = useState("");
  const [result, setResult] = useState("");
  const live = props.assets.filter((item) => !item.retired);

  function choose(enabled: "enable" | "disable") {
    setResult("");
    void run("history", async () => {
      const changed = await call<{ enabled: boolean }>(
        `/assets/${encodeURIComponent(asset)}/historical-profile/${encodeURIComponent(version)}/${enabled}`,
        { method: "POST", headers: { "X-CSRF-Token": props.csrf } },
      );
      setResult(
        changed.enabled
          ? "Historical matching is on for this asset."
          : "Historical matching is off for this asset.",
      );
      await props.onChanged();
    });
  }

  return (
    <Panel title="Historical matching" actions={requests}>
      {live.length === 0 ? (
        <p>Register a protected asset first.</p>
      ) : (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            choose("enable");
          }}
        >
          <label>
            Asset with archived history{" "}
            <select
              required
              value={asset}
              onChange={(event) => {
                setAsset(event.target.value);
                setResult("");
              }}
            >
              <option value="">Choose an asset</option>
              {live.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>{" "}
          <label>
            Archived version ID{" "}
            <input
              required
              maxLength={36}
              autoComplete="off"
              value={version}
              onChange={(event) => {
                setVersion(event.target.value.trim());
                setResult("");
              }}
            />
          </label>{" "}
          <button disabled={busy || !asset || !version}>
            Turn on historical matching
          </button>{" "}
          <button
            type="button"
            disabled={busy || !asset || !version}
            onClick={() => choose("disable")}
          >
            Turn off historical matching
          </button>
          {problem("history")}
        </form>
      )}
      {result && <p role="status">{result}</p>}
    </Panel>
  );
}
