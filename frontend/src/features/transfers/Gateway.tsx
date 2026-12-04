import { useEffect, useRef, useState, type DragEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  ArrowRight,
  Download,
  FileUp,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import { api, gatewayFixture, request } from "../../api";
import type {
  PolicyView,
  ReceiptVerification,
  TransferPage,
  TransferView,
} from "../../lib/contracts";
import { useAction, useGet, useTitle } from "../../lib/hooks";
import { isPrivileged, useSession } from "../../lib/session";
import { bytes, date, reasonText, short } from "../../lib/errors";
import { Evidence } from "../../components/Evidence";
import { VerdictExplanation } from "../../components/Verdict";
import { useEnvironment } from "../../lib/environment";
import { useToast } from "../../lib/toast";
import {
  saveBlob,
  transferLabel,
  uploadWithProgress,
  type UploadProgress,
} from "../../lib/files";
import {
  Dialog,
  Empty,
  Failure,
  Loading,
  Notice,
  PageHeader,
  Pager,
  Panel,
  Status,
  Table,
} from "../../components/ui";

export async function verifyDownload(
  data: ArrayBuffer,
  expected: string,
  size: number,
) {
  const digest = Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", data)),
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  if (data.byteLength !== size || digest !== expected)
    throw new Error("Browser byte verification failed");
  return digest;
}

const receiptStates = new Set([
  "ALLOWED",
  "BLOCKED",
  "STREAM_FINISHED",
  "DELIVERY_UNKNOWN",
]);

const gatewaySamples = {
  benign: { label: "Benign public note", filename: "public-note.txt" },
  protected: {
    label: "Exact protected marker",
    filename: "protected-marker.txt",
  },
  renamed: {
    label: "Renamed protected marker",
    filename: "renamed-marker-copy.txt",
  },
  partial: {
    label: "Protected marker, aligned 2 KiB prefix",
    filename: "marker-partial.txt",
  },
  modified: {
    label: "Protected marker with its first byte replaced",
    filename: "marker-modified.txt",
  },
  shifted: {
    label: "Short marker with one byte added at the start",
    filename: "marker-shifted.txt",
  },
  source: { label: "Exact source sample", filename: "quote-engine.py" },
  source_shifted: {
    label: "Longer source with one byte added at the start",
    filename: "quote-engine-shifted.py",
  },
  source_inserted: {
    label: "Source sample with an inserted line",
    filename: "quote-engine-inserted.py",
  },
  canary: {
    label: "Synthetic canary token (v3 and later)",
    filename: "synthetic-canary.txt",
  },
  source_base64: {
    label: "Source sample as Base64 (v4 and later)",
    filename: "quote-engine.base64.txt",
  },
  canary_base64: {
    label: "Synthetic canary as Base64 (v4 and later)",
    filename: "synthetic-canary.base64.txt",
  },
  empty: { label: "Empty file", filename: "empty.txt" },
};

const teachingSamples = {
  teaching_renamed: {
    label: "Renamed copy of the eight-block fixture",
    filename: "renamed-eight-block-copy.txt",
  },
  teaching_partial: {
    label: "Aligned partial copy of the eight-block fixture",
    filename: "eight-block-partial.txt",
  },
};

const samples = { ...gatewaySamples, ...teachingSamples };

export function ReceiptActions({
  id,
  state,
  csrf,
}: {
  id: string;
  state: string;
  csrf: string;
}) {
  const action = useAction();
  const [file, setFile] = useState<File | null>(null);
  const [valid, setValid] = useState<boolean | null>(null);
  const path = `/transfers/${id}/receipt`;
  const oversized = file !== null && file.size > 4096;

  function downloadReceipt() {
    return action.run(async () => {
      const response = await request(path);
      saveBlob(await response.blob(), `rootsentinel-receipt-${id}.json`);
    });
  }

  function verifyReceipt() {
    if (!file || oversized) return;
    setValid(null);
    return action.run(async () => {
      const result = await api<ReceiptVerification>(
        `${path}/verify`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: file,
        },
        csrf,
      );
      setValid(result.valid);
    });
  }

  return (
    <Panel title="Transfer receipt">
      <p className="tiny muted">
        A receipt authenticates a recorded outcome. File release requires its
        own authorization.
      </p>
      {receiptStates.has(state) && (
        <button
          className="button secondary"
          disabled={action.busy}
          onClick={() => void downloadReceipt()}
        >
          <Download size={15} /> Download receipt
        </button>
      )}
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void verifyReceipt();
        }}
      >
        <label>
          Receipt JSON file
          <input
            type="file"
            accept=".json,application/json"
            disabled={action.busy}
            onChange={(event) => {
              setFile(event.target.files?.[0] ?? null);
              setValid(null);
              action.clear();
            }}
          />
        </label>
        <button
          className="button secondary"
          disabled={action.busy || !file || oversized}
        >
          Verify receipt
        </button>
      </form>
      {oversized && <Notice tone="error">Choose a receipt up to 4 KiB.</Notice>}
      {valid !== null && (
        <Notice tone={valid ? "success" : "error"}>
          {valid
            ? "Receipt verified against this transfer’s recorded outcome."
            : "Receipt verification failed for this transfer."}
        </Notice>
      )}
      <Failure error={action.error} />
    </Panel>
  );
}

export default function Gateway() {
  useTitle("Transfer gateway");
  const { id } = useParams();
  return id ? <TransferDetail key={id} id={id} /> : <TransferList />;
}

function TransferList() {
  const { auth, refreshVisitorQuota } = useSession();
  const navigate = useNavigate();
  const action = useAction();
  const [selection, setSelection] = useState<keyof typeof samples>("benign");
  const [file, setFile] = useState<File | null>(null);
  const [offset, setOffset] = useState(0);
  const key = useRef<string | null>(null);
  const [validation, setValidation] = useState("");
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const [dragging, setDragging] = useState(false);
  const environment = useEnvironment();
  const toast = useToast();
  const cap =
    auth!.user.role === "VISITOR"
      ? Math.min(environment.maxUploadBytes, environment.visitorUploadBytes)
      : environment.maxUploadBytes;
  const policy = useGet<PolicyView>("/policies/active");
  const list = useGet<TransferPage>(`/transfers?limit=10&offset=${offset}`);
  function changeInput() {
    key.current = null;
    setValidation("");
    action.clear();
  }
  function choose(next: File | null) {
    setFile(next);
    changeInput();
    if (next && next.size > cap)
      setValidation(
        `Choose a file no larger than ${bytes(cap)}. This one is ${bytes(next.size)}.`,
      );
  }
  function drop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    if (action.busy) return;
    const dropped = event.dataTransfer.files;
    if (dropped.length > 1) {
      setValidation(
        "Drop one file at a time. Each transfer is evaluated on its own.",
      );
      return;
    }
    choose(dropped[0] ?? null);
  }
  const label = file ? transferLabel(file.name) : samples[selection].filename;
  const input = file ?? new Blob([gatewayFixture(selection)]);
  async function submit() {
    if (file && file.size > cap) {
      setValidation(`Choose a file no larger than ${bytes(cap)}.`);
      return;
    }
    key.current ??= crypto.randomUUID();
    setProgress(null);
    const result = await action.run(() =>
      uploadWithProgress<TransferView>(
        `/transfers?filename=${encodeURIComponent(label)}`,
        input,
        {
          "Content-Type": "application/octet-stream",
          "Idempotency-Key": key.current!,
        },
        auth!.csrf_token,
        setProgress,
      ),
    );
    setProgress(null);
    if (result) {
      refreshVisitorQuota();
      toast(
        `${label}: ${result.state.replaceAll("_", " ")}`,
        result.state === "BLOCKED" ? "error" : "success",
      );
      navigate("/transfers/" + result.id);
    }
  }
  const uploaded =
    progress && progress.total
      ? Math.round((progress.loaded / progress.total) * 100)
      : null;
  return (
    <>
      <PageHeader
        eyebrow="CONTROLLED EGRESS"
        title="Transfer gateway"
        description="Freeze the bytes. Evaluate the evidence. Release only what is approved."
      />
      <div className="gateway-grid">
        <Panel
          title="Submit a transfer"
          subtitle={`Authenticated workflow · ${bytes(cap)} limit`}
        >
          <div className="step-track" aria-label="Transfer workflow">
            <span
              className={action.busy ? "" : "current"}
              aria-current={action.busy ? undefined : "step"}
            >
              01 Select input
            </span>
            <span
              className={action.busy ? "current scan-running" : ""}
              aria-current={action.busy ? "step" : undefined}
            >
              02 Evaluate
            </span>
            <span>03 Verify release</span>
          </div>
          <div className="form-stack">
            <label>
              Synthetic input
              <select
                value={selection}
                disabled={action.busy}
                onChange={(e) => {
                  setSelection(e.target.value as keyof typeof samples);
                  setFile(null);
                  changeInput();
                }}
              >
                {Object.entries(gatewaySamples).map(([name, sample]) => (
                  <option key={name} value={name}>
                    {sample.label}
                  </option>
                ))}
                {auth!.user.role !== "VISITOR" && (
                  <optgroup label="Eight-block fixture from Protected Assets">
                    {Object.entries(teachingSamples).map(([name, sample]) => (
                      <option key={name} value={name}>
                        {sample.label}
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
            </label>
            <div
              className={`dropzone ${dragging ? "dragging" : ""} ${file ? "has-file" : ""}`}
              onDragOver={(event) => {
                event.preventDefault();
                if (!action.busy) setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={drop}
            >
              <FileUp size={26} aria-hidden="true" />
              <strong>Drop a synthetic file here</strong>
              <span className="muted">
                or{" "}
                <label className="dropzone-browse">
                  choose a file
                  <input
                    type="file"
                    className="sr-only"
                    disabled={action.busy}
                    onChange={(e) => {
                      choose(e.target.files?.[0] ?? null);
                      e.target.value = "";
                    }}
                  />
                </label>{" "}
                · up to {bytes(cap)} · replaces the synthetic input above
              </span>
            </div>
            <dl className="file-details" aria-label="Input to evaluate">
              <div>
                <dt>Input</dt>
                <dd>
                  {file ? file.name : label}
                  {file && (
                    <button
                      className="icon-button small"
                      aria-label="Remove chosen file"
                      disabled={action.busy}
                      onClick={() => choose(null)}
                    >
                      <X size={14} />
                    </button>
                  )}
                </dd>
              </div>
              <div>
                <dt>Size</dt>
                <dd>{bytes(input.size)}</dd>
              </div>
              <div>
                <dt>Type</dt>
                <dd>{file ? file.type || "not declared" : "text/plain"}</dd>
              </div>
              <div>
                <dt>Label sent</dt>
                <dd>
                  <code>{label}</code>
                </dd>
              </div>
            </dl>
            <Failure error={action.error} />
            {validation && <Notice tone="error">{validation}</Notice>}
            {action.busy && (
              <div className="upload-progress" role="status">
                <span>
                  {uploaded === null || uploaded < 100
                    ? `Uploading the input${uploaded === null ? "" : `: ${uploaded}%`}`
                    : "Upload complete. The server is evaluating the bytes."}{" "}
                  No bytes have been released.
                </span>
                {uploaded !== null && uploaded < 100 ? (
                  <progress
                    max={100}
                    value={uploaded}
                    aria-label="Upload progress"
                  />
                ) : (
                  <progress aria-label="Evaluation in progress" />
                )}
              </div>
            )}
            <button
              className="button primary full"
              disabled={action.busy}
              onClick={() => void submit()}
            >
              {action.busy
                ? "Evaluating transfer…"
                : action.error
                  ? "Retry the same submission"
                  : "Evaluate transfer"}
              <ArrowRight size={16} />
            </button>
            <p className="tiny muted">
              A network retry reuses the same idempotency key. Changing the
              input starts a new request.
            </p>
            {auth!.user.role !== "VISITOR" && !file && (
              <p className="tiny muted">
                Marker and source examples use the demo seeds. For the
                eight-block examples, register the eight-block fixture in
                Protected Assets first.
              </p>
            )}
            {!file && selection === "shifted" && (
              <p className="tiny muted">
                The short shifted marker is allowed under the demo v4
                thresholds.
              </p>
            )}
            {!file && selection === "source_shifted" && (
              <p className="tiny muted">
                Content-defined chunks block this longer shifted source under
                the demo v4 thresholds.
              </p>
            )}
          </div>
        </Panel>
        <Panel
          title="Policy at a glance"
          subtitle="The server makes every decision"
        >
          <Failure error={policy.error} retry={policy.refresh} />
          {policy.loading && <Loading />}
          {policy.data && (
            <>
              <span className="scope-chip">VERSION {policy.data.number}</span>
              <ol className="policy-steps">
                <li>
                  <span>01</span>
                  <div>
                    <strong>Exact protected match</strong>
                    <p>Always BLOCK, including renamed files.</p>
                  </div>
                </li>
                <li>
                  <span>02</span>
                  <div>
                    <strong>
                      Block matching{" "}
                      {policy.data.block_enabled ? "enabled" : "disabled"}
                    </strong>
                    <p>
                      Threshold: {policy.data.threshold.toLocaleString()}{" "}
                      matching bytes per asset.
                    </p>
                    <p>
                      {policy.data.cdc_threshold
                        ? `Content-defined chunks: ${policy.data.cdc_threshold.toLocaleString()} matching bytes per asset.`
                        : "Content-defined chunks are not evaluated by this policy (rule set rs-policy-v1)."}
                    </p>
                  </div>
                </li>
                <li>
                  <span>03</span>
                  <div>
                    <strong>Otherwise evaluate ALLOW</strong>
                    <p>
                      Release also checks expiry, current revisions, snapshot
                      identity and audit integrity.
                    </p>
                  </div>
                </li>
              </ol>
              <Link className="text-link" to="/policies">
                Inspect the policy <ArrowRight size={14} />
              </Link>
            </>
          )}
          <div className="safety-note">
            <ShieldCheck size={18} />
            <p>
              No administrator bypass. ALLOW is never a promise of universal
              data-loss prevention.
            </p>
          </div>
        </Panel>
      </div>
      <Panel
        title="Transfer history"
        subtitle="Authorized records · newest first"
        actions={
          <button
            className="icon-button"
            aria-label="Refresh transfer history"
            onClick={list.refresh}
          >
            <RefreshCw size={16} />
          </button>
        }
      >
        <Failure error={list.error} retry={list.refresh} />
        {list.loading && <Loading />}
        {list.data && (
          <>
            {list.data.items.length ? (
              <Table label="Transfer history">
                <thead>
                  <tr>
                    <th scope="col">File / record</th>
                    <th scope="col">Size</th>
                    <th scope="col">State</th>
                    <th scope="col">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {list.data.items.map((t) => (
                    <tr key={t.id}>
                      <td>
                        <Link className="record-link" to={"/transfers/" + t.id}>
                          <strong>{t.filename}</strong>
                          <code>{short(t.id)} ↗</code>
                        </Link>
                      </td>
                      <td>{bytes(t.file_size)}</td>
                      <td>
                        <Status value={t.state} />
                      </td>
                      <td className="muted">{date(t.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            ) : (
              <Empty title="No transfers yet">
                Choose a synthetic input above to begin.
              </Empty>
            )}
            <Pager
              offset={offset}
              count={list.data.items.length}
              change={setOffset}
            />
          </>
        )}
      </Panel>
    </>
  );
}

function TransferDetail({ id }: { id: string }) {
  const { auth } = useSession();
  const record = useGet<TransferView>("/transfers/" + id);
  const action = useAction();
  const [verified, setVerified] = useState<string | null>(null);
  const [integrityFailure, setIntegrityFailure] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const toast = useToast();
  const data = record.data;
  useEffect(() => {
    if (data?.state !== "SCANNING") return;
    const timer = setTimeout(record.refresh, 3000);
    return () => clearTimeout(timer);
  }, [data?.state, data, record.refresh]);
  async function download() {
    setConfirming(false);
    await action.run(async () => {
      try {
        const response = await request(
          "/transfers/" + id + "/release",
          { method: "POST" },
          auth!.csrf_token,
        );
        const buffer = await response.arrayBuffer();
        let digest: string;
        try {
          digest = await verifyDownload(
            buffer,
            data!.file_sha256,
            data!.file_size,
          );
        } catch {
          setIntegrityFailure(true);
          return;
        }
        setVerified(digest);
        toast(
          "Downloaded. The received bytes match the approved SHA-256 and length.",
        );
        saveBlob(
          new Blob([buffer], { type: "application/octet-stream" }),
          `rootsentinel-${id}.bin`,
        );
      } finally {
        record.refresh();
      }
    });
  }
  return (
    <>
      <Link className="back-link" to="/transfers">
        <ArrowLeft size={14} />
        Transfer gateway
      </Link>
      <PageHeader
        eyebrow="TRANSFER EVIDENCE"
        title={data?.filename ?? "Transfer record"}
        description={`Record ${id}`}
        actions={
          <button
            className="button secondary"
            onClick={record.refresh}
            disabled={record.loading || action.busy}
          >
            <RefreshCw size={15} />
            Refresh state
          </button>
        }
      />
      <Failure error={record.error} retry={record.refresh} />
      {record.loading && <Loading label="Reading transfer evidence" />}
      {data && (
        <>
          <div
            className={`verdict-banner ${data.state === "BLOCKED" ? "blocked" : ""}`}
          >
            <div>
              <Status value={data.state} />
              <h2>
                {data.state === "BLOCKED"
                  ? "Protected bytes withheld"
                  : data.state === "ALLOWED"
                    ? "Eligible for verified release"
                    : data.state === "STREAM_FINISHED"
                      ? "Server send completed"
                      : "Review the transfer state"}
              </h2>
              <p>
                {reasonText[data.reason] ??
                  "The server enforces this state. A fresh transfer is required if authorization is no longer valid."}
              </p>
            </div>
            <div className="verdict-actions">
              {data.release_eligible && (
                <button
                  className="button primary"
                  disabled={action.busy}
                  onClick={() => setConfirming(true)}
                >
                  <Download size={17} />
                  {action.busy ? "Verifying release…" : "Verified download"}
                </button>
              )}
              {!data.release_eligible && (
                <Link className="button secondary" to="/transfers">
                  Submit a new transfer <ArrowRight size={15} />
                </Link>
              )}
            </div>
          </div>
          <Dialog
            open={confirming}
            close={() => setConfirming(false)}
            title="Release this file once?"
          >
            <p>
              The gateway releases these bytes a single time. After this
              download the transfer is spent; another copy needs a new transfer
              and a new evaluation.
            </p>
            <p className="tiny muted">
              Your browser will hash the received bytes and save the file only
              if they match the approved SHA-256 and length.
            </p>
            <div className="dialog-actions">
              <button
                className="button secondary"
                onClick={() => setConfirming(false)}
              >
                Cancel
              </button>
              <button
                className="button primary"
                disabled={action.busy}
                onClick={() => void download()}
              >
                <Download size={16} />
                Download once
              </button>
            </div>
          </Dialog>
          {data.scan && (
            <VerdictExplanation
              scan={data.scan}
              privileged={isPrivileged(auth!.user.role)}
            />
          )}
          <Failure error={action.error} />
          {integrityFailure && (
            <Notice tone="error">
              Browser integrity verification failed. No download was saved.
              Inspect the transfer and report the failure.
            </Notice>
          )}
          {verified && (
            <Notice tone="success">
              Received response bytes matched the approved SHA-256 and length.
              Recipient storage is not confirmed. A retry requires a new
              transfer.
            </Notice>
          )}
          <div className="detail-grid">
            <Panel
              title="Detection evidence"
              subtitle="Server-computed fingerprints and matching intervals"
            >
              {data.scan ? (
                <Evidence scan={data.scan} />
              ) : (
                <Empty title="No completed scan">
                  This transfer has no persisted detection result. Release is
                  unavailable.
                </Empty>
              )}
            </Panel>
            <div className="side-stack">
              {auth && auth.user.role !== "VISITOR" && (
                <ReceiptActions
                  key={id}
                  id={id}
                  state={data.state}
                  csrf={auth.csrf_token}
                />
              )}
              <Panel title="Release conditions">
                <dl className="metadata">
                  <dt>Created</dt>
                  <dd>{date(data.created_at)}</dd>
                  <dt>Release expires</dt>
                  <dd>{date(data.expires_at)}</dd>
                  <dt>Size</dt>
                  <dd>{bytes(data.file_size)}</dd>
                  <dt>Owner</dt>
                  <dd>
                    <code>{short(data.actor_id)}</code>
                  </dd>
                  <dt>Use</dt>
                  <dd>Single attempt</dd>
                </dl>
                <p className="tiny muted">
                  A completed server send is not proof of recipient storage. A
                  changed policy or registry can invalidate an earlier ALLOW.
                </p>
              </Panel>
              {data.incident_id && (
                <Panel title="Investigation">
                  <p>
                    This policy block created an incident. It does not establish
                    malicious intent.
                  </p>
                  <code className="wrap">{data.incident_id}</code>
                  {isPrivileged(auth!.user.role) && (
                    <Link
                      className="button secondary full"
                      to={"/incidents/" + data.incident_id}
                    >
                      Open incident <ArrowRight size={15} />
                    </Link>
                  )}
                </Panel>
              )}
              <Link className="text-link" to="/guide#limitations">
                Understand detection limits ↗
              </Link>
            </div>
          </div>
        </>
      )}
    </>
  );
}
