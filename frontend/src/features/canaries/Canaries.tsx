import { useRef, useState, type FormEvent } from "react";
import { Copy, Download, Plus } from "lucide-react";
import { api, jsonBody } from "../../api";
import {
  Dialog,
  Empty,
  Failure,
  Loading,
  Notice,
  PageHeader,
  Panel,
  Status,
  Table,
} from "../../components/ui";
import { useAction, useGet, useTitle } from "../../lib/hooks";
import { useToast } from "../../lib/toast";
import { date, short } from "../../lib/errors";
import { saveBlob } from "../../lib/files";
import { useSession } from "../../lib/session";
import type {
  CanaryCreated,
  CanaryPage,
  CanaryView,
} from "../../lib/contracts";

/** The server's label rule (canaries.valid_label): letters, digits and ._- up to 64, and never the token prefix. */
export function labelProblem(label: string): string {
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(label))
    return "Use 1 to 64 letters, digits, dots, dashes or underscores. Spaces are not allowed.";
  if (label.toLowerCase().includes("rsc1"))
    return "A label cannot contain RSC1, so that a token can never be written into the audit trail through a label.";
  return "";
}

export default function Canaries() {
  useTitle("Canary Tokens");
  const { auth } = useSession();
  const toast = useToast();
  const isAdmin = auth!.user.role === "ADMIN";
  const list = useGet<CanaryPage>("/canaries");
  const create = useAction();
  const revoke = useAction();
  const [creating, setCreating] = useState(false);
  const [labelError, setLabelError] = useState("");
  // The token and the decoy live in this component's memory only, until the dialog is closed.
  const [created, setCreated] = useState<CanaryCreated | null>(null);
  const [revoking, setRevoking] = useState<CanaryView | null>(null);
  const tokenField = useRef<HTMLInputElement>(null);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const label = String(new FormData(event.currentTarget).get("label") ?? "");
    const problem = labelProblem(label);
    if (problem) {
      setLabelError(problem);
      return;
    }
    setLabelError("");
    void create
      .run(() =>
        api<CanaryCreated>("/canaries", jsonBody({ label }), auth!.csrf_token),
      )
      .then((result) => {
        if (!result) return;
        setCreating(false);
        setCreated(result);
        list.refresh();
      });
  }

  function confirmRevoke() {
    if (!revoking) return;
    const target = revoking;
    void revoke
      .run(() =>
        api<CanaryView>(
          `/canaries/${target.id}/revoke`,
          { method: "POST" },
          auth!.csrf_token,
        ),
      )
      .then((result) => {
        if (!result) return;
        setRevoking(null);
        toast(`Canary ${target.label} revoked`);
        list.refresh();
      });
  }

  async function copyToken() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.token);
      toast("Token copied");
    } catch {
      // No clipboard permission: select the text so the operator can copy it by hand.
      tokenField.current?.select();
      toast("Copy is not available here. The token is selected.", "info");
    }
  }

  function downloadDecoy() {
    if (!created) return;
    saveBlob(
      new Blob([created.decoy], { type: "text/plain" }),
      `${created.label}-decoy.txt`,
    );
  }

  const items = list.data?.items ?? [];
  return (
    <>
      <PageHeader
        eyebrow="HONEYTOKENS"
        title="Canary tokens"
        description="A unique marker planted in a decoy document. Any scan whose content contains an active token is a confirmed leak signal and is always blocked under rule set rs-policy-v3."
        actions={
          isAdmin && (
            <button
              className="button primary"
              onClick={() => {
                setLabelError("");
                create.clear();
                setCreating(true);
              }}
            >
              <Plus size={16} aria-hidden="true" /> Create canary
            </button>
          )
        }
      />
      <Panel
        title="Registered canaries"
        subtitle="Only a SHA-256 of each token is stored. The token itself is shown once, when it is created."
      >
        {list.loading && <Loading label="Loading canaries" rows={3} />}
        <Failure error={list.error} retry={list.refresh} />
        {list.data && !items.length && (
          <Empty title="No canaries yet">
            {isAdmin
              ? "Create a canary, then plant its decoy document where a leak would be found."
              : "An administrator creates canaries."}
          </Empty>
        )}
        {items.length > 0 && (
          <Table label="Registered canaries">
            <thead>
              <tr>
                <th scope="col">Label</th>
                <th scope="col">Record</th>
                <th scope="col">Created</th>
                <th scope="col">State</th>
                <th scope="col">Kind</th>
                {isAdmin && <th scope="col">Action</th>}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td>{item.label}</td>
                  <td>
                    <code title={item.id}>{short(item.id)}</code>
                  </td>
                  <td>{date(item.created_at)}</td>
                  <td>
                    <Status value={item.revoked_at ? "REVOKED" : "ACTIVE"} />
                  </td>
                  <td>{item.synthetic ? "Synthetic sample" : "Registered"}</td>
                  {isAdmin && (
                    <td>
                      {item.revoked_at ? (
                        <span className="muted">Revoked</span>
                      ) : (
                        <button
                          className="button secondary small"
                          onClick={() => {
                            revoke.clear();
                            setRevoking(item);
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>
      <p className="help-text">
        A canary detects plain text. It does not see text re-encoded as UTF-16,
        base64 or in an archive, a token that was retyped with a mistake, or
        text inside an image. A token that was seen once should be revoked and
        replaced.
      </p>

      <Dialog
        open={creating}
        title="Create canary"
        close={() => setCreating(false)}
        busy={create.busy}
      >
        <form className="form-stack" onSubmit={submit}>
          <label>
            Label
            <input
              name="label"
              required
              maxLength={64}
              autoComplete="off"
              aria-invalid={labelError ? true : undefined}
              aria-describedby={labelError ? "label-error" : "label-help"}
              onChange={() => setLabelError("")}
            />
          </label>
          <p id="label-help" className="help-text">
            The label appears in the audit trail. Letters, digits, dots, dashes
            and underscores only.
          </p>
          {labelError && (
            <p id="label-error" className="field-error">
              {labelError}
            </p>
          )}
          <Failure error={create.error} />
          <div className="dialog-actions">
            <button
              type="button"
              className="button secondary"
              disabled={create.busy}
              onClick={() => setCreating(false)}
            >
              Cancel
            </button>
            <button className="button primary" disabled={create.busy}>
              Create canary
            </button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={created !== null}
        title="Canary created"
        close={() => setCreated(null)}
      >
        {created && (
          <div className="form-stack">
            <Notice tone="info">
              <p>
                This is the only time the token is shown. It is not stored and
                cannot be fetched again.
              </p>
            </Notice>
            <label>
              Token
              <input
                ref={tokenField}
                readOnly
                value={created.token}
                className="mono"
                onFocus={(event) => event.currentTarget.select()}
              />
            </label>
            <div className="dialog-actions">
              <button
                type="button"
                className="button secondary"
                onClick={() => void copyToken()}
              >
                <Copy size={16} aria-hidden="true" /> Copy token
              </button>
              <button
                type="button"
                className="button secondary"
                onClick={downloadDecoy}
              >
                <Download size={16} aria-hidden="true" /> Download decoy
              </button>
            </div>
            <p className="help-text">
              The decoy is plain text with the token embedded. Plant it where a
              leak would be found. Close this dialog only after you have saved
              the token or the decoy.
            </p>
            <div className="dialog-actions">
              <button
                type="button"
                className="button primary"
                onClick={() => setCreated(null)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog
        open={revoking !== null}
        title="Revoke canary"
        close={() => setRevoking(null)}
        busy={revoke.busy}
      >
        {revoking && (
          <div className="form-stack">
            <p>
              Revoke <strong>{revoking.label}</strong>? After this, content that
              contains its token is no longer blocked by the canary rule.
              Revoking cannot be undone and is written to the audit trail.
            </p>
            <Failure error={revoke.error} />
            <div className="dialog-actions">
              <button
                type="button"
                className="button secondary"
                disabled={revoke.busy}
                onClick={() => setRevoking(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="button danger"
                disabled={revoke.busy}
                onClick={confirmRevoke}
              >
                Revoke canary
              </button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}
