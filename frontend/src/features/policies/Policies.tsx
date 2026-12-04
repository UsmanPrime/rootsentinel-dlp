import { useState, type FormEvent } from "react";
import { SlidersHorizontal } from "lucide-react";
import { api, jsonBody } from "../../api";
import {
  Dialog,
  Failure,
  Loading,
  Notice,
  PageHeader,
  Pager,
  Panel,
  Table,
} from "../../components/ui";
import { useAction, useGet, useTitle } from "../../lib/hooks";
import { date, short } from "../../lib/errors";
import { isPrivileged, useSession } from "../../lib/session";
import { useToast } from "../../lib/toast";
import type { PolicyPage, PolicyView } from "../../lib/contracts";

const RULE_SET_V1 = "rs-policy-v1";
const RULE_SET_V2 = "rs-policy-v2";
const RULE_SET_V3 = "rs-policy-v3";
const RULE_SET_V4 = "rs-policy-v4";
const RULE_SET_V5 = "rs-policy-v5";
const RULE_SET_V6 = "rs-policy-v6";
const usesWinnowing = (ruleSet: string | null | undefined) =>
  ruleSet === RULE_SET_V5 || ruleSet === RULE_SET_V6;
/** Rule sets that evaluate content-defined chunks and so carry a content-defined threshold. */
const usesContentChunks = (ruleSet: string | null | undefined) =>
  ruleSet === RULE_SET_V2 ||
  ruleSet === RULE_SET_V3 ||
  ruleSet === RULE_SET_V4 ||
  usesWinnowing(ruleSet);
/** The server's default (policy.DEFAULT_CDC_THRESHOLD), offered when a policy first moves to rs-policy-v2. */
const DEFAULT_CDC_THRESHOLD = 2048;
const DEFAULT_WINNOWING_THRESHOLD = 2048;

export default function Policies() {
  useTitle("Policies");
  const { auth } = useSession();
  const action = useAction();
  const [offset, setOffset] = useState(0);
  const [edit, setEdit] = useState(false);
  const [ruleSet, setRuleSet] = useState<string>();
  const [thresholdError, setThresholdError] = useState("");
  const toast = useToast();
  const [saved, setSaved] = useState<number>();
  const active = useGet<PolicyView>("/policies/active");
  const history = useGet<PolicyPage>(
    isPrivileged(auth!.user.role)
      ? `/policies/history?limit=10&offset=${offset}`
      : null,
  );
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const values = new FormData(e.currentTarget);
    const threshold = Number(values.get("threshold"));
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 10485760) {
      setThresholdError("Enter a whole number of bytes from 1 to 10,485,760.");
      return;
    }
    const ruleSet = String(values.get("rule_set"));
    const cdcThreshold = Number(values.get("cdc_threshold"));
    const winnowingThreshold = Number(values.get("winnowing_threshold"));
    if (
      usesWinnowing(ruleSet) &&
      (!Number.isInteger(winnowingThreshold) ||
        winnowingThreshold < 128 ||
        winnowingThreshold > 2097152)
    ) {
      setThresholdError(
        "Enter a whole number of winnowing coverage bytes from 128 to 2,097,152.",
      );
      return;
    }
    if (
      usesContentChunks(ruleSet) &&
      (!Number.isInteger(cdcThreshold) ||
        cdcThreshold < 1 ||
        cdcThreshold > 10485760)
    ) {
      setThresholdError(
        "Enter the content-defined threshold as a whole number of bytes from 1 to 10,485,760.",
      );
      return;
    }
    setThresholdError("");
    void action
      .run(() =>
        api<PolicyView>(
          "/policies",
          jsonBody({
            expected_version: active.data!.id,
            block_enabled: values.get("enabled") === "on",
            threshold,
            rule_set: ruleSet,
            ...(usesContentChunks(ruleSet)
              ? { cdc_threshold: cdcThreshold }
              : {}),
            ...(usesWinnowing(ruleSet)
              ? { winnowing_threshold: winnowingThreshold }
              : {}),
          }),
          auth!.csrf_token,
        ),
      )
      .then((v) => {
        if (v) {
          setSaved(v.number);
          toast(`Policy version ${v.number} is active`);
          setEdit(false);
          active.refresh();
          history.refresh();
        }
      });
  }
  return (
    <>
      <PageHeader
        eyebrow="DETERMINISTIC AUTHORIZATION"
        title="Policies"
        description="Detection supplies evidence. Versioned policy determines the outcome. Only the gateway can authorize a release."
        actions={
          auth!.user.role === "ADMIN" &&
          active.data && (
            <button
              className="button primary"
              onClick={() => {
                setRuleSet(undefined);
                setEdit(true);
              }}
            >
              <SlidersHorizontal size={16} />
              Create policy version
            </button>
          )
        }
      />
      <Failure
        error={active.error || history.error}
        retry={() => {
          active.refresh();
          history.refresh();
        }}
      />
      {saved && (
        <Notice tone="success">
          Policy version {saved} is now active. Older transfer approvals must be
          reevaluated by submitting a new transfer.
        </Notice>
      )}
      {active.loading && <Loading />}
      {active.data && (
        <>
          <Panel
            title={`Active policy · v${active.data.number}`}
            subtitle={`Created ${date(active.data.created_at)}`}
          >
            <div className="policy-grid">
              <div>
                <span className="field-caption">EXACT PROTECTED FILE</span>
                <strong className="negative-text">Always BLOCK</strong>
                <p>Filename changes do not affect byte identity.</p>
              </div>
              <div>
                <span className="field-caption">BLOCK MATCHING</span>
                <strong>
                  {active.data.block_enabled ? "Enabled" : "Disabled"}
                </strong>
                <p>Fixed-size, raw-byte fingerprint evidence.</p>
              </div>
              <div>
                <span className="field-caption">MATCHED-BYTE THRESHOLD</span>
                <strong>{active.data.threshold.toLocaleString()} B</strong>
                <p>For at least one protected asset version.</p>
              </div>
              <div>
                <span className="field-caption">RULE SET</span>
                <strong>{active.data.rule_set ?? RULE_SET_V1}</strong>
                <p>
                  {active.data.rule_set === RULE_SET_V6
                    ? "Adds bounded UTF-16, CRLF, hexadecimal, Base32 and ZIP inspection after a v5 ALLOW."
                    : active.data.rule_set === RULE_SET_V5
                      ? "Evaluates winnowing in the upload and decoded base64 content alongside the existing detection profiles."
                      : active.data.rule_set === RULE_SET_V4
                        ? "Everything in rs-policy-v3, also applied to content found inside base64 (up to two levels). Each decoded segment and each depth is judged on its own; nothing is added up across depths or with the file itself."
                        : active.data.rule_set === RULE_SET_V3
                          ? "Fixed blocks, content-defined chunks and canary tokens. A registered canary always blocks, whatever the thresholds."
                          : active.data.rule_set === RULE_SET_V2
                            ? "Evaluates fixed blocks and content-defined chunks."
                            : "Evaluates fixed blocks only. Shifted copies are missed."}
                </p>
              </div>
              <div>
                <span className="field-caption">CONTENT-DEFINED THRESHOLD</span>
                <strong>
                  {active.data.cdc_threshold
                    ? `${active.data.cdc_threshold.toLocaleString()} B`
                    : "Not evaluated"}
                </strong>
                <p>
                  Bytes in shared content-defined chunks, per asset version.
                </p>
              </div>
              {usesWinnowing(active.data.rule_set) && (
                <div>
                  <span className="field-caption">WINNOWING THRESHOLD</span>
                  <strong>
                    {active.data.winnowing_threshold?.toLocaleString()} B
                  </strong>
                  <p>
                    Coverage and at least four distinct fingerprints for one
                    protected version.
                  </p>
                </div>
              )}
            </div>
            <p className="help-text break">
              Policy ID {active.data.id} · Author{" "}
              {active.data.actor_id ?? "Migration default"}
            </p>
          </Panel>
          <Panel title="Decision precedence">
            <ol className="explanation-list">
              <li>
                <strong>Fail closed.</strong> Invalid, unauthorized or failed
                evaluations never authorize release.
              </li>
              <li>
                <strong>Canary token found → BLOCK.</strong> Under rule set
                rs-policy-v3 a registered, active canary token anywhere in the
                content blocks the transfer and is the recorded reason, before
                any other rule. Under rs-policy-v4 this holds for a canary found
                inside base64 as well. Turning partial matching off does not
                disable it, and no role can bypass it.
              </li>
              <li>
                <strong>Exact match → BLOCK.</strong> This rule takes precedence
                and cannot be bypassed by an administrator.
              </li>
              <li>
                <strong>Qualifying blocks → BLOCK.</strong> When enabled, the
                server applies the configured per-asset matched-byte threshold.
              </li>
              <li>
                <strong>Qualifying content-defined chunks → BLOCK.</strong>{" "}
                Under rule set rs-policy-v2 and when block matching is enabled,
                the server applies the content-defined threshold per asset. Rule
                set rs-policy-v1 skips this step.
              </li>
              {usesWinnowing(active.data.rule_set) && (
                <li>
                  <strong>Qualifying winnowing coverage → BLOCK.</strong> When
                  enabled, a protected version must meet the covered-byte
                  threshold and share at least four distinct fingerprints.
                </li>
              )}
              {active.data.rule_set === RULE_SET_V6 && (
                <li>
                  <strong>Transformed content inspection.</strong> After a v5
                  ALLOW, the server checks each view on its own with exact,
                  fixed-block, content-defined and canary rules.
                </li>
              )}
              <li>
                <strong>No qualifying match → ALLOW.</strong> Release still
                requires current revisions, an intact snapshot and mandatory
                audit persistence.
              </li>
            </ol>
          </Panel>
          {history.data && (
            <Panel title="Immutable policy history">
              <Table label="Policy history">
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>Rule set</th>
                    <th>Block matching</th>
                    <th>Threshold</th>
                    <th>Content-defined</th>
                    <th>Winnowing</th>
                    <th>Created</th>
                    <th>Author</th>
                  </tr>
                </thead>
                <tbody>
                  {history.data.items.map((p) => (
                    <tr key={p.id}>
                      <td>
                        v{p.number}
                        {p.id === active.data!.id ? " · active" : ""}
                      </td>
                      <td className="mono">{p.rule_set ?? RULE_SET_V1}</td>
                      <td>{p.block_enabled ? "Enabled" : "Disabled"}</td>
                      <td>{p.threshold.toLocaleString()} B</td>
                      <td>
                        {p.cdc_threshold
                          ? `${p.cdc_threshold.toLocaleString()} B`
                          : "Not evaluated"}
                      </td>
                      <td>
                        {p.winnowing_threshold
                          ? `${p.winnowing_threshold.toLocaleString()} B`
                          : "Not evaluated"}
                      </td>
                      <td>{date(p.created_at)}</td>
                      <td className="mono">
                        {p.actor_id ? short(p.actor_id) : "Default"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Pager
                offset={offset}
                count={history.data.items.length}
                change={setOffset}
              />
            </Panel>
          )}
          <Dialog
            open={edit}
            title="Create a new policy version"
            close={() => setEdit(false)}
            busy={action.busy}
          >
            <form className="form-stack" onSubmit={submit}>
              <Notice>
                Confirm this change intentionally. It affects subsequent
                evaluations and invalidates pending approvals. Historical
                policies remain unchanged.
              </Notice>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  name="enabled"
                  defaultChecked={active.data.block_enabled}
                />
                Enable block matching
              </label>
              <label>
                Minimum matched outbound bytes
                <input
                  type="number"
                  name="threshold"
                  min={1}
                  max={10485760}
                  step={1}
                  defaultValue={active.data.threshold}
                  required
                  aria-invalid={thresholdError ? true : undefined}
                  aria-describedby={
                    thresholdError ? "threshold-error" : undefined
                  }
                  onChange={() => setThresholdError("")}
                />
              </label>
              <label>
                Rule set
                <select
                  name="rule_set"
                  value={ruleSet ?? active.data.rule_set ?? RULE_SET_V1}
                  onChange={(e) => {
                    setRuleSet(e.target.value);
                    setThresholdError("");
                  }}
                >
                  <option value={RULE_SET_V1}>
                    rs-policy-v1 · fixed blocks only
                  </option>
                  <option value={RULE_SET_V2}>
                    rs-policy-v2 · fixed blocks and content-defined chunks
                  </option>
                  <option value={RULE_SET_V3}>
                    rs-policy-v3 · adds canary tokens, which always block
                  </option>
                  <option value={RULE_SET_V4}>
                    rs-policy-v4 · also looks inside base64 encoded content
                  </option>
                  <option value={RULE_SET_V5}>
                    rs-policy-v5 · adds winnowing coverage
                  </option>
                  <option value={RULE_SET_V6}>
                    rs-policy-v6 · adds text, decoding and ZIP inspection
                  </option>
                </select>
              </label>
              {usesContentChunks(ruleSet ?? active.data.rule_set) && (
                <label>
                  Minimum bytes in shared content-defined chunks
                  <input
                    type="number"
                    name="cdc_threshold"
                    min={1}
                    max={10485760}
                    step={1}
                    defaultValue={
                      active.data.cdc_threshold ?? DEFAULT_CDC_THRESHOLD
                    }
                    required
                    aria-invalid={thresholdError ? true : undefined}
                    aria-describedby={
                      thresholdError ? "threshold-error" : undefined
                    }
                    onChange={() => setThresholdError("")}
                  />
                </label>
              )}
              {usesWinnowing(ruleSet ?? active.data.rule_set) && (
                <label>
                  Minimum bytes covered by winnowing fingerprints
                  <input
                    type="number"
                    name="winnowing_threshold"
                    min={128}
                    max={2097152}
                    step={1}
                    defaultValue={
                      active.data.winnowing_threshold ??
                      DEFAULT_WINNOWING_THRESHOLD
                    }
                    required
                    aria-invalid={thresholdError ? true : undefined}
                    aria-describedby={
                      thresholdError ? "threshold-error" : undefined
                    }
                    onChange={() => setThresholdError("")}
                  />
                  <span className="help-text">
                    One protected version also needs at least four distinct
                    fingerprints. Complete winnowing backfills in Protected
                    assets before activating this rule set.
                  </span>
                </label>
              )}
              {thresholdError && (
                <p id="threshold-error" className="field-error">
                  {thresholdError}
                </p>
              )}
              <p className="help-text">
                Exact protected-file matches always BLOCK. Turning off block
                matching switches off partial rules. Older versions can gain
                missing fingerprints with a verified upload of their original
                bytes.
              </p>
              <Failure error={action.error} />
              <div className="dialog-actions">
                <button
                  type="button"
                  className="button secondary"
                  disabled={action.busy}
                  onClick={() => setEdit(false)}
                >
                  Cancel
                </button>
                <button className="button primary" disabled={action.busy}>
                  Confirm new version
                </button>
              </div>
            </form>
          </Dialog>
        </>
      )}
    </>
  );
}
