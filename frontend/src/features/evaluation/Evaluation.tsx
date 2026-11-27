import { useState } from "react";
import { Panel, PageHeader, Table } from "../../components/ui";
import { useTitle } from "../../lib/hooks";
import report from "./results.json";

type Metrics = (typeof report.policies)["rs-policy-v1"]["total"] & {
  unsupported_attempted?: number;
};

const names: Record<string, string> = {
  "rs-fixed-sha256-v1": "Fixed SHA-256",
  "rs-cdc-gear-v1": "FastCDC",
  "rs-winnowing-v1": "Winnowing",
};

const score = (value: number | null) =>
  value === null
    ? "Undefined"
    : new Intl.NumberFormat("en", {
        style: "percent",
        maximumFractionDigits: 1,
      }).format(value);

function ComparisonChart({
  rows,
  label,
  value,
  maximum,
}: {
  rows: [string, Metrics][];
  label: string;
  value: (row: Metrics) => number | null;
  maximum: number;
}) {
  return (
    <ul className="evaluation-chart" aria-label={label}>
      {rows.map(([name, row]) => {
        const measured = value(row);
        return (
          <li key={name}>
            <span>{names[name] ?? name}</span>
            <svg
              viewBox="0 0 100 8"
              preserveAspectRatio="none"
              aria-hidden="true"
            >
              <rect width="100" height="8" className="evaluation-track" />
              <rect
                width={(100 * (measured ?? 0)) / maximum}
                height="8"
                className="evaluation-bar"
              />
            </svg>
            <strong>
              {label === "Detection rate"
                ? score(measured)
                : measured === null
                  ? "Undefined"
                  : measured.toFixed(2) + " ms"}
            </strong>
          </li>
        );
      })}
    </ul>
  );
}

export default function Evaluation() {
  useTitle("Security evaluation");
  const [view, setView] = useState<"policies" | "profiles">("policies");
  const [category, setCategory] = useState("all");
  const rows: [string, Metrics][] = Object.entries(report[view]).map(
    ([name, result]) => [
      name,
      category === "all"
        ? result.total
        : result.metrics[category as keyof typeof result.metrics],
    ],
  );
  const audit = report.audit_tampering;
  return (
    <>
      <PageHeader
        eyebrow="REPRODUCIBLE MEASUREMENTS"
        title="Security evaluation"
        description="Measured on labeled synthetic inputs with the production scan pipeline running offline. These results describe this corpus and these thresholds."
      />
      <div className="context-strip evaluation-summary">
        <span>
          <strong>{report.cases.length}</strong> labeled cases
        </span>
        <span>
          <strong>{report.assets_registered}</strong> registered assets
        </span>
        <span>
          <strong>{report.samples_per_case}</strong> measurements per applicable
          case
        </span>
        <span>
          {report.database} · {report.platform} · Python {report.python}
        </span>
      </div>
      <Panel
        title="Compare detection"
        subtitle="Policy verdicts include the rules enabled in each version. Raw profile matches use byte thresholds on the submitted bytes."
      >
        <div className="evaluation-controls">
          <label>
            Comparison
            <select
              value={view}
              onChange={(event) =>
                setView(
                  event.target.value === "profiles" ? "profiles" : "policies",
                )
              }
            >
              <option value="policies">Policy verdicts (v1–v5)</option>
              <option value="profiles">Raw fingerprint profiles</option>
            </select>
          </label>
          <label>
            Scenario
            <select
              value={category}
              onChange={(event) => setCategory(event.target.value)}
            >
              <option value="all">All scenarios</option>
              {Object.keys(report.policies["rs-policy-v1"].metrics).map(
                (name) => (
                  <option key={name} value={name}>
                    {name === "unsupported" ? "Unsupported formats" : name}
                  </option>
                ),
              )}
            </select>
          </label>
        </div>
        <div className="evaluation-charts">
          <section>
            <h3>Detection rate</h3>
            <ComparisonChart
              rows={rows}
              label="Detection rate"
              value={(row) => row.detection_rate}
              maximum={1}
            />
          </section>
          <section>
            <h3>95th-percentile latency</h3>
            <ComparisonChart
              rows={rows}
              label="95th-percentile latency"
              value={(row) => row.p95_ms}
              maximum={Math.max(1, ...rows.map(([, row]) => row.p95_ms ?? 0))}
            />
          </section>
        </div>
      </Panel>
      <Panel
        title="Confusion matrix and timing"
        subtitle="Counts use one classification per case. Latency uses every measured repetition, including indeterminate results."
      >
        <Table label="Measured detection counts and timings">
          <thead>
            <tr>
              {[
                "Configuration",
                "TP",
                "TN",
                "FP",
                "FN",
                "Precision",
                "Recall",
                "F1",
                "Detection",
                "Indeterminate",
                "Budget",
                "Skipped",
                "Cases",
                "Samples",
                "p50 ms",
                "p95 ms",
              ].map((heading) => (
                <th key={heading} scope="col">
                  {heading}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, row]) => (
              <tr key={name}>
                <th scope="row">{names[name] ?? name}</th>
                <td>{row.tp}</td>
                <td>{row.tn}</td>
                <td>{row.fp}</td>
                <td>{row.fn}</td>
                <td>{score(row.precision)}</td>
                <td>{score(row.recall)}</td>
                <td>{score(row.f1)}</td>
                <td>
                  {score(row.detection_rate)} ({row.tp}/{row.positive_cases})
                </td>
                <td>{row.indeterminate}</td>
                <td>{row.budget_exhausted}</td>
                <td>{row.unsupported}</td>
                <td>{row.cases}</td>
                <td>{row.samples}</td>
                <td>{row.p50_ms ?? "—"}</td>
                <td>{row.p95_ms ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </Table>
        <p className="muted">
          Undefined marks a zero denominator. Detection uses all applicable
          positives, including indeterminate cases. Recall uses classified
          positives. The raw profile thresholds are 1,024 fixed bytes, 2,048 CDC
          bytes and 2,048 Winnowing bytes with four distinct fingerprints.
        </p>
      </Panel>
      <div className="evaluation-charts evaluation-notes">
        <Panel title="Audit tamper check">
          <dl className="evaluation-audit">
            <dt>Intact reference chain</dt>
            <dd>{audit.intact_valid ? "Verified" : "Rejected"}</dd>
            <dt>Altered event at sequence {audit.first_invalid_sequence}</dt>
            <dd>{audit.changed_valid ? "Verified" : "Rejected"}</dd>
          </dl>
          <p className="muted">
            The verifier checked a disposable authenticated chain before and
            after a record changed. This check is independent of detection
            metrics.
          </p>
        </Panel>
        <Panel title="What these measurements cover">
          <p>
            Cases reuse protected-text variants, base64 fixtures, the synthetic
            canary, Winnowing regression inputs, and benign controls. UTF-16 and
            archives are included as unsupported transform cases for the
            complete policies.
          </p>
          <p className="muted">
            The corpus is small and intentionally structured. Precision here
            describes {report.cases.filter((item) => !item.positive).length}{" "}
            benign controls. The timing excludes HTTP, uploads, release, and
            hosted infrastructure.
          </p>
        </Panel>
      </div>
    </>
  );
}
