import { Link } from "react-router-dom";
import type { ScanView } from "../lib/contracts";
import { bytes, reasonText, short } from "../lib/errors";
import { Hash, Status } from "./ui";
import { CoverageBar } from "./CoverageBar";
import {
  CDC_PROFILE,
  PicturesNotice,
  WINNOWING_PROFILE,
  canaryMatches,
  coverageShare,
  decodedEvidence,
  decodedSentence,
  matchedBlockCount,
  omittedDecoded,
  profileEvidence,
} from "./Verdict";
import { useSession } from "../lib/session";

const transformNames = {
  "utf16-le": "UTF-16 LE to UTF-8",
  "utf16-be": "UTF-16 BE to UTF-8",
  "crlf-to-lf": "CRLF to LF",
  hex: "Whole-input hexadecimal",
  base32: "Whole-input Base32",
  zip: "ZIP entry",
};

export function Evidence({ scan }: { scan: ScanView }) {
  const { auth } = useSession();
  const privileged = auth!.user.role !== "EMPLOYEE";
  const canary = canaryMatches(scan);
  const decoded = decodedEvidence(scan);
  const transformed = (scan.detection.profiles ?? []).filter(
    (profile) => profile.transform,
  );
  const inspected = (scan.detection.profiles ?? []).filter(
    (profile) => profile.view,
  );
  // Present only when the policy that judged this scan evaluated the content-defined profile.
  const content = profileEvidence(scan).find(
    (profile) => profile.profile_id === CDC_PROFILE,
  );
  const winnowing = profileEvidence(scan).find(
    (profile) => profile.profile_id === WINNOWING_PROFILE,
  );
  return (
    <div className="evidence">
      <div className="evidence-verdict">
        <Status value={scan.decision.outcome} />
        <p>
          {reasonText[scan.decision.reason] ??
            "Review the recorded policy decision."}
        </p>
      </div>
      <PicturesNotice scan={scan} />
      <div className="evidence-meta">
        <div>
          <span>File size</span>
          <strong>{bytes(scan.detection.manifest.file_size)}</strong>
        </div>
        <div>
          <span>Chunks</span>
          <strong>{scan.detection.manifest.chunk_count}</strong>
        </div>
        <div>
          <span>Registry revision</span>
          <strong>r{scan.detection.registry_revision}</strong>
        </div>
        <div>
          <span>Policy record</span>
          <Link to="/policies" title={scan.policy_id}>
            <code>{short(scan.policy_id)}</code>
          </Link>
        </div>
      </div>
      <Hash value={scan.detection.manifest.file_sha256} />
      <Hash label="Merkle root" value={scan.detection.manifest.merkle_root} />
      {canary.length > 0 && (
        <>
          <h3>
            Canary token matches <span className="count">{canary.length}</span>
          </h3>
          <ul className="profile-list">
            {canary.map((match) => (
              <li key={match.asset_id}>
                Canary <code>{short(match.asset_id)}</code> found{" "}
                {match.matched_chunks} time
                {match.matched_chunks === 1 ? "" : "s"}, first at byte{" "}
                {match.intervals[0]?.[0].toLocaleString() ?? "unknown"}. The
                token is never stored or shown.
              </li>
            ))}
          </ul>
        </>
      )}
      {decoded.length > 0 && (
        <>
          <h3>
            Found inside base64 <span className="count">{decoded.length}</span>
          </h3>
          <p className="tiny muted">
            The file contains base64 encoded text. It was decoded, up to two
            levels deep, and the decoded bytes were matched like any file. Byte
            runs below count inside the decoded content, not in the submitted
            file. Every segment is judged on its own, and the segments of one
            depth are also judged together.
          </p>
          <ul className="profile-list decoded-list">
            {decoded.map((entry, index) => (
              <li key={index} data-aggregate={entry.encoding?.aggregate}>
                {decodedSentence(entry)}{" "}
                {entry.matches.slice(0, 3).map((match) => (
                  <span key={match.version_id} className="tiny muted">
                    {entry.profile_id === "rs-canary-v1"
                      ? `Canary ${short(match.asset_id)}.`
                      : privileged
                        ? `Asset ${short(match.asset_id)}, ${bytes(match.matched_bytes)}.`
                        : `Protected reference ${short(match.asset_id)}.`}{" "}
                  </span>
                ))}
                {entry.profile_id === WINNOWING_PROFILE &&
                  entry.matches.slice(0, 3).map((match) => (
                    <span className="tiny muted" key={match.version_id}>
                      {match.distinct_fingerprints} distinct fingerprints
                      {match.intervals.length
                        ? ` at decoded byte ranges ${match.intervals
                            .slice(0, 8)
                            .map(([begin, end]) => `[${begin}, ${end})`)
                            .join(", ")}`
                        : ""}
                      .{" "}
                    </span>
                  ))}
              </li>
            ))}
          </ul>
          {omittedDecoded(scan) > 0 && (
            <p className="tiny muted">
              {omittedDecoded(scan)} further decoded entries are not shown. They
              were judged: the decision does not depend on what is shown.
            </p>
          )}
        </>
      )}
      {transformed.length > 0 && (
        <>
          <h3>Matches in transformed content</h3>
          <p className="tiny muted">
            Each view is evaluated separately. Byte ranges in this evidence
            refer to the transformed view.
          </p>
          <ul className="profile-list">
            {transformed.map((entry, index) => (
              <li key={index}>
                {entry
                  .transform!.steps.map((step) => transformNames[step])
                  .join(", ")}{" "}
                {entry.transform?.member_index != null &&
                  `${entry.transform.member_index + 1} `}
                · {bytes(entry.transform!.transformed_size)} ·{" "}
                {entry.profile_id} · {entry.matches.length} matches
              </li>
            ))}
          </ul>
        </>
      )}
      {inspected.length > 0 && (
        <>
          <h3>Enterprise inspection matches</h3>
          <p className="tiny muted">Byte ranges are relative to each view.</p>
          <ul className="profile-list">
            {inspected.map((entry) => (
              <li key={`${entry.view!.id}:${entry.profile_id}`}>
                <code>{entry.view!.transform_id ?? "Original upload"}</code> ·
                depth {entry.view!.depth} · {bytes(entry.view!.size)} ·{" "}
                {entry.profile_id}
                <ul>
                  {entry.matches.slice(0, 4).map((match) => (
                    <li key={match.version_id}>
                      {entry.profile_id.startsWith("rs-canary-")
                        ? "Canary"
                        : "Protected reference"}{" "}
                      <code>{short(match.asset_id)}</code>
                      {match.source &&
                        ` · ${match.source.matched_tokens}/${match.source.total_tokens} tokens · ${match.source.structural_matches} structural matches`}
                      {match.intervals.slice(0, 4).map(([start, end]) => (
                        <span key={`${start}:${end}`}>
                          {" "}
                          [{start}, {end})
                        </span>
                      ))}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        </>
      )}
      <h3>
        Fixed-block matches{" "}
        <span className="count">{scan.detection.matches.length}</span>
      </h3>
      {!scan.detection.matches.length && (
        <p className="muted">
          No fixed 1 KiB block of this file is registered.{" "}
          {content
            ? "Fixed blocks miss content that was shifted; the content-defined matches are listed below."
            : "Fixed blocks miss shifted, encoded or compressed content."}
        </p>
      )}
      {scan.detection.matches.slice(0, 20).map((match) => (
        <details className="match" key={match.version_id}>
          <summary>
            <span>
              {match.exact ? "Exact file match" : "Block match"} ·{" "}
              {bytes(match.matched_bytes)} · {matchedBlockCount(match)}{" "}
              {matchedBlockCount(match) === 1 ? "block" : "blocks"}
            </span>
            <strong>
              {match.coverage.denominator
                ? (
                    (match.coverage.numerator / match.coverage.denominator) *
                    100
                  ).toFixed(1)
                : "0"}
              % coverage
            </strong>
          </summary>
          <p>
            {privileged ? (
              <Link to={"/assets/" + match.asset_id}>
                Protected asset {short(match.asset_id)} ↗
              </Link>
            ) : (
              <>Protected reference {short(match.asset_id)}</>
            )}{" "}
            · version <code>{short(match.version_id)}</code>
          </p>
          <CoverageBar share={coverageShare(match)} />
          <p className="tiny muted">
            Counted outbound byte intervals:{" "}
            {match.intervals
              .slice(0, 20)
              .map(([start, end]) => `[${start}, ${end})`)
              .join(", ")}
            . Shared blocks do not establish unique ownership.
          </p>
          {match.blocks.slice(0, 8).map((block) => (
            <div className="block-reference" key={block.sha256 + block.length}>
              <code>{block.sha256}</code>
              <span>
                {block.length} bytes · source chunks{" "}
                {block.source_indices.slice(0, 12).join(", ")} → outbound{" "}
                {block.outbound_indices.slice(0, 12).join(", ")}
              </span>
            </div>
          ))}
          <p className="tiny muted">
            Display bounded to 8 block groups and 20 intervals. Full evidence
            remains available through the authorized API.
          </p>
        </details>
      ))}
      {scan.detection.matches.length > 20 && (
        <p>
          Showing the first 20 matching versions; full evidence is available
          through the API.
        </p>
      )}
      {content && (
        <>
          <h3>
            Content-defined chunk matches{" "}
            <span className="count">{content.matches.length}</span>
          </h3>
          <p className="tiny muted">
            Profile <code>{content.profile_id}</code> cut this file into{" "}
            {content.chunk_count} chunks at positions chosen by the content, so
            a copy with bytes added or removed in front still shares chunks.
          </p>
          {!content.matches.length && (
            <p className="muted">No chunk of this file is registered.</p>
          )}
          {content.matches.slice(0, 20).map((match) => (
            <details className="match" key={match.version_id}>
              <summary>
                <span>
                  Chunk match · {bytes(match.matched_bytes)} ·{" "}
                  {match.matched_chunks} of {content.chunk_count} chunks
                </span>
                <strong>
                  {(coverageShare(match) * 100).toFixed(1)}% coverage
                </strong>
              </summary>
              <p>
                {privileged ? (
                  <Link to={"/assets/" + match.asset_id}>
                    Protected asset {short(match.asset_id)} ↗
                  </Link>
                ) : (
                  <>Protected reference {short(match.asset_id)}</>
                )}{" "}
                · version <code>{short(match.version_id)}</code>
              </p>
              <CoverageBar share={coverageShare(match)} />
              <p className="tiny muted">
                Matched byte runs of this file:{" "}
                {match.intervals
                  .slice(0, 20)
                  .map(([start, end]) => `[${start}, ${end})`)
                  .join(", ")}
                . Display bounded to 20 runs. Shared chunks do not establish
                unique ownership.
              </p>
            </details>
          ))}
        </>
      )}
      {winnowing && (
        <>
          <h3>
            Winnowing matches{" "}
            <span className="count">{winnowing.matches.length}</span>
          </h3>
          <p className="tiny muted">
            Coverage measures destination bytes covered by selected matching
            fingerprints. Byte ranges include the start and exclude the end.
          </p>
          {!winnowing.matches.length && (
            <p className="muted">
              No selected fingerprint matched the registry.
            </p>
          )}
          {winnowing.matches.slice(0, 20).map((match) => (
            <details className="match" key={match.version_id}>
              <summary>
                <span>
                  {bytes(match.matched_bytes)} covered ·{" "}
                  {match.distinct_fingerprints} distinct fingerprints
                </span>
              </summary>
              <p>
                {privileged ? (
                  <Link to={`/assets/${match.asset_id}`}>
                    Protected asset {short(match.asset_id)}
                  </Link>
                ) : (
                  <>Protected reference {short(match.asset_id)}</>
                )}{" "}
                · version <code>{short(match.version_id)}</code>
              </p>
              <CoverageBar share={coverageShare(match)} />
              <p className="tiny muted">
                Covered byte ranges{" "}
                {match.intervals
                  .slice(0, 20)
                  .map(([begin, end]) => `[${begin}, ${end})`)
                  .join(", ")}
              </p>
            </details>
          ))}
        </>
      )}
    </div>
  );
}
