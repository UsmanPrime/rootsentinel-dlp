import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Evidence } from "./Evidence";
import {
  assetEvidence,
  CDC_PROFILE,
  comparison,
  decodedEvidence,
  decodedSentence,
  FIXED_PROFILE,
  omittedDecoded,
  profileEvidence,
  uninspectedPictures,
  VerdictExplanation,
} from "./Verdict";
import type { ProfileEvidence, ScanView } from "../lib/contracts";
import { reasonText } from "../lib/errors";
import { SessionProvider, useSession } from "../lib/session";
import type { ReactNode } from "react";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const TOKEN = "RSC1-JI5F6XUJIFQDG4KSGQCXWEFMIY";
const manifest = {
  spec_version: 1,
  profile_id: FIXED_PROFILE,
  file_size: 10961,
  chunk_size: 1024,
  chunk_count: 11,
  file_sha256: "a".repeat(64),
  merkle_root: "b".repeat(64),
};
const match = (bytes: number, version = "v1") => ({
  asset_id: "a1",
  version_id: version,
  matched_bytes: bytes,
  matched_chunks: 8,
  coverage: { numerator: bytes, denominator: 8192 },
  intervals: [[0, bytes]] as Array<[number, number]>,
});
const segment: ProfileEvidence = {
  profile_id: FIXED_PROFILE,
  chunk_count: 8,
  matches: [match(8192)],
  encoding: {
    encoding: "base64",
    depth: 1,
    variant: "standard",
    shift: 0,
    encoded_span: [37, 10961],
    decoded_length: 8192,
    occurrences: 1,
    aggregate: false,
    omitted_after: 0,
  },
};
const aggregate: ProfileEvidence = {
  profile_id: FIXED_PROFILE,
  chunk_count: 8,
  matches: [{ ...match(8192), intervals: [] }],
  encoding: {
    encoding: "base64",
    depth: 1,
    occurrences: 8,
    aggregate: true,
    omitted_after: 0,
  },
};
const canary: ProfileEvidence = {
  profile_id: "rs-canary-v1",
  chunk_count: 1,
  matches: [
    {
      asset_id: "c1c1c1c1-0000-4000-8000-000000000001",
      version_id: "c1c1c1c1-0000-4000-8000-000000000001",
      matched_bytes: 31,
      matched_chunks: 1,
      coverage: { numerator: 31, denominator: 202 },
      intervals: [[10, 41]],
    },
  ],
  encoding: {
    encoding: "base64",
    depth: 2,
    variant: "url-safe",
    shift: 2,
    encoded_span: [5, 400],
    decoded_length: 202,
    occurrences: 3,
    aggregate: false,
    omitted_after: 12,
  },
};
const original: ProfileEvidence[] = [
  { profile_id: FIXED_PROFILE, chunk_count: 11, matches: [] },
  { profile_id: CDC_PROFILE, chunk_count: 4, matches: [] },
  { profile_id: "rs-canary-v1", chunk_count: 0, matches: [] },
];
const scan = (decoded: ProfileEvidence[], reason = "BLOCK_THRESHOLD_MET") =>
  ({
    id: "s",
    actor_id: "u",
    filename: "export.json",
    snapshot_id: "n",
    created_at: "2026-11-15T00:00:00Z",
    policy_id: "p4",
    release_authorized: false,
    decision: { outcome: "BLOCK", reason, qualifying_versions: ["v1"] },
    detection: {
      manifest,
      registry_revision: 1,
      matches: [],
      profiles: [...original, ...decoded],
    },
  }) satisfies ScanView;

/** The evidence view reads the signed-in role, so it is rendered once the session has loaded. */
function Ready({ children }: { children: ReactNode }) {
  const { auth } = useSession();
  return auth ? <>{children}</> : null;
}

function serve(role = "ANALYST") {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((url: string) =>
      Promise.resolve(
        new Response(
          JSON.stringify(
            String(url).endsWith("/auth/session") ||
              String(url).endsWith("/auth/me")
              ? {
                  user: { id: "u", username: "who", role },
                  csrf_token: "c",
                }
              : {
                  id: "p4",
                  number: 4,
                  threshold: 1024,
                  cdc_threshold: 2048,
                  block_enabled: true,
                  actor_id: null,
                  created_at: "2026-11-15T00:00:00Z",
                  rule_set: "rs-policy-v4",
                  label: "x",
                  current_version: 1,
                  retired: false,
                },
          ),
          { headers: { "Content-Type": "application/json" } },
        ),
      ),
    ),
  );
}

describe("evidence found inside base64 (rs-policy-v4)", () => {
  it("keeps decoded entries out of the upload's own per-profile evidence", () => {
    const s = scan([aggregate, segment, canary]);
    expect(profileEvidence(s).map((p) => p.profile_id)).toEqual([
      FIXED_PROFILE,
      CDC_PROFILE,
      "rs-canary-v1",
    ]);
    expect(decodedEvidence(s)).toHaveLength(3);
    // The decoded match is not a match of the submitted file, so it adds no asset row of its own.
    expect(assetEvidence(s)).toEqual([]);
  });
  it("sums the omitted decoded entries that the server reports", () => {
    expect(omittedDecoded(scan([aggregate, segment, canary]))).toBe(12);
    expect(omittedDecoded(scan([]))).toBe(0);
  });
  it("describes where the encoded text is, how it was decoded and what matched", () => {
    const text = decodedSentence(segment);
    expect(text).toContain("8.0 KiB matched inside encoded content");
    expect(text).toContain("bytes 37 to 10,961 of the submitted file");
    expect(text).toContain("base64, standard alphabet, 8.0 KiB decoded");
    expect(text).not.toContain("identical");
  });
  it("describes depth two, alignment, identical segments and canaries without the token", () => {
    const text = decodedSentence(canary);
    expect(text).toContain("a registered canary token was found");
    expect(text).toContain("base64 inside base64");
    expect(text).toContain("url-safe alphabet");
    expect(text).toContain("alignment shift 2");
    expect(text).toContain("3 identical segments");
    expect(text).toContain("never stored or shown");
    expect(text).not.toContain(TOKEN);
  });
  it("labels an aggregate as the sum over one depth, never over depths or the file", () => {
    const text = decodedSentence(aggregate);
    expect(text).toContain("8.0 KiB matched in total across 8 base64 segments");
    expect(text).toContain("depth 1, judged together");
    expect(text).toContain("never added in");
  });
  it("shows the section, the span and the omitted count in the evidence view", async () => {
    serve();
    render(
      <SessionProvider>
        <MemoryRouter>
          <Ready>
            <Evidence scan={scan([aggregate, segment, canary])} />
          </Ready>
        </MemoryRouter>
      </SessionProvider>,
    );
    await waitFor(() =>
      expect(screen.getByText(/Found inside base64/)).toBeTruthy(),
    );
    const text = document.body.textContent ?? "";
    expect(text).toContain("bytes 37 to 10,961 of the submitted file");
    expect(text).toContain("across 8 base64 segments");
    expect(text).toContain("12 further decoded entries are not shown");
    expect(text).toContain("the decision does not depend on what is shown");
    expect(text).toContain("up to two levels deep");
    expect(text).not.toContain(TOKEN);
  });
  it("shows nothing about base64 for a scan without decoded evidence", async () => {
    serve();
    render(
      <SessionProvider>
        <MemoryRouter>
          <Ready>
            <Evidence scan={scan([])} />
          </Ready>
        </MemoryRouter>
      </SessionProvider>,
    );
    await waitFor(() =>
      expect(screen.getByText(/Fixed-block matches/)).toBeTruthy(),
    );
    expect(document.body.textContent ?? "").not.toContain("base64");
  });
  it("says how many pictures were not inspected, in the evidence and in the decision", async () => {
    const pictures: ProfileEvidence = {
      profile_id: "rs-uninspected-pictures-v1",
      chunk_count: 0,
      matches: [],
      uninspected_images: 2,
    };
    const counted = scan([pictures], "NO_QUALIFYING_MATCH");
    expect(uninspectedPictures(counted)).toBe(2);
    expect(uninspectedPictures(scan([]))).toBe(0);
    expect(profileEvidence(counted)).toEqual(profileEvidence(scan([])));
    for (const view of [
      <Ready key="evidence">
        <Evidence scan={counted} />
      </Ready>,
      <VerdictExplanation key="verdict" scan={counted} privileged />,
    ]) {
      serve();
      render(
        <SessionProvider>
          <MemoryRouter>{view}</MemoryRouter>
        </SessionProvider>,
      );
      await waitFor(() =>
        expect(screen.getByText(/2 pictures were not inspected/)).toBeTruthy(),
      );
      cleanup();
    }
  });
  it("hides asset identity from an employee but keeps the span", async () => {
    serve("EMPLOYEE");
    render(
      <SessionProvider>
        <MemoryRouter>
          <Ready>
            <Evidence scan={scan([segment])} />
          </Ready>
        </MemoryRouter>
      </SessionProvider>,
    );
    await waitFor(() =>
      expect(screen.getByText(/Found inside base64/)).toBeTruthy(),
    );
    const text = document.body.textContent ?? "";
    expect(text).toContain("Protected reference");
    expect(text).toContain("bytes 37 to 10,961");
  });
  it("explains the decision panel with the decoded evidence and the unchanged inner reason", async () => {
    serve();
    render(
      <SessionProvider>
        <MemoryRouter>
          <VerdictExplanation scan={scan([aggregate, segment])} privileged />
        </MemoryRouter>
      </SessionProvider>,
    );
    await waitFor(() =>
      expect(
        screen.getByText(/found inside base64 encoded content/i),
      ).toBeTruthy(),
    );
    await waitFor(() =>
      expect(document.body.textContent ?? "").toContain(
        "rule set rs-policy-v4",
      ),
    );
    expect(document.body.textContent ?? "").toContain("Block threshold met");
  });
  it("compares the file itself with the thresholds and says when the decision rests on decoded content", () => {
    expect(comparison(scan([segment]), undefined)).toBe(
      "No protected block or chunk of the file itself matched. The decision rests on content found inside base64.",
    );
    expect(comparison(scan([]), undefined)).toBe(
      "No protected block or chunk matched this file.",
    );
    expect(comparison(scan([], "RESCAN_LIMIT_EXCEEDED"), undefined)).toContain(
      "exceeded the decoder's bound",
    );
  });
  it("words the decoder limit as a block, never an allow", () => {
    expect(reasonText.RESCAN_LIMIT_EXCEEDED).toContain(
      "blocked, never allowed",
    );
  });
});
