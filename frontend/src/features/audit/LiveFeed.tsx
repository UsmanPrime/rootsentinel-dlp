import { Radio } from "lucide-react";
import { Panel } from "../../components/ui";
import { date, short } from "../../lib/errors";
import type { FeedEvent, FeedState } from "../../lib/feed";
import type { LiveFeed as Feed } from "../../lib/useLiveFeed";

const LABELS: Record<FeedState, string> = {
  connecting: "Connecting",
  live: "Live",
  reconnecting: "Reconnecting",
  resynced: "Resynced",
  offline: "Offline",
  paused: "Paused",
  ended: "Ended",
};

const HINTS: Partial<Record<FeedState, string>> = {
  paused:
    "Paused while the page was hidden or idle. Resume to read what was missed and continue.",
  offline:
    "The feed is not connected. The audit chain below is still the record; refresh it any time.",
  reconnecting:
    "Reconnecting. Missed events are read again from the audit record when the feed is back.",
  resynced: "Missed events were read again from the audit record.",
};

function describe(event: FeedEvent): string {
  const parts = [event.kind.replaceAll("_", " ")];
  if (event.state) parts.push(event.state);
  if (event.reason) parts.push(event.reason.replaceAll("_", " "));
  return parts.join(" · ");
}

/** Live notifications of committed audit events. Text only: every value is rendered as a text node. */
export function LiveFeedPanel({ feed }: { feed: Feed }) {
  const canResume = feed.state === "paused" || feed.state === "offline";
  return (
    <Panel
      title="Live feed"
      subtitle="New audit events as they are committed. A notification only: the event chain below is the record."
      actions={
        canResume ? (
          <button className="button secondary small" onClick={feed.resume}>
            Resume
          </button>
        ) : undefined
      }
    >
      <p
        className="live-feed-state"
        role="status"
        aria-live="polite"
        data-state={feed.state}
      >
        <Radio size={14} aria-hidden="true" />{" "}
        <strong>{LABELS[feed.state]}</strong>
        {HINTS[feed.state] ? (
          <span className="muted"> {HINTS[feed.state]}</span>
        ) : null}
      </p>
      {feed.events.length === 0 ? (
        <p className="muted">No new events since this page opened.</p>
      ) : (
        <ol
          className="live-feed-list"
          aria-label="Live audit events, newest first"
        >
          {feed.events.map((event) => (
            <li key={event.seq} data-seq={event.seq}>
              <span className="mono">#{event.seq}</span>{" "}
              <span>{describe(event)}</span>{" "}
              <span className="muted">
                {date(event.ts)} ·{" "}
                {event.actor_kind === "SYSTEM"
                  ? "System"
                  : event.actor_kind.toLowerCase()}
                {event.resource_id ? ` · ${short(event.resource_id)}` : ""}
              </span>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}
