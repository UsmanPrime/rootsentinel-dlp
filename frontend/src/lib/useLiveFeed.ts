import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import {
  FeedClient,
  feedUrl,
  type AuditItem,
  type FeedEvent,
  type FeedOptions,
  type FeedState,
  type SocketLike,
} from "./feed";

/** The newest events kept in memory; older ones are dropped (the audit page has the full record). */
export const FEED_LIMIT = 100;
const TOUCH_THROTTLE_MS = 10000;

export type LiveFeed = {
  state: FeedState;
  events: FeedEvent[];
  resume: () => void;
};

/** Production wiring of the feed client: this page's origin, the REST audit endpoint and the session probe. */
export function browserFeedOptions(): Omit<
  FeedOptions,
  "onState" | "onEvents"
> {
  return {
    url: feedUrl(window.location),
    // The client sets only these four handlers and reads only data and code; the DOM types are wider than SocketLike.
    createSocket: (url) => new WebSocket(url) as unknown as SocketLike,
    fetchAfter: async (after, limit) =>
      (
        await api<{ events: AuditItem[] }>(
          `/audit/events?limit=${limit}&after=${after}`,
        )
      ).events,
    probeSession: async () => {
      const response = await fetch("/api/v1/auth/session", {
        credentials: "same-origin",
      });
      return response.status === 200;
    },
  };
}

/**
 * The live feed for a signed-in administrator or analyst. Stops when ``enabled`` turns false or the component
 * unmounts (sign-out unmounts the dashboard). Pauses when the tab is hidden or after 30 minutes without input, and
 * stays paused until ``resume`` is called.
 */
export function useLiveFeed(
  enabled: boolean,
  options: () => Omit<FeedOptions, "onState" | "onEvents"> = browserFeedOptions,
): LiveFeed {
  const [state, setState] = useState<FeedState>("connecting");
  const [events, setEvents] = useState<FeedEvent[]>([]);
  const client = useRef<FeedClient | null>(null);
  const factory = useRef(options);
  useEffect(() => {
    if (!enabled) return;
    const feed = new FeedClient({
      ...factory.current(),
      onState: setState,
      onEvents: (incoming) =>
        setEvents((previous) =>
          [...incoming.slice().reverse(), ...previous].slice(0, FEED_LIMIT),
        ),
    });
    client.current = feed;
    let touched = 0;
    const input = () => {
      const now = Date.now();
      if (now - touched >= TOUCH_THROTTLE_MS) {
        touched = now;
        feed.touch();
      }
    };
    const visibility = () => {
      if (document.visibilityState === "hidden") feed.pause();
    };
    window.addEventListener("pointerdown", input);
    window.addEventListener("keydown", input);
    document.addEventListener("visibilitychange", visibility);
    if (document.visibilityState === "hidden") {
      setState("paused");
    } else {
      feed.start();
    }
    return () => {
      window.removeEventListener("pointerdown", input);
      window.removeEventListener("keydown", input);
      document.removeEventListener("visibilitychange", visibility);
      feed.stop();
      client.current = null;
    };
  }, [enabled]);
  const resume = useCallback(() => {
    const feed = client.current;
    if (!feed) return;
    if (feed.current === "paused") feed.resume();
    else if (feed.current === "connecting") feed.start(); // opened while the tab was hidden
  }, []);
  return { state, events, resume };
}
