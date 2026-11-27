import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BACKOFF_CAP_MS,
  CLOSE,
  FeedClient,
  GAP_WAIT_MS,
  IDLE_PAUSE_MS,
  PING_MS,
  RESYNC_INTERVAL_MS,
  backoffDelay,
  feedUrl,
  readEvent,
  type AuditItem,
  type FeedEvent,
  type FeedState,
  type SocketLike,
} from "./feed";

class FakeSocket implements SocketLike {
  static all: FakeSocket[] = [];
  readyState = 0;
  sent: string[] = [];
  closedWith: number | undefined;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  constructor(public url: string) {
    FakeSocket.all.push(this);
  }
  send(data: string) {
    this.sent.push(data);
  }
  close(code?: number) {
    this.closedWith = code;
    this.readyState = 3;
  }
  open(head = 10) {
    this.readyState = 1;
    this.onopen?.({});
    this.message({ v: 1, type: "hello", head, heartbeat: 25, lifetime: 900 });
  }
  message(value: unknown) {
    this.onmessage?.({ data: JSON.stringify(value) });
  }
  serverClose(code: number) {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

const event = (seq: number, extra: Record<string, unknown> = {}) => ({
  v: 1,
  type: "event",
  seq,
  kind: "DECISION_BLOCKED",
  ts: "2026-11-16T08:00:00.000000Z",
  actor_kind: "ACCOUNT",
  resource_id: "11111111-1111-4111-8111-111111111111",
  state: "BLOCKED",
  ...extra,
});

const audit = (seq: number): AuditItem => ({
  event: {
    sequence: seq,
    kind: "AUDIT_VERIFIED",
    timestamp: "2026-11-16T08:00:00.000000Z",
    resource_id: null,
    details: { revision: 3 },
  },
  actor_kind: "SYSTEM",
});

function setup(
  overrides: {
    fetchAfter?: (after: number, limit: number) => Promise<AuditItem[]>;
    probe?: () => Promise<boolean>;
    random?: () => number;
  } = {},
) {
  const states: FeedState[] = [];
  const delivered: FeedEvent[] = [];
  const fetchAfter = vi.fn(
    overrides.fetchAfter ?? (async () => [] as AuditItem[]),
  );
  const probeSession = vi.fn(overrides.probe ?? (async () => true));
  const client = new FeedClient({
    url: "ws://127.0.0.1:5173/api/v1/feed",
    createSocket: (url) => new FakeSocket(url),
    fetchAfter,
    probeSession,
    onState: (s) => states.push(s),
    onEvents: (e) => delivered.push(...e),
    random: overrides.random ?? (() => 0.5),
  });
  return {
    client,
    states,
    delivered,
    fetchAfter,
    probeSession,
    socket: () => FakeSocket.all.at(-1)!,
  };
}

beforeEach(() => {
  vi.useFakeTimers();
  FakeSocket.all = [];
});
afterEach(() => {
  vi.useRealTimers();
});

describe("backoff and URL", () => {
  it("uses full jitter under an exponential ceiling capped at 30 s", () => {
    expect(backoffDelay(0, () => 0)).toBe(0);
    expect(backoffDelay(0, () => 0.999)).toBeLessThan(1000);
    expect(backoffDelay(3, () => 0.999)).toBeLessThan(8000);
    expect(backoffDelay(3, () => 0.999)).toBeGreaterThanOrEqual(7000);
    for (const attempt of [5, 6, 10, 40, 1000])
      expect(backoffDelay(attempt, () => 0.999)).toBeLessThan(BACKOFF_CAP_MS);
  });
  it("builds the URL from the page origin, wss on https", () => {
    expect(feedUrl({ protocol: "https:", host: "rs.example" })).toBe(
      "wss://rs.example/api/v1/feed",
    );
    expect(feedUrl({ protocol: "http:", host: "127.0.0.1:5173" })).toBe(
      "ws://127.0.0.1:5173/api/v1/feed",
    );
  });
});

describe("messages", () => {
  it("keeps only the allowlisted fields and drops malformed messages", () => {
    const read = readEvent({
      ...event(5),
      content: "secret",
      token: "t",
      mac: "m",
      details: { digest: "d" },
    });
    expect(read).toEqual({
      seq: 5,
      kind: "DECISION_BLOCKED",
      ts: "2026-11-16T08:00:00.000000Z",
      actor_kind: "ACCOUNT",
      resource_id: "11111111-1111-4111-8111-111111111111",
      state: "BLOCKED",
    });
    for (const bad of [
      null,
      "x",
      { type: "event" },
      { ...event(0) },
      { ...event(1.5) },
      { ...event(2), kind: 7 },
      { ...event(3), type: "other" },
    ])
      expect(readEvent(bad)).toBeNull();
  });
  it("goes live on hello and delivers contiguous events once, in order", () => {
    const { client, states, delivered, socket } = setup();
    client.start();
    socket().open(10);
    socket().message(event(11));
    socket().message(event(11));
    socket().message(event(9));
    socket().message(event(12));
    expect(states.at(-1)).toBe("live");
    expect(delivered.map((e) => e.seq)).toEqual([11, 12]);
  });
  it("sends a ping every 25 s while open", () => {
    const { client, socket } = setup();
    client.start();
    socket().open();
    vi.advanceTimersByTime(PING_MS * 3);
    expect(socket().sent).toEqual(Array(3).fill('{"type":"ping"}'));
  });
});

describe("gaps and resync", () => {
  it("waits briefly for a late message, then fills the gap from the audit record", async () => {
    const { client, states, delivered, fetchAfter, socket } = setup({
      fetchAfter: async (after) => (after === 10 ? [audit(11), audit(12)] : []),
    });
    client.start();
    socket().open(10);
    socket().message(event(12));
    expect(delivered).toEqual([]);
    await vi.advanceTimersByTimeAsync(GAP_WAIT_MS - 1);
    expect(fetchAfter).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchAfter).toHaveBeenCalledWith(10, 100);
    expect(delivered.map((e) => e.seq)).toEqual([11, 12]);
    expect(states.at(-1)).toBe("resynced");
    socket().message(event(13));
    expect(states.at(-1)).toBe("live");
  });
  it("a late message inside the wait closes the gap without any request", async () => {
    const { client, delivered, fetchAfter, socket } = setup();
    client.start();
    socket().open(10);
    socket().message(event(12));
    socket().message(event(11));
    await vi.advanceTimersByTimeAsync(GAP_WAIT_MS * 2);
    expect(fetchAfter).not.toHaveBeenCalled();
    expect(delivered.map((e) => e.seq)).toEqual([11, 12]);
  });
  it("fills a gap the feed never saw (an event written by another process) from the heartbeat head", async () => {
    const { client, delivered, fetchAfter, socket } = setup({
      fetchAfter: async (after) => (after === 10 ? [audit(11)] : []),
    });
    client.start();
    socket().open(10);
    socket().message({ v: 1, type: "heartbeat", head: 11 });
    await vi.advanceTimersByTimeAsync(GAP_WAIT_MS);
    expect(fetchAfter).toHaveBeenCalledOnce();
    expect(delivered.map((e) => [e.seq, e.kind, e.actor_kind])).toEqual([
      [11, "AUDIT_VERIFIED", "SYSTEM"],
    ]);
  });
  it("runs one resync at a time and at most one every 5 s, so a stuck gap cannot hammer the server", async () => {
    let release!: (items: AuditItem[]) => void;
    const starts: number[] = [];
    const { client, socket } = setup({
      fetchAfter: (after) => {
        starts.push(Date.now());
        return after === 10 && starts.length === 1
          ? new Promise((resolve) => (release = resolve))
          : Promise.resolve([]);
      },
    });
    client.start();
    socket().open(10);
    socket().message(event(20)); // a gap that the server never fills
    await vi.advanceTimersByTimeAsync(GAP_WAIT_MS);
    expect(starts).toHaveLength(1);
    for (let i = 0; i < 20; i += 1) {
      client.requestResync();
      socket().message({ v: 1, type: "heartbeat", head: 20 });
    }
    await vi.advanceTimersByTimeAsync(100);
    expect(starts).toHaveLength(1); // still in flight: no second request
    release([]);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(starts.length).toBeLessThanOrEqual(
      1 + Math.ceil(60_000 / RESYNC_INTERVAL_MS),
    );
    for (let i = 1; i < starts.length; i += 1)
      expect(starts[i] - starts[i - 1]).toBeGreaterThanOrEqual(
        RESYNC_INTERVAL_MS,
      );
  });
  it("asks for a resync when the server closes for falling behind, then reconnects", async () => {
    const { client, fetchAfter, socket } = setup();
    client.start();
    socket().open(10);
    socket().serverClose(CLOSE.RESYNC);
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchAfter).toHaveBeenCalledWith(10, 100);
    await vi.advanceTimersByTimeAsync(BACKOFF_CAP_MS);
    expect(FakeSocket.all).toHaveLength(2);
  });
});

describe("close codes and reconnects", () => {
  it("stops for good when the session ended", async () => {
    const { client, states, socket } = setup();
    client.start();
    socket().open();
    socket().serverClose(CLOSE.SESSION_ENDED);
    await vi.advanceTimersByTimeAsync(10 * BACKOFF_CAP_MS);
    expect(states.at(-1)).toBe("ended");
    expect(FakeSocket.all).toHaveLength(1);
  });
  it("goes offline without reconnecting when refused", async () => {
    const { client, states, socket } = setup();
    client.start();
    socket().open();
    socket().serverClose(CLOSE.FORBIDDEN);
    await vi.advanceTimersByTimeAsync(10 * BACKOFF_CAP_MS);
    expect(states.at(-1)).toBe("offline");
    expect(FakeSocket.all).toHaveLength(1);
  });
  it("after a failed handshake probes the session once, and ends when it is gone", async () => {
    const { client, states, probeSession, socket } = setup({
      probe: async () => false,
    });
    client.start();
    socket().serverClose(1006);
    await vi.advanceTimersByTimeAsync(10 * BACKOFF_CAP_MS);
    expect(probeSession).toHaveBeenCalledOnce();
    expect(states.at(-1)).toBe("ended");
    expect(FakeSocket.all).toHaveLength(1);
  });
  it("after a failed handshake with a valid session reconnects under backoff, one probe per attempt", async () => {
    const { client, probeSession, socket } = setup({ random: () => 0.99 });
    client.start();
    for (let attempt = 0; attempt < 4; attempt += 1) {
      socket().serverClose(1006);
      await vi.advanceTimersByTimeAsync(0);
      expect(probeSession).toHaveBeenCalledTimes(attempt + 1);
      const before = FakeSocket.all.length;
      const ceiling = Math.min(BACKOFF_CAP_MS, 1000 * 2 ** attempt);
      const delay = Math.floor(0.99 * ceiling);
      await vi.advanceTimersByTimeAsync(delay - 1);
      expect(FakeSocket.all).toHaveLength(before); // not before the backoff delay
      await vi.advanceTimersByTimeAsync(ceiling - delay + 1);
      expect(FakeSocket.all).toHaveLength(before + 1);
    }
  });
  it("reconnects after a lifetime close and resets the backoff after hello", async () => {
    const { client, states, socket } = setup({ random: () => 0.999 });
    client.start();
    socket().open();
    socket().serverClose(CLOSE.RECONNECT);
    expect(states.at(-1)).toBe("reconnecting");
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.all).toHaveLength(2);
    socket().open();
    expect(states.at(-1)).toBe("live");
    socket().serverClose(CLOSE.RECONNECT);
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.all).toHaveLength(3); // attempt 0 again: under 1 s
  });
  it("stop closes the socket and nothing reconnects", async () => {
    const { client, states, socket } = setup();
    client.start();
    socket().open();
    const first = socket();
    client.stop();
    expect(first.closedWith).toBe(1000);
    first.serverClose(1006);
    await vi.advanceTimersByTimeAsync(10 * BACKOFF_CAP_MS);
    expect(FakeSocket.all).toHaveLength(1);
    expect(states.at(-1)).toBe("ended");
  });
});

describe("pausing", () => {
  it("pauses after 30 minutes without input and never reconnects on its own", async () => {
    const { client, states, socket } = setup();
    client.start();
    socket().open();
    await vi.advanceTimersByTimeAsync(IDLE_PAUSE_MS - 1000);
    client.touch(); // input restarts the clock
    await vi.advanceTimersByTimeAsync(IDLE_PAUSE_MS - 1000);
    expect(states.at(-1)).toBe("live");
    await vi.advanceTimersByTimeAsync(1000);
    expect(states.at(-1)).toBe("paused");
    expect(socket().closedWith).toBe(1000);
    await vi.advanceTimersByTimeAsync(24 * 60 * 60 * 1000);
    expect(FakeSocket.all).toHaveLength(1);
  });
  it("a hidden tab pauses; resume reads what was missed and connects again", async () => {
    const { client, states, fetchAfter, socket } = setup({
      fetchAfter: async (after) => (after === 10 ? [audit(11)] : []),
    });
    client.start();
    socket().open(10);
    client.pause();
    expect(states.at(-1)).toBe("paused");
    await vi.advanceTimersByTimeAsync(60 * 60 * 1000);
    expect(FakeSocket.all).toHaveLength(1);
    client.resume();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchAfter).toHaveBeenCalledWith(10, 100);
    expect(FakeSocket.all).toHaveLength(2);
    expect(client.sequence).toBe(11);
  });
});
