/**
 * Live feed client: a read-only notification stream of committed audit events.
 *
 * The feed is never a source of truth. Every message carries the audit sequence number; a gap (a missed message,
 * or an event written by another process) is filled from GET /api/v1/audit/events, which stays the record. At most
 * one resync runs at a time and at most one starts every RESYNC_INTERVAL_MS, so a stuck gap cannot hammer the
 * server. Reconnects use capped exponential backoff with full jitter. The feed pauses when the tab is hidden or the
 * page has had no input for IDLE_PAUSE_MS, and never reconnects from a pause on its own.
 */

export type FeedState =
  | "connecting"
  | "live"
  | "reconnecting"
  | "resynced"
  | "offline"
  | "paused"
  | "ended";

/** One event as shown in the interface. Only these fields are ever read from a message. */
export type FeedEvent = {
  seq: number;
  kind: string;
  ts: string;
  actor_kind: string;
  resource_id: string | null;
  state?: string;
  reason?: string;
  policy_id?: string;
};

/** The REST audit page item (GET /api/v1/audit/events), used to fill gaps. */
export type AuditItem = {
  event: {
    sequence: number;
    kind: string;
    timestamp: string;
    resource_id: string | null;
    details: Record<string, string | number>;
  };
  actor_kind?: string;
};

export const CLOSE = {
  SESSION_ENDED: 4401,
  FORBIDDEN: 4403,
  RECONNECT: 4408,
  RESYNC: 4409,
  RATE_LIMITED: 4429,
  TRY_LATER: 1013,
} as const;

export const BACKOFF_BASE_MS = 1000;
export const BACKOFF_CAP_MS = 30000;
export const GAP_WAIT_MS = 1500;
export const RESYNC_INTERVAL_MS = 5000;
export const PING_MS = 25000;
export const IDLE_PAUSE_MS = 30 * 60 * 1000;
export const RESYNC_PAGE = 100;
export const RESYNC_MAX_PAGES = 5;
export const MAX_BUFFERED = 200;

type Timer = ReturnType<typeof setTimeout>;

export interface SocketLike {
  readyState: number;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: { code: number }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  send(data: string): void;
  close(code?: number): void;
}

export type FeedOptions = {
  url: string;
  createSocket: (url: string) => SocketLike;
  /** Audit events after ``after`` (one REST page). */
  fetchAfter: (after: number, limit: number) => Promise<AuditItem[]>;
  /** True while the browser still has a valid session (GET /auth/session). */
  probeSession: () => Promise<boolean>;
  onState: (state: FeedState) => void;
  onEvents: (events: FeedEvent[]) => void;
  random?: () => number;
  now?: () => number;
  setTimer?: (fn: () => void, ms: number) => Timer;
  clearTimer?: (timer: Timer) => void;
};

/** Full-jitter exponential backoff: a random delay in [0, min(cap, base * 2^attempt)). */
export function backoffDelay(
  attempt: number,
  random: () => number = Math.random,
): number {
  const ceiling = Math.min(
    BACKOFF_CAP_MS,
    BACKOFF_BASE_MS * 2 ** Math.min(attempt, 16),
  );
  return Math.floor(random() * ceiling);
}

/** The feed URL on this page's own origin: wss on https, ws on http. Never hard coded. */
export function feedUrl(location: { protocol: string; host: string }): string {
  return `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/feed`;
}

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** A message from the server, reduced to the allowlisted fields; anything else is dropped. */
export function readEvent(value: unknown): FeedEvent | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Record<string, unknown>;
  if (
    v.type !== "event" ||
    typeof v.seq !== "number" ||
    !Number.isSafeInteger(v.seq) ||
    v.seq < 1
  )
    return null;
  const kind = text(v.kind);
  const ts = text(v.ts);
  if (!kind || !ts) return null;
  const event: FeedEvent = {
    seq: v.seq,
    kind,
    ts,
    actor_kind: text(v.actor_kind) ?? "ACCOUNT",
    resource_id: text(v.resource_id) ?? null,
  };
  for (const key of ["state", "reason", "policy_id"] as const) {
    const field = text(v[key]);
    if (field !== undefined) event[key] = field;
  }
  return event;
}

/** A REST audit item in the feed's shape, with the same allowlist. */
export function fromAudit(item: AuditItem): FeedEvent {
  const details = item.event.details ?? {};
  const event: FeedEvent = {
    seq: item.event.sequence,
    kind: item.event.kind,
    ts: item.event.timestamp,
    actor_kind: item.actor_kind ?? "ACCOUNT",
    resource_id: item.event.resource_id,
  };
  for (const key of ["state", "reason", "policy_id"] as const) {
    const field = text(details[key]);
    if (field !== undefined) event[key] = field;
  }
  return event;
}

export class FeedClient {
  private socket: SocketLike | null = null;
  private last: number | null = null;
  private buffered = new Map<number, FeedEvent>();
  private attempt = 0;
  private opened = false;
  private stopped = false;
  private paused = false;
  private resyncing = false;
  private resyncQueued = false;
  private lastResync = -Infinity;
  private reconnectTimer: Timer | null = null;
  private gapTimer: Timer | null = null;
  private pingTimer: Timer | null = null;
  private resyncTimer: Timer | null = null;
  private idleTimer: Timer | null = null;
  private lastInput: number;
  private head = 0; // the highest sequence the server has announced (hello, heartbeat or event)
  private state: FeedState = "connecting";
  private readonly random: () => number;
  private readonly now: () => number;
  private readonly setTimer: (fn: () => void, ms: number) => Timer;
  private readonly clearTimer: (timer: Timer) => void;

  constructor(private readonly options: FeedOptions) {
    this.random = options.random ?? Math.random;
    this.now = options.now ?? (() => Date.now());
    this.setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = options.clearTimer ?? ((t) => clearTimeout(t));
    this.lastInput = this.now();
  }

  /** The newest contiguous sequence number delivered, or null before the first hello. */
  get sequence(): number | null {
    return this.last;
  }

  get current(): FeedState {
    return this.state;
  }

  start(): void {
    this.stopped = false;
    this.paused = false;
    this.touch();
    this.connect();
  }

  /** Stop for good (sign-out, leaving the page). Nothing reconnects after this. */
  stop(): void {
    this.stopped = true;
    this.teardown();
    this.setState("ended");
  }

  /** Pause: close the socket and wait for an explicit resume. */
  pause(): void {
    if (this.stopped || this.paused) return;
    this.paused = true;
    this.teardown();
    this.setState("paused");
  }

  /** Resume from a pause: read what was missed, then connect again. */
  resume(): void {
    if (this.stopped || !this.paused) return;
    this.paused = false;
    this.attempt = 0;
    this.touch();
    this.requestResync();
    this.connect();
  }

  /** The user did something on the page; restarts the inactivity timer. */
  touch(): void {
    this.lastInput = this.now();
    if (this.idleTimer) this.clearTimer(this.idleTimer);
    this.idleTimer = this.setTimer(() => this.checkIdle(), IDLE_PAUSE_MS);
  }

  private checkIdle(): void {
    this.idleTimer = null;
    if (this.stopped || this.paused) return;
    const quiet = this.now() - this.lastInput;
    if (quiet >= IDLE_PAUSE_MS) this.pause();
    else
      this.idleTimer = this.setTimer(
        () => this.checkIdle(),
        IDLE_PAUSE_MS - quiet,
      );
  }

  private setState(state: FeedState): void {
    if (this.state === state) return;
    this.state = state;
    this.options.onState(state);
  }

  private teardown(): void {
    for (const timer of [
      this.reconnectTimer,
      this.gapTimer,
      this.pingTimer,
      this.resyncTimer,
    ]) {
      if (timer) this.clearTimer(timer);
    }
    this.reconnectTimer =
      this.gapTimer =
      this.pingTimer =
      this.resyncTimer =
        null;
    if (this.stopped && this.idleTimer) {
      this.clearTimer(this.idleTimer);
      this.idleTimer = null;
    }
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null;
      try {
        socket.close(1000);
      } catch {
        // already closed
      }
    }
  }

  private connect(): void {
    if (this.stopped || this.paused || this.socket) return;
    this.setState(
      this.attempt === 0 && this.last === null ? "connecting" : "reconnecting",
    );
    this.opened = false;
    let socket: SocketLike;
    try {
      socket = this.options.createSocket(this.options.url);
    } catch {
      this.scheduleReconnect(0);
      return;
    }
    this.socket = socket;
    socket.onopen = () => {
      this.opened = true;
    };
    socket.onmessage = (event) => this.receive(event.data);
    socket.onclose = (event) => this.closed(socket, event.code);
    socket.onerror = () => undefined; // onclose follows and decides
  }

  private receive(data: unknown): void {
    let message: unknown;
    try {
      message = typeof data === "string" ? JSON.parse(data) : null;
    } catch {
      return;
    }
    if (typeof message !== "object" || message === null) return;
    const type = (message as { type?: unknown }).type;
    if (type === "hello" || type === "heartbeat") {
      const head = (message as { head?: unknown }).head;
      if (typeof head !== "number" || !Number.isSafeInteger(head) || head < 0)
        return;
      if (type === "hello") {
        this.attempt = 0;
        this.startPing();
        if (this.last === null) this.last = head; // the page shows history from REST; the feed starts here
        this.setState("live");
      }
      this.head = Math.max(this.head, head);
      if (this.last !== null && this.head > this.last) this.noteGap();
      return;
    }
    const event = readEvent(message);
    if (!event) return;
    this.head = Math.max(this.head, event.seq);
    if (this.state === "resynced") this.setState("live");
    this.accept([event]);
  }

  private accept(events: FeedEvent[]): void {
    if (this.last === null) return;
    let last: number = this.last;
    for (const event of events) {
      if (event.seq > last && this.buffered.size < MAX_BUFFERED)
        this.buffered.set(event.seq, event);
    }
    const delivered: FeedEvent[] = [];
    let next: FeedEvent | undefined;
    while ((next = this.buffered.get(last + 1)) !== undefined) {
      this.buffered.delete(next.seq);
      last = next.seq;
      delivered.push(next);
    }
    this.last = last;
    for (const seq of Array.from(this.buffered.keys()))
      if (seq <= last) this.buffered.delete(seq);
    if (delivered.length) this.options.onEvents(delivered);
    if (this.buffered.size) this.noteGap();
    else if (this.gapTimer) {
      this.clearTimer(this.gapTimer);
      this.gapTimer = null;
    }
  }

  /** A gap was seen: give late messages GAP_WAIT_MS, then read the missing events from the server. */
  private noteGap(): void {
    if (this.gapTimer) return;
    this.gapTimer = this.setTimer(() => {
      this.gapTimer = null;
      if (
        this.buffered.size > 0 ||
        (this.last !== null && this.head > this.last)
      )
        this.requestResync();
    }, GAP_WAIT_MS);
  }

  /** At most one resync at a time, at most one start per RESYNC_INTERVAL_MS. */
  requestResync(): void {
    if (this.stopped) return;
    if (this.resyncing) {
      this.resyncQueued = true;
      return;
    }
    const wait = this.lastResync + RESYNC_INTERVAL_MS - this.now();
    if (wait > 0) {
      if (!this.resyncTimer)
        this.resyncTimer = this.setTimer(() => {
          this.resyncTimer = null;
          this.requestResync();
        }, wait);
      return;
    }
    void this.resync();
  }

  private async resync(): Promise<void> {
    if (this.last === null) return; // nothing to catch up with before the first hello
    this.resyncing = true;
    this.resyncQueued = false;
    this.lastResync = this.now();
    try {
      let after = this.last;
      const found: FeedEvent[] = [];
      for (let page = 0; page < RESYNC_MAX_PAGES; page += 1) {
        const items = await this.options.fetchAfter(after, RESYNC_PAGE);
        if (this.stopped) return;
        for (const item of items) found.push(fromAudit(item));
        if (items.length < RESYNC_PAGE) break;
        after = items[items.length - 1].event.sequence;
      }
      this.accept(found);
      if (!this.stopped && !this.paused) this.setState("resynced");
    } catch {
      // The REST read failed; the next gap or heartbeat asks again (rate limited above).
    } finally {
      this.resyncing = false;
      if (this.resyncQueued && !this.stopped) this.requestResync();
    }
  }

  private startPing(): void {
    if (this.pingTimer) this.clearTimer(this.pingTimer);
    this.pingTimer = this.setTimer(() => {
      this.pingTimer = null;
      if (this.socket && this.socket.readyState === 1) {
        try {
          this.socket.send('{"type":"ping"}');
        } catch {
          // the close handler reconnects
        }
        this.startPing();
      }
    }, PING_MS);
  }

  private closed(socket: SocketLike, code: number): void {
    if (socket !== this.socket) return;
    this.socket = null;
    if (this.pingTimer) {
      this.clearTimer(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.stopped || this.paused) return;
    if (code === CLOSE.SESSION_ENDED) return this.end();
    if (code === CLOSE.FORBIDDEN) {
      this.stopped = true;
      this.teardown();
      this.setState("offline");
      return;
    }
    if (code === CLOSE.RESYNC) this.requestResync();
    if (!this.opened) {
      // The handshake failed; the browser hides why. Ask once whether the session is still valid.
      const attempt = this.attempt;
      this.setState("reconnecting");
      void this.options
        .probeSession()
        .then((valid) => {
          if (this.stopped || this.paused || this.attempt !== attempt) return;
          if (!valid) this.end();
          else this.scheduleReconnect(0);
        })
        .catch(() => {
          if (!this.stopped && !this.paused && this.attempt === attempt)
            this.scheduleReconnect(0);
        });
      return;
    }
    this.scheduleReconnect(
      code === CLOSE.RATE_LIMITED || code === CLOSE.TRY_LATER ? 2 : 0,
    );
  }

  private end(): void {
    this.stopped = true;
    this.teardown();
    this.setState("ended");
  }

  private scheduleReconnect(extra: number): void {
    if (this.stopped || this.paused || this.reconnectTimer) return;
    const delay = backoffDelay(this.attempt + extra, this.random);
    this.attempt += 1;
    this.setState(this.attempt > 6 ? "offline" : "reconnecting");
    this.reconnectTimer = this.setTimer(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }
}
