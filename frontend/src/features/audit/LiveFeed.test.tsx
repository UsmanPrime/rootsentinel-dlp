import {
  act,
  cleanup,
  render,
  renderHook,
  screen,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type { FeedEvent, SocketLike } from "../../lib/feed";
import { FEED_LIMIT, useLiveFeed } from "../../lib/useLiveFeed";
import { LiveFeedPanel } from "./LiveFeed";

afterEach(cleanup);

const HOSTILE =
  '<img src=x onerror="window.pwned=1"><script>window.pwned=2</script>';

function event(seq: number, extra: Partial<FeedEvent> = {}): FeedEvent {
  return {
    seq,
    kind: "DECISION_BLOCKED",
    ts: "2026-11-16T08:00:00.000000Z",
    actor_kind: "ACCOUNT",
    resource_id: "11111111-1111-4111-8111-111111111111",
    state: "BLOCKED",
    ...extra,
  };
}

it("renders every value as text, never as markup", () => {
  const feed = {
    state: "live" as const,
    resume: vi.fn(),
    events: [
      event(7, {
        kind: HOSTILE,
        reason: HOSTILE,
        actor_kind: HOSTILE,
        resource_id: HOSTILE,
      }),
    ],
  };
  const { container } = render(<LiveFeedPanel feed={feed} />);
  expect(container.querySelector("img, script")).toBeNull();
  expect(container.textContent).toContain("<img src=x");
  expect((window as unknown as { pwned?: number }).pwned).toBeUndefined();
  expect(screen.getByRole("status").textContent).toContain("Live");
});

it("shows each connection state and offers resume when paused or offline", async () => {
  const resume = vi.fn();
  const { rerender } = render(
    <LiveFeedPanel feed={{ state: "reconnecting", events: [], resume }} />,
  );
  expect(screen.getByRole("status").textContent).toContain("Reconnecting");
  expect(screen.queryByRole("button", { name: "Resume" })).toBeNull();
  rerender(<LiveFeedPanel feed={{ state: "resynced", events: [], resume }} />);
  expect(screen.getByRole("status").textContent).toContain("Resynced");
  rerender(<LiveFeedPanel feed={{ state: "paused", events: [], resume }} />);
  await userEvent.click(screen.getByRole("button", { name: "Resume" }));
  expect(resume).toHaveBeenCalledOnce();
  rerender(<LiveFeedPanel feed={{ state: "offline", events: [], resume }} />);
  expect(screen.getByRole("status").textContent).toContain("Offline");
  expect(screen.getByRole("button", { name: "Resume" })).toBeTruthy();
});

class Socket implements SocketLike {
  static all: Socket[] = [];
  readyState = 1;
  closedWith: number | undefined;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  constructor() {
    Socket.all.push(this);
  }
  send() {}
  close(code?: number) {
    this.closedWith = code;
  }
  push(value: unknown) {
    this.onmessage?.({ data: JSON.stringify(value) });
  }
}

const options = () => ({
  url: "ws://127.0.0.1:5173/api/v1/feed",
  createSocket: () => new Socket(),
  fetchAfter: async () => [],
  probeSession: async () => true,
});

it("keeps the in-memory list bounded, newest first", () => {
  Socket.all = [];
  const { result } = renderHook(() => useLiveFeed(true, options));
  const socket = Socket.all[0];
  act(() => {
    socket.onopen?.({});
    socket.push({ v: 1, type: "hello", head: 0 });
    for (let seq = 1; seq <= FEED_LIMIT + 50; seq += 1)
      socket.push({ ...event(seq), v: 1, type: "event" });
  });
  expect(result.current.events).toHaveLength(FEED_LIMIT);
  expect(result.current.events[0].seq).toBe(FEED_LIMIT + 50);
  expect(result.current.events.at(-1)!.seq).toBe(51);
});

it("stops the feed on sign-out (disabled) and on unmount", () => {
  Socket.all = [];
  const { rerender, unmount, result } = renderHook(
    ({ enabled }) => useLiveFeed(enabled, options),
    {
      initialProps: { enabled: true },
    },
  );
  expect(Socket.all).toHaveLength(1);
  rerender({ enabled: false });
  expect(Socket.all[0].closedWith).toBe(1000);
  expect(result.current.state).toBe("ended");
  rerender({ enabled: true });
  expect(Socket.all).toHaveLength(2);
  unmount();
  expect(Socket.all[1].closedWith).toBe(1000);
});

it("pauses when the tab is hidden and does not reconnect until resumed", () => {
  Socket.all = [];
  const visibility = vi
    .spyOn(document, "visibilityState", "get")
    .mockReturnValue("visible");
  const { result } = renderHook(() => useLiveFeed(true, options));
  act(() => {
    Socket.all[0].onopen?.({});
    Socket.all[0].push({ v: 1, type: "hello", head: 3 });
  });
  visibility.mockReturnValue("hidden");
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  expect(result.current.state).toBe("paused");
  expect(Socket.all[0].closedWith).toBe(1000);
  visibility.mockReturnValue("visible");
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  expect(Socket.all).toHaveLength(1); // visible again, still paused
  act(() => result.current.resume());
  expect(Socket.all).toHaveLength(2);
});
