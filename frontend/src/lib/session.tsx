import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "../api";
import type { AuthView } from "./contracts";

type Session = {
  auth: AuthView | null;
  checking: boolean;
  expired: boolean;
  /** The ended session was a visitor sandbox: show the visitor page instead of the sign-in notice. */
  visitorEnded: boolean;
  problem: unknown;
  setAuth: (auth: AuthView | null) => void;
  check: () => void;
  refreshVisitorQuota: () => void;
};
const Context = createContext<Session | null>(null);
export function SessionProvider({ children }: { children: ReactNode }) {
  const [auth, update] = useState<AuthView | null>(null);
  const current = useRef(auth);
  current.current = auth;
  const [checking, setChecking] = useState(true);
  const [expired, setExpired] = useState(false);
  const [visitorEnded, setVisitorEnded] = useState(false);
  const [problem, setProblem] = useState<unknown>(null);
  const [revision, setRevision] = useState(0);
  const setAuth = useCallback((value: AuthView | null) => {
    update(value);
    setExpired(false);
    setVisitorEnded(false);
    setProblem(null);
  }, []);
  const refreshVisitorQuota = useCallback(() => {
    const session = current.current;
    if (!session?.visitor) return;
    void api<AuthView | undefined>("/auth/session")
      .then((next) => {
        const remaining = next?.visitor?.submissions_remaining;
        if (next?.user.id !== session.user.id || remaining === undefined)
          return;
        update((value) => {
          if (
            !value?.visitor ||
            value.user.id !== session.user.id ||
            value.visitor.submissions_remaining <= remaining
          )
            return value;
          // Concurrent responses can arrive out of order. Quota only decreases within this session.
          return {
            ...value,
            visitor: { ...value.visitor, submissions_remaining: remaining },
          };
        });
      })
      .catch(() => {
        // Leave sign-in and the completed transfer intact if the quota refresh fails.
      });
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    setChecking(true);
    // /auth/session answers 204 (not 401) without a session, so a signed-out page load logs no failed request.
    api<AuthView | undefined>("/auth/session", { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) update(value ?? null);
      })
      .catch((error) => {
        if (!controller.signal.aborted) {
          update(null);
          if (error.status !== 401) setProblem(error);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setChecking(false);
      });
    return () => controller.abort();
  }, [revision]);
  useEffect(() => {
    function expire() {
      if (current.current?.visitor) setVisitorEnded(true);
      else if (current.current) setExpired(true);
      update(null);
    }
    window.addEventListener("rootsentinel:session-expired", expire);
    return () =>
      window.removeEventListener("rootsentinel:session-expired", expire);
  }, []);
  return (
    <Context.Provider
      value={{
        auth,
        checking,
        expired,
        visitorEnded,
        problem,
        setAuth,
        check: () => setRevision((x) => x + 1),
        refreshVisitorQuota,
      }}
    >
      {children}
    </Context.Provider>
  );
}
/** Analysts and administrators; employees and visitors see their own records only. */
export function isPrivileged(role: string) {
  return role === "ADMIN" || role === "ANALYST";
}
export function useSession() {
  const value = useContext(Context);
  if (!value) throw new Error("Session provider required");
  return value;
}
