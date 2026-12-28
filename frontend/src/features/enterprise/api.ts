import { reason } from "./reasons";

export const prefix = "/api/v1/enterprise";

/** Loads the page again. Replaced in tests. */
export const page = { reload: () => window.location.reload() };

export class RequestFailure extends Error {
  constructor(
    readonly status: number,
    readonly code?: string,
    advice = "",
  ) {
    super(reason(status, code) + advice);
  }
}

/** The answer, or a failure that carries the reason the service gave. */
export async function send(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const response = await fetch(prefix + path, init);
  if (response.ok) return response;
  let code: unknown;
  try {
    code = ((await response.json()) as { error?: { code?: unknown } }).error
      ?.code;
  } catch {
    // An answer without a body, for example from a proxy, has only its status.
  }
  throw new RequestFailure(
    response.status,
    typeof code === "string" && /^[A-Z_]{1,64}$/.test(code) ? code : undefined,
  );
}

export async function call<T>(path: string, init?: RequestInit): Promise<T> {
  return (await send(path, init)).json() as Promise<T>;
}

export type Page<T> = { rows: T[]; next: string | null };

/** One page of a newest-first list. The header names the next page and is absent on the last one. */
export async function callPage<T>(
  path: string,
  cursor?: string | null,
): Promise<Page<T>> {
  const joint = path.includes("?") ? "&" : "?";
  const response = await send(
    cursor ? `${path}${joint}cursor=${encodeURIComponent(cursor)}` : path,
  );
  return {
    rows: (await response.json()) as T[],
    next: response.headers?.get("X-Next-Cursor") ?? null,
  };
}
