// Thin fetch wrapper for the Keynest admin API (same origin, cookie session + CSRF header).

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code: string,
    readonly details?: { formErrors?: string[]; fieldErrors?: Record<string, string[] | undefined> } | unknown,
  ) {
    super(message);
  }
}

let csrfToken = '';
type Listener = (err: ApiError) => void;
const listeners = new Set<Listener>();

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

/** Subscribe to auth/seal failures so the app can switch to the login or unseal screen. */
export function onSessionProblem(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') headers['x-csrf-token'] = csrfToken;
  const res = await fetch(`/api${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  });
  const text = await res.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    const err = new ApiError(res.status, String(data.error ?? res.statusText), String(data.code ?? 'error'), data.details);
    if ((res.status === 401 && !path.startsWith('/auth/login')) || err.code === 'sealed') {
      for (const listener of listeners) listener(err);
    }
    throw err;
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body: unknown = {}) => request<T>('POST', path, body),
  put: <T>(path: string, body: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string, body?: unknown) => request<T>('DELETE', path, body),
};

/** First field error for a form field, from a zod-flattened server response. */
export function fieldError(err: unknown, field: string): string | undefined {
  if (!(err instanceof ApiError)) return undefined;
  const details = err.details as { fieldErrors?: Record<string, string[] | undefined> } | undefined;
  return details?.fieldErrors?.[field]?.[0];
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    const details = err.details as { formErrors?: string[]; fieldErrors?: Record<string, string[] | undefined> } | undefined;
    const fieldMsgs = Object.entries(details?.fieldErrors ?? {})
      .filter(([, v]) => v?.length)
      .map(([k, v]) => `${k}: ${v![0]}`);
    const extra = [...(details?.formErrors ?? []), ...fieldMsgs];
    return extra.length ? `${err.message} — ${extra.join('; ')}` : err.message;
  }
  return err instanceof Error ? err.message : String(err);
}
