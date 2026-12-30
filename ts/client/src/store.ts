import type { AuthSession, AuthUser } from "./index.ts";

export interface AuthSessionClient<TPlugins> {
  getSession(options?: { readonly fresh?: boolean }): Promise<{
    readonly user: AuthUser | null;
    readonly session: AuthSession<TPlugins> | null;
  }>;
  signOut(): Promise<{ readonly ok: boolean }>;
}

export interface AuthStoreSnapshot<TPlugins> {
  readonly user: AuthUser | null;
  readonly session: AuthSession<TPlugins> | null;
  readonly loading: boolean;
  readonly error: unknown;
}

interface SessionStoreCore<TPlugins> {
  current(): AuthStoreSnapshot<TPlugins>;
  subscribe(listener: (snapshot: AuthStoreSnapshot<TPlugins>) => void): () => void;
  refresh(options?: { readonly fresh?: boolean }): Promise<AuthStoreSnapshot<TPlugins>>;
  signOut(): Promise<void>;
}

export function createSessionStore<TPlugins>(
  client: AuthSessionClient<TPlugins>,
): SessionStoreCore<TPlugins> {
  let snapshot: AuthStoreSnapshot<TPlugins> = {
    user: null,
    session: null,
    loading: false,
    error: null,
  };
  let epoch = 0;
  const listeners = new Set<(next: AuthStoreSnapshot<TPlugins>) => void>();

  const publish = (next: AuthStoreSnapshot<TPlugins>): AuthStoreSnapshot<TPlugins> => {
    snapshot = next;
    for (const listener of listeners) {
      listener(snapshot);
    }
    return snapshot;
  };

  return {
    current() {
      return snapshot;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    async refresh(options) {
      epoch += 1;
      const reqEpoch = epoch;
      publish({ ...snapshot, loading: true, error: null });
      try {
        const res = await client.getSession(options);
        if (reqEpoch !== epoch) {
          return snapshot;
        }
        return publish({
          user: res.user,
          session: res.session,
          loading: false,
          error: null,
        });
      } catch (err) {
        if (reqEpoch !== epoch) {
          return snapshot;
        }
        return publish({
          user: null,
          session: null,
          loading: false,
          error: err,
        });
      }
    },
    async signOut() {
      epoch += 1;
      try {
        await client.signOut();
      } finally {
        epoch += 1;
        publish({ user: null, session: null, loading: false, error: null });
      }
    },
  };
}
