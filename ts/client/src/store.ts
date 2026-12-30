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
      publish({ ...snapshot, loading: true, error: null });
      try {
        const res = await client.getSession(options);
        return publish({
          user: res.user,
          session: res.session,
          loading: false,
          error: null,
        });
      } catch (err) {
        return publish({
          user: null,
          session: null,
          loading: false,
          error: err,
        });
      }
    },
    async signOut() {
      await client.signOut();
      publish({ user: null, session: null, loading: false, error: null });
    },
  };
}
