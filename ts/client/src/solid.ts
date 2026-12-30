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

export interface SolidAuthStore<TPlugins> {
  state(): AuthStoreSnapshot<TPlugins>;
  subscribe(listener: (snapshot: AuthStoreSnapshot<TPlugins>) => void): () => void;
  refresh(options?: { readonly fresh?: boolean }): Promise<AuthStoreSnapshot<TPlugins>>;
  signOut(): Promise<void>;
}

export function createAuthSolid<TPlugins>(
  client: AuthSessionClient<TPlugins>,
): SolidAuthStore<TPlugins> {
  let current: AuthStoreSnapshot<TPlugins> = {
    user: null,
    session: null,
    loading: false,
    error: null,
  };
  const listeners = new Set<(snapshot: AuthStoreSnapshot<TPlugins>) => void>();

  const publish = (next: AuthStoreSnapshot<TPlugins>): AuthStoreSnapshot<TPlugins> => {
    current = next;
    for (const listener of listeners) {
      listener(current);
    }
    return current;
  };

  return {
    state() {
      return current;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    async refresh(options) {
      publish({ ...current, loading: true, error: null });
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
