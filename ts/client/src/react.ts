import type { AuthSessionClient, AuthStoreSnapshot } from "./solid.ts";

export interface ReactAuthStore<TPlugins> {
  getSnapshot(): AuthStoreSnapshot<TPlugins>;
  getServerSnapshot(): AuthStoreSnapshot<TPlugins>;
  subscribe(onStoreChange: () => void): () => void;
  refresh(options?: { readonly fresh?: boolean }): Promise<AuthStoreSnapshot<TPlugins>>;
  signOut(): Promise<void>;
}

const SERVER_SNAPSHOT: AuthStoreSnapshot<never> = Object.freeze({
  user: null,
  session: null,
  loading: false,
  error: null,
});

export function createAuthReact<TPlugins>(
  client: AuthSessionClient<TPlugins>,
): ReactAuthStore<TPlugins> {
  let current: AuthStoreSnapshot<TPlugins> = {
    user: null,
    session: null,
    loading: false,
    error: null,
  };
  const listeners = new Set<() => void>();

  const publish = (next: AuthStoreSnapshot<TPlugins>): AuthStoreSnapshot<TPlugins> => {
    current = next;
    for (const notify of listeners) {
      notify();
    }
    return current;
  };

  return {
    getSnapshot() {
      return current;
    },
    getServerSnapshot() {
      return SERVER_SNAPSHOT as AuthStoreSnapshot<TPlugins>;
    },
    subscribe(onStoreChange) {
      listeners.add(onStoreChange);
      return () => {
        listeners.delete(onStoreChange);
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
