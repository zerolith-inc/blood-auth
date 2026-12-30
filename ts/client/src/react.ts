import { createSessionStore, type AuthSessionClient, type AuthStoreSnapshot } from "./store.ts";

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
  const core = createSessionStore(client);
  return {
    getSnapshot: core.current,
    getServerSnapshot() {
      return SERVER_SNAPSHOT as AuthStoreSnapshot<TPlugins>;
    },
    subscribe(onStoreChange) {
      return core.subscribe(() => {
        onStoreChange();
      });
    },
    refresh: core.refresh,
    signOut: core.signOut,
  };
}
