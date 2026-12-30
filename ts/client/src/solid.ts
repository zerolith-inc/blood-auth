import { createSessionStore, type AuthSessionClient, type AuthStoreSnapshot } from "./store.ts";

export interface SolidAuthStore<TPlugins> {
  state(): AuthStoreSnapshot<TPlugins>;
  subscribe(listener: (snapshot: AuthStoreSnapshot<TPlugins>) => void): () => void;
  refresh(options?: { readonly fresh?: boolean }): Promise<AuthStoreSnapshot<TPlugins>>;
  signOut(): Promise<void>;
}

export function createAuthSolid<TPlugins>(
  client: AuthSessionClient<TPlugins>,
): SolidAuthStore<TPlugins> {
  const core = createSessionStore(client);
  return {
    state: core.current,
    subscribe: core.subscribe,
    refresh: core.refresh,
    signOut: core.signOut,
  };
}
