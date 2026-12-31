# TypeScript Client

`blood-auth` generates a plugin-exact TypeScript client directly from the backend's `AuthManifest` (`schema_version: 2`), backed by a zero-dependency runtime package (`blood-auth` on npm, ~2.1 KB gzipped).

## 1. Plugin-Exact Type Safety

Unlike generic SDKs where every plugin method exists at compile time and fails at runtime, `blood-auth generate-client` emits only the namespaces, endpoints, challenge handoff unions, and `session.plugins.*` extension fields for your active plugins:

- Calling a disabled plugin (e.g., `auth.organization.create(...)` when `organization` is not enabled) is a **`tsc` compile error**.
- Reading a disabled session extension (e.g., `session.plugins.admin`) is a **`tsc` compile error**.
- When `two-factor` is enabled, sign-in return types automatically become a discriminated union on `two_factor_required`.

## 2. Creating the Client

```ts
import { createAuthClient } from "./auth-client.js";

export const auth = createAuthClient({
  baseUrl: "https://app.example.com/api/auth",
  // Optional: custom fetch or credentials mode (defaults to "include")
});
```

## 3. Reactive Framework Stores

`blood-auth` ships thin reactive stores with zero framework runtime dependencies:

### SolidJS (`blood-auth/solid`)

```ts
import { createAuthSolid } from "blood-auth/solid";

export const session = createAuthSolid(auth);
// session.state() -> { loading, user, session, error }
// await session.refresh()
```

### React (`blood-auth/react`)

Compatible with `React.useSyncExternalStore`:

```ts
import { useSyncExternalStore } from "react";
import { createAuthReact } from "blood-auth/react";

export const authStore = createAuthReact(auth);

export function useSession() {
  return useSyncExternalStore(authStore.subscribe, authStore.getSnapshot);
}
```

## 4. WebAuthn Binary Helpers

The `blood-auth` npm package also exports base64url / `ArrayBuffer` conversion helpers used by the `passkey` plugin for WebAuthn registration and authentication ceremonies.
