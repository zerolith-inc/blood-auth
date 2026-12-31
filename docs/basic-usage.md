# Basic Usage

This guide shows how to compose a minimal `blood-auth` server, protect application routes with unforgeable capability proofs, run migrations, and connect a TypeScript frontend.

## 1. Set a Master Secret

Generate a 32-byte (64 non-zero hex characters) secret. Missing or all-zero secrets fail closed on startup:

```sh
export BLOOD_AUTH_SECRET="$(openssl rand -hex 32)"
```

## 2. Compose Your Plugin Bundle & Server

Select plugins via a Blood `bundle` and wrap `auth.Catalog` with your application routes (`AppRoutes`). In `dispatch`, authenticate the request and `provide` the resulting capability proof to your handler:

```blood
fn dispatch(snap: auth.CatalogSnapshot, route_id: u32, req: http.Request) -> Option<http.Response> fails { auth.Error } {
    if route_id == auth.route_key(.Get, "/api/me") {
        let signed_in = auth.require_signed_in_db(snap, req)?
        let resp = provide { auth.ProvidedSignedIn(signed_in) } { handle_me() }
        return .Some(resp)
    }
    auth.Catalog.dispatch(snap, route_id, req)?
}
```

See [examples/quickstart/main.blood](../examples/quickstart/main.blood) for a complete runnable server (`ProfileResponse`, `LogMailer`, `OpenSslAsymmetric`, `AppRoutes`, SQLite auto-migration, and an end-to-end `test` block).

Run it directly from the repository:

```sh
BLOOD_AUTH_SECRET="$(openssl rand -hex 32)" blood run examples/quickstart
```

## 3. Run Migrations & Generate the TypeScript Client

Build the `blood-auth` CLI binary from a clone of `blood-auth` (run `blood build` from inside the clone with an absolute output path):

```sh
git clone --branch v0.2.0 https://github.com/zerolith-inc/blood-auth.git /tmp/blood-auth
mkdir -p ./target
(cd /tmp/blood-auth && blood build --release pkg/cli -o "$OLDPWD/target/blood-auth")
```

Run migrations and generate a TypeScript client strictly typed to your enabled plugins:

```sh
./target/blood-auth migrate \
  --plugins email-password,oauth,two-factor,passkey,account \
  --db sqlite://app.sqlite

./target/blood-auth generate-client \
  --plugins email-password,oauth,two-factor,passkey,account \
  --out ./web/src/auth-client.ts
```

## 4. Call Endpoints from TypeScript, SolidJS, or React

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "http://localhost:3000/api/auth",
});

// Sign up
await auth.emailPassword.signUp({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
  name: "Ada Lovelace",
});

// Sign in (discriminated union when `two-factor` is enabled)
const res = await auth.emailPassword.signIn({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
});
if (res.two_factor_required) {
  await auth.twoFactor.verifyTotp({
    challenge_token: res.challenge_token,
    code: "123456",
  });
}

// Reactive session stores
export const solidSession = createAuthSolid(auth);
export const reactSession = createAuthReact(auth);
```

Next: explore [Sessions & Cookie Cache](concepts/sessions.md) or [Plugins Overview](plugins/overview.md).
