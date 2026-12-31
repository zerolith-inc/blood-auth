# blood-auth

Zero-dependency TypeScript client runtime (~2.1 KB gzipped), WebAuthn binary helpers, and reactive SolidJS (`blood-auth/solid`) and React (`blood-auth/react`) session stores for the [blood-auth](https://github.com/zerolith-inc/blood-auth) Blood backend framework.

## Install

```sh
pnpm add blood-auth
```

Using a coding agent (Claude Code, Codex, Cursor, Antigravity)? Install the bundled integration skill:

```sh
npx skills add zerolith-inc/blood-auth
```

## Usage

Generate a plugin-exact client module (`AuthManifest` `schema_version: 2`) from your Blood backend configuration:

```sh
./target/blood-auth generate-client --plugins email-password,oauth,two-factor,passkey,account --out ./src/auth-client.ts
# Or generate the full 14-plugin client:
./target/blood-auth generate-client --preset full_14 --out ./src/auth-client.ts
```

Consume the generated client and reactive session stores:

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "https://app.example.com/api/auth",
});

export const solidSession = createAuthSolid(auth);
export const reactSession = createAuthReact(auth);
```

Full backend (`blood pkg add`), 14-plugin catalog, OAuth preset, migration, benchmark, and formal verification documentation is available at [github.com/zerolith-inc/blood-auth](https://github.com/zerolith-inc/blood-auth).

## License

[MIT](https://github.com/zerolith-inc/blood-auth/blob/main/LICENSE)
