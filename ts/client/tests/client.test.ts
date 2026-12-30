import { describe, expect, it } from "vitest";
import {
  AuthHttpError,
  AuthTransport,
  base64UrlDecode,
  base64UrlEncode,
  serializeWebAuthnRegistration,
  type AuthSession,
  type AuthUser,
} from "../src/index.ts";
import { createAuthReact } from "../src/react.ts";
import { createAuthSolid } from "../src/solid.ts";

describe("@zerolith/blood-auth-client", () => {
  it("round-trips base64url and WebAuthn registration buffers without padding", () => {
    const raw = new Uint8Array([0, 255, 254, 1, 2, 3, 63, 62]);
    const encoded = base64UrlEncode(raw);
    expect(encoded.includes("=")).toBe(false);
    expect(Array.from(base64UrlDecode(encoded))).toEqual(Array.from(raw));

    const reg = serializeWebAuthnRegistration({
      rawId: new Uint8Array([1, 2, 3]).buffer,
      clientDataJSON: new Uint8Array([123, 125]).buffer,
      attestationObject: new Uint8Array([161]).buffer,
      transports: ["internal"],
    });
    expect(reg.transports).toEqual(["internal"]);
    expect(Array.from(base64UrlDecode(reg.credential_id))).toEqual([1, 2, 3]);
  });

  it("serializes GET query parameters, sends Bearer/Origin headers, and maps HTTP errors", async () => {
    const seen: Array<{ url: string; init: RequestInit | undefined }> = [];
    const transport = new AuthTransport({
      baseUrl: "https://app.example.test/api/auth/",
      origin: "https://app.example.test",
      fetchImpl: async (input, init) => {
        const url = String(input);
        seen.push({ url, init });
        if (url.endsWith("/fail")) {
          return new Response(
            JSON.stringify({ error: { code: "csrf_rejected", message: "Origin mismatch" } }),
            { status: 403 },
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });

    transport.setBearerToken("ses_tok_123");
    expect(transport.getBearerToken()).toBe("ses_tok_123");
    const res = await transport.request<{ ok: boolean }>("GET", "/organization/members", {
      org_id: "org_1",
    });
    expect(res.ok).toBe(true);
    expect(seen[0]?.url).toBe(
      "https://app.example.test/api/auth/organization/members?org_id=org_1",
    );

    const failPromise = transport.request("POST", "/fail", {});
    await expect(failPromise).rejects.toBeInstanceOf(AuthHttpError);
    await expect(failPromise).rejects.toMatchObject({
      name: "AuthHttpError",
      status: 403,
      code: "csrf_rejected",
      message: "Origin mismatch",
    });
  });

  it("synchronizes SolidJS and React reactive session stores", async () => {
    const sampleUser: AuthUser = {
      id: "usr_1",
      email: "ada@example.test",
      email_normalized: "ada@example.test",
      email_verified: true,
      name: "Ada",
      created_at_ms: 1000,
      updated_at_ms: 1000,
    };
    const sampleSession: AuthSession<{ organization?: { active_org_id: string | null } }> = {
      id: "ses_1",
      user_id: "usr_1",
      expires_at_ms: 99_000,
      plugins: { organization: { active_org_id: "org_1" } },
    };

    let signedIn = true;
    const mockClient = {
      async getSession() {
        return signedIn
          ? { user: sampleUser, session: sampleSession }
          : { user: null, session: null };
      },
      async signOut() {
        signedIn = false;
        return { ok: true };
      },
    };

    const solid = createAuthSolid(mockClient);
    const react = createAuthReact(mockClient);
    expect(react.getServerSnapshot().user).toBeNull();

    let solidEvents = 0;
    let reactEvents = 0;
    const unsubSolid = solid.subscribe(() => {
      solidEvents += 1;
    });
    const unsubReact = react.subscribe(() => {
      reactEvents += 1;
    });

    await solid.refresh();
    await react.refresh();
    expect(solid.state().user?.email).toBe("ada@example.test");
    expect(react.getSnapshot().session?.plugins.organization?.active_org_id).toBe("org_1");
    expect(solidEvents).toBeGreaterThan(0);
    expect(reactEvents).toBeGreaterThan(0);

    await solid.signOut();
    await react.signOut();
    expect(solid.state().user).toBeNull();
    expect(react.getSnapshot().user).toBeNull();

    // Stale in-flight refresh started before signOut MUST NOT resurrect a signed-out user
    signedIn = true;
    let releaseRefresh!: () => void;
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      releaseRefresh = resolve;
    });
    const delayedClient = {
      async getSession() {
        markStarted();
        await gate;
        return { user: sampleUser, session: sampleSession };
      },
      async signOut() {
        signedIn = false;
        return { ok: true };
      },
    };
    const raceStore = createAuthReact(delayedClient);
    const pendingRefresh = raceStore.refresh();
    await started;
    await raceStore.signOut();
    expect(raceStore.getSnapshot().user).toBeNull();
    releaseRefresh();
    await pendingRefresh;
    expect(raceStore.getSnapshot().user).toBeNull();

    unsubSolid();
    unsubReact();
  });
});
