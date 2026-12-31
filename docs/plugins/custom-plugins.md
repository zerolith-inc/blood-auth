# Custom Plugins

Every official plugin in `pkg/plugins` uses the exact same public `auth.Catalog` wrapping-layer API available to third-party authors. No internal hooks or hidden APIs exist in `pkg/auth`.

## Anatomy of a Plugin Layer

A plugin implements `layer MyPlugin: auth.Catalog needs { auth.Catalog, ... }`:

```blood
pub layer AuditLogPlugin: auth.Catalog needs {
    auth.Catalog,
    auth.Settings,
    auth.ApiKeyHook,
    crypto.Crypto,
    sql.Db,
    std.sys.Clock,
} {
    fn plugin_ids() -> Vec<str> {
        let out = auth.Catalog.plugin_ids()
        out.push("audit-log")
        out
    }

    fn schemas() -> Vec<auth.PluginSchema> {
        let out = auth.Catalog.schemas()
        // Append your declarative table definitions or auth.AlterColumnDef extensions
        out
    }

    fn endpoints() -> Vec<auth.PluginEndpoint> {
        let out = auth.Catalog.endpoints()
        // Append auth.plain_endpoint(auth.EndpointSpec { ... })
        // Automatically exported to AuthManifest & TypeScript SDK codegen!
        out
    }

    fn handoffs() -> Vec<auth.ChallengeHandoff> {
        auth.Catalog.handoffs()
    }

    fn session_ext_columns() -> Vec<auth.SessionExtColumn> {
        auth.Catalog.session_ext_columns()
    }

    fn routes(mut b: http.RouterBuilder) fails { http.RouteConflict } {
        auth.Catalog.routes(mut b)?
        auth.register_plugin_endpoints(mut b, "/api/auth", my_endpoints())?
    }

    fn dispatch(snap: auth.CatalogSnapshot, route_id: u32, req: http.Request) -> Option<http.Response> fails { auth.Error } {
        if route_id == auth.endpoint_id_key("auditLog.list") {
            let signed_in = auth.require_signed_in_db(snap, req)?
            return .Some(handle_audit_list(signed_in)?)
        }
        auth.Catalog.dispatch(snap, route_id, req)?
    }
}
```

## Automatic Migration & TypeScript SDK Integration

- Tables and `auth.AlterColumnDef` entries returned by `schemas()` are automatically included in `auth.run_migrations(...)` and `auth.generate_sql(...)`.
- Endpoints returned by `endpoints()` and session columns returned by `session_ext_columns()` are automatically emitted into `auth.Manifest` (`schema_version: 2`) and `auth.generate_typescript_client(manifest)`.
- Plugin IDs like `"audit-log"` automatically normalize to camelCase client namespaces (`auditLog`) and snake_case session extension keys (`session.plugins.audit_log`).
