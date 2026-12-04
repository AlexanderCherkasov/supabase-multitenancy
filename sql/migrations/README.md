# Package migrations

Migrations are applied in numeric order and form the version 0.4.1 fresh
baseline with precision scoped RBAC (groups/teams, hierarchical scopes,
time-bound grants, and strictly scoped context discovery).

1. Base schema, settings, and package metadata (`001_base.sql`)
2. Profiles, tenants, hierarchical scopes (`scope_ancestors`), memberships, groups, and auth trigger (`002_identities.sql`)
3. Permission catalog, DBA-managed role profiles, `own|all` access levels, and direct/group time-bound assignments (`003_rbac.sql`)
4. Invitation lifecycle, time-bound invitation grants, and scoped inviter isolation (`004_invitations.sql`)
5. Append-only audit log (`005_audit.sql`)
6. RLS lockdown, group & hierarchy-aware `access_level` / `access_level_any`, and immutability trigger (`006_authorize.sql`)
7. Self-service tenant creation & permission check helper (`007_rpc_tenant.sql`)
8. Keyset pagination cursor encoding/decoding (`008_rpc_cursor.sql`)
9. Strictly scoped metadata discovery & keyset-paginated context (`009_rpc_context.sql`)
10. Invitation preview & atomic acceptance (`010_rpc_invitations.sql`)
11. Tenant administration & audit helper (`011_admin_tenant.sql`)
12. Hierarchical scope administration & dual-parent `scope.move` (`012_admin_scope.sql`)
13. Member grant administration (`set_grants`, atomic scoped `add_grant`/`remove_grant`, suspend/remove) (`013_admin_member.sql`)
14. Scoped invitation lifecycle administration (`014_admin_invitation.sql`)
15. Group / team lifecycle, member anti-escalation, and group grants (`015_admin_group.sql`)
16. Central admin router & grant validation (`016_admin_router.sql`)
17. `api` boundary wrappers, schema lockdown, and package version `0.4.1` (`017_api_boundary.sql`)

`sql/install.sql` (and `supabase/migrations/20260101000000_install.sql`) are
generated from these files via `npm run build:sql`. Package tables and
implementations remain private in `multitenancy`; client RPCs and RLS helpers
are exposed only through `api`.
