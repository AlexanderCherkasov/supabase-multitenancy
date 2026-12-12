-- 003_rbac.sql
-- supabase-multitenancy v0.4.0 — RBAC: permissions, roles, access levels, direct & group assignments
-- Purpose: Global permission catalog + DBA-managed role profiles with scoped, group, and time-bound grants.
-- Dependencies: 002_identities

-- ---------------------------------------------------------------------------
-- permissions — global catalog `domain.action`, package vs application origin
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.permissions (
  id uuid primary key default gen_random_uuid(),
  key text not null check (key ~ '^[a-z0-9_]+\.[a-z0-9_\.]+$'),
  description text,
  origin text not null default 'application' check (origin in ('package','application')),
  is_deprecated boolean not null default false,
  created_at timestamptz not null default now(),
  unique(key)
);
create index if not exists idx_permissions_origin on multitenancy.permissions(origin);

-- Reserved package permissions (idempotent seed)
insert into multitenancy.permissions (key, origin, description) values
  ('multitenancy.tenant.manage', 'package', 'Manage tenant settings and ownership'),
  ('multitenancy.scopes.read', 'package', 'Read all scopes in tenant'),
  ('multitenancy.scopes.manage', 'package', 'Manage scopes'),
  ('multitenancy.groups.read', 'package', 'Read groups and group memberships'),
  ('multitenancy.groups.manage', 'package', 'Manage groups, group members, and group grants'),
  ('multitenancy.members.read', 'package', 'Read members'),
  ('multitenancy.members.manage', 'package', 'Manage members and roles'),
  ('multitenancy.members.invite', 'package', 'Invite members'),
  ('multitenancy.audit.read', 'package', 'Read audit log')
on conflict (key) do nothing;

-- ---------------------------------------------------------------------------
-- roles — DBA-managed global catalog. `tenant_id` is NULL for normal global
-- roles and non-NULL only for exceptional tenant-specific DBA roles.
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.roles (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references multitenancy.tenants(id) on delete cascade,
  key text not null check (key ~ '^[a-z][a-z0-9_]{1,39}$'),
  name text not null check (char_length(name) between 1 and 120),
  description text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(key)
);
create index if not exists idx_roles_tenant on multitenancy.roles(tenant_id);
drop trigger if exists trg_roles_touch on multitenancy.roles;
create trigger trg_roles_touch before update on multitenancy.roles
  for each row execute function multitenancy.touch_updated_at();

-- ---------------------------------------------------------------------------
-- role_permissions — which permissions a role grants
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.role_permissions (
  role_id uuid not null references multitenancy.roles(id) on delete cascade,
  permission_id uuid not null references multitenancy.permissions(id) on delete cascade,
  access_level text not null default 'all' check (access_level in ('own', 'all')),
  created_at timestamptz not null default now(),
  primary key (role_id, permission_id)
);
create index if not exists idx_role_permissions_permission on multitenancy.role_permissions(permission_id);

-- Defense in depth: even service_role cannot mutate the role catalog directly.
-- Role profiles are changed only by the database owner through migrations.
revoke all on table multitenancy.roles, multitenancy.role_permissions
  from public, anon, authenticated, service_role;

-- ---------------------------------------------------------------------------
-- role_assignments — (membership XOR group) ↔ role, optionally scoped & time-bound
-- Tenant-wide when scope_id IS NULL, otherwise scoped to one scope (inherited down tree).
-- Multiple rows = union of permissions (user has several roles or groups).
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.role_assignments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  membership_id uuid,
  group_id uuid,
  role_id uuid not null references multitenancy.roles(id) on delete cascade,
  scope_id uuid, -- nullable = tenant-wide
  expires_at timestamptz, -- nullable = permanent grant
  created_at timestamptz not null default now(),
  constraint chk_role_assignments_principal check (
    (membership_id is not null and group_id is null)
    or (membership_id is null and group_id is not null)
  ),
  foreign key (tenant_id, membership_id)
    references multitenancy.memberships(tenant_id, id) on delete cascade,
  foreign key (tenant_id, group_id)
    references multitenancy.groups(tenant_id, id) on delete cascade,
  foreign key (tenant_id, scope_id)
    references multitenancy.scopes(tenant_id, id) on delete cascade
);
-- Idempotent upgrade from v0.3.0 where role_assignments had membership_id NOT NULL and no group_id/expires_at
alter table multitenancy.role_assignments alter column membership_id drop not null;
alter table multitenancy.role_assignments add column if not exists group_id uuid;
alter table multitenancy.role_assignments add column if not exists expires_at timestamptz;
alter table multitenancy.role_assignments drop constraint if exists role_assignments_membership_id_role_id_scope_id_key;
do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'multitenancy.role_assignments'::regclass
      and conname = 'chk_role_assignments_principal'
  ) then
    alter table multitenancy.role_assignments
      add constraint chk_role_assignments_principal check (
        (membership_id is not null and group_id is null)
        or (membership_id is null and group_id is not null)
      );
  end if;
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'multitenancy.role_assignments'::regclass
      and contype = 'f'
      and confrelid = 'multitenancy.groups'::regclass
  ) then
    alter table multitenancy.role_assignments
      add constraint fk_role_assignments_group
      foreign key (tenant_id, group_id)
      references multitenancy.groups(tenant_id, id) on delete cascade;
  end if;
  -- Rebuild v0.3.0 indexes whose columns or partial predicates changed in v0.4.0
  if exists (
    select 1 from pg_indexes
    where schemaname = 'multitenancy'
      and tablename = 'role_assignments'
      and indexname = 'idx_role_assignments_membership'
      and indexdef not ilike '%membership_id IS NOT NULL%'
  ) then
    drop index multitenancy.idx_role_assignments_membership;
  end if;
  if exists (
    select 1 from pg_indexes
    where schemaname = 'multitenancy'
      and tablename = 'role_assignments'
      and indexname = 'uq_role_assignments_tenant_wide'
      and indexdef not ilike '%membership_id IS NOT NULL%'
  ) then
    drop index multitenancy.uq_role_assignments_tenant_wide;
  end if;
end $$;
create index if not exists idx_role_assignments_membership
  on multitenancy.role_assignments(tenant_id, membership_id, scope_id)
  where membership_id is not null;
create index if not exists idx_role_assignments_group
  on multitenancy.role_assignments(tenant_id, group_id, scope_id)
  where group_id is not null;
create index if not exists idx_role_assignments_role on multitenancy.role_assignments(role_id);
create index if not exists idx_role_assignments_scope on multitenancy.role_assignments(scope_id);

create unique index if not exists uq_role_assignments_member_scoped
  on multitenancy.role_assignments(membership_id, role_id, scope_id)
  where membership_id is not null and scope_id is not null;
create unique index if not exists uq_role_assignments_tenant_wide
  on multitenancy.role_assignments(membership_id, role_id)
  where membership_id is not null and scope_id is null;
create unique index if not exists uq_role_assignments_group_scoped
  on multitenancy.role_assignments(group_id, role_id, scope_id)
  where group_id is not null and scope_id is not null;
create unique index if not exists uq_role_assignments_group_tenant_wide
  on multitenancy.role_assignments(group_id, role_id)
  where group_id is not null and scope_id is null;

-- Enforce that role, principal (membership or group), and scope all belong to the same tenant
create or replace function multitenancy.enforce_assignment_scope_tenant()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_principal_tenant uuid;
  v_role_tenant uuid;
  v_scope_tenant uuid;
begin
  if new.membership_id is not null then
    select tenant_id into v_principal_tenant from multitenancy.memberships where id = new.membership_id;
    if v_principal_tenant is null or new.tenant_id <> v_principal_tenant then
      raise exception 'assignment tenant must match membership tenant' using errcode='23503';
    end if;
  elsif new.group_id is not null then
    select tenant_id into v_principal_tenant from multitenancy.groups where id = new.group_id;
    if v_principal_tenant is null or new.tenant_id <> v_principal_tenant then
      raise exception 'assignment tenant must match group tenant' using errcode='23503';
    end if;
  end if;

  select tenant_id into v_role_tenant from multitenancy.roles where id = new.role_id;
  if v_role_tenant is not null and v_role_tenant <> new.tenant_id then
    raise exception 'role is restricted to another tenant' using errcode='23503';
  end if;
  if new.scope_id is not null then
    select tenant_id into v_scope_tenant from multitenancy.scopes where id = new.scope_id;
    if v_scope_tenant is null or v_scope_tenant <> new.tenant_id then
      raise exception 'scope must belong to assignment tenant' using errcode='23503';
    end if;
  end if;
  return new;
end;
$$;
drop trigger if exists trg_assignments_scope_check on multitenancy.role_assignments;
create trigger trg_assignments_scope_check
  before insert or update on multitenancy.role_assignments
  for each row execute function multitenancy.enforce_assignment_scope_tenant();
