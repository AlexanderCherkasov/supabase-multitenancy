-- 002_identities.sql
-- supabase-multitenancy v0.4.0 — Identities: profiles, tenants, hierarchical scopes, memberships, groups
-- Purpose: Tenant, scope-tree, membership, and group roots. auth.users is the sole identity source.
-- Dependencies: 001_base

-- ---------------------------------------------------------------------------
-- profiles — minimal 1:1 with auth.users, auto-created via trigger
-- Does NOT conflict with an existing public.profiles table.
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
drop trigger if exists trg_profiles_touch on multitenancy.profiles;
create trigger trg_profiles_touch
  before update on multitenancy.profiles
  for each row execute function multitenancy.touch_updated_at();
create index if not exists idx_profiles_display_name on multitenancy.profiles(display_name);

create or replace function multitenancy.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into multitenancy.profiles (user_id, display_name)
  values (new.id, coalesce(new.raw_user_meta_data->>'display_name', split_part(new.email,'@',1)))
  on conflict (user_id) do nothing;
  return new;
end;
$$;
revoke all on function multitenancy.handle_new_user() from public, anon;
grant execute on function multitenancy.handle_new_user() to service_role;
-- Use a package-owned trigger name. Never replace a consumer's conventional
-- `on_auth_user_created` trigger: PostgreSQL supports multiple AFTER triggers.
drop trigger if exists multitenancy_on_auth_user_created on auth.users;
create trigger multitenancy_on_auth_user_created after insert on auth.users
  for each row execute function multitenancy.handle_new_user();

-- ---------------------------------------------------------------------------
-- tenants — logical tenant (namespace). Lowercase slug, one owner (system state)
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.tenants (
  id uuid primary key default gen_random_uuid(),
  slug text not null check (slug ~ '^[a-z0-9-]{3,40}$'),
  name text not null check (char_length(name) between 2 and 120),
  owner_user_id uuid not null references auth.users(id),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(slug)
);
create unique index if not exists uq_tenants_slug_lower on multitenancy.tenants(lower(slug));
create index if not exists idx_tenants_owner on multitenancy.tenants(owner_user_id);
drop trigger if exists trg_tenants_touch on multitenancy.tenants;
create trigger trg_tenants_touch before update on multitenancy.tenants
  for each row execute function multitenancy.touch_updated_at();

-- ---------------------------------------------------------------------------
-- scopes — hierarchical typed scopes per tenant (e.g., dept -> project -> patient)
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.scopes (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
  parent_scope_id uuid,
  kind text not null check (kind ~ '^[a-z][a-z0-9_]{1,39}$'),
  key text not null check (key ~ '^[a-zA-Z0-9_-]{1,80}$'),
  name text not null check (char_length(name) between 1 and 120),
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(tenant_id, kind, key),
  unique(tenant_id, id),
  check (parent_scope_id is null or parent_scope_id <> id),
  foreign key (tenant_id, parent_scope_id)
    references multitenancy.scopes(tenant_id, id) on delete restrict
);
-- Composite unique for FK target (tenant_id, id) — lets app tables FK both columns
create unique index if not exists uq_scopes_tenant_id on multitenancy.scopes(tenant_id, id);
-- Idempotent upgrade from v0.3.0 where scopes had no parent_scope_id column/constraints
alter table multitenancy.scopes add column if not exists parent_scope_id uuid;
do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'multitenancy.scopes'::regclass
      and contype = 'c'
      and pg_get_constraintdef(oid) ilike '%parent_scope_id%'
  ) then
    alter table multitenancy.scopes
      add constraint chk_scopes_parent_not_self
      check (parent_scope_id is null or parent_scope_id <> id);
  end if;
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'multitenancy.scopes'::regclass
      and contype = 'f'
      and confrelid = 'multitenancy.scopes'::regclass
  ) then
    alter table multitenancy.scopes
      add constraint fk_scopes_parent
      foreign key (tenant_id, parent_scope_id)
      references multitenancy.scopes(tenant_id, id) on delete restrict;
  end if;
end $$;
create index if not exists idx_scopes_tenant_kind on multitenancy.scopes(tenant_id, kind);
create index if not exists idx_scopes_tenant_parent on multitenancy.scopes(tenant_id, parent_scope_id);
drop trigger if exists trg_scopes_touch on multitenancy.scopes;
create trigger trg_scopes_touch before update on multitenancy.scopes
  for each row execute function multitenancy.touch_updated_at();

-- ---------------------------------------------------------------------------
-- scope_ancestors — trigger-maintained closure table for O(1) hierarchy checks
-- Depth 0 = self, max depth = 8. Strict top-down inheritance (ancestor -> descendant).
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.scope_ancestors (
  tenant_id uuid not null,
  ancestor_id uuid not null,
  descendant_id uuid not null,
  depth int not null check (depth >= 0 and depth <= 8),
  primary key (descendant_id, ancestor_id),
  foreign key (tenant_id, ancestor_id)
    references multitenancy.scopes(tenant_id, id) on delete cascade,
  foreign key (tenant_id, descendant_id)
    references multitenancy.scopes(tenant_id, id) on delete cascade
);
create index if not exists idx_scope_ancestors_tenant_desc
  on multitenancy.scope_ancestors(tenant_id, descendant_id, ancestor_id);
create index if not exists idx_scope_ancestors_tenant_anc
  on multitenancy.scope_ancestors(tenant_id, ancestor_id, descendant_id);
-- Backfill self-ancestor rows (depth 0) for scopes upgraded from v0.3.0
insert into multitenancy.scope_ancestors (tenant_id, ancestor_id, descendant_id, depth)
select s.tenant_id, s.id, s.id, 0
from multitenancy.scopes s
where not exists (
  select 1 from multitenancy.scope_ancestors a
  where a.descendant_id = s.id and a.ancestor_id = s.id
)
on conflict (descendant_id, ancestor_id) do nothing;

create or replace function multitenancy.scopes_ancestors_after_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_parent_depth int;
begin
  if new.parent_scope_id is not null then
    select max(depth) into v_parent_depth
    from multitenancy.scope_ancestors
    where tenant_id = new.tenant_id
      and descendant_id = new.parent_scope_id;

    if v_parent_depth is null then
      raise exception 'INVALID_INPUT: parent scope not found in tenant' using errcode = '22P02';
    end if;

    if v_parent_depth + 1 > 8 then
      raise exception 'MAX_SCOPE_DEPTH: scope hierarchy depth cannot exceed 8' using errcode = '22023';
    end if;
  end if;

  insert into multitenancy.scope_ancestors (tenant_id, ancestor_id, descendant_id, depth)
  values (new.tenant_id, new.id, new.id, 0)
  on conflict (descendant_id, ancestor_id) do nothing;

  if new.parent_scope_id is not null then
    insert into multitenancy.scope_ancestors (tenant_id, ancestor_id, descendant_id, depth)
    select new.tenant_id, a.ancestor_id, new.id, a.depth + 1
    from multitenancy.scope_ancestors a
    where a.tenant_id = new.tenant_id
      and a.descendant_id = new.parent_scope_id
    on conflict (descendant_id, ancestor_id) do nothing;
  end if;

  return new;
end;
$$;
revoke all on function multitenancy.scopes_ancestors_after_insert() from public, anon, authenticated;
grant execute on function multitenancy.scopes_ancestors_after_insert() to service_role;

drop trigger if exists trg_scopes_ancestors_insert on multitenancy.scopes;
create trigger trg_scopes_ancestors_insert
  after insert on multitenancy.scopes
  for each row execute function multitenancy.scopes_ancestors_after_insert();

create or replace function multitenancy.scopes_ancestors_before_move()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_parent_depth   int;
  v_subtree_height int;
begin
  if old.parent_scope_id is not distinct from new.parent_scope_id then
    return new;
  end if;

  if new.parent_scope_id is not null then
    if exists (
      select 1
      from multitenancy.scope_ancestors
      where tenant_id = new.tenant_id
        and ancestor_id = new.id
        and descendant_id = new.parent_scope_id
    ) then
      raise exception 'SCOPE_CYCLE: cannot move scope into itself or its descendant' using errcode = '22023';
    end if;

    select max(depth) into v_parent_depth
    from multitenancy.scope_ancestors
    where tenant_id = new.tenant_id
      and descendant_id = new.parent_scope_id;

    if v_parent_depth is null then
      raise exception 'INVALID_INPUT: target parent scope not found in tenant' using errcode = '22P02';
    end if;

    select coalesce(max(depth), 0) into v_subtree_height
    from multitenancy.scope_ancestors
    where tenant_id = new.tenant_id
      and ancestor_id = new.id;

    if v_parent_depth + 1 + v_subtree_height > 8 then
      raise exception 'MAX_SCOPE_DEPTH: scope hierarchy depth cannot exceed 8' using errcode = '22023';
    end if;
  end if;

  return new;
end;
$$;
revoke all on function multitenancy.scopes_ancestors_before_move() from public, anon, authenticated;
grant execute on function multitenancy.scopes_ancestors_before_move() to service_role;

drop trigger if exists trg_scopes_ancestors_before_move on multitenancy.scopes;
create trigger trg_scopes_ancestors_before_move
  before update of parent_scope_id on multitenancy.scopes
  for each row execute function multitenancy.scopes_ancestors_before_move();

create or replace function multitenancy.scopes_ancestors_after_move()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if old.parent_scope_id is not distinct from new.parent_scope_id then
    return new;
  end if;

  -- Remove all ancestor links crossing strictly above the moved subtree root.
  delete from multitenancy.scope_ancestors
  where tenant_id = new.tenant_id
    and descendant_id in (
      select d.descendant_id
      from multitenancy.scope_ancestors d
      where d.tenant_id = new.tenant_id
        and d.ancestor_id = new.id
    )
    and ancestor_id not in (
      select d.descendant_id
      from multitenancy.scope_ancestors d
      where d.tenant_id = new.tenant_id
        and d.ancestor_id = new.id
    );

  -- Re-attach moved subtree under new parent's full ancestor chain.
  if new.parent_scope_id is not null then
    insert into multitenancy.scope_ancestors (tenant_id, ancestor_id, descendant_id, depth)
    select
      new.tenant_id,
      a.ancestor_id,
      d.descendant_id,
      a.depth + d.depth + 1
    from multitenancy.scope_ancestors a
    cross join multitenancy.scope_ancestors d
    where a.tenant_id = new.tenant_id
      and a.descendant_id = new.parent_scope_id
      and d.tenant_id = new.tenant_id
      and d.ancestor_id = new.id
    on conflict (descendant_id, ancestor_id) do update set depth = excluded.depth;
  end if;

  return new;
end;
$$;
revoke all on function multitenancy.scopes_ancestors_after_move() from public, anon, authenticated;
grant execute on function multitenancy.scopes_ancestors_after_move() to service_role;

drop trigger if exists trg_scopes_ancestors_after_move on multitenancy.scopes;
create trigger trg_scopes_ancestors_after_move
  after update of parent_scope_id on multitenancy.scopes
  for each row execute function multitenancy.scopes_ancestors_after_move();

-- ---------------------------------------------------------------------------
-- memberships — user ↔ tenant, active|suspended|removed
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.memberships (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'active' check (status in ('active','suspended','removed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(tenant_id, user_id),
  unique(tenant_id, id)
);
create index if not exists idx_memberships_tenant on multitenancy.memberships(tenant_id);
create index if not exists idx_memberships_user on multitenancy.memberships(user_id);
create index if not exists idx_memberships_tenant_user_status on multitenancy.memberships(tenant_id, user_id, status);
drop trigger if exists trg_memberships_touch on multitenancy.memberships;
create trigger trg_memberships_touch before update on multitenancy.memberships
  for each row execute function multitenancy.touch_updated_at();

-- ---------------------------------------------------------------------------
-- groups — teams / care teams / departments within a tenant
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.groups (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
  key text not null check (key ~ '^[a-zA-Z0-9_-]{1,80}$'),
  name text not null check (char_length(name) between 1 and 120),
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(tenant_id, key),
  unique(tenant_id, id)
);
create index if not exists idx_groups_tenant_key on multitenancy.groups(tenant_id, key);
drop trigger if exists trg_groups_touch on multitenancy.groups;
create trigger trg_groups_touch before update on multitenancy.groups
  for each row execute function multitenancy.touch_updated_at();

-- ---------------------------------------------------------------------------
-- group_members — membership ↔ group, with optional time-bound expires_at
-- ---------------------------------------------------------------------------
create table if not exists multitenancy.group_members (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  group_id uuid not null,
  membership_id uuid not null,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  unique(group_id, membership_id),
  foreign key (tenant_id, group_id)
    references multitenancy.groups(tenant_id, id) on delete cascade,
  foreign key (tenant_id, membership_id)
    references multitenancy.memberships(tenant_id, id) on delete cascade
);
create index if not exists idx_group_members_membership
  on multitenancy.group_members(tenant_id, membership_id, group_id);
create index if not exists idx_group_members_group
  on multitenancy.group_members(tenant_id, group_id);
