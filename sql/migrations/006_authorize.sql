-- 006_authorize.sql
-- supabase-multitenancy v0.4.0 — Authorization helpers and internal RLS lockdown
-- Purpose: Resolve a user's effective permission level across direct & group grants,
--          hierarchical scopes (scope_ancestors), and time-bound expirations (expires_at).
-- Dependencies: 002_identities, 003_rbac, 004_invitations, 005_audit

alter table multitenancy.profiles enable row level security;
alter table multitenancy.tenants enable row level security;
alter table multitenancy.scopes enable row level security;
alter table multitenancy.scope_ancestors enable row level security;
alter table multitenancy.memberships enable row level security;
alter table multitenancy.groups enable row level security;
alter table multitenancy.group_members enable row level security;
alter table multitenancy.permissions enable row level security;
alter table multitenancy.roles enable row level security;
alter table multitenancy.role_permissions enable row level security;
alter table multitenancy.role_assignments enable row level security;
alter table multitenancy.invitations enable row level security;
alter table multitenancy.invitation_grants enable row level security;
alter table multitenancy.audit_events enable row level security;
alter table multitenancy.settings enable row level security;
alter table multitenancy.package_meta enable row level security;

do $$
declare t text;
begin
  foreach t in array array[
    'profiles','tenants','scopes','scope_ancestors','memberships','groups','group_members',
    'permissions','roles','role_permissions','role_assignments','invitations',
    'invitation_grants','audit_events','settings','package_meta'] loop
    execute format('drop policy if exists "service_role all" on multitenancy.%I', t);
    execute format('create policy "service_role all" on multitenancy.%I for all to service_role using (true) with check (true)', t);
  end loop;
end$$;

-- Effective access is a strict lattice: none < own < all.
-- Grants union across direct membership assignments and active group assignments.
-- Hierarchical scopes inherit top-down via scope_ancestors (ancestor -> descendant).
-- For multiple requested scopes, every requested scope must be covered; the weakest wins (AND).
create or replace function multitenancy.access_level(
  p_tenant_id uuid,
  p_permission text,
  p_scope_ids uuid[] default null
)
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_permission_id uuid;
  v_membership_id uuid;
  v_scope_id uuid;
  v_rank integer;
  v_group_rank integer;
  v_effective_rank integer := 2;
begin
  if v_uid is null or p_tenant_id is null or p_permission is null then
    return 'none';
  end if;

  select p.id into v_permission_id
  from multitenancy.permissions p
  where p.key = p_permission and not p.is_deprecated;
  if v_permission_id is null then return 'none'; end if;

  if not exists (
    select 1 from multitenancy.tenants t
    where t.id = p_tenant_id and t.is_active
  ) then return 'none'; end if;

  select m.id into v_membership_id
  from multitenancy.memberships m
  where m.tenant_id = p_tenant_id and m.user_id = v_uid and m.status = 'active';
  if v_membership_id is null then return 'none'; end if;

  if exists (
    select 1 from multitenancy.tenants t
    where t.id = p_tenant_id and t.owner_user_id = v_uid
  ) then return 'all'; end if;

  -- Normalize scope array: strip any null values passed by single-column expressions like array[project_id]
  if p_scope_ids is not null then
    p_scope_ids := array_remove(p_scope_ids, null);
  end if;

  if p_scope_ids is null or cardinality(p_scope_ids) = 0 then
    select coalesce(max(case rp.access_level when 'all' then 2 when 'own' then 1 else 0 end), 0)
      into v_rank
    from multitenancy.role_assignments ra
    join multitenancy.role_permissions rp on rp.role_id = ra.role_id
    where ra.tenant_id = p_tenant_id
      and ra.membership_id = v_membership_id
      and ra.scope_id is null
      and (ra.expires_at is null or ra.expires_at > now())
      and rp.permission_id = v_permission_id;

    if v_rank < 2 then
      select coalesce(max(case rp.access_level when 'all' then 2 when 'own' then 1 else 0 end), 0)
        into v_group_rank
      from multitenancy.group_members gm
      join multitenancy.role_assignments ra
        on ra.tenant_id = p_tenant_id
       and ra.group_id = gm.group_id
      join multitenancy.role_permissions rp on rp.role_id = ra.role_id
      where gm.tenant_id = p_tenant_id
        and gm.membership_id = v_membership_id
        and (gm.expires_at is null or gm.expires_at > now())
        and ra.scope_id is null
        and (ra.expires_at is null or ra.expires_at > now())
        and rp.permission_id = v_permission_id;

      v_rank := greatest(v_rank, v_group_rank);
    end if;

    return case v_rank when 2 then 'all' when 1 then 'own' else 'none' end;
  end if;

  foreach v_scope_id in array p_scope_ids loop
    if not exists (
      select 1 from multitenancy.scopes s
      where s.id = v_scope_id and s.tenant_id = p_tenant_id
    ) then return 'none'; end if;

    select coalesce(max(case rp.access_level when 'all' then 2 when 'own' then 1 else 0 end), 0)
      into v_rank
    from multitenancy.role_assignments ra
    join multitenancy.role_permissions rp on rp.role_id = ra.role_id
    where ra.tenant_id = p_tenant_id
      and ra.membership_id = v_membership_id
      and (ra.expires_at is null or ra.expires_at > now())
      and (
        ra.scope_id is null or ra.scope_id = v_scope_id
        or exists (
          select 1
          from multitenancy.scope_ancestors sa
          where sa.tenant_id = p_tenant_id
            and sa.descendant_id = v_scope_id
            and sa.ancestor_id = ra.scope_id
        )
      )
      and rp.permission_id = v_permission_id;

    if v_rank < 2 then
      select coalesce(max(case rp.access_level when 'all' then 2 when 'own' then 1 else 0 end), 0)
        into v_group_rank
      from multitenancy.group_members gm
      join multitenancy.role_assignments ra
        on ra.tenant_id = p_tenant_id
       and ra.group_id = gm.group_id
      join multitenancy.role_permissions rp on rp.role_id = ra.role_id
      where gm.tenant_id = p_tenant_id
        and gm.membership_id = v_membership_id
        and (gm.expires_at is null or gm.expires_at > now())
        and (ra.expires_at is null or ra.expires_at > now())
        and (
          ra.scope_id is null or ra.scope_id = v_scope_id
          or exists (
            select 1
            from multitenancy.scope_ancestors sa
            where sa.tenant_id = p_tenant_id
              and sa.descendant_id = v_scope_id
              and sa.ancestor_id = ra.scope_id
          )
        )
        and rp.permission_id = v_permission_id;

      v_rank := greatest(v_rank, v_group_rank);
    end if;

    if v_rank = 0 then return 'none'; end if;
    v_effective_rank := least(v_effective_rank, v_rank);
  end loop;

  return case v_effective_rank when 2 then 'all' when 1 then 'own' else 'none' end;
end;
$$;

-- Disjunctive (OR) multi-scope resolver: returns the strongest access level across
-- any valid scope in p_scope_ids (or tenant-wide if empty/null).
create or replace function multitenancy.access_level_any(
  p_tenant_id uuid,
  p_permission text,
  p_scope_ids uuid[] default null
)
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_scope_id uuid;
  v_level text;
  v_best int := 0;
begin
  if p_scope_ids is not null then
    p_scope_ids := array_remove(p_scope_ids, null);
  end if;

  if p_scope_ids is null or cardinality(p_scope_ids) = 0 then
    return multitenancy.access_level(p_tenant_id, p_permission, null);
  end if;

  foreach v_scope_id in array p_scope_ids loop
    v_level := multitenancy.access_level(p_tenant_id, p_permission, array[v_scope_id]);
    if v_level = 'all' then
      return 'all';
    elsif v_level = 'own' then
      v_best := greatest(v_best, 1);
    end if;
  end loop;

  return case v_best when 1 then 'own' else 'none' end;
end;
$$;

create or replace function multitenancy.has_access(
  p_tenant_id uuid,
  p_permission text,
  p_scope_ids uuid[],
  p_required_level text
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case p_required_level
    when 'own' then multitenancy.access_level(p_tenant_id, p_permission, p_scope_ids) in ('own', 'all')
    when 'all' then multitenancy.access_level(p_tenant_id, p_permission, p_scope_ids) = 'all'
    else false
  end
$$;

create or replace function multitenancy.has_access_any(
  p_tenant_id uuid,
  p_permission text,
  p_scope_ids uuid[],
  p_required_level text
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case p_required_level
    when 'own' then multitenancy.access_level_any(p_tenant_id, p_permission, p_scope_ids) in ('own', 'all')
    when 'all' then multitenancy.access_level_any(p_tenant_id, p_permission, p_scope_ids) = 'all'
    else false
  end
$$;

-- Backward-compatible boolean helper: true means at least `own` access.
create or replace function multitenancy.authorize(
  p_tenant_id uuid,
  p_permission text,
  p_scope_ids uuid[]
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select multitenancy.has_access(p_tenant_id, p_permission, p_scope_ids, 'own')
$$;

-- Internal helper: returns all scope IDs reachable via a membership's active direct
-- or active group scoped assignments (expanding top-down through scope_ancestors).
-- When p_permission is supplied, filters to assignments granting that permission.
create or replace function multitenancy._accessible_scope_ids(
  p_tenant_id uuid,
  p_membership_id uuid,
  p_permission text default null
)
returns setof uuid
language sql
stable
security definer
set search_path = ''
as $$
  with active_grants as (
    select ra.scope_id, ra.role_id
    from multitenancy.role_assignments ra
    where ra.tenant_id = p_tenant_id
      and ra.membership_id = p_membership_id
      and ra.scope_id is not null
      and (ra.expires_at is null or ra.expires_at > now())
    union
    select ra.scope_id, ra.role_id
    from multitenancy.group_members gm
    join multitenancy.role_assignments ra
      on ra.tenant_id = p_tenant_id
     and ra.group_id = gm.group_id
    where gm.tenant_id = p_tenant_id
      and gm.membership_id = p_membership_id
      and (gm.expires_at is null or gm.expires_at > now())
      and ra.scope_id is not null
      and (ra.expires_at is null or ra.expires_at > now())
  )
  select distinct sa.descendant_id
  from active_grants ag
  join multitenancy.scope_ancestors sa
    on sa.tenant_id = p_tenant_id
   and sa.ancestor_id = ag.scope_id
  where p_permission is null
     or exists (
       select 1
       from multitenancy.role_permissions rp
       join multitenancy.permissions perm on perm.id = rp.permission_id
       where rp.role_id = ag.role_id
         and perm.key = p_permission
         and not perm.is_deprecated
     );
$$;

-- Generated table triggers use this to prevent moving a protected row between
-- tenants (and optionally scopes) during UPDATE. TG_ARGV contains column names.
create or replace function multitenancy.enforce_protected_keys_immutable()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_index integer;
  v_old jsonb := to_jsonb(old);
  v_new jsonb := to_jsonb(new);
begin
  for v_index in 0..tg_nargs - 1 loop
    if v_old -> tg_argv[v_index] is distinct from v_new -> tg_argv[v_index] then
      raise exception 'PROTECTED_KEY_IMMUTABLE: %', tg_argv[v_index] using errcode = '42501';
    end if;
  end loop;
  return new;
end;
$$;

grant usage on schema multitenancy to anon, authenticated, service_role;
revoke all on function multitenancy.access_level(uuid,text,uuid[]) from public, anon;
revoke all on function multitenancy.access_level_any(uuid,text,uuid[]) from public, anon;
revoke all on function multitenancy.has_access(uuid,text,uuid[],text) from public, anon;
revoke all on function multitenancy.has_access_any(uuid,text,uuid[],text) from public, anon;
revoke all on function multitenancy.authorize(uuid,text,uuid[]) from public, anon;
revoke all on function multitenancy._accessible_scope_ids(uuid,uuid,text) from public, anon, authenticated;
revoke all on function multitenancy.enforce_protected_keys_immutable() from public, anon;
grant execute on function multitenancy.access_level(uuid,text,uuid[]) to authenticated, service_role;
grant execute on function multitenancy.access_level_any(uuid,text,uuid[]) to authenticated, service_role;
grant execute on function multitenancy.has_access(uuid,text,uuid[],text) to authenticated, service_role;
grant execute on function multitenancy.has_access_any(uuid,text,uuid[],text) to authenticated, service_role;
grant execute on function multitenancy.authorize(uuid,text,uuid[]) to authenticated, service_role;
grant execute on function multitenancy._accessible_scope_ids(uuid,uuid,text) to service_role;
grant execute on function multitenancy.enforce_protected_keys_immutable() to authenticated, service_role;

comment on function multitenancy.access_level(uuid,text,uuid[]) is
  'Returns none, own, or all using live tenant membership, direct/group role assignments, hierarchical scopes, and expirations.';
