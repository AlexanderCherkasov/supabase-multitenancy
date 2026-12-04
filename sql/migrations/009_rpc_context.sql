-- 009_rpc_context.sql
-- supabase-multitenancy v0.4.0 — Strictly scoped context discovery & keyset cursor pagination
-- Purpose: Keyset-paginated metadata inspection with cross-scope isolation for scopes,
--          groups, members, invitations, and audit trails.
-- Dependencies: 006_authorize, 008_rpc_cursor

-- ============================================================================
-- 1. KEYSET PAGINATED CONTEXT
-- ============================================================================

create or replace function multitenancy.context_page(
  p_tenant_id uuid,
  p_section   text,
  p_cursor    text default null,
  p_limit     int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid                    uuid := auth.uid();
  v_membership_id          uuid;
  v_is_owner               boolean := false;
  v_can_list_all_scopes    boolean := false;
  v_can_read_all_groups    boolean := false;
  v_can_read_all_members   boolean := false;
  v_can_read_own_members   boolean := false;
  v_can_invite_tenant      boolean := false;
  v_can_read_all_audit     boolean := false;
  v_accessible_scopes      uuid[] := '{}'::uuid[];
  v_member_readable_scopes uuid[] := '{}'::uuid[];
  v_invite_scopes          uuid[] := '{}'::uuid[];
  v_visible_member_scopes  uuid[] := '{}'::uuid[];
  v_after                  jsonb;
  v_items                  jsonb;
  v_next                   text;
  v_last                   jsonb;
  v_after_key              text;
  v_after_kind             text;
  v_after_id               uuid;
  v_after_created_at       timestamptz;
begin
  if v_uid is null then
    raise exception 'UNAUTHENTICATED' using errcode = '28000';
  end if;

  select m.id into v_membership_id
  from multitenancy.memberships m
  join multitenancy.tenants t on t.id = m.tenant_id
  where m.tenant_id = p_tenant_id
    and m.user_id = v_uid
    and m.status = 'active'
    and t.is_active = true;

  if v_membership_id is null then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select (t.owner_user_id = v_uid) into v_is_owner
  from multitenancy.tenants t
  where t.id = p_tenant_id;

  p_limit := least(greatest(coalesce(p_limit, 50), 1), 100);

  if p_section not in ('permissions', 'roles', 'scopes', 'groups', 'members', 'invitations', 'audit') then
    raise exception 'INVALID_INPUT: unknown section %', p_section using errcode = '22P02';
  end if;

  if p_section in ('scopes', 'groups', 'members', 'invitations') and not v_is_owner then
    select coalesce(array_agg(s), '{}'::uuid[]) into v_accessible_scopes
    from multitenancy._accessible_scope_ids(p_tenant_id, v_membership_id, null) s;
  end if;

  if p_section = 'scopes' then
    v_can_list_all_scopes := v_is_owner
      or multitenancy.has_access(p_tenant_id, 'multitenancy.scopes.manage', null, 'own')
      or multitenancy.has_access(p_tenant_id, 'multitenancy.scopes.read', null, 'all');
  end if;

  if p_section = 'groups' then
    v_can_read_all_groups := v_is_owner
      or multitenancy.has_access(p_tenant_id, 'multitenancy.groups.read', null, 'all')
      or multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'all');
  end if;

  if p_section in ('members', 'invitations') then
    v_can_read_all_members := v_is_owner
      or multitenancy.has_access(p_tenant_id, 'multitenancy.members.read', null, 'all');

    if not v_can_read_all_members then
      v_can_read_own_members := multitenancy.has_access(p_tenant_id, 'multitenancy.members.read', null, 'own');

      select coalesce(array_agg(s), '{}'::uuid[]) into v_member_readable_scopes
      from multitenancy._accessible_scope_ids(p_tenant_id, v_membership_id, 'multitenancy.members.read') s;

      if p_section = 'invitations' then
        v_can_invite_tenant := multitenancy.has_access(p_tenant_id, 'multitenancy.members.invite', null, 'own');
        select coalesce(array_agg(s), '{}'::uuid[]) into v_invite_scopes
        from multitenancy._accessible_scope_ids(p_tenant_id, v_membership_id, 'multitenancy.members.invite') s;
      end if;

      if p_section = 'members'
         and not v_can_read_own_members
         and cardinality(v_member_readable_scopes) = 0 then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      if p_section = 'invitations'
         and not v_can_read_own_members
         and not v_can_invite_tenant
         and cardinality(v_member_readable_scopes) = 0
         and cardinality(v_invite_scopes) = 0 then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      if v_can_read_own_members or v_can_invite_tenant then
        select coalesce(array_agg(distinct s), '{}'::uuid[]) into v_visible_member_scopes
        from unnest(v_accessible_scopes || v_member_readable_scopes || v_invite_scopes) s;
      else
        select coalesce(array_agg(distinct s), '{}'::uuid[]) into v_visible_member_scopes
        from unnest(v_member_readable_scopes || v_invite_scopes) s;
      end if;
    end if;
  end if;

  if p_section = 'audit' then
    v_can_read_all_audit := v_is_owner
      or multitenancy.has_access(p_tenant_id, 'multitenancy.audit.read', null, 'all');

    if not v_can_read_all_audit
       and not multitenancy.has_access(p_tenant_id, 'multitenancy.audit.read', null, 'own') then
      raise exception 'FORBIDDEN' using errcode = '42501';
    end if;
  end if;

  v_after := multitenancy._cursor_decode(p_tenant_id, p_section, p_cursor);
  if v_after is not null then
    v_after_key        := v_after->>'key';
    v_after_kind       := v_after->>'kind';
    v_after_id         := (v_after->>'id')::uuid;
    v_after_created_at := (v_after->>'created_at')::timestamptz;
  end if;

  case p_section
    when 'permissions' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.key, x.id), '[]'::jsonb)
      into v_items
      from (
        select id, key, origin, is_deprecated
        from multitenancy.permissions
        where p_cursor is null or (key, id) > (v_after_key, v_after_id)
        order by key, id
        limit p_limit + 1
      ) x;

    when 'roles' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.key, x.id), '[]'::jsonb)
      into v_items
      from (
        select
          rl.id,
          rl.key,
          rl.name,
          rl.description,
          rl.tenant_id,
          (
            select coalesce(
              jsonb_agg(
                jsonb_build_object('key', perm.key, 'access_level', rp.access_level)
                order by perm.key
              ),
              '[]'::jsonb
            )
            from multitenancy.role_permissions rp
            join multitenancy.permissions perm on perm.id = rp.permission_id
            where rp.role_id = rl.id
          ) as permissions
        from multitenancy.roles rl
        where (rl.tenant_id is null or rl.tenant_id = p_tenant_id)
          and (p_cursor is null or (rl.key, rl.id) > (v_after_key, v_after_id))
        order by rl.key, rl.id
        limit p_limit + 1
      ) x;

    when 'scopes' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.kind, x.key, x.id), '[]'::jsonb)
      into v_items
      from (
        select s.id, s.parent_scope_id, s.kind, s.key, s.name
        from multitenancy.scopes s
        where s.tenant_id = p_tenant_id
          and (v_can_list_all_scopes or s.id = any(v_accessible_scopes))
          and (p_cursor is null or (s.kind, s.key, s.id) > (v_after_kind, v_after_key, v_after_id))
        order by s.kind, s.key, s.id
        limit p_limit + 1
      ) x;

    when 'groups' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.key, x.id), '[]'::jsonb)
      into v_items
      from (
        select
          g.id,
          g.key,
          g.name,
          g.metadata,
          g.created_at,
          (
            select count(*)::int
            from multitenancy.group_members gm2
            where gm2.tenant_id = p_tenant_id
              and gm2.group_id = g.id
              and (gm2.expires_at is null or gm2.expires_at > now())
          ) as member_count,
          (
            select coalesce(
              jsonb_agg(
                jsonb_build_object('role_id', ra.role_id, 'scope_id', ra.scope_id, 'expires_at', ra.expires_at)
              ),
              '[]'::jsonb
            )
            from multitenancy.role_assignments ra
            where ra.tenant_id = p_tenant_id
              and ra.group_id = g.id
              and (ra.expires_at is null or ra.expires_at > now())
              and (
                v_can_read_all_groups
                or ra.scope_id is null
                or ra.scope_id = any(v_accessible_scopes)
              )
          ) as grants
        from multitenancy.groups g
        where g.tenant_id = p_tenant_id
          and (
            v_can_read_all_groups
            or exists (
              select 1
              from multitenancy.group_members gm
              where gm.tenant_id = p_tenant_id
                and gm.group_id = g.id
                and gm.membership_id = v_membership_id
                and (gm.expires_at is null or gm.expires_at > now())
            )
          )
          and (p_cursor is null or (g.key, g.id) > (v_after_key, v_after_id))
        order by g.key, g.id
        limit p_limit + 1
      ) x;

    when 'members' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.created_at, x.id), '[]'::jsonb)
      into v_items
      from (
        select
          mem.id,
          mem.user_id,
          mem.status,
          prof.display_name,
          mem.created_at,
          (
            select coalesce(
              jsonb_agg(
                jsonb_build_object('role_id', ra.role_id, 'scope_id', ra.scope_id, 'expires_at', ra.expires_at)
              ),
              '[]'::jsonb
            )
            from multitenancy.role_assignments ra
            where ra.tenant_id = p_tenant_id
              and ra.membership_id = mem.id
              and (ra.expires_at is null or ra.expires_at > now())
              and (
                v_can_read_all_members
                or mem.id = v_membership_id
                or (ra.scope_id is not null and ra.scope_id = any(v_visible_member_scopes))
              )
          ) as grants
        from multitenancy.memberships mem
        left join multitenancy.profiles prof on prof.user_id = mem.user_id
        where mem.tenant_id = p_tenant_id
          and (
            v_can_read_all_members
            or mem.id = v_membership_id
            or exists (
              select 1
              from multitenancy.role_assignments ra
              where ra.tenant_id = p_tenant_id
                and ra.membership_id = mem.id
                and (ra.expires_at is null or ra.expires_at > now())
                and ra.scope_id is not null
                and ra.scope_id = any(v_visible_member_scopes)
            )
            or exists (
              select 1
              from multitenancy.group_members gm
              join multitenancy.role_assignments ra
                on ra.tenant_id = p_tenant_id
               and ra.group_id = gm.group_id
              where gm.tenant_id = p_tenant_id
                and gm.membership_id = mem.id
                and (gm.expires_at is null or gm.expires_at > now())
                and (ra.expires_at is null or ra.expires_at > now())
                and ra.scope_id is not null
                and ra.scope_id = any(v_visible_member_scopes)
            )
          )
          and (p_cursor is null or (mem.created_at, mem.id) > (v_after_created_at, v_after_id))
        order by mem.created_at, mem.id
        limit p_limit + 1
      ) x;

    when 'invitations' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.created_at desc, x.id desc), '[]'::jsonb)
      into v_items
      from (
        select i.id, i.email, i.email_normalized, i.expires_at, i.revoked_at, i.accepted_at, i.created_at
        from multitenancy.invitations i
        where i.tenant_id = p_tenant_id
          and (
            v_can_read_all_members
            or i.inviter_user_id = v_uid
            or (
              exists (
                select 1 from multitenancy.invitation_grants ig
                where ig.invitation_id = i.id
              )
              and not exists (
                select 1 from multitenancy.invitation_grants ig
                where ig.invitation_id = i.id
                  and (ig.scope_id is null or not (ig.scope_id = any(v_visible_member_scopes)))
              )
            )
          )
          and (p_cursor is null or (i.created_at, i.id) < (v_after_created_at, v_after_id))
        order by i.created_at desc, i.id desc
        limit p_limit + 1
      ) x;

    when 'audit' then
      select coalesce(jsonb_agg(to_jsonb(x) order by x.created_at desc, x.id desc), '[]'::jsonb)
      into v_items
      from (
        select id, actor_user_id, command, entity_type, entity_id, payload, created_at
        from multitenancy.audit_events
        where tenant_id = p_tenant_id
          and (v_can_read_all_audit or actor_user_id = v_uid)
          and (p_cursor is null or (created_at, id) < (v_after_created_at, v_after_id))
        order by created_at desc, id desc
        limit p_limit + 1
      ) x;
  end case;

  if jsonb_array_length(v_items) > p_limit then
    v_items := (
      select coalesce(jsonb_agg(value order by ordinality), '[]'::jsonb)
      from jsonb_array_elements(v_items) with ordinality
      where ordinality <= p_limit
    );
    v_last := v_items->(p_limit - 1);
    v_next := multitenancy._cursor_encode(
      p_tenant_id,
      p_section,
      case
        when p_section = 'scopes' then
          jsonb_build_object('kind', v_last->>'kind', 'key', v_last->>'key', 'id', v_last->>'id')
        when p_section in ('permissions', 'roles', 'groups') then
          jsonb_build_object('key', v_last->>'key', 'id', v_last->>'id')
        else
          jsonb_build_object('created_at', v_last->>'created_at', 'id', v_last->>'id')
      end
    );
  else
    v_next := null;
  end if;

  return jsonb_build_object(
    'api_version', 1,
    'data', jsonb_build_object(
      'items',      v_items,
      'nextCursor', v_next
    )
  );
end;
$$;

revoke all on function multitenancy.context_page(uuid, text, text, int) from public, anon;
grant execute on function multitenancy.context_page(uuid, text, text, int) to authenticated, service_role;


-- ============================================================================
-- 2. CONTEXT HELPER (SINGLE-PAGE OR SELF)
-- ============================================================================

drop function if exists multitenancy.context(uuid, text, text, int);
create or replace function multitenancy.context(
  p_tenant_id uuid,
  p_section   text,
  p_limit     int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid    uuid := auth.uid();
  v_result jsonb;
begin
  if p_section <> 'self' then
    return jsonb_build_object(
      'api_version', 1,
      'data', (multitenancy.context_page(p_tenant_id, p_section, null, p_limit))->'data'->'items'
    );
  end if;

  if v_uid is null then
    raise exception 'UNAUTHENTICATED' using errcode = '28000';
  end if;

  if not exists (
    select 1
    from multitenancy.memberships
    where tenant_id = p_tenant_id
      and user_id   = v_uid
      and status    = 'active'
  ) then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select jsonb_build_object(
    'tenant', (
      select row_to_json(t)
      from (
        select id, slug, name, owner_user_id, is_active
        from multitenancy.tenants
        where id = p_tenant_id
      ) t
    ),
    'membership', (
      select row_to_json(m)
      from (
        select id, status
        from multitenancy.memberships
        where tenant_id = p_tenant_id
          and user_id   = v_uid
      ) m
    ),
    'is_owner', (
      select (owner_user_id = v_uid)
      from multitenancy.tenants
      where id = p_tenant_id
    )
  ) into v_result;

  return jsonb_build_object(
    'api_version', 1,
    'data',        v_result
  );
end;
$$;

revoke all on function multitenancy.context(uuid, text, int) from public, anon;
grant execute on function multitenancy.context(uuid, text, int) to authenticated, service_role;
