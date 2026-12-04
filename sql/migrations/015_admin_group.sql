-- 015_admin_group.sql
-- supabase-multitenancy v0.4.0 — Group / Team administration routines
-- Purpose: Private handlers for groups, group memberships, and group grants
--          with strict anti-escalation on BOTH group.add_grant AND group.add_member.
-- Dependencies: 002_identities, 003_rbac, 006_authorize, 011_admin_tenant

-- ============================================================================
-- DOMAIN HANDLER: GROUP
-- ============================================================================

create or replace function multitenancy._admin_group(
  p_actor_id  uuid,
  p_tenant_id uuid,
  p_is_owner  boolean,
  p_command   text,
  p_payload   jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_group_id      uuid;
  v_membership_id uuid;
  v_role_id       uuid;
  v_scope_id      uuid;
  v_expires_at    timestamptz;
  v_result        jsonb;
begin
  case p_command
    when 'group.create' then
      if not p_is_owner and not multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'own') then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      insert into multitenancy.groups (tenant_id, key, name, metadata)
      values (
        p_tenant_id,
        p_payload->>'key',
        p_payload->>'name',
        coalesce(p_payload->'metadata', '{}'::jsonb)
      )
      returning jsonb_build_object('id', id, 'key', key, 'name', name, 'metadata', metadata) into v_result;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', (v_result->>'id'), p_payload
      );
      return v_result;

    when 'group.update' then
      v_group_id := (p_payload->>'group_id')::uuid;

      if not p_is_owner and not multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'all') then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      update multitenancy.groups
      set
        name       = coalesce(p_payload->>'name', name),
        metadata   = coalesce(p_payload->'metadata', metadata),
        updated_at = now()
      where id = v_group_id
        and tenant_id = p_tenant_id
      returning jsonb_build_object('id', id, 'key', key, 'name', name, 'metadata', metadata) into v_result;

      if v_result is null then
        raise exception 'NOT_FOUND' using errcode = '42704';
      end if;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text, p_payload
      );
      return v_result;

    when 'group.delete' then
      v_group_id := (p_payload->>'group_id')::uuid;

      if not p_is_owner and not multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'all') then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      if exists (
        select 1 from multitenancy.role_assignments
        where tenant_id = p_tenant_id and group_id = v_group_id
      ) then
        raise exception 'CONFLICT: group in use by assignments' using errcode = '23505';
      end if;

      delete from multitenancy.groups
      where id = v_group_id
        and tenant_id = p_tenant_id;

      if not found then
        raise exception 'NOT_FOUND' using errcode = '42704';
      end if;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text
      );
      return jsonb_build_object('deleted', true);

    when 'group.add_member' then
      v_group_id      := (p_payload->>'group_id')::uuid;
      v_membership_id := (p_payload->>'membership_id')::uuid;
      v_expires_at    := nullif(p_payload->>'expires_at', '')::timestamptz;

      if not exists (
        select 1 from multitenancy.groups where id = v_group_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND: group not found' using errcode = '42704';
      end if;

      if not exists (
        select 1 from multitenancy.memberships
        where id = v_membership_id and tenant_id = p_tenant_id and status = 'active'
      ) then
        raise exception 'NOT_FOUND: active membership not found' using errcode = '42704';
      end if;

      if not p_is_owner then
        if not multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'own') then
          raise exception 'FORBIDDEN' using errcode = '42501';
        end if;

        -- Anti-escalation on group membership: actor MUST personally hold >= every
        -- permission & scope currently granted to this group.
        if exists (
          select 1
          from multitenancy.role_assignments ra
          join multitenancy.role_permissions rp on rp.role_id = ra.role_id
          join multitenancy.permissions perm on perm.id = rp.permission_id
          where ra.tenant_id = p_tenant_id
            and ra.group_id = v_group_id
            and (ra.expires_at is null or ra.expires_at > now())
            and not multitenancy.has_access(
              p_tenant_id,
              perm.key,
              case when ra.scope_id is not null then array[ra.scope_id] else null end,
              rp.access_level
            )
        ) then
          raise exception 'ROLE_ESCALATION' using errcode = '42501';
        end if;
      end if;

      insert into multitenancy.group_members (tenant_id, group_id, membership_id, expires_at)
      values (p_tenant_id, v_group_id, v_membership_id, v_expires_at)
      on conflict (group_id, membership_id)
      do update set expires_at = excluded.expires_at;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text, p_payload
      );
      return jsonb_build_object(
        'group_id', v_group_id,
        'membership_id', v_membership_id,
        'expires_at', v_expires_at
      );

    when 'group.remove_member' then
      v_group_id      := (p_payload->>'group_id')::uuid;
      v_membership_id := (p_payload->>'membership_id')::uuid;

      if not exists (
        select 1 from multitenancy.groups where id = v_group_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND: group not found' using errcode = '42704';
      end if;

      if not p_is_owner then
        if not multitenancy.has_access(p_tenant_id, 'multitenancy.groups.manage', null, 'own') then
          raise exception 'FORBIDDEN' using errcode = '42501';
        end if;

        if exists (
          select 1
          from multitenancy.role_assignments ra
          join multitenancy.role_permissions rp on rp.role_id = ra.role_id
          join multitenancy.permissions perm on perm.id = rp.permission_id
          where ra.tenant_id = p_tenant_id
            and ra.group_id = v_group_id
            and (ra.expires_at is null or ra.expires_at > now())
            and not multitenancy.has_access(
              p_tenant_id,
              perm.key,
              case when ra.scope_id is not null then array[ra.scope_id] else null end,
              rp.access_level
            )
        ) then
          raise exception 'ROLE_ESCALATION' using errcode = '42501';
        end if;
      end if;

      delete from multitenancy.group_members
      where tenant_id = p_tenant_id
        and group_id = v_group_id
        and membership_id = v_membership_id;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text, p_payload
      );
      return jsonb_build_object(
        'group_id', v_group_id,
        'membership_id', v_membership_id,
        'removed', true
      );

    when 'group.add_grant' then
      v_group_id   := (p_payload->>'group_id')::uuid;
      v_scope_id   := nullif(p_payload->>'scope_id', '')::uuid;
      v_expires_at := nullif(p_payload->>'expires_at', '')::timestamptz;

      if not exists (
        select 1 from multitenancy.groups where id = v_group_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND: group not found' using errcode = '42704';
      end if;

      select id into v_role_id
      from multitenancy.roles
      where (id = nullif(p_payload->>'role_id', '')::uuid or key = nullif(p_payload->>'role_key', ''))
        and (tenant_id is null or tenant_id = p_tenant_id)
      limit 1;

      if v_role_id is null then
        raise exception 'INVALID_INPUT: role does not exist' using errcode = '22P02';
      end if;

      if not p_is_owner then
        if not multitenancy.has_access(
          p_tenant_id,
          'multitenancy.groups.manage',
          case when v_scope_id is not null then array[v_scope_id] else null end,
          'own'
        ) and not multitenancy.has_access(
          p_tenant_id,
          'multitenancy.members.manage',
          case when v_scope_id is not null then array[v_scope_id] else null end,
          'own'
        ) then
          raise exception 'FORBIDDEN' using errcode = '42501';
        end if;

        if exists (
          select 1
          from multitenancy.role_permissions rp
          join multitenancy.permissions perm on perm.id = rp.permission_id
          where rp.role_id = v_role_id
            and not multitenancy.has_access(
              p_tenant_id,
              perm.key,
              case when v_scope_id is not null then array[v_scope_id] else null end,
              rp.access_level
            )
        ) then
          raise exception 'ROLE_ESCALATION' using errcode = '42501';
        end if;
      end if;

      if v_scope_id is not null then
        insert into multitenancy.role_assignments (tenant_id, group_id, role_id, scope_id, expires_at)
        values (p_tenant_id, v_group_id, v_role_id, v_scope_id, v_expires_at)
        on conflict (group_id, role_id, scope_id) where group_id is not null and scope_id is not null
        do update set expires_at = excluded.expires_at;
      else
        insert into multitenancy.role_assignments (tenant_id, group_id, role_id, scope_id, expires_at)
        values (p_tenant_id, v_group_id, v_role_id, null, v_expires_at)
        on conflict (group_id, role_id) where group_id is not null and scope_id is null
        do update set expires_at = excluded.expires_at;
      end if;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text, p_payload
      );
      return jsonb_build_object(
        'group_id', v_group_id,
        'role_id', v_role_id,
        'scope_id', v_scope_id,
        'expires_at', v_expires_at
      );

    when 'group.remove_grant' then
      v_group_id := (p_payload->>'group_id')::uuid;
      v_scope_id := nullif(p_payload->>'scope_id', '')::uuid;

      if not exists (
        select 1 from multitenancy.groups where id = v_group_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND: group not found' using errcode = '42704';
      end if;

      select id into v_role_id
      from multitenancy.roles
      where (id = nullif(p_payload->>'role_id', '')::uuid or key = nullif(p_payload->>'role_key', ''))
        and (tenant_id is null or tenant_id = p_tenant_id)
      limit 1;

      if v_role_id is null then
        raise exception 'INVALID_INPUT: role does not exist' using errcode = '22P02';
      end if;

      if not p_is_owner then
        if not multitenancy.has_access(
          p_tenant_id,
          'multitenancy.groups.manage',
          case when v_scope_id is not null then array[v_scope_id] else null end,
          'own'
        ) and not multitenancy.has_access(
          p_tenant_id,
          'multitenancy.members.manage',
          case when v_scope_id is not null then array[v_scope_id] else null end,
          'own'
        ) then
          raise exception 'FORBIDDEN' using errcode = '42501';
        end if;

        if exists (
          select 1
          from multitenancy.role_permissions rp
          join multitenancy.permissions perm on perm.id = rp.permission_id
          where rp.role_id = v_role_id
            and not multitenancy.has_access(
              p_tenant_id,
              perm.key,
              case when v_scope_id is not null then array[v_scope_id] else null end,
              rp.access_level
            )
        ) then
          raise exception 'ROLE_ESCALATION' using errcode = '42501';
        end if;
      end if;

      delete from multitenancy.role_assignments
      where tenant_id = p_tenant_id
        and group_id = v_group_id
        and role_id = v_role_id
        and scope_id is not distinct from v_scope_id;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'group', v_group_id::text, p_payload
      );
      return jsonb_build_object(
        'group_id', v_group_id,
        'role_id', v_role_id,
        'scope_id', v_scope_id,
        'removed', true
      );

    else
      raise exception 'INVALID_INPUT: unknown command %', p_command using errcode = '22P02';
  end case;
end;
$$;

revoke all on function multitenancy._admin_group(uuid, uuid, boolean, text, jsonb) from public, anon, authenticated;
grant execute on function multitenancy._admin_group(uuid, uuid, boolean, text, jsonb) to service_role;
