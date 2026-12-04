-- 012_admin_scope.sql
-- supabase-multitenancy v0.4.0 — Hierarchical scope administration routines
-- Purpose: Private handlers for creating, updating, moving, and deleting hierarchical scopes
--          with scoped authorization and dual-parent move checks.
-- Dependencies: 002_identities, 006_authorize, 011_admin_tenant

-- ============================================================================
-- DOMAIN HANDLER: SCOPE
-- ============================================================================

create or replace function multitenancy._admin_scope(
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
  v_scope_id        uuid;
  v_parent_scope_id uuid;
  v_result          jsonb;
begin
  case p_command
    when 'scope.create' then
      v_parent_scope_id := nullif(p_payload->>'parent_scope_id', '')::uuid;

      if v_parent_scope_id is not null then
        if not exists (
          select 1 from multitenancy.scopes
          where id = v_parent_scope_id and tenant_id = p_tenant_id
        ) then
          raise exception 'INVALID_INPUT: parent scope not found in tenant' using errcode = '22P02';
        end if;
      end if;

      if not p_is_owner and not multitenancy.has_access(
        p_tenant_id,
        'multitenancy.scopes.manage',
        case when v_parent_scope_id is not null then array[v_parent_scope_id] else null end,
        'own'
      ) then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name, metadata)
      values (
        p_tenant_id,
        v_parent_scope_id,
        p_payload->>'kind',
        p_payload->>'key',
        p_payload->>'name',
        coalesce(p_payload->'metadata', '{}'::jsonb)
      )
      returning jsonb_build_object(
        'id', id,
        'parent_scope_id', parent_scope_id,
        'kind', kind,
        'key', key,
        'name', name
      ) into v_result;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'scope', (v_result->>'id'), p_payload
      );
      return v_result;

    when 'scope.update' then
      v_scope_id := (p_payload->>'scope_id')::uuid;

      if not exists (
        select 1 from multitenancy.scopes
        where id = v_scope_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND' using errcode = '42704';
      end if;

      if not p_is_owner and not multitenancy.has_access(
        p_tenant_id, 'multitenancy.scopes.manage', array[v_scope_id], 'own'
      ) then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      update multitenancy.scopes
      set
        name       = coalesce(p_payload->>'name', name),
        metadata   = coalesce(p_payload->'metadata', metadata),
        updated_at = now()
      where id        = v_scope_id
        and tenant_id = p_tenant_id
      returning jsonb_build_object(
        'id', id,
        'parent_scope_id', parent_scope_id,
        'kind', kind,
        'key', key,
        'name', name
      ) into v_result;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'scope', v_scope_id::text, p_payload
      );
      return v_result;

    when 'scope.move' then
      v_scope_id        := (p_payload->>'scope_id')::uuid;
      v_parent_scope_id := nullif(p_payload->>'parent_scope_id', '')::uuid;

      if not exists (
        select 1 from multitenancy.scopes
        where id = v_scope_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND' using errcode = '42704';
      end if;

      if v_parent_scope_id is not null and not exists (
        select 1 from multitenancy.scopes
        where id = v_parent_scope_id and tenant_id = p_tenant_id
      ) then
        raise exception 'INVALID_INPUT: target parent scope not found in tenant' using errcode = '22P02';
      end if;

      -- Dual-parent anti-escalation: actor must hold scopes.manage('all') on BOTH
      -- the scope being moved AND the target destination parent (or tenant root if null).
      if not p_is_owner then
        if not multitenancy.has_access(p_tenant_id, 'multitenancy.scopes.manage', array[v_scope_id], 'all')
           or not multitenancy.has_access(
             p_tenant_id,
             'multitenancy.scopes.manage',
             case when v_parent_scope_id is not null then array[v_parent_scope_id] else null end,
             'all'
           ) then
          raise exception 'FORBIDDEN' using errcode = '42501';
        end if;
      end if;

      update multitenancy.scopes
      set
        parent_scope_id = v_parent_scope_id,
        updated_at      = now()
      where id        = v_scope_id
        and tenant_id = p_tenant_id
      returning jsonb_build_object(
        'id', id,
        'parent_scope_id', parent_scope_id,
        'kind', kind,
        'key', key,
        'name', name
      ) into v_result;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'scope', v_scope_id::text, p_payload
      );
      return v_result;

    when 'scope.delete' then
      v_scope_id := (p_payload->>'scope_id')::uuid;

      if not exists (
        select 1 from multitenancy.scopes
        where id = v_scope_id and tenant_id = p_tenant_id
      ) then
        raise exception 'NOT_FOUND' using errcode = '42704';
      end if;

      if not p_is_owner and not multitenancy.has_access(
        p_tenant_id, 'multitenancy.scopes.manage', array[v_scope_id], 'all'
      ) then
        raise exception 'FORBIDDEN' using errcode = '42501';
      end if;

      if exists (
        select 1 from multitenancy.scopes
        where tenant_id = p_tenant_id and parent_scope_id = v_scope_id
      ) then
        raise exception 'CONFLICT: scope has child scopes' using errcode = '23505';
      end if;

      if exists (
        select 1 from multitenancy.role_assignments where scope_id = v_scope_id
      ) then
        raise exception 'CONFLICT: scope in use by assignments' using errcode = '23505';
      end if;

      delete from multitenancy.scopes
      where id        = v_scope_id
        and tenant_id = p_tenant_id;

      perform multitenancy._admin_audit(
        p_tenant_id, p_actor_id, p_command, 'scope', v_scope_id::text
      );
      return jsonb_build_object('deleted', true);

    else
      raise exception 'INVALID_INPUT: unknown command %', p_command using errcode = '22P02';
  end case;
end;
$$;

revoke all on function multitenancy._admin_scope(uuid, uuid, boolean, text, jsonb) from public, anon, authenticated;
grant execute on function multitenancy._admin_scope(uuid, uuid, boolean, text, jsonb) to service_role;
