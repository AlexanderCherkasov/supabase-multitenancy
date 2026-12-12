-- 004_invitations.sql
-- supabase-multitenancy v0.4.0 — Invitations with one-time tokens & scoped inviter isolation
-- Purpose: Full lifecycle — expiry, revoke, resend, email-match, atomic accept, time-bound grants.
-- Security: 256-bit entropy, URL-safe base64url, SHA-256 hash only, raw token once.
-- Dependencies: 003_rbac

create table if not exists multitenancy.invitations (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
  email text not null,               -- as typed
  email_normalized text not null,    -- lower(trim(email))
  token_hash text not null,          -- SHA-256 hex retained for terminal-state lookup
  expires_at timestamptz not null,
  revoked_at timestamptz,
  accepted_at timestamptz,
  accepted_by_user_id uuid references auth.users(id) on delete set null,
  inviter_user_id uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_invitations_tenant_email on multitenancy.invitations(tenant_id, email_normalized);
create unique index if not exists uq_invitations_hash on multitenancy.invitations(token_hash);
-- One active invitation per (tenant, normalized_email, inviter) so independent scoped managers
-- (e.g. Doctor A and Doctor B) can invite the same person to disjoint scopes without collision or leak.
do $$
begin
  if exists (
    select 1 from pg_indexes
    where schemaname = 'multitenancy'
      and tablename = 'invitations'
      and indexname = 'uq_invitations_active_per_email'
      and indexdef not ilike '%inviter_user_id%'
  ) then
    drop index multitenancy.uq_invitations_active_per_email;
  end if;
end $$;
create unique index if not exists uq_invitations_active_per_email
  on multitenancy.invitations(
    tenant_id,
    email_normalized,
    coalesce(inviter_user_id, '00000000-0000-0000-0000-000000000000'::uuid)
  )
  where revoked_at is null and accepted_at is null;
drop trigger if exists trg_invitations_touch on multitenancy.invitations;
create trigger trg_invitations_touch before update on multitenancy.invitations
  for each row execute function multitenancy.touch_updated_at();

-- Grants that will be applied on accept (additive, never removes existing)
create table if not exists multitenancy.invitation_grants (
  id uuid primary key default gen_random_uuid(),
  invitation_id uuid not null references multitenancy.invitations(id) on delete cascade,
  role_id uuid not null references multitenancy.roles(id) on delete cascade,
  scope_id uuid references multitenancy.scopes(id) on delete cascade,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  unique(invitation_id, role_id, scope_id)
);
-- Idempotent upgrade from v0.3.0 where invitation_grants had no expires_at column
alter table multitenancy.invitation_grants add column if not exists expires_at timestamptz;
create unique index if not exists uq_invitation_grants_tenant_wide
  on multitenancy.invitation_grants(invitation_id, role_id) where scope_id is null;
create index if not exists idx_invitation_grants_invitation on multitenancy.invitation_grants(invitation_id);

-- Ensure invitation grants cannot reference roles or scopes from foreign tenants.
create or replace function multitenancy.enforce_invitation_grant_tenant()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant_id uuid;
  v_role_tenant_id uuid;
  v_scope_tenant_id uuid;
begin
  select tenant_id into v_tenant_id
  from multitenancy.invitations
  where id = new.invitation_id;

  select tenant_id into v_role_tenant_id
  from multitenancy.roles
  where id = new.role_id;

  if v_tenant_id is null or (v_role_tenant_id is not null and v_role_tenant_id <> v_tenant_id) then
    raise exception 'role is restricted to another tenant' using errcode = '23503';
  end if;

  if new.scope_id is not null then
    select tenant_id into v_scope_tenant_id
    from multitenancy.scopes
    where id = new.scope_id;

    if v_scope_tenant_id is null or v_scope_tenant_id <> v_tenant_id then
      raise exception 'scope must belong to invitation tenant' using errcode = '23503';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_invitation_grants_tenant_check on multitenancy.invitation_grants;
create trigger trg_invitation_grants_tenant_check
  before insert or update on multitenancy.invitation_grants
  for each row execute function multitenancy.enforce_invitation_grant_tenant();

