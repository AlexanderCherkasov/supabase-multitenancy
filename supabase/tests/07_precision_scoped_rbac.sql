-- 07_precision_scoped_rbac.sql — v0.4.0 groups, hierarchical scopes, expires_at, scoped isolation
begin;
select plan(34);

-- 1. Schema, RLS, and API boundary checks for v0.4.0
select has_table('multitenancy', 'scope_ancestors', 'scope_ancestors closure table exists');
select has_table('multitenancy', 'groups', 'groups table exists');
select has_table('multitenancy', 'group_members', 'group_members table exists');
select has_column('multitenancy', 'scopes', 'parent_scope_id', 'scopes has parent_scope_id');
select has_column('multitenancy', 'role_assignments', 'group_id', 'role_assignments has group_id');
select has_column('multitenancy', 'role_assignments', 'expires_at', 'role_assignments has expires_at');
select has_column('multitenancy', 'group_members', 'expires_at', 'group_members has expires_at');
select has_column('multitenancy', 'invitation_grants', 'expires_at', 'invitation_grants has expires_at');

select ok((select relrowsecurity from pg_class where relname='scope_ancestors' and relnamespace='multitenancy'::regnamespace), 'scope_ancestors RLS enabled');
select ok((select relrowsecurity from pg_class where relname='groups' and relnamespace='multitenancy'::regnamespace), 'groups RLS enabled');
select ok((select relrowsecurity from pg_class where relname='group_members' and relnamespace='multitenancy'::regnamespace), 'group_members RLS enabled');

select has_function('api', 'access_level_any', array['uuid','text','uuid[]'], 'api.access_level_any exists');
select has_function('api', 'has_access_any', array['uuid','text','uuid[]','text'], 'api.has_access_any exists');
select has_function('api', 'authorized_tenant_ids', array['text','text'], 'api.authorized_tenant_ids exists');
select has_function('api', 'authorized_scope_ids', array['text','text','uuid'], 'api.authorized_scope_ids exists');
select ok(
  exists (select 1 from multitenancy.permissions where key = 'multitenancy.scopes.read' and origin = 'package'),
  'multitenancy.scopes.read package permission exists'
);
select ok(
  exists (select 1 from multitenancy.permissions where key = 'multitenancy.groups.manage' and origin = 'package'),
  'multitenancy.groups.manage package permission exists'
);

-- 2. Live behavioral verification with two isolated doctors, hierarchy, groups, and expires_at
do $$
declare
  v_owner_id    uuid := '90000000-0000-0000-0000-000000000001'::uuid;
  v_doc1_id     uuid := '90000000-0000-0000-0000-000000000002'::uuid;
  v_doc2_id     uuid := '90000000-0000-0000-0000-000000000003'::uuid;
  v_teammate_id uuid := '90000000-0000-0000-0000-000000000004'::uuid;
  v_temp_id     uuid := '90000000-0000-0000-0000-000000000005'::uuid;
  v_tenant_id   uuid;
  v_dept_n      uuid;
  v_dept_s      uuid;
  v_pat_a       uuid;
  v_assign_a1   uuid;
  v_pat_d       uuid;
  v_doc1_mem    uuid;
  v_doc2_mem    uuid;
  v_team_mem    uuid;
  v_temp_mem    uuid;
  v_group_n     uuid;
  v_role_id     uuid;
  v_perm_id     uuid;
begin
  insert into auth.users (id, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at, role, aud)
  values
    (v_owner_id,    'pgtap-owner@test.local', 'x', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
    (v_doc1_id,     'pgtap-doc1@test.local',  'x', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
    (v_doc2_id,     'pgtap-doc2@test.local',  'x', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
    (v_teammate_id, 'pgtap-team@test.local',  'x', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
    (v_temp_id,     'pgtap-temp@test.local',  'x', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated')
  on conflict (id) do nothing;

  insert into multitenancy.permissions (key, origin, description)
  values ('pgtap_cases.read', 'application', 'Read cases')
  on conflict (key) do update set is_deprecated = false
  returning id into v_perm_id;

  insert into multitenancy.roles (key, name, description)
  values ('pgtap_clinician', 'pgTAP Clinician', 'Scoped clinician role')
  on conflict (key) do update set name = excluded.name
  returning id into v_role_id;

  insert into multitenancy.role_permissions (role_id, permission_id, access_level)
  values (v_role_id, v_perm_id, 'all')
  on conflict (role_id, permission_id) do update set access_level = 'all';

  insert into multitenancy.tenants (slug, name, owner_user_id)
  values ('pgtap-clinic-v04', 'pgTAP Clinic v0.4', v_owner_id)
  returning id into v_tenant_id;

  insert into multitenancy.memberships (tenant_id, user_id, status) values
    (v_tenant_id, v_owner_id, 'active'),
    (v_tenant_id, v_doc1_id, 'active'),
    (v_tenant_id, v_doc2_id, 'active'),
    (v_tenant_id, v_teammate_id, 'active'),
    (v_tenant_id, v_temp_id, 'active');

  select id into v_doc1_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_doc1_id;
  select id into v_doc2_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_doc2_id;
  select id into v_team_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_teammate_id;
  select id into v_temp_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_temp_id;

  -- Scope tree: Dept North -> Patient A -> Assignment A1; Dept South -> Patient D
  insert into multitenancy.scopes (tenant_id, kind, key, name) values (v_tenant_id, 'dept', 'north', 'Dept North') returning id into v_dept_n;
  insert into multitenancy.scopes (tenant_id, kind, key, name) values (v_tenant_id, 'dept', 'south', 'Dept South') returning id into v_dept_s;
  insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name) values (v_tenant_id, v_dept_n, 'patient', 'pat-a', 'Patient A') returning id into v_pat_a;
  insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name) values (v_tenant_id, v_pat_a, 'assignment', 'assign-a1', 'Assignment A1') returning id into v_assign_a1;
  insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name) values (v_tenant_id, v_dept_s, 'patient', 'pat-d', 'Patient D') returning id into v_pat_d;

  -- Direct grant: Doc1 -> Patient A; Doc2 -> Patient D
  insert into multitenancy.role_assignments (tenant_id, membership_id, role_id, scope_id) values
    (v_tenant_id, v_doc1_mem, v_role_id, v_pat_a),
    (v_tenant_id, v_doc2_mem, v_role_id, v_pat_d);

  -- Group grant: Team North -> Dept North (teammate inherits Dept North -> Patient A -> Assignment A1)
  insert into multitenancy.groups (tenant_id, key, name) values (v_tenant_id, 'team-north', 'Team North') returning id into v_group_n;
  insert into multitenancy.group_members (tenant_id, group_id, membership_id) values (v_tenant_id, v_group_n, v_team_mem);
  insert into multitenancy.role_assignments (tenant_id, group_id, role_id, scope_id) values (v_tenant_id, v_group_n, v_role_id, v_dept_n);

  -- Expired direct grant for temp user on Patient A
  insert into multitenancy.role_assignments (tenant_id, membership_id, role_id, scope_id, expires_at)
  values (v_tenant_id, v_temp_mem, v_role_id, v_pat_a, now() - interval '5 minutes');

  -- Stash IDs in session config for assertions below
  perform set_config('pgtap.tenant_id', v_tenant_id::text, true);
  perform set_config('pgtap.dept_n', v_dept_n::text, true);
  perform set_config('pgtap.dept_s', v_dept_s::text, true);
  perform set_config('pgtap.pat_a', v_pat_a::text, true);
  perform set_config('pgtap.assign_a1', v_assign_a1::text, true);
  perform set_config('pgtap.pat_d', v_pat_d::text, true);
  perform set_config('pgtap.doc1_id', v_doc1_id::text, true);
  perform set_config('pgtap.doc2_id', v_doc2_id::text, true);
  perform set_config('pgtap.team_id', v_teammate_id::text, true);
  perform set_config('pgtap.temp_id', v_temp_id::text, true);
  perform set_config('pgtap.group_n', v_group_n::text, true);
  perform set_config('pgtap.team_mem', v_team_mem::text, true);
end $$;

-- Closure table depths populated automatically
select is(
  (select depth from multitenancy.scope_ancestors
   where ancestor_id = current_setting('pgtap.dept_n')::uuid
     and descendant_id = current_setting('pgtap.assign_a1')::uuid),
  2,
  'scope_ancestors computes depth=2 for Dept North -> Assignment A1'
);

-- Doctor 1 inherits Patient A -> Assignment A1, denied Patient D and Dept North
select set_config('request.jwt.claim.sub', current_setting('pgtap.doc1_id'), true) is not null;
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.assign_a1')::uuid]),
  'all',
  'Doctor 1 inherits access from Patient A to child Assignment A1'
);
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.pat_d')::uuid]),
  'none',
  'Doctor 1 is denied Doctor 2 Patient D'
);
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.dept_n')::uuid]),
  'none',
  'Inheritance is strictly top-down (Patient A grant does NOT grant parent Dept North)'
);
select is(
  api.access_level_any(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.pat_a')::uuid, current_setting('pgtap.pat_d')::uuid]),
  'all',
  'access_level_any grants OR access when at least one scope matches'
);
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.pat_a')::uuid, current_setting('pgtap.pat_d')::uuid]),
  'none',
  'access_level enforces AND intersection across multiple scopes'
);
select is(
  jsonb_array_length((api.context(current_setting('pgtap.tenant_id')::uuid, 'scopes', 50))->'data'),
  2,
  'Doctor 1 context(scopes) sees ONLY Patient A and Assignment A1 (2 scopes, never Dept South / Patient D)'
);
select is(
  api.authorized_tenant_ids('pgtap_cases.read', 'all'),
  '{}'::uuid[],
  'Scoped Doctor 1 gets empty authorized_tenant_ids'
);
select ok(
  api.authorized_scope_ids('pgtap_cases.read', 'all') @> array[current_setting('pgtap.pat_a')::uuid, current_setting('pgtap.assign_a1')::uuid]
  and not (api.authorized_scope_ids('pgtap_cases.read', 'all') @> array[current_setting('pgtap.pat_d')::uuid]),
  'Doctor 1 authorized_scope_ids contains Patient A + Assignment A1 and excludes Patient D'
);

-- Group member inherits Dept North -> Patient A -> Assignment A1
select set_config('request.jwt.claim.sub', current_setting('pgtap.team_id'), true) is not null;
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.assign_a1')::uuid]),
  'all',
  'Group member inherits access across 2 levels via group grant on Dept North'
);
select ok(
  api.authorized_scope_ids('pgtap_cases.read', 'all') @> array[current_setting('pgtap.dept_n')::uuid, current_setting('pgtap.pat_a')::uuid, current_setting('pgtap.assign_a1')::uuid]
  and not (api.authorized_scope_ids('pgtap_cases.read', 'all') @> array[current_setting('pgtap.pat_d')::uuid]),
  'Group member authorized_scope_ids expands Dept North -> Patient A -> Assignment A1 and excludes Patient D'
);

-- Expired group membership denies immediately, then restore for move test
update multitenancy.group_members
set expires_at = now() - interval '1 minute'
where group_id = current_setting('pgtap.group_n')::uuid
  and membership_id = current_setting('pgtap.team_mem')::uuid;

select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.assign_a1')::uuid]),
  'none',
  'Expired group_members.expires_at revokes group-inherited access immediately'
);

update multitenancy.group_members
set expires_at = null
where group_id = current_setting('pgtap.group_n')::uuid
  and membership_id = current_setting('pgtap.team_mem')::uuid;

-- Expired grant denied immediately
select set_config('request.jwt.claim.sub', current_setting('pgtap.temp_id'), true) is not null;
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.pat_a')::uuid]),
  'none',
  'Expired role_assignment returns none immediately'
);
select is(
  api.authorized_scope_ids('pgtap_cases.read', 'own'),
  '{}'::uuid[],
  'Expired role_assignment returns empty authorized_scope_ids'
);

-- Cycle detection on scope move
select throws_like(
  format(
    'update multitenancy.scopes set parent_scope_id = %L where id = %L',
    current_setting('pgtap.assign_a1'),
    current_setting('pgtap.dept_n')
  ),
  '%SCOPE_CYCLE%',
  'Moving ancestor scope under its own descendant raises SCOPE_CYCLE'
);

-- Moving Patient A under Dept South atomically updates scope_ancestors (Team North loses access)
select lives_ok(
  format(
    'update multitenancy.scopes set parent_scope_id = %L where id = %L',
    current_setting('pgtap.dept_s'),
    current_setting('pgtap.pat_a')
  ),
  'Moving Patient A under Dept South succeeds'
);
select set_config('request.jwt.claim.sub', current_setting('pgtap.team_id'), true) is not null;
select is(
  api.access_level(current_setting('pgtap.tenant_id')::uuid, 'pgtap_cases.read', array[current_setting('pgtap.assign_a1')::uuid]),
  'none',
  'After moving Patient A to Dept South, Team North loses inherited access to Assignment A1'
);

select * from finish();
rollback;
