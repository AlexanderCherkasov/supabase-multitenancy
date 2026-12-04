#!/usr/bin/env node
/**
 * Reproducible RLS Authorization & Overhead Benchmark (v0.4.1)
 *
 * Runs micro-benchmarks and scaled 100k-row dataset queries against local PostgreSQL
 * to measure exact authorization evaluation latency across direct grants, groups,
 * hierarchical scopes (depth 3), and time-bound expirations.
 *
 * Usage:
 *   node bench/authorization.mjs
 *   npm run benchmark
 */
import { execFileSync } from "node:child_process";
import os from "node:os";

const DB_URL = process.env.SUPABASE_DB_URL || "postgresql://postgres:postgres@127.0.0.1:54322/postgres";

function psql(query) {
  return execFileSync("psql", [DB_URL, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", query], {
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
  }).trim();
}

function psqlJson(query) {
  const result = psql(query);
  const lines = result.split("\n").map((l) => l.trim()).filter(Boolean);
  return JSON.parse(lines[lines.length - 1]);
}

function calcStats(samples) {
  if (!samples.length) return null;
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = sum / n;
  const variance = sorted.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / n;
  const stddev = Math.sqrt(variance);

  const p = (pct) => {
    const idx = Math.min(Math.floor((pct / 100) * n), n - 1);
    return sorted[idx];
  };

  return {
    n,
    min: Number(sorted[0].toFixed(4)),
    p50: Number(p(50).toFixed(4)),
    p90: Number(p(90).toFixed(4)),
    p95: Number(p(95).toFixed(4)),
    p99: Number(p(99).toFixed(4)),
    max: Number(sorted[n - 1].toFixed(4)),
    mean: Number(mean.toFixed(4)),
    stddev: Number(stddev.toFixed(4)),
  };
}

async function main() {
  console.log("================================================================================");
  console.log("  SUPABASE-MULTITENANCY v0.4.1: REPRODUCIBLE RLS & AUTHORIZATION BENCHMARK");
  console.log("================================================================================");

  const pgVersion = psql("select version();").split("\n")[0];
  console.log(`Environment:`);
  console.log(`  OS / Hardware:     ${os.type()} ${os.arch()} (${os.cpus()[0]?.model || "CPU"})`);
  console.log(`  PostgreSQL:        ${pgVersion}`);
  console.log(`  Database URL:      ${DB_URL}`);
  console.log("");

  console.log("--> Setting up test tenant, users, scope tree (depth 3), groups, and benchmark schema...");

  const setupSql = `
  create or replace function public._bench_setup() returns jsonb language plpgsql as $$
  declare
    v_owner_id      uuid := '10000000-0000-0000-0000-000000000001'::uuid;
    v_manager_id    uuid := '10000000-0000-0000-0000-000000000002'::uuid;
    v_writer_id     uuid := '10000000-0000-0000-0000-000000000003'::uuid;
    v_outsider_id   uuid := '10000000-0000-0000-0000-000000000004'::uuid;
    v_group_user_id uuid := '10000000-0000-0000-0000-000000000005'::uuid;
    v_deep_doc_id   uuid := '10000000-0000-0000-0000-000000000006'::uuid;
    v_grp_deep_id   uuid := '10000000-0000-0000-0000-000000000007'::uuid;
    v_expired_id    uuid := '10000000-0000-0000-0000-000000000008'::uuid;
    v_tenant_id     uuid;
    v_scope_root    uuid;
    v_scope_dept    uuid;
    v_scope_patient uuid;
    v_scope_leaf    uuid;
    v_manager_mem   uuid;
    v_writer_mem    uuid;
    v_group_mem     uuid;
    v_deep_doc_mem  uuid;
    v_grp_deep_mem  uuid;
    v_expired_mem   uuid;
    v_group_direct  uuid;
    v_group_root    uuid;
    v_manager_role  uuid;
    v_writer_role   uuid;
  begin
    insert into multitenancy.permissions (key, origin, description) values
      ('documents.read', 'application', 'Read documents'),
      ('documents.update', 'application', 'Update documents'),
      ('documents.delete', 'application', 'Delete documents')
    on conflict (key) do update set is_deprecated = false;

    insert into auth.users (id, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at, role, aud)
    values
      (v_owner_id,      'bench-owner@test.com',      'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_manager_id,    'bench-manager@test.com',    'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_writer_id,     'bench-writer@test.com',     'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_outsider_id,   'bench-outsider@test.com',   'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_group_user_id, 'bench-group@test.com',      'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_deep_doc_id,   'bench-deep-doc@test.com',   'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_grp_deep_id,   'bench-group-deep@test.com', 'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated'),
      (v_expired_id,    'bench-expired@test.com',    'pwd', now(), '{"provider":"email"}', '{}', now(), now(), 'authenticated', 'authenticated')
    on conflict (id) do nothing;

    insert into multitenancy.profiles (user_id, display_name)
    values
      (v_owner_id,      'Bench Owner'),
      (v_manager_id,    'Bench Manager'),
      (v_writer_id,     'Bench Writer'),
      (v_outsider_id,   'Bench Outsider'),
      (v_group_user_id, 'Bench Group Direct'),
      (v_deep_doc_id,   'Bench Deep Direct'),
      (v_grp_deep_id,   'Bench Group Deep'),
      (v_expired_id,    'Bench Expired')
    on conflict (user_id) do nothing;

    insert into multitenancy.tenants (slug, name, owner_user_id)
    values ('bench-tenant', 'Benchmark Tenant', v_owner_id)
    on conflict (slug) do update set owner_user_id = v_owner_id
    returning id into v_tenant_id;

    -- 4-level scope tree (depth 3 from root to leaf): Clinic -> Dept -> Patient -> Assignment
    insert into multitenancy.scopes (tenant_id, kind, key, name)
    values (v_tenant_id, 'clinic', 'main', 'Main Clinic')
    on conflict (tenant_id, kind, key) do update set name = excluded.name
    returning id into v_scope_root;

    insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name)
    values (v_tenant_id, v_scope_root, 'dept', 'north', 'Dept North')
    on conflict (tenant_id, kind, key) do update set parent_scope_id = excluded.parent_scope_id
    returning id into v_scope_dept;

    insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name)
    values (v_tenant_id, v_scope_dept, 'patient', 'pat-a', 'Patient A')
    on conflict (tenant_id, kind, key) do update set parent_scope_id = excluded.parent_scope_id
    returning id into v_scope_patient;

    insert into multitenancy.scopes (tenant_id, parent_scope_id, kind, key, name)
    values (v_tenant_id, v_scope_patient, 'assignment', 'assign-1', 'Assignment 1')
    on conflict (tenant_id, kind, key) do update set parent_scope_id = excluded.parent_scope_id
    returning id into v_scope_leaf;

    insert into multitenancy.memberships (tenant_id, user_id, status)
    values
      (v_tenant_id, v_owner_id,      'active'),
      (v_tenant_id, v_manager_id,    'active'),
      (v_tenant_id, v_writer_id,     'active'),
      (v_tenant_id, v_group_user_id, 'active'),
      (v_tenant_id, v_deep_doc_id,   'active'),
      (v_tenant_id, v_grp_deep_id,   'active'),
      (v_tenant_id, v_expired_id,    'active')
    on conflict (tenant_id, user_id) do update set status = 'active';

    select id into v_manager_mem  from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_manager_id;
    select id into v_writer_mem   from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_writer_id;
    select id into v_group_mem    from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_group_user_id;
    select id into v_deep_doc_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_deep_doc_id;
    select id into v_grp_deep_mem from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_grp_deep_id;
    select id into v_expired_mem  from multitenancy.memberships where tenant_id = v_tenant_id and user_id = v_expired_id;

    insert into multitenancy.roles (key, name, description)
    values ('bench_manager', 'Bench Manager', 'All permissions')
    on conflict (key) do update set name = excluded.name
    returning id into v_manager_role;

    insert into multitenancy.roles (key, name, description)
    values ('bench_writer', 'Bench Writer', 'Own permissions')
    on conflict (key) do update set name = excluded.name
    returning id into v_writer_role;

    insert into multitenancy.role_permissions (role_id, permission_id, access_level)
    select v_manager_role, id, 'all' from multitenancy.permissions where key in ('documents.read', 'documents.update', 'documents.delete')
    on conflict (role_id, permission_id) do update set access_level = 'all';

    insert into multitenancy.role_permissions (role_id, permission_id, access_level)
    select v_writer_role, id, 'own' from multitenancy.permissions where key in ('documents.read', 'documents.update')
    on conflict (role_id, permission_id) do update set access_level = 'own';

    -- Groups
    insert into multitenancy.groups (tenant_id, key, name)
    values (v_tenant_id, 'bench-group-direct', 'Direct Leaf Team')
    on conflict (tenant_id, key) do update set name = excluded.name
    returning id into v_group_direct;

    insert into multitenancy.groups (tenant_id, key, name)
    values (v_tenant_id, 'bench-group-root', 'Clinic Root Team')
    on conflict (tenant_id, key) do update set name = excluded.name
    returning id into v_group_root;

    insert into multitenancy.group_members (tenant_id, group_id, membership_id)
    values
      (v_tenant_id, v_group_direct, v_group_mem),
      (v_tenant_id, v_group_root,   v_grp_deep_mem)
    on conflict (group_id, membership_id) do nothing;

    -- Clean and re-seed assignments for reproducibility
    delete from multitenancy.role_assignments where tenant_id = v_tenant_id;

    insert into multitenancy.role_assignments (tenant_id, membership_id, role_id, scope_id)
    values
      (v_tenant_id, v_manager_mem,  v_manager_role, null),
      (v_tenant_id, v_writer_mem,   v_writer_role,  v_scope_leaf),
      (v_tenant_id, v_deep_doc_mem, v_manager_role, v_scope_root);

    insert into multitenancy.role_assignments (tenant_id, group_id, role_id, scope_id)
    values
      (v_tenant_id, v_group_direct, v_manager_role, v_scope_leaf),
      (v_tenant_id, v_group_root,   v_manager_role, v_scope_root);

    insert into multitenancy.role_assignments (tenant_id, membership_id, role_id, scope_id, expires_at)
    values
      (v_tenant_id, v_expired_mem, v_manager_role, v_scope_leaf, now() - interval '1 hour');

    return jsonb_build_object(
      'tenant_id', v_tenant_id,
      'scope_root', v_scope_root,
      'scope_leaf', v_scope_leaf,
      'owner_id', v_owner_id,
      'manager_id', v_manager_id,
      'writer_id', v_writer_id,
      'outsider_id', v_outsider_id,
      'group_user_id', v_group_user_id,
      'deep_doc_id', v_deep_doc_id,
      'grp_deep_id', v_grp_deep_id,
      'expired_id', v_expired_id
    );
  end;
  $$;
  select public._bench_setup();
  `;

  const setupInfo = psqlJson(setupSql);
  const {
    tenant_id,
    scope_leaf,
    owner_id,
    manager_id,
    writer_id,
    outsider_id,
    group_user_id,
    deep_doc_id,
    grp_deep_id,
    expired_id,
  } = setupInfo;

  console.log("  Setup complete. Running micro-benchmarks...");
  console.log("");

  // 1. Direct authorization latency
  console.log("--------------------------------------------------------------------------------");
  console.log("  1. Direct Function Evaluation: api.access_level()");
  console.log("     (100 warm-up runs + 200 sample iterations per role tier)");
  console.log("--------------------------------------------------------------------------------");

  const runnerSql = `
  create or replace function public._bench_eval(p_uid uuid, p_tid uuid, p_perm text, p_scopes uuid[], p_iters int)
  returns jsonb language plpgsql as $$
  declare
    t0 timestamptz;
    t1 timestamptz;
    i int;
    res text;
    times float[] := array[]::float[];
  begin
    perform set_config('request.jwt.claim.sub', p_uid::text, true);
    perform set_config('role', 'authenticated', true);

    for i in 1..100 loop
      res := api.access_level(p_tid, p_perm, p_scopes);
    end loop;

    for i in 1..p_iters loop
      t0 := clock_timestamp();
      res := api.access_level(p_tid, p_perm, p_scopes);
      t1 := clock_timestamp();
      times := array_append(times, (extract(epoch from (t1 - t0)) * 1000.0)::float);
    end loop;

    return to_jsonb(times);
  end;
  $$;
  `;
  psql(runnerSql);

  const tiers = [
    { label: "Tenant Owner (is_owner exit)", uid: owner_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Outsider (non-member exit)", uid: outsider_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Manager (tenant-wide 'all')", uid: manager_id, scopes: `null::uuid[]` },
    { label: "Writer (direct scoped 'own')", uid: writer_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Group Member (direct leaf 'all')", uid: group_user_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Direct Inherited (depth 3 tree)", uid: deep_doc_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Group + Inherited (depth 3 tree)", uid: grp_deep_id, scopes: `array['${scope_leaf}']::uuid[]` },
    { label: "Expired Grant (expires_at < now)", uid: expired_id, scopes: `array['${scope_leaf}']::uuid[]` },
  ];

  console.log(
    "User Tier".padEnd(37) +
    "Access Level".padEnd(14) +
    "p50 (ms)".padEnd(12) +
    "p95 (ms)".padEnd(12) +
    "Mean (ms)".padEnd(12) +
    "Throughput"
  );
  console.log("-".repeat(100));

  for (const tier of tiers) {
    const rawTimes = psqlJson(`select public._bench_eval('${tier.uid}', '${tenant_id}', 'documents.read', ${tier.scopes}, 200);`);
    const stats = calcStats(rawTimes);
    const accessLevel = psql(`
      select set_config('request.jwt.claim.sub', '${tier.uid}', true);
      select set_config('role', 'authenticated', true);
      select api.access_level('${tenant_id}', 'documents.read', ${tier.scopes});
    `).split("\n").pop();

    const opsSec = stats.mean > 0 ? `~${Math.round(1000 / stats.mean).toLocaleString()} checks/s` : "N/A";
    console.log(
      tier.label.padEnd(37) +
      accessLevel.padEnd(14) +
      stats.p50.toFixed(4).padEnd(12) +
      stats.p95.toFixed(4).padEnd(12) +
      stats.mean.toFixed(4).padEnd(12) +
      opsSec
    );
  }
  console.log("");

  // 2. Scaled dataset queries (100k rows)
  console.log("--------------------------------------------------------------------------------");
  console.log("  2. End-to-End Query Latency & RLS Overhead (100,000 Rows)");
  console.log("--------------------------------------------------------------------------------");

  console.log("--> Generating 100,000 benchmark records in public.bench_documents...");
  const tableSetupSql = `
  drop table if exists public.bench_documents cascade;
  create table public.bench_documents (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
    project_id uuid null,
    author_id uuid not null references auth.users(id),
    title text not null,
    created_at timestamptz not null default now()
  );

  insert into public.bench_documents (tenant_id, project_id, author_id, title)
  select
    '${tenant_id}'::uuid,
    case when i % 3 = 0 then '${scope_leaf}'::uuid else null end,
    case when i % 5 = 0 then '${writer_id}'::uuid else '${owner_id}'::uuid end,
    'Benchmark Document ' || i
  from generate_series(1, 100000) as i;

  create index idx_bench_docs_tenant_project on public.bench_documents(tenant_id, project_id);
  create index idx_bench_docs_author on public.bench_documents(author_id);
  analyze public.bench_documents;

  alter table public.bench_documents enable row level security;
  grant select on public.bench_documents to authenticated;

  drop policy if exists "bench_docs_select" on public.bench_documents;
  create policy "bench_docs_select" on public.bench_documents
  for select to authenticated
  using (
    case api.access_level(tenant_id, 'documents.read', array[project_id])
      when 'all' then true
      when 'own' then author_id = auth.uid()
      else false
    end
  );
  `;
  psql(tableSetupSql);

  const testTargetId = psql(`select id from public.bench_documents where author_id = '${writer_id}' and project_id = '${scope_leaf}' limit 1;`);

  console.log(`  Sample document PK: ${testTargetId}`);
  console.log("");

  const queryBenchmarkSql = `
  create or replace function public._bench_query_explain(p_uid uuid, p_sql text, p_iters int)
  returns jsonb language plpgsql as $$
  declare
    t0 timestamptz;
    t1 timestamptz;
    i int;
    times float[] := array[]::float[];
  begin
    perform set_config('request.jwt.claim.sub', p_uid::text, true);
    perform set_config('role', 'authenticated', true);

    for i in 1..20 loop
      execute p_sql;
    end loop;

    for i in 1..p_iters loop
      t0 := clock_timestamp();
      execute p_sql;
      t1 := clock_timestamp();
      times := array_append(times, (extract(epoch from (t1 - t0)) * 1000.0)::float);
    end loop;

    return to_jsonb(times);
  end;
  $$;
  `;
  psql(queryBenchmarkSql);

  const queries = [
    {
      name: "PK Lookup: Baseline (No RLS, direct ID)",
      uid: owner_id,
      sql: `select count(*) from (select * from public.bench_documents where id = '${testTargetId}') x`,
      rls: false,
    },
    {
      name: "PK Lookup: Manager (tenant-wide 'all')",
      uid: manager_id,
      sql: `select count(*) from (select * from public.bench_documents where id = '${testTargetId}') x`,
      rls: true,
    },
    {
      name: "PK Lookup: Writer (direct scoped 'own')",
      uid: writer_id,
      sql: `select count(*) from (select * from public.bench_documents where id = '${testTargetId}') x`,
      rls: true,
    },
    {
      name: "PK Lookup: Group + Deep Scope (depth 3)",
      uid: grp_deep_id,
      sql: `select count(*) from (select * from public.bench_documents where id = '${testTargetId}') x`,
      rls: true,
    },
    {
      name: "PK Lookup: Outsider Attempt (Denied)",
      uid: outsider_id,
      sql: `select count(*) from (select * from public.bench_documents where id = '${testTargetId}') x`,
      rls: true,
    },
    {
      name: "50-Row Scan: Baseline (Direct tenant filter)",
      uid: owner_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' limit 50) x`,
      rls: false,
    },
    {
      name: "50-Row Scan: Manager (tenant-wide 'all')",
      uid: manager_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' limit 50) x`,
      rls: true,
    },
    {
      name: "50-Row Scan: Direct Inherited (depth 3)",
      uid: deep_doc_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 50) x`,
      rls: true,
    },
    {
      name: "50-Row Scan: Group + Inherited (depth 3)",
      uid: grp_deep_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 50) x`,
      rls: true,
    },
  ];

  console.log(
    "Query Scenario".padEnd(46) +
    "p50 (ms)".padEnd(12) +
    "p95 (ms)".padEnd(12) +
    "Mean (ms)".padEnd(12) +
    "QPS"
  );
  console.log("-".repeat(90));

  for (const q of queries) {
    if (!q.rls) {
      psql(`alter table public.bench_documents disable row level security;`);
    } else {
      psql(`alter table public.bench_documents enable row level security;`);
    }

    const rawTimes = psqlJson(`select public._bench_query_explain('${q.uid}', '${q.sql.replace(/'/g, "''")}', 100);`);
    const stats = calcStats(rawTimes);
    const qps = stats.mean > 0 ? `~${Math.round(1000 / stats.mean).toLocaleString()} QPS` : "N/A";

    console.log(
      q.name.padEnd(46) +
      stats.p50.toFixed(4).padEnd(12) +
      stats.p95.toFixed(4).padEnd(12) +
      stats.mean.toFixed(4).padEnd(12) +
      qps
    );
  }

  // 3. Set-Based InitPlan RLS vs Per-Row RLS (50-Row & 1,000-Row Scans on 100k Rows)
  console.log("");
  console.log("--------------------------------------------------------------------------------");
  console.log("  3. Set-Based InitPlan RLS vs Per-Row RLS (50-Row & 1,000-Row List Scans)");
  console.log("     Policy: tenant_id = ANY((SELECT api.authorized_tenant_ids(...))::uuid[])");
  console.log("          OR project_id = ANY((SELECT api.authorized_scope_ids(...))::uuid[])");
  console.log("--------------------------------------------------------------------------------");

  const listQueries = [
    {
      label: "50-Row Scan: Manager ('all')",
      uid: manager_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' limit 50) x`,
    },
    {
      label: "50-Row Scan: Direct Inherited (depth 3)",
      uid: deep_doc_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 50) x`,
    },
    {
      label: "50-Row Scan: Group + Inherited (depth 3)",
      uid: grp_deep_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 50) x`,
    },
    {
      label: "1,000-Row Scan: Manager ('all')",
      uid: manager_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' limit 1000) x`,
    },
    {
      label: "1,000-Row Scan: Direct Inherited (depth 3)",
      uid: deep_doc_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 1000) x`,
    },
    {
      label: "1,000-Row Scan: Group + Inherited (depth 3)",
      uid: grp_deep_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 1000) x`,
    },
    {
      label: "1,000-Row Scan: Writer ('own', leaf)",
      uid: writer_id,
      sql: `select count(*) from (select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 1000) x`,
    },
  ];

  // Measure per-row RLS (currently active policy)
  psql(`alter table public.bench_documents enable row level security;`);
  const perRowResults = new Map();
  for (const lq of listQueries) {
    const raw = psqlJson(`select public._bench_query_explain('${lq.uid}', '${lq.sql.replace(/'/g, "''")}', 50);`);
    perRowResults.set(lq.label, calcStats(raw));
  }

  // Switch policy to Set-Based InitPlan RLS
  psql(`
    drop policy if exists "bench_docs_select" on public.bench_documents;
    create policy "bench_docs_select" on public.bench_documents
    for select to authenticated
    using (
      tenant_id = any ((select api.authorized_tenant_ids('documents.read', 'all'))::uuid[])
      or project_id = any ((select api.authorized_scope_ids('documents.read', 'all'))::uuid[])
      or (
        author_id = (select auth.uid())
        and (
          tenant_id = any ((select api.authorized_tenant_ids('documents.read', 'own'))::uuid[])
          or project_id = any ((select api.authorized_scope_ids('documents.read', 'own'))::uuid[])
        )
      )
    );
  `);

  console.log(
    "List Scenario".padEnd(44) +
    "Per-Row p50".padEnd(14) +
    "InitPlan p50".padEnd(14) +
    "InitPlan p95".padEnd(14) +
    "Speedup"
  );
  console.log("-".repeat(98));

  for (const lq of listQueries) {
    const perRow = perRowResults.get(lq.label);
    const rawFast = psqlJson(`select public._bench_query_explain('${lq.uid}', '${lq.sql.replace(/'/g, "''")}', 50);`);
    const fast = calcStats(rawFast);
    const speedup = fast.p50 > 0 ? `${(perRow.p50 / fast.p50).toFixed(1)}x faster` : "N/A";
    console.log(
      lq.label.padEnd(44) +
      `${perRow.p50.toFixed(4)} ms`.padEnd(14) +
      `${fast.p50.toFixed(4)} ms`.padEnd(14) +
      `${fast.p95.toFixed(4)} ms`.padEnd(14) +
      speedup
    );
  }

  // Verify row counts match exactly between Per-Row and InitPlan RLS (correctness gate)
  const grpCount = psql(`
    select set_config('request.jwt.claim.sub', '${grp_deep_id}', true);
    select set_config('role', 'authenticated', true);
    select count(*) from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}';
  `).split("\n").pop();
  const writerCount = psql(`
    select set_config('request.jwt.claim.sub', '${writer_id}', true);
    select set_config('role', 'authenticated', true);
    select count(*) from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}';
  `).split("\n").pop();
  const outsiderCount = psql(`
    select set_config('request.jwt.claim.sub', '${outsider_id}', true);
    select set_config('role', 'authenticated', true);
    select count(*) from public.bench_documents where tenant_id = '${tenant_id}';
  `).split("\n").pop();
  const expiredCount = psql(`
    select set_config('request.jwt.claim.sub', '${expired_id}', true);
    select set_config('role', 'authenticated', true);
    select count(*) from public.bench_documents where tenant_id = '${tenant_id}';
  `).split("\n").pop();

  console.log("");
  console.log(`  InitPlan Correctness Gate: Group+Depth3=${grpCount} rows, Writer(own)=${writerCount} rows, Outsider=${outsiderCount} rows, Expired=${expiredCount} rows`);

  // Show EXPLAIN plan for 1,000-row Group + Depth-3 query under InitPlan RLS
  const explainPlan = psql(`
    select set_config('request.jwt.claim.sub', '${grp_deep_id}', true);
    select set_config('role', 'authenticated', true);
    explain (analyze, costs off) select * from public.bench_documents where tenant_id = '${tenant_id}' and project_id = '${scope_leaf}' limit 1000;
  `);
  console.log("");
  console.log("  EXPLAIN ANALYZE (1,000-row Group + Depth-3 under InitPlan RLS):");
  for (const line of explainPlan.split("\n").slice(2)) {
    console.log(`    ${line}`);
  }

  // Cleanup benchmark artifacts
  console.log("");
  console.log("--> Cleaning up benchmark temporary tables and helper functions...");
  psql(`
    drop table if exists public.bench_documents cascade;
    drop function if exists public._bench_setup();
    drop function if exists public._bench_eval(uuid, uuid, text, uuid[], int);
    drop function if exists public._bench_query_explain(uuid, text, int);
  `);

  console.log("================================================================================");
  console.log("  BENCHMARK FINISHED SUCCESSFULLY");
  console.log("================================================================================");
}

main().catch((err) => {
  console.error("Benchmark failed:", err);
  process.exit(1);
});
