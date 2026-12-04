# supabase-multitenancy

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![AI Agent Guide](https://img.shields.io/badge/AI%20Agent-Design%20Guide-purple.svg)](AGENT_GUIDE.md)

A SQL-first multi-tenancy and RBAC foundation for **Supabase**. The database is the source of truth: tenant namespaces, typed scopes, memberships, DBA-managed global and tenant-specific role profiles, `own|all` RLS authorization, invitations, audit logging, and paginated RPCs.

> 🤖 **Building with AI Agents?** See [`AGENT_GUIDE.md`](AGENT_GUIDE.md) for deterministic prompt rules, schema patterns, and canonical RLS templates for LLM assistants (Antigravity, Cursor, Claude Code, Copilot).

- **Private package schema**: Tables and implementation live in private `multitenancy`; browser RPCs and RLS helpers are exposed through the thin `api` schema.
- **SQL-First & Safe**: Roles and permissions are DBA-managed migration data. Tenant admins cannot elevate privileges.
- **`own` vs `all` Access Contract**: Express fine-grained authorization (read own rows vs read all tenant rows) with single-line SQL predicates.
- **Full SDK Support**: Typed TypeScript and Python SDKs for user-session operations and UI permission checks (`can()`).

---

## 📦 Quick Installation

### 1. Database Package (SQL Migration)

Create a new Supabase migration and paste the contents of [`sql/install.sql`](sql/install.sql):

```bash
supabase migration new install_multitenancy
# Copy sql/install.sql into supabase/migrations/<timestamp>_install_multitenancy.sql
supabase db push
```

### 2. Client SDKs

Install directly from GitHub or vendor into your project:

```bash
# TypeScript / JavaScript (via GitHub)
npm install github:AlexanderCherkasov/supabase-multitenancy @supabase/supabase-js

# Python (via GitHub)
pip install "git+https://github.com/AlexanderCherkasov/supabase-multitenancy.git#subdirectory=python"
```

---

## 🛠️ Step-by-Step Practical Guide

### Step 1: Declare Permissions (DBA Migration)

Permissions are global capabilities defined by database migrations.

```sql
insert into multitenancy.permissions (key, description) values
  ('documents.read',   'Read documents in tenant or scope'),
  ('documents.create', 'Create new documents'),
  ('documents.update', 'Edit documents'),
  ('documents.delete', 'Delete documents')
on conflict (key) do update set description = excluded.description;
```

---

### Step 2: Define Roles with `own` vs `all` Access Levels

Roles map permissions to access levels:
- **`own`**: User can only access rows they authored (`author_id = auth.uid()`).
- **`all`**: User can access all rows across the tenant or assigned scope.

```sql
do $$
declare
  v_viewer uuid;
  v_editor uuid;
  v_manager uuid;
begin
  -- 1. Viewer: Can view only their own documents
  -- Omitting tenant_id makes a global role available in every tenant.
  insert into multitenancy.roles (key, name, description)
  values ('viewer', 'Viewer', 'Read own documents')
  returning id into v_viewer;

  insert into multitenancy.role_permissions (role_id, permission_id, access_level)
  select v_viewer, id, 'own'
  from multitenancy.permissions where key = 'documents.read';

  -- 2. Editor: Can read and edit their own documents
  insert into multitenancy.roles (key, name, description)
  values ('editor', 'Editor', 'Create and edit own documents')
  returning id into v_editor;

  insert into multitenancy.role_permissions (role_id, permission_id, access_level)
  select v_editor, id, 'own'
  from multitenancy.permissions where key in ('documents.read', 'documents.create', 'documents.update');

  -- 3. Manager: Can read, edit, and delete ALL documents in the tenant or scope
  insert into multitenancy.roles (key, name, description)
  values ('manager', 'Manager', 'Manage all documents and delete')
  returning id into v_manager;

  insert into multitenancy.role_permissions (role_id, permission_id, access_level)
  select v_manager, id, 'all'
  from multitenancy.permissions where key in ('documents.read', 'documents.create', 'documents.update', 'documents.delete');
end $$;
```

`tenant_id` is deliberately omitted above: these are global roles. A rare
tenant-specific role is also DBA migration data, never a tenant-admin action:
set its `tenant_id` and give it a distinct application-wide key, for example
`acme_compliance_reviewer`. It is assignable only in that tenant and appears
alongside global roles in `roles.list(tenantId)`.

---

### Step 3: Create Application Table & Attach RLS

Create your business table with `tenant_id`, optional `project_id` (scope), and `author_id`.

```sql
create table public.documents (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references multitenancy.tenants(id) on delete cascade,
  project_id uuid null,
  author_id uuid not null default auth.uid() references auth.users(id),
  title text not null,
  content text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint fk_documents_scope foreign key (tenant_id, project_id)
    references multitenancy.scopes(tenant_id, id)
    on delete restrict
);

-- Protect BOTH tenant_id and project_id from being altered on update
create trigger trg_documents_protect
  before update on public.documents
  for each row execute function api.enforce_protected_keys_immutable('tenant_id', 'project_id');

-- Enable RLS
alter table public.documents enable row level security;
```

---

### Step 4: Write Clean RLS Policies

> 💡 **Nullable Scopes (`project_id NULL`)**:  
> If your table allows unscoped tenant-wide rows (`project_id is null`), simply pass `array[project_id]`. `api.access_level()` automatically normalizes `{NULL}` to an unscoped request, ensuring tenant-wide managers and members access unscoped rows while project-scoped users access only their assigned scopes.

#### 📖 Scenario A: User reads ONLY THEIR OWN rows vs Managers read ALL rows
```sql
create policy "documents_select" on public.documents
for select to authenticated
using (
  case api.access_level(tenant_id, 'documents.read', array[project_id])
    when 'all' then true
    when 'own' then author_id = auth.uid()
    else false
  end
);
```

#### ⚡ Scenario A (Fast List / High-Throughput `InitPlan` SELECT — 10×–190× faster on large lists)
For tables that serve large paginated lists, feeds, or dashboards (50–1,000+ rows per query), use the set-based `InitPlan` accelerators `api.authorized_tenant_ids()` and `api.authorized_scope_ids()`. Because they take zero row columns, PostgreSQL evaluates them **once per query** as a lazy `InitPlan` instead of once per row:

```sql
create policy "documents_select_fast" on public.documents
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
```

> ⚠️ **Requirements for `InitPlan` `SELECT` policies:**
> 1. **Keep the `::uuid[]` cast:** In PostgreSQL, `= ANY ((SELECT ...))` without an array cast is parsed as a row-returning subquery (`uuid = uuid[]` error). Adding `::uuid[]` guarantees both a single-evaluation `InitPlan` and an index-friendly `ScalarArrayOpExpr`.
> 2. **Keep the composite scope FK:** Because `project_id = ANY(...)` authorizes via `scope_id`, the table MUST have `foreign key (tenant_id, project_id) references multitenancy.scopes(tenant_id, id)` (Step 3 above) so a row can never reference a scope from another tenant.
> 3. **Nullable scopes & writes:** Unscoped rows (`project_id IS NULL`) never match `project_id = ANY(...)` and remain strictly governed by `authorized_tenant_ids(...)`. Keep `api.access_level()` / `api.has_access()` for `INSERT`, `UPDATE`, `DELETE`, and multi-scope intersection policies.

#### ✏️ Scenario B: User updates ONLY THEIR OWN rows vs Managers update ALL rows
```sql
create policy "documents_update" on public.documents
for update to authenticated
using (
  case api.access_level(tenant_id, 'documents.update', array[project_id])
    when 'all' then true
    when 'own' then author_id = auth.uid()
    else false
  end
)
with check (
  case api.access_level(tenant_id, 'documents.update', array[project_id])
    when 'all' then true
    when 'own' then author_id = auth.uid()
    else false
  end
);
```

#### 🗑️ Scenario C: ONLY Managers & Owners can DELETE (access_level = 'all')
```sql
create policy "documents_delete" on public.documents
for delete to authenticated
using (
  api.has_access(tenant_id, 'documents.delete', array[project_id], 'all')
);
```

#### 🤝 Scenario D: Custom Row Predicates & Document Collaborators (Sharing)
When your application allows users to share specific documents with other tenant members via a `document_collaborators` table, compose the custom predicate inside the `own` branch:

```sql
-- 1. Create a SECURITY INVOKER helper function
create or replace function public.is_document_collaborator(
  p_document_id uuid,
  p_user_id uuid,
  p_required_level text default 'view'
)
returns boolean language sql stable security invoker as $$
  select exists (
    select 1 from public.document_collaborators
    where document_id = p_document_id
      and user_id = p_user_id
      and (p_required_level = 'view' or permission_level = 'edit')
  );
$$;

-- 2. Compose into RLS policy (Author OR Invited Collaborator)
create policy "documents_select_with_sharing" on public.documents
for select to authenticated
using (
  case api.access_level(tenant_id, 'documents.read', array[project_id])
    when 'all' then true
    when 'own' then (
      author_id = auth.uid()
      or public.is_document_collaborator(id, auth.uid(), 'view')
    )
    else false
  end
);
```

---

## 👥 Role Assignment & Member Management

A common question is: **Can a Tenant Admin assign roles to members?**

**Yes!** Managing members and assigning roles is a core feature of the package, designed with strict enterprise security boundaries.

### 1. Responsibility Model: DBA vs Tenant Admin

| Action | Who Can Do It? | How is it done? |
| :--- | :--- | :--- |
| **Define Roles & Permissions** *(e.g. create 'Editor' role)* | **DBA Only** | SQL Migrations (`sql/templates/roles.sql`) |
| **Assign Roles to Members** *(e.g. make Alice an 'Editor')* | **Tenant Owner & Admins** | TypeScript / Python SDK & UI (`setGrants`) |
| **Invite New Members with Roles** | **Tenant Owner & Admins** | SDK (`invitations.create`) |
| **Suspend / Reactivate / Remove Members** | **Tenant Owner & Admins** | SDK (`members.suspend`, `members.remove`) |


---

### 2. How to Assign Roles

#### A. Assign Roles Upon Invitation
```ts
// Invite Alice as 'editor' in Project Alpha, and 'viewer' across the entire tenant
const invite = await mt.invitations.create(tenantId, {
  email: "alice@acme.com",
  grants: [
    { role_id: editorRoleId, scope_id: projectAlphaId }, // Project-scoped
    { role_id: viewerRoleId, scope_id: null }           // Tenant-wide
  ]
});
```

#### B. Change Roles for an Existing Member
```ts
// Update Bob's role assignments
await mt.members.setGrants(tenantId, membershipId, [
  { role_id: managerRoleId, scope_id: projectAlphaId }
]);
```

---

### 3. Delegated Admins & Anti-Escalation (`ROLE_ESCALATION` Protection)

You can delegate member management to non-owners by granting them a role with the `multitenancy.members.manage` permission.

To prevent privilege escalation attacks, the database automatically enforces **Anti-Escalation**:
> **A delegated admin CANNOT grant any role, permission, or scope that they do not personally possess.**

* **Allowed**: A Marketing Manager with `documents.write` in *Project Marketing* can assign the `editor` role to a new marketer in *Project Marketing*.
* **Blocked (`ROLE_ESCALATION: 42501`)**: If the Marketing Manager tries to grant someone access to *Project Finance* or assign a global `manager` role, the database automatically rejects the transaction.

---

## 💻 TypeScript SDK Workflow

```ts
import { createClient } from "@supabase/supabase-js";
import { createMultitenancyClient } from "supabase-multitenancy";

// 1. Initialize Supabase and Multitenancy client
const supabase = createClient("https://xyz.supabase.co", "anon-key");
const mt = createMultitenancyClient(supabase);

// 2. Create a Tenant Organization
const { tenant_id } = await mt.createTenant({
  slug: "acme-corp",
  name: "Acme Corporation",
});

// 3. Create a Project Scope
const { scope_id: projectAlphaId } = await mt.scopes.create(tenant_id, {
  kind: "project",
  key: "alpha",
  name: "Project Alpha",
});

// 4. Invite a Member as 'editor' inside Project Alpha
const roles = await mt.roles.list(tenant_id);
const editorRole = roles.find((r) => r.key === "editor")!;

const invite = await mt.invitations.create(tenant_id, {
  email: "developer@acme.com",
  grants: [
    {
      role_id: editorRole.id,
      scope_id: projectAlphaId, // Scoped grant
    },
  ],
});

// 5. UI Authorization Check (e.g. Can render the Delete button?)
const canDelete = await mt.can(tenant_id, "documents.delete", [projectAlphaId]);
if (canDelete) {
  renderDeleteButton();
}

// 6. Query data via standard Supabase PostgREST (RLS enforced automatically!)
const { data: docs } = await supabase
  .from("documents")
  .select("*")
  .eq("tenant_id", tenant_id);
```

---

## 🐍 Python SDK Workflow

```python
from supabase import create_client
from supabase_multitenancy import MultitenancyClient

supabase = create_client("https://xyz.supabase.co", "anon-key")
mt = MultitenancyClient(supabase)

# 1. Create Tenant
tenant = mt.create_tenant(slug="acme-corp", name="Acme Corporation")
tenant_id = tenant["tenant_id"]

# 2. Check UI Permission
allowed = mt.can(tenant_id, "documents.read")
print(f"Can read documents: {allowed}")

# 3. Fetch Dashboard Context
context = mt.context(tenant_id, section="self")
print("User context:", context)
```

---

## ⚡ Performance & RLS Benchmarks

All authorization checks in `supabase-multitenancy` are designed for low latency on standard PostgreSQL. Security functions run as `SECURITY DEFINER` with fixed `search_path = ''`. Because RLS predicates evaluate per candidate row returned by an index filter, authorization lookup speed is critical.

### 1. Direct Authorization Latency (`api.access_level`)

Micro-benchmarking 200 sample iterations per role tier on local PostgreSQL 15.8 (v0.4.1 with groups, 4-level scope tree, lazy group loading, `InitPlan` accelerators, and `expires_at`):

| User Tier | Access Level | p50 (Median) | p95 | Mean Latency | Throughput |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tenant Owner** | `is_owner` bypass exit | **`0.008 ms`** | `0.016 ms` | `0.010 ms` | ~102,000 checks/sec |
| **Outsider** | Non-member fast exit | **`0.010 ms`** | `0.056 ms` | `0.021 ms` | ~48,800 checks/sec |
| **Manager** | Tenant-wide `all` check | **`0.012 ms`** | `0.014 ms` | `0.013 ms` | ~78,700 checks/sec |
| **Writer** | Direct scoped `own` check | **`0.019 ms`** | `0.023 ms` | `0.020 ms` | ~50,500 checks/sec |
| **Direct Inherited (depth 3)** | `scope_ancestors` tree check | **`0.020 ms`** | `0.030 ms` | `0.022 ms` | ~46,300 checks/sec |
| **Expired Grant** | `expires_at < now()` denied | **`0.020 ms`** | `0.044 ms` | `0.025 ms` | ~40,200 checks/sec |
| **Group Member** | Direct scope via `groups` | **`0.025 ms`** | `0.037 ms` | `0.028 ms` | ~36,100 checks/sec |
| **Group + Inherited (depth 3)** | Combined group + 4-level tree | **`0.031 ms`** | `0.036 ms` | `0.031 ms` | ~32,200 checks/sec |

### 2. End-to-End Query Latency on 100,000 Rows (Per-Row RLS)

Comparison on a table with 100,000 rows indexed on `(tenant_id, project_id)`:

| Query Scenario | p50 (ms) | p95 (ms) | Mean (ms) | QPS |
| :--- | :--- | :--- | :--- | :--- |
| **Single Row PK Lookup (No RLS)** | `0.009 ms` | `0.011 ms` | `0.010 ms` | ~105,300 QPS |
| **Single Row PK Lookup (Manager 'all')** | `0.039 ms` | `0.046 ms` | `0.040 ms` | ~25,200 QPS |
| **Single Row PK Lookup (Writer 'own')** | `0.042 ms` | `0.046 ms` | `0.043 ms` | ~23,500 QPS |
| **Single Row PK Lookup (Group + Depth-3 Scope)** | `0.049 ms` | `0.054 ms` | `0.050 ms` | ~20,200 QPS |
| **Single Row PK Lookup (Outsider Denied)** | `0.029 ms` | `0.031 ms` | `0.030 ms` | ~33,700 QPS |
| **50-Row Filter Scan (Baseline, Direct filter)** | `0.013 ms` | `0.022 ms` | `0.014 ms` | ~70,400 QPS |
| **50-Row Filter Scan (Manager 'all', Per-Row)** | `0.747 ms` | `0.909 ms` | `0.766 ms` | ~1,305 QPS |
| **50-Row Filter Scan (Direct Inherited Depth-3, Per-Row)** | `0.962 ms` | `1.262 ms` | `0.983 ms` | ~1,017 QPS |
| **50-Row Filter Scan (Group + Inherited Depth-3, Per-Row)** | `1.371 ms` | `1.642 ms` | `1.399 ms` | ~715 QPS |

### 3. Set-Based `InitPlan` RLS vs Per-Row RLS (50-Row & 1,000-Row List Scans)

Switching the `SELECT` policy to `api.authorized_tenant_ids()` + `api.authorized_scope_ids()` evaluates authorization **once per query** as a lazy PostgreSQL `InitPlan` instead of once per candidate row:

| List Scenario (100,000-Row Table) | Per-Row p50 | `InitPlan` p50 | `InitPlan` p95 | Speedup |
| :--- | :--- | :--- | :--- | :--- |
| **50-Row Scan: Manager (`all`)** | `0.774 ms` | **`0.074 ms`** | `0.093 ms` | **10.5× faster** |
| **50-Row Scan: Direct Inherited (depth 3)** | `0.970 ms` | **`0.102 ms`** | `0.114 ms` | **9.5× faster** |
| **50-Row Scan: Group + Inherited (depth 3)** | `1.414 ms` | **`0.103 ms`** | `0.113 ms` | **13.7× faster** |
| **1,000-Row Scan: Manager (`all`)** | `14.256 ms` | **`0.131 ms`** | `0.258 ms` | **108.8× faster** |
| **1,000-Row Scan: Direct Inherited (depth 3)** | `18.818 ms` | **`0.193 ms`** | `0.205 ms` | **97.5× faster** |
| **1,000-Row Scan: Group + Inherited (depth 3)** | `27.978 ms` | **`0.190 ms`** | `0.241 ms` | **147.3× faster** |
| **1,000-Row Scan: Writer (`own`, leaf)** | `102.603 ms` | **`0.533 ms`** | `0.633 ms` | **192.5× faster** |

### 4. How to Reproduce Benchmarks Locally

Run the automated benchmark suite against your local PostgreSQL instance:

```bash
npm run benchmark
```

> **Why is evaluation fast?**
> 1. **Index-Covered Queries & Lazy Group Loading**: Role assignments and memberships use unique composite B-trees (`tenant_id`, `membership_id`, `scope_id`), and users without group memberships skip the group join entirely.
> 2. **Short-Circuit Exits & Single Tenant Probe**: Active-tenant validation and owner bypass execute in one lookup; non-members exit on the first index probe.
> 3. **Set-Based `InitPlan` Acceleration (`PARALLEL SAFE`)**: `api.authorized_tenant_ids()` and `api.authorized_scope_ids()` take zero row columns, allowing PostgreSQL to evaluate RBAC + `scope_ancestors` + `groups` once per query (lazily skipping unused `OR` branches) for 10×–190× faster list queries.

---

## 🎯 Architecture & Security Guarantees

| Security Feature | Implementation |
| :--- | :--- |
| **Schema Isolation** | Private tables and implementation live in `multitenancy`; exposed client wrappers live in `api`; `public` remains application-owned. |
| **DBA-Managed Roles** | Roles and permissions can only be altered by database migrations. Tenant admins cannot elevate roles (`ROLE_ESCALATION` guard). |
| **Append-Only Audit Log** | Audit table triggers prohibit `UPDATE` and `DELETE` even for administrators (`TRUNCATE` revoked). |
| **One-Time Token Hashing** | Invitations store only SHA-256 hashes of cryptographically random 256-bit entropy tokens. |
| **Key Immutability** | Foreign keys (`tenant_id`, `scope_id`) are immutable after insertion via `enforce_protected_keys_immutable()`. |

## 📚 Examples Directory

Explore fully runnable examples in [`examples/`](examples):
- [`examples/1-saas-starter-documents`](examples/1-saas-starter-documents): Multi-tenant documents app with global `viewer`, `editor`, and `manager` roles.
- [`examples/2-project-scoped-tasks`](examples/2-project-scoped-tasks): Strict project scope restrictions and multi-project isolation within an organization.
- [`examples/3-collaborators-and-custom-predicates`](examples/3-collaborators-and-custom-predicates): Document sharing & collaborators list via custom `SECURITY INVOKER` predicates.

---

## 🤖 AI Agent Skills & Agentic Development

This repository includes first-class support for **AI Coding Assistants** (Antigravity, Cursor, Claude Code, GitHub Copilot, Codex).

### Included Agent Assets

| Resource | Purpose | Path |
| :--- | :--- | :--- |
| **Agent Skill** | Pre-configured skill definition with triggers, guardrails, and templates | [`.skills/supabase-multitenancy/SKILL.md`](.skills/supabase-multitenancy/SKILL.md) |
| **Agent Skill (Mirror)** | Standard `.agents` mirror for agent compatibility | [`.agents/skills/supabase-multitenancy/SKILL.md`](.agents/skills/supabase-multitenancy/SKILL.md) |
| **Implementation Guide** | Full design document with canonical RLS patterns and anti-pattern checklists | [`AGENT_GUIDE.md`](AGENT_GUIDE.md) |
| **LLM Discovery** | Standard LLM summary file for fast context ingestion | [`llms.txt`](llms.txt) |
| **Agent Rules** | Workspace-level rules for AI coding assistants | [`AGENTS.md`](AGENTS.md) |

### How to Use with AI Agents

When building features with an AI assistant in a project that uses `supabase-multitenancy`, prompt your agent:

```markdown
You are building a multi-tenant feature on Supabase.
Follow the guidelines and RLS patterns in `.skills/supabase-multitenancy/SKILL.md` and `AGENT_GUIDE.md`:
1. Use exposed `api` wrappers for client RPCs/RLS; keep package tables and implementation private in `multitenancy`.
2. Define permissions and roles with `'own'` vs `'all'` access levels.
3. Protect business tables with `api.enforce_protected_keys_immutable()`.
4. Generate RLS policies using `api.access_level()` and `api.has_access()`.
```

---

## 📄 License

MIT © [Alexander Cherkasov](https://github.com/AlexanderCherkasov) & contributors.
