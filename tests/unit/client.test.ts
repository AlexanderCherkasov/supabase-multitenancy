import assert from "node:assert/strict";
import test from "node:test";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMultitenancyClient } from "../../src/sdk/client.js";
import { MultitenancyError } from "../../src/sdk/errors.js";

function mockClient(handler: (fn: string, params: Record<string, unknown>) => unknown): SupabaseClient {
  const client = {
    async rpc(fn: string, params: Record<string, unknown>) {
      try {
        return { data: { api_version: 1, data: handler(fn, params) }, error: null };
      } catch (error) {
        return { data: null, error };
      }
    },
    schema(_name: string) {
      return client;
    },
  };
  return client as unknown as SupabaseClient;
}

test("roles are read-only and fetched through context", async () => {
  const calls: Array<{ fn: string; params: Record<string, unknown> }> = [];
  const client = createMultitenancyClient(mockClient((fn, params) => {
    calls.push({ fn, params });
    return [{ id: "role-1", key: "editor", name: "Editor", permissions: [] }];
  }));

  const roles = await client.roles.list("tenant-1");
  assert.equal(roles[0].key, "editor");
  assert.deepEqual(Object.keys(client.roles), ["list", "listPage"]);
  assert.deepEqual(calls[0], {
    fn: "context",
    params: { p_tenant_id: "tenant-1", p_section: "roles", p_limit: 50 },
  });
});

test("listPage uses context_page and returns an opaque cursor", async () => {
  const calls: Array<{ fn: string; params: Record<string, unknown> }> = [];
  const client = createMultitenancyClient(mockClient((fn, params) => {
    calls.push({ fn, params });
    return { items: [{ key: "editor" }], next_cursor: "next" };
  }));

  const page = await client.roles.listPage("tenant-1", "cursor", 10);
  assert.deepEqual(page, { items: [{ key: "editor" }], nextCursor: "next" });
  assert.deepEqual(calls[0], {
    fn: "context_page",
    params: { p_tenant_id: "tenant-1", p_section: "roles", p_cursor: "cursor", p_limit: 10 },
  });
});

test("member grant assignment uses the single admin RPC", async () => {
  const calls: Array<{ fn: string; params: Record<string, unknown> }> = [];
  const client = createMultitenancyClient(mockClient((fn, params) => {
    calls.push({ fn, params });
    return { membership_id: "member-1", grants: params.p_payload && (params.p_payload as { grants: unknown }).grants };
  }));

  await client.members.setGrants("tenant-1", "member-1", [{ role_id: "role-1", scope_id: null }]);
  assert.equal(calls[0].fn, "admin");
  assert.equal(calls[0].params.p_command, "member.set_grants");
});

test("grant references require exactly one role id or key", async () => {
  const client = createMultitenancyClient(mockClient(() => ({})));
  await assert.rejects(
    () => client.members.setGrants("tenant-1", "member-1", [{ role_id: "r1", role_key: "editor" } as never]),
    (error: unknown) => error instanceof TypeError
  );
});

test("can unwraps the versioned RPC envelope", async () => {
  const client = createMultitenancyClient<"documents.read">(mockClient(() => ({ allowed: true })));
  assert.equal(await client.can("tenant-1", "documents.read", ["scope-1"]), true);
});

test("unknown database errors are not mislabeled as forbidden", async () => {
  const client = createMultitenancyClient(mockClient(() => {
    throw { message: "unexpected database failure", code: "XX000" };
  }));
  await assert.rejects(() => client.roles.list("tenant-1"), (error: unknown) => {
    return error instanceof MultitenancyError && error.code === "UNKNOWN";
  });
});

test("v0.4.0 groups, scoped grants, and scope.move route through admin/context RPCs", async () => {
  const calls: Array<{ fn: string; params: Record<string, unknown> }> = [];
  const client = createMultitenancyClient(mockClient((fn, params) => {
    calls.push({ fn, params });
    if (fn === "context" && params.p_section === "groups") {
      return [{ id: "g1", key: "care-team", name: "Care Team", member_count: 2, grants: [] }];
    }
    return { ok: true };
  }));

  const groups = await client.groups.list("tenant-1");
  assert.equal(groups[0].key, "care-team");
  await client.groups.addMember("tenant-1", "g1", "m1", { expires_at: "2027-01-01T00:00:00Z" });
  await client.groups.addGrant("tenant-1", "g1", { role_key: "clinician", scope_id: "s1" });
  await client.members.addGrant("tenant-1", "m1", { role_key: "clinician", scope_id: "s1" });
  await client.members.removeGrant("tenant-1", "m1", { role_key: "clinician", scope_id: "s1" });
  await client.scopes.move("tenant-1", "s2", "s1");

  assert.deepEqual(
    calls.map((c) => (c.fn === "admin" ? c.params.p_command : `${c.fn}:${c.params.p_section}`)),
    ["context:groups", "group.add_member", "group.add_grant", "member.add_grant", "member.remove_grant", "scope.move"],
  );
});

test("SCOPE_CYCLE and MAX_SCOPE_DEPTH map to dedicated MultitenancyError codes", async () => {
  const cycleClient = createMultitenancyClient(mockClient(() => {
    throw { message: "SCOPE_CYCLE: cannot move scope into itself", code: "22023" };
  }));
  await assert.rejects(() => cycleClient.scopes.move("t1", "s1", "s1"), (error: unknown) => {
    return error instanceof MultitenancyError && error.code === "SCOPE_CYCLE";
  });

  const depthClient = createMultitenancyClient(mockClient(() => {
    throw { message: "MAX_SCOPE_DEPTH: depth > 8", code: "22023" };
  }));
  await assert.rejects(() => depthClient.scopes.create("t1", { kind: "project", key: "k", name: "n", parent_scope_id: "s1" }), (error: unknown) => {
    return error instanceof MultitenancyError && error.code === "MAX_SCOPE_DEPTH";
  });
});
