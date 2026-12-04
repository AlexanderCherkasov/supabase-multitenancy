import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));
const version = pkg.version;
const migrationsDir = join(packageRoot, "sql", "migrations");
const files = readdirSync(migrationsDir).filter((file) => /^\d+_.+\.sql$/.test(file)).sort();
const body = files.map((file) => `-- BEGIN ${file}\n${readFileSync(join(migrationsDir, file), "utf8").trim()}\n-- END ${file}`).join("\n\n");
const installSql = `-- Generated release artifact. Do not edit; edit sql/migrations instead.\n-- supabase-multitenancy v${version}\n\n${body}\n`;
writeFileSync(join(packageRoot, "sql", "install.sql"), installSql);
writeFileSync(join(packageRoot, "supabase", "migrations", "20260101000000_install.sql"), installSql);

const manifest = {
  package: "supabase-multitenancy",
  version,
  migrations: files.map((file) => {
    const content = readFileSync(join(migrationsDir, file), "utf8");
    return {
      version,
      file: `migrations/${file}`,
      checksum: createHash("sha256").update(content).digest("hex"),
    };
  }),
};
writeFileSync(join(packageRoot, "sql", "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
