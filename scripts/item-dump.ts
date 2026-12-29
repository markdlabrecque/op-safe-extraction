// Dumps id/title/category for items whose title contains a query, across every
// vault the `op` session can see. Uses `op item list` only, which carries no
// field values, so nothing secret is read. Bypasses VAULT_ALLOWLIST on purpose:
// it is run by a human, not an agent.
import { isCategoryDenied } from '../src/categories.js';
import { listItemsRaw, listVaultsRaw } from '../src/op.js';

const query = (process.argv[2] ?? 'PROD').toLowerCase();

const csv = (v: unknown) => {
  const s = String(v ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

console.log('id,title,type');
let count = 0;
for (const vault of await listVaultsRaw()) {
  let items: any[];
  try {
    items = await listItemsRaw(vault.id);
  } catch (err) {
    console.error(`Skipped vault "${vault.name}" (${vault.id}): ${(err as Error).message}`);
    continue;
  }
  for (const i of items) {
    if (!i.title?.toLowerCase().includes(query) || isCategoryDenied(i.category)) continue;
    console.log([i.id, i.title, i.category].map(csv).join(','));
    count++;
  }
}
console.error(`${count} item(s) matching "${query}".`);
