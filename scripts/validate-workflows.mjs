// Structure check for the exported n8n workflows. Usage: node scripts/validate-workflows.mjs
import { readFileSync, readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const files = readdirSync(root).filter(f => /^(IR|SVC)-.*\.json$/.test(f)).sort();
const workflows = files.map(f => JSON.parse(readFileSync(new URL(f, root), 'utf8')));
const byId = new Map(workflows.map(w => [w.id, w]));
const errors = [];

// Node versions these workflows were imported and run with
const VERSIONS = {
  webhook: [2], code: [2], if: [2.2], switch: [3.2], merge: [3], splitOut: [1],
  httpRequest: [4.2], slack: [2.2], executeWorkflow: [1.2], executeWorkflowTrigger: [1.1]
};
const SECRETS = /sk-ant-[\w-]{10,}|xox[abp]-[\w-]{10,}|AKIA[0-9A-Z]{16}|Bearer [\w.-]{20,}/;

const outputCount = n => {
  const p = n.parameters;
  if (n.type.endsWith('.if')) return 2;
  if (n.type.endsWith('.switch')) return p.rules.values.length + (p.options.fallbackOutput === 'extra' ? 1 : 0);
  return n.onError === 'continueErrorOutput' ? 2 : 1;
};

for (const w of workflows) {
  const fail = msg => errors.push(`${w.name}: ${msg}`);
  const nodes = new Map(w.nodes.map(n => [n.name, n]));
  if (nodes.size !== w.nodes.length) fail('duplicate node names');
  const hasInput = new Set();

  for (const [source, { main, ...other }] of Object.entries(w.connections)) {
    if (!nodes.has(source)) { fail(`connection from missing node "${source}"`); continue; }
    if (Object.keys(other).length) fail(`"${source}" uses unknown output type ${Object.keys(other)}`);
    if (main.length > outputCount(nodes.get(source))) fail(`"${source}" is connected from an output it does not have`);
    for (const { node, index } of main.flat()) {
      if (!nodes.has(node)) { fail(`"${source}" points to missing node "${node}"`); continue; }
      const inputs = nodes.get(node).parameters.numberInputs || 1;
      if (index >= inputs) fail(`"${source}" uses input ${index} of "${node}", which has ${inputs}`);
      hasInput.add(node);
    }
  }

  for (const n of w.nodes) {
    const type = n.type.replace('n8n-nodes-base.', '');
    const text = JSON.stringify(n.parameters);
    if (!VERSIONS[type]?.includes(n.typeVersion)) fail(`"${n.name}" has unexpected type ${type} v${n.typeVersion}`);
    if (!/trigger|webhook/i.test(type) && !hasInput.has(n.name)) fail(`"${n.name}" is not connected to anything`);
    if (SECRETS.test(text)) fail(`"${n.name}" looks like it contains a secret`);
    if (type === 'httpRequest' && !n.credentials) fail(`"${n.name}" has no credential`);
    if (type === 'webhook' && (n.parameters.authentication ?? 'none') === 'none') fail(`"${n.name}" has no authentication`);

    for (const [, ref] of text.matchAll(/\$\('([^']+)'\)/g)) if (!nodes.has(ref)) fail(`"${n.name}" reads missing node "${ref}"`);
    if (type === 'code') {
      try { new Function('$', '$input', '$execution', n.parameters.jsCode); } catch (e) { fail(`"${n.name}" does not parse: ${e.message}`); }
    }

    if (type === 'executeWorkflow') {
      const { value, cachedResultName } = n.parameters.workflowId;
      const target = byId.get(value);
      if (target?.name !== cachedResultName) { fail(`"${n.name}" calls unknown workflow ${cachedResultName} (${value})`); continue; }
      const trigger = target.nodes.find(t => t.type.endsWith('.executeWorkflowTrigger'));
      const declared = (trigger.parameters.workflowInputs?.values || []).map(v => v.name).sort().join();
      const passed = Object.keys(n.parameters.workflowInputs?.value || {}).sort().join();
      if (declared !== passed) fail(`"${n.name}" passes [${passed}] but ${target.name} expects [${declared}]`);
    }
  }
}

if (workflows.length !== 10) errors.push(`expected 10 workflow files, found ${workflows.length}`);
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
console.log(`OK: ${workflows.length} workflows, ${workflows.reduce((n, w) => n + w.nodes.length, 0)} nodes`);
