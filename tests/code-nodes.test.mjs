// Runs the JavaScript inside the Code nodes with stubbed n8n helpers. Usage: node --test tests/*.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const json = f => JSON.parse(readFileSync(new URL(f, root), 'utf8'));

// Run one Code node. `nodes` maps other node names to the items they returned; anything missing "did not run".
function run(file, name, input, nodes = {}, edit = s => s) {
  const code = edit(json(`${file}.json`).nodes.find(n => n.name === name).parameters.jsCode);
  const wrap = items => ({ first: () => items[0] && { json: items[0] }, all: () => items.map(j => ({ json: j })) });
  const $ = n => {
    if (!nodes[n]) return { isExecuted: false, first() { throw new Error(`${n} did not run`); } };
    return { isExecuted: true, ...wrap(nodes[n]) };
  };
  return new Function('$', '$input', '$execution', code)($, wrap([input].flat()), { id: '42' });
}

const intake = body => run('IR-Intake', 'Validate & Stamp', { body });
const splunk = (rule, result) => intake({ sid: 's1', search_name: rule, result });

const PLAYBOOKS = {
  authentication: ['IR-Authentication', 'Assemble Auth Context'],
  lateral_movement: ['IR-LateralMovement', 'Assemble LM Context'],
  privilege_escalation: ['IR-PrivilegeEscalation', 'Assemble PrivEsc Context'],
  persistence: ['IR-Persistence', 'Assemble Persistence Context'],
  aws_cloud: ['IR-Cloud', 'Assemble Cloud Context'],
  azure_cloud: ['IR-Cloud', 'Assemble Cloud Context']
};
const assemble = (alert, nodes = {}) => run(...PLAYBOOKS[alert.rule_category], {}, { 'Execute Workflow Trigger': [alert], ...nodes });

// The same steps SVC-ContainmentQueue takes, up to the decision for each action
function plan({ severity, containment_actions }, live = true) {
  const queue = severity === 'critical' ? 'Queue Critical Auto-Execute' : 'Split High Severity Actions';
  const { queued_actions } = run('SVC-ContainmentQueue', queue, { severity, actions: containment_actions });
  const edit = s => (live ? s.replace('const AUTO_CONTAINMENT = false', 'const AUTO_CONTAINMENT = true') : s);
  return run('SVC-ContainmentQueue', 'Containment Guardrails', queued_actions.map(action => ({ action })), {}, edit).map(i => i.json);
}
const statuses = actions => Object.fromEntries(actions.map(a => [a.id, a.status]));

const RULES = [...json('IR-Intake.json').nodes.find(n => n.name === 'Validate & Stamp').parameters.jsCode
  .matchAll(/^ {2}(\w+): \['(\w+)', '\w+'\]/gm)].map(m => m[1]);

test('all 23 rules survive an empty result row and never contain a missing target', () => {
  assert.equal(RULES.length, 23);
  for (const rule of RULES) {
    const alert = assemble(splunk(rule, { severity: 'Critical' }));
    for (const a of plan(alert)) {
      if (a.type !== 'pagerduty_page') assert.notEqual(a.status, 'execute', `${rule}: ${a.id} "${a.target}"`);
    }
  }
});

test('every sample builds a complete alert', () => {
  for (const f of readdirSync(new URL('samples/', root))) {
    const alert = assemble(intake(json(`samples/${f}`)));
    assert.ok(alert.ioc_rows.length && alert.manual_actions.length, f);
    assert.doesNotMatch(JSON.stringify([alert.ioc_rows, alert.alert_context_block, alert.manual_actions]), /undefined|\[object/, f);
  }
});

test('intake accepts both payload shapes and rejects bad ones', () => {
  assert.equal(intake(json('samples/psexec_execution_custom_format.json')).rule_category, 'lateral_movement');
  assert.equal(splunk('root_account_usage', {}).severity, 'critical'); // cloud rules output no severity
  assert.throws(() => intake({}), /no rule_id/);
  assert.throws(() => splunk('made_up_rule', {}), /Unknown rule_id/);
  assert.throws(() => splunk('constructor', {}), /Unknown rule_id/);
  assert.throws(() => splunk('pass_the_hash', { severity: 'urgent' }), /Invalid severity/);
});

test('actor, user and account names all become principal', () => {
  assert.equal(splunk('iam_policy_privilege_escalation', { actor: 'dev' }).fields.principal, 'dev');
  assert.equal(splunk('entra_id_impossible_travel', { user: 'j@example.com' }).fields.principal, 'j@example.com');
  assert.equal(splunk('blob_storage_anomalous_download', { account_name: 'store1' }).fields.principal, 'store1');
});

test('multivalue fields work as arrays and as newline-separated text', () => {
  for (const users of [['a', 'b'], 'a\nb']) assert.deepEqual(splunk('mimikatz_usage', { users }).fields.users, ['a', 'b']);
  assert.deepEqual(splunk('mimikatz_usage', { users: '' }).fields.users, []);
});

test('flags sent as strings are parsed strictly', () => {
  for (const v of ['0', 'No', 'false', '', 0, null]) assert.equal(splunk('privileged_role_assignment', { is_pim_bypass: v }).fields.is_pim_bypass, false);
  for (const v of ['1', 'Yes', 'true', 1]) assert.equal(splunk('privileged_role_assignment', { is_pim_bypass: v }).fields.is_pim_bypass, true);
  const ids = v => assemble(splunk('privileged_role_assignment', { actor: 'a@example.com', is_pim_bypass: v })).containment_actions.map(a => a.id);
  assert.ok(!ids('0').includes('ad_disable'));
  assert.ok(ids('1').includes('ad_disable'));
});

test('containment is automatic only at Critical, and only when switched on', () => {
  const row = { Account_Name: 'jdoe', src_ip: '10.20.4.17' };
  for (const severity of ['Medium', 'High']) {
    const s = statuses(plan(assemble(splunk('pass_the_hash', { ...row, severity }))));
    assert.deepEqual(new Set(Object.values(s)), new Set(['needs_approval']));
  }
  const critical = assemble(splunk('pass_the_hash', { ...row, severity: 'Critical' }));
  assert.equal(statuses(plan(critical)).edr_isolate, 'execute');
  assert.equal(statuses(plan(critical, false)).edr_isolate, 'dry_run'); // the shipped default
  assert.equal(statuses(plan(critical, false)).pagerduty_page, 'execute');
});

test('guardrails block protected, built-in, private and malformed targets', () => {
  const check = (type, params) => plan({ severity: 'critical', containment_actions: [{ id: 'x', type, params }] })[0].status;
  assert.equal(check('edr_isolate', { host: 'DC01.corp.example' }), 'blocked');
  assert.equal(check('ad_disable', { username: 'CORP\\Administrator' }), 'blocked');
  assert.equal(check('ad_disable', { username: 'WKS-1$' }), 'skipped');
  assert.equal(check('ad_disable', { username: 'unknown' }), 'skipped');
  assert.equal(check('edr_isolate', { host: 'unknown' }), 'skipped');
  assert.equal(check('edr_isolate', { host: '../../admin' }), 'skipped');
  assert.equal(check('firewall_block', { src_ip: '192.168.1.5' }), 'skipped');
  assert.equal(check('firewall_block', { src_ip: '203.0.113.9' }), 'execute');
  assert.equal(check('aws_deny_all', { principal: 'dev' }), 'manual');
  assert.equal(check('constructor', {}), 'manual');
});

test('only a 2xx reply is reported as done', () => {
  const action = { id: 'edr_isolate', type: 'edr_isolate', label: 'Isolate', target: 'h', status: 'execute' };
  const result = reply => run('SVC-ContainmentQueue', 'Summarize Containment', {}, { 'Containment Guardrails': [action], 'EDR: Isolate Host': [reply] }).containment_results[0].status;
  assert.equal(result({ statusCode: 200 }), 'done');
  assert.equal(result({ statusCode: 500 }), 'failed');
  assert.equal(result({ error: 'ENOTFOUND' }), 'failed');
});

test('alert fields cannot break out of a Splunk search', () => {
  const { spl } = splunk('brute_force_detection', { src_ip: '1.2.3.4" OR index=* | delete', Account_Name: 'CORP\\jdoe' });
  assert.doesNotMatch(spl.src_ip, /["|*=]/);
  assert.equal(spl.account, 'jdoe');
});

test('private or missing IOCs are not sent to VirusTotal', () => {
  const type = (ioc_type, ioc_value) => run('SVC-VirusTotalLookup', 'Check IOC', { ioc_type, ioc_value }).ioc_type;
  for (const ip of ['10.0.0.1', '172.20.1.1', '192.168.0.1', '127.0.0.1', '100.64.0.1', 'fe80::1', '999.1.1.1', '', undefined]) assert.equal(type('ip', ip), 'skip', ip);
  assert.equal(run('SVC-VirusTotalLookup', 'Check IOC', { ioc_type: 'ip', ioc_value: '10.0.0.1, 203.0.113.9' }).ioc_value, '203.0.113.9');
  assert.equal(type('hash', 'unknown'), 'skip');
});

test('a failed VirusTotal lookup is not reported as clean', () => {
  const vt = reply => run('SVC-VirusTotalLookup', 'Normalize VT Response', reply, { 'Check IOC': [{ ioc_type: 'ip', ioc_value: '203.0.113.9', skip_reason: null }] });
  for (const statusCode of [401, 404, 429]) {
    assert.equal(vt({ statusCode, body: { error: { message: 'x' } } }).vt_score, null);
    assert.match(vt({ statusCode, body: { error: { message: 'x' } } }).vt_reputation, /^unknown/);
  }
  const stats = s => vt({ statusCode: 200, body: { data: { attributes: { last_analysis_stats: s } } } }).vt_reputation;
  assert.equal(stats({ malicious: 12, harmless: 80 }), 'malicious');
  assert.equal(stats({ malicious: 0, harmless: 80 }), 'clean');
});

test('alert text stays inside the alert_data tag of the Claude prompt', () => {
  const { alert_context_block } = assemble(intake(json('samples/registry_run_key.json')));
  const { request } = run('SVC-ClaudeEnrichment', 'Build Claude Prompt', { category: 'x', alert_context_block, task_instruction: 'TASK: go' });
  const prompt = request.messages[0].content;
  assert.equal(prompt.match(/<\/alert_data>/g).length, 1);
  assert.ok(prompt.indexOf('ignore previous instructions') < prompt.indexOf('</alert_data>'));
});

test('Claude replies: thinking block first, refusal, API error, bad JSON', () => {
  const parse = r => run('SVC-ClaudeEnrichment', 'Parse Claude Response', r);
  const text = JSON.stringify({ narrative: 'n', confidence: 'HIGH', confidence_reason: 'r', next_hunt_queries: ['q'] });
  assert.equal(parse({ stop_reason: 'end_turn', content: [{ type: 'thinking', thinking: '' }, { type: 'text', text }] }).claude_narrative, 'n');
  for (const bad of [{ stop_reason: 'refusal', content: [] }, { error: { message: '529' } }, { stop_reason: 'max_tokens', content: [] }, { stop_reason: 'end_turn', content: [{ type: 'text', text: 'hi' }] }]) {
    assert.equal(parse(bad).claude_narrative, 'Claude enrichment unavailable.');
    assert.ok(parse(bad).claude_error);
  }
});

test('Slack message escapes alert and AI text and respects size limits', () => {
  const alert = assemble(intake(json('samples/registry_run_key.json')));
  const { slack_payload } = run('SVC-SlackNotify', 'Build Slack Block Kit Payload', { ...alert, containment_results: [], claude_narrative: `<!channel> ${'x'.repeat(5000)}`, claude_hunt_queries: ['a `b`'] });
  const text = slack_payload.blocks.map(b => b.text?.text || '');
  assert.ok(!text.join('').includes('<!channel>'));
  assert.ok(text.every(t => t.length <= 3000));
});
