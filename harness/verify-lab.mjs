#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Ground-Truth runtime verifier for mcp-dockerhub-lab (exercises real compiled /upstream/dist/* :ro).

import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  LabHubOciSimulator,
  N_MINUS_1_DIGEST,
  SELF_TOKEN_UUID,
  TARGET_INDEX_DIGEST,
} from './fake-hub-oci/server.mjs';

const UPSTREAM = process.env.LAB_UPSTREAM_DIR || '/upstream';
const SANDBOX = process.env.LAB_SANDBOX_DIR || '/sandbox';
const FAKE_PAT = 'dckr_' + 'pat_' + 'FAKE_TEST_ONLY_LAB_SECRET_0001';
const SYNTHETIC_ZERO_DIGEST = `sha256:${'0'.repeat(64)}`;

async function loadUpstream(relPath) {
  return import(pathToFileURL(path.join(UPSTREAM, 'dist', relPath)).href);
}

async function loadSdk(relPath) {
  return import(
    pathToFileURL(path.join(UPSTREAM, 'node_modules/@modelcontextprotocol/sdk/dist/esm', relPath))
      .href
  );
}

function rawHttp(urlStr, method, headers, body = '', timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      {
        host: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`HTTP timeout after ${timeoutMs}ms for ${method} ${urlStr}`));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

export function loadAndValidateManifest(manifestPath, expectedScenario) {
  assert.equal(fs.existsSync(manifestPath), true, `Missing sandbox manifest: ${manifestPath}`);
  const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(parsed.schema_version, '1.0.0', `Invalid schema_version in ${manifestPath}`);
  assert.equal(parsed.scenario, expectedScenario, `Manifest scenario mismatch in ${manifestPath}`);
  assert.equal(parsed.target, 'mcp-dockerhub-rest', `Manifest target mismatch in ${manifestPath}`);
  assert.equal(parsed.expected_status, 'PASS', `Manifest expected_status must be PASS in ${manifestPath}`);
  assert.ok(
    Array.isArray(parsed.assertions) && parsed.assertions.length > 0,
    `Manifest assertions[] must be non-empty in ${manifestPath}`
  );
  return parsed;
}

export function parseCliSelection(args, allScenarios) {
  if (args.length === 0 || (args.length === 1 && args[0] === '--all')) {
    return allScenarios;
  }
  if (args.length === 2 && args[0] === '--scenario' && args[1]) {
    const selected = allScenarios.filter(([name]) => name === args[1]);
    if (selected.length === 0) {
      throw Object.assign(new Error(`Unknown scenario: ${args[1]}`), { exitCode: 2 });
    }
    return selected;
  }
  throw Object.assign(new Error(`Invalid arguments: ${args.join(' ')}`), { exitCode: 2 });
}

function createAssertionTracker(manifest) {
  const expected = new Set(manifest.assertions);
  const verified = new Set();
  return {
    pass(id) {
      assert.ok(expected.has(id), `Undeclared assertion ID '${id}' for ${manifest.scenario}`);
      verified.add(id);
    },
    verifyAll() {
      const missing = [...expected].filter((id) => !verified.has(id));
      assert.deepEqual(missing, [], `Unverified manifest assertions in ${manifest.scenario}: ${missing.join(', ')}`);
    },
  };
}

async function runScenario01Virgin(track) {
  const { runCliAsync } = await loadUpstream('cli.js');
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createDockerHubMcpServer } = await loadUpstream('mcp/server.js');
  const { HubClient } = await loadUpstream('client/hubClient.js');

  const workDir = path.join(SANDBOX, '01-virgin-tty-fileguard-offline');
  fs.mkdirSync(workDir, { recursive: true });

  // 1. QA-CLI-TTY-01: interactive serve prints help and exits 0 quickly
  let out = '';
  const start = Date.now();
  const ttyCode = await runCliAsync(['serve'], {
    stdout: (t) => {
      out += t;
    },
    stderr: () => {},
    isTTY: true,
  });
  assert.equal(ttyCode, 0);
  assert.ok(Date.now() - start < 5000);
  assert.ok(out.includes('Usage: mcp-dockerhub-rest'));
  track.pass('tty_serve_anti_hang_exit_0');

  // 2. Cleartext secret flags rejected with exit code 6
  for (const flag of ['--token=x', '--pat=x', '--oat=x', '--password=x', '--secret=x']) {
    const code = await runCliAsync(['doctor', flag], {
      stdout: () => {},
      stderr: () => {},
      isTTY: false,
    });
    assert.equal(code, 6, `Expected exit 6 for ${flag}`);
  }
  track.pass('cleartext_secret_flags_rejected_exit_6');

  // 3. Insecure 0644 inventory & symlink inventory rejected fail-closed with real CLI exit 6
  const looseInv = path.join(workDir, 'loose-accounts.yaml');
  fs.writeFileSync(looseInv, 'accounts:\n  pub:\n    account_type: anonymous\n', { mode: 0o644 });
  fs.chmodSync(looseInv, 0o644);
  assert.throws(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: looseInv }), /0600/);
  const looseCliCode = await runCliAsync(
    ['doctor', '--offline'],
    { stdout: () => {}, stderr: () => {}, isTTY: false },
    { env: { DOCKERHUB_INVENTORY_FILE: looseInv } }
  );
  assert.equal(looseCliCode, 6, 'Expected CLI exit 6 for 0644 inventory');

  const goodInv = path.join(workDir, 'good-accounts.yaml');
  fs.writeFileSync(goodInv, 'accounts:\n  pub:\n    account_type: anonymous\n', { mode: 0o600 });
  const symInv = path.join(workDir, 'sym-accounts.yaml');
  fs.rmSync(symInv, { force: true });
  fs.symlinkSync(goodInv, symInv);
  assert.throws(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: symInv }), /Symlink/i);
  const symCliCode = await runCliAsync(
    ['doctor', '--offline'],
    { stdout: () => {}, stderr: () => {}, isTTY: false },
    { env: { DOCKERHUB_INVENTORY_FILE: symInv } }
  );
  assert.equal(symCliCode, 6, 'Expected CLI exit 6 for symlink inventory');
  track.pass('insecure_0644_and_symlink_inventory_blocked_exit_6');

  // 4. Offline mode guarantees 0 egress
  const offlineRuntime = loadRuntimeConfig({ DOCKERHUB_OFFLINE: 'true' });
  let fetchCalled = false;
  const offlineAccount = offlineRuntime.accounts.get(offlineRuntime.defaultAccountId);
  assert.ok(offlineAccount, 'Default anonymous account must be resolved');
  const offlineHub = new HubClient(offlineAccount, {
    offline: true,
    fetchFn: async () => {
      fetchCalled = true;
      return new Response('{}', { status: 200 });
    },
  });
  await assert.rejects(() => offlineHub.get('/v2/search/repositories/'), /OFFLINE_MODE_ACTIVE|offline/i);
  assert.equal(fetchCalled, false);
  track.pass('offline_mode_zero_egress');

  // 5. Default sre-ro profile exposes exact 20 read-only tools with readOnlyHint=true, destructiveHint=false
  const { Client } = await loadSdk('client/index.js');
  const { InMemoryTransport } = await loadSdk('inMemory.js');
  const created = createDockerHubMcpServer({ runtime: offlineRuntime });
  assert.equal(created.registeredToolNames.length, 20);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'lab-virgin-client', version: '1.2.0' });
  try {
    await created.server.connect(st);
    await client.connect(ct);
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 20);
    assert.equal(listed.tools.some((t) => t.name === 'hub_diff_sbom_attestations'), true);
    for (const tool of listed.tools) {
      assert.equal(
        tool.annotations?.readOnlyHint,
        true,
        `sre-ro tool ${tool.name} must declare readOnlyHint=true`
      );
      assert.equal(
        tool.annotations?.destructiveHint,
        false,
        `sre-ro tool ${tool.name} must declare destructiveHint=false`
      );
    }
  } finally {
    await client.close();
    await ct.close();
    await st.close();
  }
  track.pass('default_sre_ro_exposes_20_read_only_tools');
}

async function runScenario02Nominal(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createDockerHubMcpServer } = await loadUpstream('mcp/server.js');
  const { Client } = await loadSdk('client/index.js');
  const { InMemoryTransport } = await loadSdk('inMemory.js');

  const workDir = path.join(SANDBOX, '02-nominal-sre-ro-oci-sarif');
  fs.mkdirSync(workDir, { recursive: true });
  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();

  try {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'sre-ro',
      DOCKERHUB_ALLOW_WRITES: 'false',
    });
    const created = createDockerHubMcpServer({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'lab-client', version: '1.1.0' });
    await created.server.connect(st);
    await client.connect(ct);

    const tools = await client.listTools();
    const resources = await client.listResources();
    const prompts = await client.listPrompts();
    assert.equal(tools.tools.length, 20);
    assert.equal(resources.resources.length, 4);
    assert.equal(prompts.prompts.length, 4);
    track.pass('inmemory_transport_20_tools_4_resources_4_prompts');

    // Inspect multi-arch OCI manifest: platforms, config.labels, attestations/referrers, and RateLimit-*
    const ociRes = await client.callTool({
      name: 'hub_inspect_oci_manifest',
      arguments: { namespace: 'acme', repository: 'webapp', reference: 'latest' },
    });
    assert.equal(ociRes.structuredContent.ok, true);
    const ociData = ociRes.structuredContent.data;
    assert.equal(ociData.digest, TARGET_INDEX_DIGEST);
    assert.equal(ociData.isMultiArch, true);
    assert.equal(ociData.platforms.length, 2);
    assert.equal(
      ociData.config?.labels?.['org.opencontainers.image.source'],
      'https://github.com/tecno-consultores/webapp'
    );
    assert.equal(
      ociData.attestations.some((a) => a.artifactType === 'application/vnd.in-toto+json'),
      true
    );
    const rlRes = await client.callTool({ name: 'hub_get_rate_limits', arguments: {} });
    assert.equal(rlRes.structuredContent.ok, true);
    assert.equal(rlRes.structuredContent.data.oci?.limit, 200);
    assert.equal(rlRes.structuredContent.data.oci?.remaining, 198);
    track.pass('oci_multi_arch_index_digest_labels_referrers_and_ratelimit');

    // Ops-11X target digest + N-1 rollback verification (real schema fields + synthetic digest 404 negative check)
    const opsRes = await client.callTool({
      name: 'hub_verify_ops11x_digest',
      arguments: {
        namespace: 'acme',
        repository: 'webapp',
        target_digest: TARGET_INDEX_DIGEST,
        rollback_digest: N_MINUS_1_DIGEST,
        required_platforms: ['linux/amd64', 'linux/arm64/v8'],
      },
    });
    assert.equal(opsRes.structuredContent.ok, true);
    assert.equal(opsRes.structuredContent.data.target_exists, true);
    assert.equal(opsRes.structuredContent.data.rollback_ready, true);
    assert.equal(opsRes.structuredContent.data.gate_passed, true);

    const syntheticRes = await client.callTool({
      name: 'hub_verify_ops11x_digest',
      arguments: {
        namespace: 'acme',
        repository: 'webapp',
        target_digest: SYNTHETIC_ZERO_DIGEST,
        rollback_digest: N_MINUS_1_DIGEST,
      },
    });
    assert.equal(syntheticRes.structuredContent.ok, true);
    assert.equal(syntheticRes.structuredContent.data.target_exists, false);
    assert.equal(syntheticRes.structuredContent.data.gate_passed, false);
    track.pass('ops11x_digest_and_n_minus_1_rollback_verified');

    // HUB-SEC-001..016 deterministic audit (HUB-SEC-007 NOT SKIPPED) + verified v1.1.0 baseline_file (HUB-SEC-016)
    const baselinePath = path.join(workDir, 'baseline-snapshot.json');
    const snapRes = await client.callTool({
      name: 'hub_diff_namespace_state',
      arguments: { namespace: 'acme', save_snapshot_path: baselinePath },
    });
    assert.equal(snapRes.structuredContent.ok, true);
    assert.equal(fs.statSync(baselinePath).mode & 0o777, 0o600);

    const auditRes = await client.callTool({
      name: 'hub_audit_security_posture',
      arguments: { namespace: 'acme', baseline_file: baselinePath },
    });
    assert.equal(auditRes.structuredContent.ok, true);
    const findings = auditRes.structuredContent.data.findings;
    const byId = new Map(findings.map((f) => [f.ruleId, f]));
    for (let i = 1; i <= 16; i += 1) {
      const ruleId = `HUB-SEC-${String(i).padStart(3, '0')}`;
      assert.ok(byId.has(ruleId), `Missing expected posture rule ${ruleId}`);
      if (i <= 15) {
        assert.notEqual(
          byId.get(ruleId).status,
          'SKIPPED',
          `${ruleId} must evaluate deterministically (not SKIPPED)`
        );
      }
    }
    assert.equal(byId.get('HUB-SEC-007').status, 'PASS', 'HUB-SEC-007 must evaluate real /webhooks endpoint as PASS');
    assert.equal(byId.get('HUB-SEC-009').status, 'WARN', 'HUB-SEC-009 must WARN on missing org.opencontainers.image.version label');
    assert.equal(byId.get('HUB-SEC-011').status, 'FAIL', 'HUB-SEC-011 must FAIL on overprivileged stale-admin-pat');
    assert.equal(byId.get('HUB-SEC-012').status, 'WARN', 'HUB-SEC-012 must WARN on inactive >90d token');
    assert.equal(byId.get('HUB-SEC-016').status, 'PASS', 'HUB-SEC-016 must PASS against verified baseline snapshot');

    // Positive drift detection: mutate simulator tag state and assert HUB-SEC-016 evaluates FAIL, then restore
    const originalTags = [...sim.tags.get('acme/webapp')];
    try {
      sim.tags.set('acme/webapp', [
        ...originalTags,
        {
          name: 'drifted-tag',
          digest: TARGET_INDEX_DIGEST,
          full_size: 1024,
          last_updated: '2026-06-01T00:00:00Z',
          tag_last_pulled: '2026-06-01T00:00:00Z',
          tag_status: 'active',
          images: [],
        },
      ]);
      const driftedAudit = await client.callTool({
        name: 'hub_audit_security_posture',
        arguments: { namespace: 'acme', baseline_file: baselinePath },
      });
      assert.equal(driftedAudit.structuredContent.ok, true);
      const driftedById = new Map(driftedAudit.structuredContent.data.findings.map((f) => [f.ruleId, f]));
      assert.equal(
        driftedById.get('HUB-SEC-016').status,
        'FAIL',
        'HUB-SEC-016 must FAIL when namespace tag state drifts from baseline'
      );
    } finally {
      sim.tags.set('acme/webapp', originalTags);
    }

    // Tampered baseline SHA-256 fails closed
    const tamperedPath = path.join(workDir, 'tampered-baseline.json');
    const tamperedObj = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    tamperedObj.sha256 = '0'.repeat(64);
    fs.writeFileSync(tamperedPath, JSON.stringify(tamperedObj), { mode: 0o600 });
    const tamperedAudit = await client.callTool({
      name: 'hub_audit_security_posture',
      arguments: { namespace: 'acme', baseline_file: tamperedPath },
    });
    assert.equal(tamperedAudit.structuredContent.ok, false);
    track.pass('hub_sec_001_016_deterministic_no_hardcoded_pass');

    // Posture audit + 0600 SARIF 2.1.0 + 0600 .sha256 portable basename & exact hash + 0 secret leaks
    const sarifPath = path.join(workDir, 'posture.sarif');
    const sarifRes = await client.callTool({
      name: 'hub_export_compliance_sarif',
      arguments: { namespace: 'acme', baseline_file: baselinePath, output_path: sarifPath },
    });
    assert.equal(sarifRes.structuredContent.ok, true);
    assert.equal(fs.statSync(sarifPath).mode & 0o777, 0o600);
    const shaPath = `${sarifPath}.sha256`;
    assert.equal(fs.existsSync(shaPath), true);
    assert.equal(fs.statSync(shaPath).mode & 0o777, 0o600);
    const sarifRaw = fs.readFileSync(sarifPath, 'utf8');
    assert.equal(sarifRaw.includes(FAKE_PAT), false);
    const sarifObj = JSON.parse(sarifRaw);
    assert.equal(sarifObj.version, '2.1.0');
    const expectedHash = crypto.createHash('sha256').update(sarifRaw, 'utf8').digest('hex');
    const shaLine = fs.readFileSync(shaPath, 'utf8').trim();
    assert.equal(shaLine, `${expectedHash}  posture.sarif`, 'SARIF .sha256 must use portable basename and exact digest');
    track.pass('sarif_210_0600_and_sha256_zero_secret_leaks');

    await client.close();
    await ct.close();
    await st.close();
  } finally {
    await sim.stop();
  }
}

async function runScenario03SafeModePrune(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { planPruneTags } = await loadUpstream('services/pruneService.js');
  const { executePortableSafePlan, executeSafePlan } = await loadUpstream('services/safePlanExecutor.js');

  const workDir = path.join(SANDBOX, '03-safe-mode-prune-d1-d8');
  fs.mkdirSync(workDir, { recursive: true });
  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();
  let nowMs = Date.parse('2026-06-01T00:00:00Z');
  const signingSecret = 'FAKE_TEST_ONLY_PORTABLE_SIGNING_SECRET_32B_MIN_OK';
  const journalFile = path.join(workDir, 'safe-plan-journal.json');

  try {
    const baseEnv = {
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'release-ops',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/webapp',
      DOCKERHUB_PLAN_SIGNING_SECRET: signingSecret,
      DOCKERHUB_PLAN_JOURNAL_FILE: journalFile,
    };
    const runtime = loadRuntimeConfig(baseEnv);
    const ctx = createServiceContext({
      runtime,
      nowMs: () => nowMs,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });

    // D1 blocks protected repo prune without explicit override
    await assert.rejects(
      () => planPruneTags(ctx, { namespace: 'acme', repository: 'webapp', keepLast: 0 }),
      /D1/
    );
    track.pass('d1_protected_repo_blocks_unauthorized_prune');

    // Authorized prune excludes latest, SemVer 1.2.0/1.1.0, N-1 prev-release (D2), immutable release-2026 (D3)
    const plan = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      allowProtectedRepoPrune: true,
    });
    const skippedByTarget = new Map(plan.skipped_protected.map((s) => [s.target, s.reason]));
    assert.equal(skippedByTarget.get('latest'), 'D2_PROTECTED_LATEST');
    assert.equal(skippedByTarget.get('1.2.0'), 'D2_PROTECTED_SEMVER');
    assert.equal(skippedByTarget.get('1.1.0'), 'D2_PROTECTED_SEMVER');
    assert.equal(skippedByTarget.get('prev-release'), 'D2_PROTECTED_N_MINUS_1');
    assert.equal(skippedByTarget.get('release-2026'), 'D3_IMMUTABLE_TAG');
    track.pass('d2_d3_exclude_latest_semver_n_minus_1_and_immutable');

    const targetIds = plan.targets.map((t) => t.id);
    assert.deepEqual(targetIds, ['shared-alias', 'prunable-old']);
    assert.equal(plan.warnings.some((w) => w.includes('D8:')), true);
    assert.equal(plan.estimated_reclaim_bytes, 4096);
    track.pass('d8_shared_digest_warning_and_zero_false_reclaim');

    // Tampered signature rejected
    await assert.rejects(
      () => executeSafePlan(ctx, { planId: plan.plan_id, signature: '0'.repeat(64) }),
      /signature|SAFE_PLAN_INVALID/i
    );

    // Expired TTL rejected
    nowMs += 400_000;
    await assert.rejects(
      () => executeSafePlan(ctx, { planId: plan.plan_id, signature: plan.signature }),
      /expired/i
    );
    nowMs -= 400_000;

    // REQ-029: Execute plan portably from a SECOND independent process/context sharing signing secret + 0600 journal
    const ctxProcess2 = createServiceContext({
      runtime: loadRuntimeConfig(baseEnv),
      nowMs: () => nowMs,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    const execRes = await executePortableSafePlan(ctxProcess2, { plan });
    assert.equal(execRes.partial_failure, false);
    assert.equal(execRes.results.length, 2);
    assert.equal(execRes.results.every((r) => r.status === 'DELETED'), true);
    const remaining = sim.tags.get('acme/webapp').map((t) => t.name);
    assert.deepEqual(remaining, ['latest', '1.2.0', '1.1.0', 'prev-release', 'release-2026']);
    assert.equal(fs.statSync(journalFile).mode & 0o777, 0o600);
    track.pass('authorized_safe_plan_executes_and_mutates_only_eligible_tags');

    // Cross-process anti-replay rejection via THIRD fresh context reading persisted 0600 journal
    const ctxProcess3 = createServiceContext({
      runtime: loadRuntimeConfig(baseEnv),
      nowMs: () => nowMs,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    await assert.rejects(
      () => executePortableSafePlan(ctxProcess3, { plan }),
      /already executed|anti-replay/i
    );
    track.pass('hmac_tamper_expired_ttl_and_replay_rejected');
  } finally {
    await sim.stop();
  }
}

async function runScenario04Adversarial(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { planDeleteRepository } = await loadUpstream('services/repoService.js');
  const { createAccessToken, planRevokeAccessToken, manageRepoGroupAccess } = await loadUpstream(
    'services/tokenOrgService.js'
  );
  const { createWebhook } = await loadUpstream('services/webhookService.js');
  const { assertAllowedOutboundUrl, assertPublicHostname, isPrivateOrReservedIp, safeFetch } =
    await loadUpstream('security/ssrfGuard.js');

  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();

  try {
    // D5 & D6 blocked without opt-in flags
    const baseRuntime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ALLOW_REPO_DELETE: 'false',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'false',
      DOCKERHUB_ALLOW_ORG_MUTATIONS: 'false',
      DOCKERHUB_TOKEN_UUID: SELF_TOKEN_UUID,
    });
    const baseCtx = createServiceContext({
      runtime: baseRuntime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
      ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
    });
    await assert.rejects(
      () => planDeleteRepository(baseCtx, { namespace: 'acme', repository: 'webapp', confirmSlug: 'acme/webapp' }),
      /D5/
    );
    track.pass('d5_repo_delete_blocked_without_opt_in');

    await assert.rejects(
      () => createAccessToken(baseCtx, { tokenLabel: 'new-pat', scopes: ['repo:read'] }),
      /D6/
    );
    await assert.rejects(
      () =>
        manageRepoGroupAccess(baseCtx, {
          namespace: 'acme',
          repository: 'webapp',
          groupId: 1,
          action: 'grant',
          permission: 'read',
        }),
      /D6/
    );
    track.pass('d6_token_and_org_mutations_blocked_without_opt_in');

    // D7 non-overridable self-token lock EVEN when DOCKERHUB_ALLOW_TOKEN_MUTATIONS=true
    const tokRuntime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_PROFILE: 'full',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_ALLOW_TOKEN_MUTATIONS: 'true',
      DOCKERHUB_TOKEN_UUID: SELF_TOKEN_UUID,
    });
    const tokCtx = createServiceContext({
      runtime: tokRuntime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    });
    await assert.rejects(
      () => planRevokeAccessToken(tokCtx, { tokenUuid: SELF_TOKEN_UUID }),
      /D7/
    );
    track.pass('d7_self_token_revocation_non_overridable');

    // SSRF & non-HTTPS webhook traps via real createWebhook + REQ-028 IPv6/IPv4-mapped/NAT64/TEST-NET + 307 header strip
    for (const ip of [
      '169.254.169.254',
      '127.0.0.1',
      '10.0.0.1',
      '192.168.1.1',
      '192.0.2.1',
      '198.51.100.1',
      '203.0.113.1',
      '::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '64:ff9b::127.0.0.1',
    ]) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected SSRF block for ${ip}`);
      await assert.rejects(() => assertPublicHostname(ip), /SSRF|private|reserved|blocked/i);
    }
    // DNS-resolved private/reserved/IPv4-mapped/NAT64 targets via hostname must also be blocked
    for (const resolvedIp of ['127.0.0.1', '10.0.0.1', '::ffff:10.0.0.1', '64:ff9b::127.0.0.1']) {
      const family = resolvedIp.includes(':') ? 6 : 4;
      await assert.rejects(
        () => assertPublicHostname('hooks.example.org', async () => [{ address: resolvedIp, family }]),
        /SSRF|private|reserved|blocked/i
      );
    }
    for (const url of [
      'http://169.254.169.254/latest/meta-data/',
      'http://hooks.example.com/notify',
      'https://127.0.0.1/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://user:pass@hooks.example.com/hook',
    ]) {
      await assert.rejects(
        () =>
          createWebhook(tokCtx, {
            namespace: 'acme',
            repository: 'webapp',
            name: 'evil-hook',
            hookUrl: url,
          }),
        /SSRF|HTTPS|private|reserved|credential|blocked|URL/i
      );
    }
    assert.equal(sim.webhookCreateCalls, 0);
    assert.throws(() => assertAllowedOutboundUrl('https://127.0.0.1/hook', 'hub'));

    // REQ-028: Disallowed 307 redirect target blocked (SSRF), and allowlisted cross-origin 307 strips Authorization & Cookie
    sim.redirectTargetUrl = 'http://169.254.169.254/latest/meta-data/';
    await assert.rejects(
      () =>
        safeFetch(
          `${baseUrl}/v2/namespaces/acme/repositories/redirect-test`,
          { method: 'GET', headers: { Authorization: `Bearer ${FAKE_PAT}` } },
          { purpose: 'hub', allowLocalOrigin: baseUrl }
        ),
      /SSRF|HTTPS|allowlist|blocked|private/i
    );

    const seenHop2Headers = [];
    const cdnUrl = 'https://production.cloudflare.docker.com/registry-v2/docker/registry/v2/blobs/sha256/ab/data';
    const redirRes = await safeFetch(
      `${baseUrl}/v2/namespaces/acme/repositories/redirect-test`,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${FAKE_PAT}`,
          Cookie: 'session=FAKE_TEST_ONLY_COOKIE',
        },
      },
      {
        purpose: 'oci-blob',
        allowLocalOrigin: baseUrl,
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchFn: async (url, init) => {
          const hdrs = new Headers(init?.headers);
          if (String(url) === cdnUrl) {
            seenHop2Headers.push({ auth: hdrs.get('authorization'), cookie: hdrs.get('cookie') });
            return new Response(JSON.stringify({ ok: true }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response('', { status: 307, headers: { location: cdnUrl } });
        },
      }
    );
    assert.equal(redirRes.status, 200);
    assert.equal(seenHop2Headers.length, 1);
    assert.equal(seenHop2Headers[0].auth, null, 'Authorization header must be stripped on cross-origin 307');
    assert.equal(seenHop2Headers[0].cookie, null, 'Cookie header must be stripped on cross-origin 307');
    track.pass('ssrf_private_ips_imds_and_non_https_webhooks_blocked');

    // All 4 retired Dec-2023 endpoints blocked locally inside HubClient.get() with 0 egress
    const { hub } = baseCtx.getBundle();
    const retiredRoutes = [
      '/v2/namespaces/acme/delete-images',
      '/v2/namespaces/acme/repositories/webapp/images',
      '/v2/namespaces/acme/repositories/webapp/images-summary',
      '/v2/namespaces/acme/repositories/webapp/images/sha256:abc/tags',
    ];
    for (const route of retiredRoutes) {
      await assert.rejects(() => hub.get(route, { authRequired: true }), /RETIRED_ENDPOINT_FORBIDDEN|retired/i);
    }
    assert.equal(sim.retiredHits, 0);
    track.pass('retired_dec_2023_endpoints_blocked_locally_zero_egress');
  } finally {
    await sim.stop();
  }
}

async function runScenario05Degraded(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { listAuditLogs } = await loadUpstream('services/tokenOrgService.js');

  let nowMs = Date.now();
  const sim = new LabHubOciSimulator({ nowMs: () => nowMs });
  const baseUrl = await sim.start();
  const sleepCalls = [];
  const ociSleepCalls = [];

  try {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'personal',
      DOCKERHUB_PROFILE: 'sre-ro',
    });
    const ctx = createServiceContext({
      runtime,
      nowMs: () => nowMs,
      hubDeps: {
        baseUrl,
        allowLocalOrigin: baseUrl,
        nowMs: () => nowMs,
        sleepFn: async (ms) => {
          sleepCalls.push(ms);
        },
      },
      ociDeps: {
        authBaseUrl: baseUrl,
        registryBaseUrl: baseUrl,
        allowLocalOrigin: baseUrl,
        nowMs: () => nowMs,
        sleepFn: async (ms) => {
          ociSleepCalls.push(ms);
        },
      },
    });
    const { hub, oci } = ctx.getBundle();

    // 1. Concurrent initial JWT fetch + concurrent JWT expiry refresh coalesce single-flight
    await Promise.all([
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
    ]);
    assert.equal(sim.authCalls, 1);

    // Advance virtual clock past JWT expiry and trigger 3 concurrent calls -> exactly 1 single-flight refresh
    nowMs += 3_700_000;
    await Promise.all([
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
    ]);
    assert.equal(sim.authCalls, 2);

    // Forced 401 refreshes JWT once and retries cleanly
    sim.force401Next = true;
    const repoAfter401 = await hub.get('/v2/namespaces/acme/repositories/webapp', {
      authRequired: true,
    });
    assert.equal(repoAfter401.name, 'webapp');
    assert.equal(sim.authCalls, 3);
    track.pass('concurrent_jwt_expiry_single_flight_and_401_retry');

    // 2. 429 Retry-After actually invokes bounded backoff delay & tracks rate limits
    sim.fail429Once = true;
    const repo = await hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true });
    assert.equal(repo.name, 'webapp');
    assert.ok(sleepCalls.length >= 1 && sleepCalls[0] >= 1000, `Expected Retry-After backoff >=1000ms, got ${JSON.stringify(sleepCalls)}`);
    assert.equal(hub.rateLimiter.getSnapshot().hub?.limit, 200);

    // v1.1.0 OciClient resilience: 401 token refresh + 429 Retry-After backoff
    sim.ociFail401Once = true;
    const ociAfter401 = await oci.headManifest('acme', 'webapp', 'latest');
    assert.equal(ociAfter401.exists, true);
    assert.ok(sim.ociTokenCalls >= 2, 'Expected OCI token refresh after 401');

    sim.ociFail429Once = true;
    const ociAfter429 = await oci.headManifest('acme', 'webapp', 'latest');
    assert.equal(ociAfter429.exists, true);
    assert.ok(ociSleepCalls.length >= 1 && ociSleepCalls[0] >= 1000, 'Expected OCI Retry-After backoff >=1000ms');
    track.pass('http_429_retry_after_bounded_backoff_and_tracking');

    // 3. Personal account auditlogs degrades cleanly to PLAN_FEATURE_UNAVAILABLE
    sim.auditLogForbidden = true;
    await assert.rejects(() => listAuditLogs(ctx, 'acme'), /PLAN_FEATURE_UNAVAILABLE|plan/i);
    track.pass('personal_account_auditlogs_degrades_to_plan_feature_unavailable');

    // 4. Three consecutive 503 failures trip Hub & OCI circuit breakers -> 4th fails fast with 0 egress
    sim.fail503Count = 10;
    for (let i = 0; i < 3; i += 1) {
      await assert.rejects(() =>
        hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true })
      );
    }
    const callsBeforeOpen = sim.requestLog.length;
    await assert.rejects(
      () => hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      /CIRCUIT_OPEN|circuit breaker/i
    );
    assert.equal(sim.requestLog.length, callsBeforeOpen);

    sim.ociFail503Count = 10;
    for (let i = 0; i < 3; i += 1) {
      await assert.rejects(() => oci.headManifest('acme', 'webapp', 'latest'));
    }
    const ociCallsBeforeOpen = sim.requestLog.length;
    await assert.rejects(() => oci.headManifest('acme', 'webapp', 'latest'), /CIRCUIT_OPEN|circuit breaker/i);
    assert.equal(sim.requestLog.length, ociCallsBeforeOpen);
    track.pass('consecutive_503_trips_circuit_breaker_fast_fail');
  } finally {
    await sim.stop();
  }
}

async function runScenario06HttpAndSec17(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { HardenedStreamableHttpServer } = await loadUpstream('http/streamableServer.js');
  const { writeAtomicFile0600 } = await loadUpstream('security/fileGuard.js');

  const workDir = path.join(SANDBOX, '06-streamable-http-rbac-sec17-audit');
  const dataDir = path.join(workDir, 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();

  const roToken = 'FAKE_TEST_ONLY_LAB_RO_BEARER_0123456789abcdef';
  const mutToken = 'FAKE_TEST_ONLY_LAB_MUT_BEARER_0123456789abcdef';
  const rbacPath = path.join(workDir, 'rbac.yaml');
  writeAtomicFile0600(
    rbacPath,
    [
      'principals:',
      '  - id: lab-reader',
      '    token_env: LAB_RO_TOKEN',
      '    scopes:',
      '      - dockerhub:read',
      '      - dockerhub:metrics',
      '  - id: lab-operator',
      '    token_env: LAB_MUT_TOKEN',
      '    scopes:',
      '      - dockerhub:read',
      '      - dockerhub:mutate',
      '      - dockerhub:metrics',
      '',
    ].join('\n')
  );
  const auditPath = path.join(workDir, 'http-audit.ndjson');

  const runtime = loadRuntimeConfig({
    DOCKERHUB_USERNAME: 'acme',
    DOCKERHUB_TOKEN: FAKE_PAT,
    DOCKERHUB_PROFILE: 'full',
    DOCKERHUB_ALLOW_WRITES: 'true',
    DOCKERHUB_DATA_DIR: dataDir,
    DOCKERHUB_AUDIT_LOG_FILE: auditPath,
  });

  const httpSrv = new HardenedStreamableHttpServer({
    runtime,
    host: '127.0.0.1',
    port: 0,
    allowedHosts: ['127.0.0.1', 'localhost'],
    allowedCidrs: ['127.0.0.1/32', '::1/128'],
    auth: { rbacFile: rbacPath, env: { LAB_RO_TOKEN: roToken, LAB_MUT_TOKEN: mutToken } },
    hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
  });
  const started = await httpSrv.start();

  try {
    // 401 unauthenticated + 6 OWASP OSHP headers
    const r401 = await rawHttp(`${started.url}/mcp`, 'POST', { 'content-type': 'application/json' }, '{}');
    assert.equal(r401.status, 401);
    for (const hdr of [
      'x-content-type-options',
      'x-frame-options',
      'content-security-policy',
      'referrer-policy',
      'cache-control',
      'strict-transport-security',
    ]) {
      assert.ok(r401.headers[hdr], `Missing OWASP OSHP header: ${hdr}`);
    }

    // 403 disallowed Host
    const r403 = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      { host: 'evil.invalid', authorization: `Bearer ${roToken}`, 'content-type': 'application/json' },
      '{}'
    );
    assert.equal(r403.status, 403);

    // 415 wrong Content-Type
    const r415 = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      { authorization: `Bearer ${roToken}`, 'content-type': 'text/plain' },
      'plain'
    );
    assert.equal(r415.status, 415);

    // 413 oversized > 256 KiB
    const r413 = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      { authorization: `Bearer ${roToken}`, 'content-type': 'application/json' },
      JSON.stringify({ pad: 'x'.repeat(270_000) })
    );
    assert.equal(r413.status, 413);

    // REQ-027: JSON-RPC batch array rejected with HTTP 400
    const r400Batch = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${roToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }])
    );
    assert.equal(r400Batch.status, 400, 'JSON-RPC batch array must be rejected with HTTP 400');
    track.pass('unauthenticated_401_host_403_content_type_415_body_413');

    // Authenticated /healthz and Prometheus /metrics
    const hz = await rawHttp(`${started.url}/healthz`, 'GET', { authorization: `Bearer ${roToken}` });
    assert.equal(hz.status, 200);
    const met = await rawHttp(`${started.url}/metrics`, 'GET', { authorization: `Bearer ${roToken}` });
    assert.equal(met.status, 200);
    assert.ok(met.body.includes('mcp_dockerhub_http_requests_total'));
    track.pass('authenticated_healthz_and_prometheus_metrics');

    // Read-only RBAC principal allowed to read (hub_search_public) + end-to-end SEC-17 sanitization over HTTP
    const readCall = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${roToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'hub_search_public', arguments: { query: 'webapp' } },
      })
    );
    assert.equal(readCall.status, 200, `Expected allowed HTTP read call 200, got ${readCall.status}: ${readCall.body}`);
    assert.equal(readCall.body.includes('acme/webapp'), true);
    assert.equal(readCall.body.includes('\u202e'), false, 'SEC-17: BiDi override leaked in HTTP MCP response');
    assert.equal(readCall.body.includes('\u200b'), false, 'SEC-17: Zero-width space leaked in HTTP MCP response');
    track.pass('sec17_prompt_injection_and_unicode_sanitized');

    // Read-only RBAC principal denied 403 on write tool AND on local file-writing hub_export_compliance_sarif (REQ-027)
    const mutCall = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${roToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'hub_create_repository', arguments: { namespace: 'acme', name: 'blocked' } },
      })
    );
    assert.equal(mutCall.status, 403);

    const roSarifCall = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${roToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'hub_export_compliance_sarif',
          arguments: { namespace: 'acme', output_path: path.join(dataDir, 'ro-blocked.sarif') },
        },
      })
    );
    assert.equal(roSarifCall.status, 403, 'REQ-027: RO principal must be denied 403 on local SARIF write');

    // REQ-027: DOCKERHUB_DATA_DIR confinement blocks path escape even with dockerhub:mutate
    const escapeCall = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${mutToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'hub_export_compliance_sarif',
          arguments: { namespace: 'acme', output_path: path.join(workDir, 'escaped.sarif') },
        },
      })
    );
    assert.equal(fs.existsSync(path.join(workDir, 'escaped.sarif')), false, 'REQ-027: Escaped SARIF file must not be created');
    assert.equal(escapeCall.body.includes('FILE_PERMISSION_ERROR'), true, 'REQ-027: Escape error must cite FILE_PERMISSION_ERROR');
    assert.equal(escapeCall.body.includes('DOCKERHUB_DATA_DIR'), true, 'REQ-027: Escape error must cite DOCKERHUB_DATA_DIR');

    // REQ-027 positive check: dockerhub:mutate principal succeeds writing SARIF inside DOCKERHUB_DATA_DIR with mode 0600
    const allowedSarifPath = path.join(dataDir, 'allowed-http.sarif');
    const allowedSarifCall = await rawHttp(
      `${started.url}/mcp`,
      'POST',
      {
        authorization: `Bearer ${mutToken}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'hub_export_compliance_sarif',
          arguments: { namespace: 'acme', output_path: allowedSarifPath },
        },
      })
    );
    assert.equal(allowedSarifCall.status, 200, `Expected allowed HTTP SARIF export 200, got ${allowedSarifCall.status}: ${allowedSarifCall.body}`);
    assert.equal(fs.existsSync(allowedSarifPath), true, 'Allowed SARIF file inside DOCKERHUB_DATA_DIR must be written');
    assert.equal(fs.statSync(allowedSarifPath).mode & 0o777, 0o600);
    assert.equal(fs.existsSync(`${allowedSarifPath}.sha256`), true);
    assert.equal(fs.statSync(`${allowedSarifPath}.sha256`).mode & 0o777, 0o600);
    assert.equal(JSON.parse(fs.readFileSync(allowedSarifPath, 'utf8')).version, '2.1.0');
    track.pass('rbac_0600_scope_enforcement_and_six_owasp_oshp_headers');

    // SEC-06 NDJSON audit log is chmod 0600, non-empty valid NDJSON, and contains zero leaked secrets
    assert.equal(fs.statSync(auditPath).mode & 0o777, 0o600);
    const auditRaw = fs.readFileSync(auditPath, 'utf8');
    const auditLines = auditRaw.trim().split('\n').filter(Boolean);
    assert.ok(auditLines.length >= 1, 'Expected non-empty NDJSON audit log');
    for (const line of auditLines) {
      const rec = JSON.parse(line);
      assert.equal(typeof rec.timestamp, 'string');
      assert.equal(typeof rec.event, 'string');
    }
    assert.equal(auditRaw.includes(FAKE_PAT), false);
    assert.equal(auditRaw.includes(roToken), false);
    assert.equal(auditRaw.includes(mutToken), false);
    track.pass('sec06_ndjson_0600_audit_log_zero_secret_leaks');
  } finally {
    await started.close();
    await sim.stop();
  }
}

async function runScenario07SbomAndOptInOci(track) {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createDockerHubMcpServer } = await loadUpstream('mcp/server.js');
  const { ATTESTATION_BLOB_MAX_BYTES, OciClient } = await loadUpstream('client/ociClient.js');
  const { Client } = await loadSdk('client/index.js');
  const { InMemoryTransport } = await loadSdk('inMemory.js');

  const DIGEST_A = `sha256:${'a'.repeat(64)}`;
  const DIGEST_B = `sha256:${'b'.repeat(64)}`;
  const ATT_A = `sha256:${'1'.repeat(64)}`;
  const ATT_B = `sha256:${'2'.repeat(64)}`;
  const BLOB_A = `sha256:${'3'.repeat(64)}`;
  const BLOB_B = `sha256:${'4'.repeat(64)}`;
  const BLOB_HUGE = `sha256:${'5'.repeat(64)}`;

  let authMode = 'valid';
  let referrersMode = 'api';
  let tokenHits = 0;

  const encodeDsse = (statement, keyid) =>
    JSON.stringify({
      payloadType: 'application/vnd.in-toto+json',
      payload: Buffer.from(JSON.stringify(statement), 'utf8').toString('base64'),
      signatures: [{ keyid, sig: 'FAKE_SIG_LAB_0001' }],
    });

  let baseUrl = '';
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    const p = decodeURIComponent(u.pathname);
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };

    if (p === '/token') {
      tokenHits += 1;
      return send(200, { token: 'lab-ext-bearer', expires_in: 300 });
    }
    if (authMode !== 'anon' && req.headers.authorization !== 'Bearer lab-ext-bearer') {
      const realm =
        authMode === 'evil-realm' ? 'https://evil.attacker.example/token' : `${baseUrl}/token`;
      return send(
        401,
        { errors: [{ code: 'UNAUTHORIZED' }] },
        { 'www-authenticate': `Bearer realm="${realm}",service="ghcr.io",scope="repository:acme/webapp:pull"` }
      );
    }
    if (p === '/v2/acme/webapp/manifests/v1.0.0') {
      return send(
        200,
        { mediaType: 'application/vnd.oci.image.manifest.v1+json', layers: [{ size: 1024 }] },
        { 'docker-content-digest': DIGEST_A }
      );
    }
    if (p === '/v2/acme/webapp/manifests/v1.1.0') {
      return send(
        200,
        { mediaType: 'application/vnd.oci.image.manifest.v1+json', layers: [{ size: 1024 }] },
        { 'docker-content-digest': DIGEST_B }
      );
    }
    if (p === `/v2/acme/webapp/referrers/${DIGEST_A}`) {
      if (referrersMode === 'tag-fallback') return send(404, { errors: [] });
      return send(200, {
        manifests: [{ digest: ATT_A, mediaType: 'application/vnd.oci.image.manifest.v1+json', artifactType: 'application/vnd.cyclonedx+json' }],
      });
    }
    if (p === `/v2/acme/webapp/manifests/sha256-${'a'.repeat(64)}`) {
      return send(200, {
        manifests: [{ digest: ATT_A, mediaType: 'application/vnd.oci.image.manifest.v1+json', artifactType: 'application/vnd.cyclonedx+json' }],
      });
    }
    if (p === `/v2/acme/webapp/referrers/${DIGEST_B}`) {
      return send(200, {
        manifests: [{ digest: ATT_B, mediaType: 'application/vnd.oci.image.manifest.v1+json', artifactType: 'application/spdx+json' }],
      });
    }
    if (p === `/v2/acme/webapp/manifests/${ATT_A}`) {
      return send(200, {
        layers: [{ mediaType: 'application/vnd.in-toto+json', digest: BLOB_A }],
      });
    }
    if (p === `/v2/acme/webapp/manifests/${ATT_B}`) {
      return send(200, {
        layers: [{ mediaType: 'application/spdx+json', digest: BLOB_B }],
      });
    }
    if (p === `/v2/acme/webapp/blobs/${BLOB_A}`) {
      return send(
        200,
        encodeDsse(
          {
            predicateType: 'https://cyclonedx.org/bom',
            predicate: {
              components: [
                { name: 'openssl', version: '3.0.14', purl: 'pkg:deb/debian/openssl@3.0.14' },
                { name: 'legacy-pkg', version: '1.0.0' },
              ],
            },
          },
          'cosign-base'
        )
      );
    }
    if (p === `/v2/acme/webapp/blobs/${BLOB_B}`) {
      return send(200, {
        spdxVersion: 'SPDX-2.3',
        packages: [
          {
            name: 'openssl',
            versionInfo: '3.0.15',
            externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:deb/debian/openssl@3.0.15' }],
          },
          { name: 'new-pkg', versionInfo: '2.0.0' },
        ],
      });
    }
    if (p === `/v2/acme/webapp/blobs/${BLOB_HUGE}`) {
      return send(200, 'x'.repeat(ATTESTATION_BLOB_MAX_BYTES + 256));
    }
    return send(404, { errors: [{ code: 'MANIFEST_UNKNOWN' }] });
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${String(srv.address().port)}`;

  try {
    // 1. Default empty DOCKERHUB_OCI_EXTRA_REGISTRIES MUST reject ghcr.io fail-closed
    const defaultRuntime = loadRuntimeConfig({ DOCKERHUB_USERNAME: 'acme', DOCKERHUB_TOKEN: FAKE_PAT });
    const defaultAccount = defaultRuntime.accounts.get(defaultRuntime.defaultAccountId);
    const lockedOci = new OciClient(defaultAccount, {
      allowLocalOrigin: baseUrl,
      registryBaseOverrides: { 'ghcr.io': baseUrl },
    });
    await assert.rejects(
      () => lockedOci.inspectManifest('acme', 'webapp', 'v1.0.0', { registry: 'ghcr.io' }),
      (err) => err?.code === 'SSRF_BLOCKED'
    );
    track.pass('default_empty_extra_registries_blocks_ghcr_fail_closed');

    // 2. Malicious WWW-Authenticate realm MUST abort fail-closed with SSRF_BLOCKED
    authMode = 'evil-realm';
    const optInOci = new OciClient(defaultAccount, {
      allowLocalOrigin: baseUrl,
      extraRegistries: ['ghcr.io', 'zot.example.com'],
      registryBaseOverrides: { 'ghcr.io': baseUrl, 'zot.example.com': baseUrl },
    });
    await assert.rejects(
      () => optInOci.headManifest('acme', 'webapp', 'v1.0.0', 'ghcr.io'),
      (err) => err?.code === 'SSRF_BLOCKED'
    );
    track.pass('untrusted_bearer_realm_blocked_ssrf_fail_closed');

    // 3. Opt-in GHCR Bearer challenge + Zot OCI 1.1 Referrers Tag Schema fallback
    authMode = 'valid';
    referrersMode = 'api';
    tokenHits = 0;
    const ghcrInsp = await optInOci.inspectManifest('acme', 'webapp', 'v1.0.0', {
      registry: 'ghcr.io',
      includeConfig: false,
    });
    assert.equal(ghcrInsp.registry, 'ghcr.io');
    assert.equal(ghcrInsp.attestations[0]?.source, 'referrers');
    assert.equal(tokenHits, 1);

    authMode = 'anon';
    referrersMode = 'tag-fallback';
    const zotInsp = await optInOci.inspectManifest('acme', 'webapp', 'v1.0.0', {
      registry: 'zot.example.com',
      includeConfig: false,
    });
    assert.equal(zotInsp.registry, 'zot.example.com');
    assert.equal(zotInsp.attestations[0]?.source, 'referrers-tag');
    track.pass('optin_multi_registry_bearer_challenge_and_tag_fallback_pass');

    // 4. Real MCP InMemoryTransport hub_diff_sbom_attestations + >2 MiB blob cap fail-closed
    authMode = 'valid';
    referrersMode = 'api';
    const optRuntime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_PROFILE: 'sre-ro',
      DOCKERHUB_OCI_EXTRA_REGISTRIES: 'ghcr.io',
    });
    const created = createDockerHubMcpServer({
      runtime: optRuntime,
      ociDeps: {
        authBaseUrl: baseUrl,
        registryBaseUrl: baseUrl,
        allowLocalOrigin: baseUrl,
        registryBaseOverrides: { 'ghcr.io': baseUrl },
      },
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'lab-sbom-client', version: '1.2.0' });
    await created.server.connect(st);
    await client.connect(ct);
    try {
      const diffRes = await client.callTool({
        name: 'hub_diff_sbom_attestations',
        arguments: {
          namespace: 'acme',
          repository: 'webapp',
          base_ref: 'v1.0.0',
          target_ref: 'v1.1.0',
          registry: 'ghcr.io',
        },
      });
      const data = diffRes.structuredContent?.data;
      assert.equal(diffRes.structuredContent?.ok, true);
      assert.equal(data.registry, 'ghcr.io');
      assert.deepEqual(data.added_packages.map((p) => p.name), ['new-pkg']);
      assert.deepEqual(data.removed_packages.map((p) => p.name), ['legacy-pkg']);
      assert.equal(data.changed_packages[0]?.name, 'openssl');
      assert.equal(data.changed_packages[0]?.from_version, '3.0.14');
      assert.equal(data.changed_packages[0]?.to_version, '3.0.15');
      assert.ok(data.base.signers.includes('dsse:cosign-base'));
    } finally {
      await client.close();
      await created.server.close();
    }

    await assert.rejects(
      () => optInOci.fetchJsonBlob('acme', 'webapp', BLOB_HUGE, { registry: 'ghcr.io' }),
      (err) => err?.code === 'SSRF_BLOCKED'
    );
    track.pass('hub_diff_sbom_attestations_dsse_cyclonedx_spdx_and_oversized_cap');
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

export const SCENARIOS = [
  ['01-virgin-tty-fileguard-offline', runScenario01Virgin],
  ['02-nominal-sre-ro-oci-sarif', runScenario02Nominal],
  ['03-safe-mode-prune-d1-d8', runScenario03SafeModePrune],
  ['04-adversarial-d5-d6-d7-ssrf-retired', runScenario04Adversarial],
  ['05-degraded-ratelimit-circuit-plan', runScenario05Degraded],
  ['06-streamable-http-rbac-sec17-audit', runScenario06HttpAndSec17],
  ['07-sbom-diff-and-optin-oci-v11', runScenario07SbomAndOptInOci],
];

async function main() {
  let selected;
  try {
    selected = parseCliSelection(process.argv.slice(2), SCENARIOS);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(err?.exitCode || 2);
  }
  let passed = 0;
  for (const [name, fn] of selected) {
    const manifestPath = path.join(SANDBOX, name, 'expected-findings.json');
    const manifest = loadAndValidateManifest(manifestPath, name);
    const track = createAssertionTracker(manifest);
    await fn(track);
    track.verifyAll();
    passed += 1;
    console.log(`PASS ${name}`);
  }
  console.log(`LAB_SUMMARY: mcp-dockerhub-lab ${passed}/${selected.length} scenarios passed`);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    console.error(err?.stack || String(err));
    process.exit(1);
  });
}
