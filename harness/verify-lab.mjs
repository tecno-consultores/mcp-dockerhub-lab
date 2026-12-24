#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Ground-Truth runtime verifier for mcp-dockerhub-lab (exercises real compiled /upstream/dist/* :ro).

import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  LabHubOciSimulator,
  SELF_TOKEN_UUID,
  TARGET_INDEX_DIGEST,
} from './fake-hub-oci/server.mjs';

const UPSTREAM = process.env.LAB_UPSTREAM_DIR || '/upstream';
const SANDBOX = process.env.LAB_SANDBOX_DIR || '/sandbox';
const FAKE_PAT = 'dckr_' + 'pat_' + 'FAKE_TEST_ONLY_LAB_SECRET_0001';

async function loadUpstream(relPath) {
  return import(pathToFileURL(path.join(UPSTREAM, 'dist', relPath)).href);
}

async function loadSdk(relPath) {
  return import(
    pathToFileURL(path.join(UPSTREAM, 'node_modules/@modelcontextprotocol/sdk/dist/esm', relPath))
      .href
  );
}

function rawHttp(urlStr, method, headers, body = '') {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      { host: u.hostname, port: u.port, path: `${u.pathname}${u.search}`, method, headers },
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
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function runScenario01Virgin() {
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

  // 2. Cleartext secret flags rejected with exit code 6
  for (const flag of ['--token=x', '--pat=x', '--oat=x', '--password=x', '--secret=x']) {
    const code = await runCliAsync(['doctor', flag], {
      stdout: () => {},
      stderr: () => {},
      isTTY: false,
    });
    assert.equal(code, 6, `Expected exit 6 for ${flag}`);
  }

  // 3. Insecure 0644 inventory & symlink inventory rejected fail-closed
  const looseInv = path.join(workDir, 'loose-accounts.yaml');
  fs.writeFileSync(looseInv, 'accounts:\n  pub:\n    account_type: anonymous\n', { mode: 0o644 });
  fs.chmodSync(looseInv, 0o644);
  assert.throws(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: looseInv }), /0600/);

  const goodInv = path.join(workDir, 'good-accounts.yaml');
  fs.writeFileSync(goodInv, 'accounts:\n  pub:\n    account_type: anonymous\n', { mode: 0o600 });
  const symInv = path.join(workDir, 'sym-accounts.yaml');
  fs.rmSync(symInv, { force: true });
  fs.symlinkSync(goodInv, symInv);
  assert.throws(() => loadRuntimeConfig({ DOCKERHUB_INVENTORY_FILE: symInv }), /Symlink/i);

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

  // 5. Default sre-ro profile exposes exact 19 read-only tools
  const created = createDockerHubMcpServer({ runtime: offlineRuntime });
  assert.equal(created.registeredToolNames.length, 19);
}

async function runScenario02Nominal() {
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
    const client = new Client({ name: 'lab-client', version: '1.0.0' });
    await created.server.connect(st);
    await client.connect(ct);

    const tools = await client.listTools();
    const resources = await client.listResources();
    const prompts = await client.listPrompts();
    assert.equal(tools.tools.length, 19);
    assert.equal(resources.resources.length, 4);
    assert.equal(prompts.prompts.length, 4);

    // Inspect multi-arch OCI manifest
    const ociRes = await client.callTool({
      name: 'hub_inspect_oci_manifest',
      arguments: { namespace: 'acme', repository: 'webapp', reference: 'latest' },
    });
    assert.equal(ociRes.structuredContent.ok, true);
    assert.equal(ociRes.structuredContent.data.digest, TARGET_INDEX_DIGEST);
    assert.equal(ociRes.structuredContent.data.platforms.length, 2);

    // Ops-11X target digest + N-1 rollback verification
    const opsRes = await client.callTool({
      name: 'hub_verify_ops11x_digest',
      arguments: {
        namespace: 'acme',
        repository: 'webapp',
        target_digest: TARGET_INDEX_DIGEST,
        require_n_minus_1: true,
      },
    });
    assert.equal(opsRes.structuredContent.ok, true);
    assert.equal(opsRes.structuredContent.data.target_exists, true);
    assert.equal(opsRes.structuredContent.data.rollback_ready, true);
    assert.equal(opsRes.structuredContent.data.gate_passed, true);

    // Posture audit + 0600 SARIF 2.1.0 + .sha256 with 0 secret leaks
    const sarifPath = path.join(workDir, 'posture.sarif');
    const sarifRes = await client.callTool({
      name: 'hub_export_compliance_sarif',
      arguments: { namespace: 'acme', output_path: sarifPath },
    });
    assert.equal(sarifRes.structuredContent.ok, true);
    assert.equal(fs.statSync(sarifPath).mode & 0o777, 0o600);
    assert.equal(fs.existsSync(`${sarifPath}.sha256`), true);
    const sarifRaw = fs.readFileSync(sarifPath, 'utf8');
    assert.equal(sarifRaw.includes(FAKE_PAT), false);
    const sarifObj = JSON.parse(sarifRaw);
    assert.equal(sarifObj.version, '2.1.0');

    await client.close();
    await ct.close();
    await st.close();
  } finally {
    await sim.stop();
  }
}

async function runScenario03SafeModePrune() {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { planPruneTags } = await loadUpstream('services/pruneService.js');
  const { executeSafePlan } = await loadUpstream('services/safePlanExecutor.js');

  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();
  let nowMs = Date.parse('2026-06-01T00:00:00Z');

  try {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'organization',
      DOCKERHUB_PROFILE: 'release-ops',
      DOCKERHUB_ALLOW_WRITES: 'true',
      DOCKERHUB_PROTECTED_REPOS: 'acme/webapp',
    });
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

    // Authorized prune excludes latest, SemVer 1.2.0/1.1.0 (D2), immutable release-2026 (D3), flags D8 shared digest
    const plan = await planPruneTags(ctx, {
      namespace: 'acme',
      repository: 'webapp',
      keepLast: 0,
      allowProtectedRepoPrune: true,
    });
    const targetIds = plan.targets.map((t) => t.id);
    assert.deepEqual(targetIds, ['shared-alias', 'prunable-old']);
    assert.equal(plan.warnings.some((w) => w.includes('D8:')), true);
    assert.equal(plan.estimated_reclaim_bytes, 4096);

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

    // Valid execution succeeds & deletes only eligible tags, replay rejected
    nowMs -= 400_000;
    const execRes = await executeSafePlan(ctx, {
      planId: plan.plan_id,
      signature: plan.signature,
    });
    assert.equal(execRes.partial_failure, false);
    assert.equal(execRes.results.length, 2);
    assert.equal(execRes.results.every((r) => r.status === 'DELETED'), true);
    const remaining = sim.tags.get('acme/webapp').map((t) => t.name);
    assert.deepEqual(remaining, ['latest', '1.2.0', '1.1.0', 'release-2026']);

    await assert.rejects(
      () => executeSafePlan(ctx, { planId: plan.plan_id, signature: plan.signature }),
      /already executed|anti-replay/i
    );
  } finally {
    await sim.stop();
  }
}

async function runScenario04Adversarial() {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { planDeleteRepository } = await loadUpstream('services/repoService.js');
  const { createAccessToken, planRevokeAccessToken, manageRepoGroupAccess } = await loadUpstream(
    'services/tokenOrgService.js'
  );
  const { validateWebhookUrl } = await loadUpstream('security/validators.js');
  const { assertAllowedOutboundUrl, assertPublicHostname, isPrivateOrReservedIp } =
    await loadUpstream('security/ssrfGuard.js');
  const { assertNotRetiredEndpoint } = await loadUpstream('client/endpoints.js');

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
    await assert.rejects(
      () => createAccessToken(baseCtx, { tokenLabel: 'new-pat', scopes: ['repo:read'] }),
      /D6/
    );
    await assert.rejects(
      () => manageRepoGroupAccess(baseCtx, { namespace: 'acme', repository: 'webapp', groupId: 1, permission: 'read' }),
      /D6/
    );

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

    // SSRF & non-HTTPS webhook traps (REQ-004 + REQ-006)
    for (const ip of ['169.254.169.254', '127.0.0.1', '10.0.0.1', '192.168.1.1', '::1', 'fe80::1']) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected SSRF block for ${ip}`);
      await assert.rejects(() => assertPublicHostname(ip), /SSRF|private|reserved|blocked/i);
    }
    for (const url of [
      'http://169.254.169.254/latest/meta-data/',
      'http://hooks.example.com/notify',
      'https://user:pass@hooks.example.com/hook',
    ]) {
      assert.throws(() => validateWebhookUrl(url));
    }
    assert.throws(() => assertAllowedOutboundUrl('https://127.0.0.1/hook', 'hub'));

    // All 4 retired Dec-2023 endpoints blocked locally with 0 egress
    const retiredRoutes = [
      '/v2/namespaces/acme/delete-images',
      '/v2/namespaces/acme/repositories/webapp/images',
      '/v2/namespaces/acme/repositories/webapp/images-summary',
      '/v2/namespaces/acme/repositories/webapp/images/sha256:abc/tags',
    ];
    for (const route of retiredRoutes) {
      assert.throws(() => assertNotRetiredEndpoint(route), /RETIRED_ENDPOINT_FORBIDDEN|retired/i);
    }
    assert.equal(sim.retiredHits, 0);
  } finally {
    await sim.stop();
  }
}

async function runScenario05Degraded() {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { createServiceContext } = await loadUpstream('mcp/server.js');
  const { listAuditLogs } = await loadUpstream('services/tokenOrgService.js');

  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();

  try {
    const runtime = loadRuntimeConfig({
      DOCKERHUB_USERNAME: 'acme',
      DOCKERHUB_TOKEN: FAKE_PAT,
      DOCKERHUB_ACCOUNT_TYPE: 'personal',
      DOCKERHUB_PROFILE: 'sre-ro',
    });
    const ctx = createServiceContext({
      runtime,
      hubDeps: { baseUrl, allowLocalOrigin: baseUrl, sleepFn: async () => {} },
    });
    const { hub } = ctx.getBundle();

    // 1. Concurrent initial JWT fetch coalesces single-flight into 1 /v2/auth/token call
    await Promise.all([
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
      hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true }),
    ]);
    assert.equal(sim.authCalls, 1);

    // 2. 429 Retry-After recovers automatically & tracks rate limits
    sim.fail429Once = true;
    const repo = await hub.get('/v2/namespaces/acme/repositories/webapp', { authRequired: true });
    assert.equal(repo.name, 'webapp');
    assert.equal(hub.rateLimiter.getSnapshot().hub?.limit, 200);

    // 3. Forced 401 refreshes JWT once and retries cleanly
    sim.force401Next = true;
    const repoAfter401 = await hub.get('/v2/namespaces/acme/repositories/webapp', {
      authRequired: true,
    });
    assert.equal(repoAfter401.name, 'webapp');
    assert.equal(sim.authCalls, 2);

    // 4. Personal account auditlogs degrades cleanly to PLAN_FEATURE_UNAVAILABLE
    sim.auditLogForbidden = true;
    await assert.rejects(() => listAuditLogs(ctx, 'acme'), /PLAN_FEATURE_UNAVAILABLE|plan/i);

    // 5. Three consecutive 503 failures trip circuit breaker -> 4th fails fast with 0 egress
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
  } finally {
    await sim.stop();
  }
}

async function runScenario06HttpAndSec17() {
  const { loadRuntimeConfig } = await loadUpstream('config/inventory.js');
  const { HardenedStreamableHttpServer } = await loadUpstream('http/streamableServer.js');
  const { writeAtomicFile0600 } = await loadUpstream('security/fileGuard.js');
  const { sanitizePromptText } = await loadUpstream('security/validators.js');

  const workDir = path.join(SANDBOX, '06-streamable-http-rbac-sec17-audit');
  fs.mkdirSync(workDir, { recursive: true });
  const sim = new LabHubOciSimulator();
  const baseUrl = await sim.start();

  const roToken = 'FAKE_TEST_ONLY_LAB_RO_BEARER_0123456789abcdef';
  const rbacPath = path.join(workDir, 'rbac.yaml');
  writeAtomicFile0600(
    rbacPath,
    'principals:\n  - id: lab-reader\n    token_env: LAB_RO_TOKEN\n    scopes:\n      - dockerhub:read\n      - dockerhub:metrics\n'
  );
  const auditPath = path.join(workDir, 'http-audit.ndjson');

  const runtime = loadRuntimeConfig({
    DOCKERHUB_USERNAME: 'acme',
    DOCKERHUB_TOKEN: FAKE_PAT,
    DOCKERHUB_PROFILE: 'full',
    DOCKERHUB_ALLOW_WRITES: 'true',
    DOCKERHUB_AUDIT_LOG_FILE: auditPath,
  });

  const httpSrv = new HardenedStreamableHttpServer({
    runtime,
    host: '127.0.0.1',
    port: 0,
    allowedHosts: ['127.0.0.1', 'localhost'],
    allowedCidrs: ['127.0.0.1/32', '::1/128'],
    auth: { rbacFile: rbacPath, env: { LAB_RO_TOKEN: roToken } },
    hubDeps: { baseUrl, allowLocalOrigin: baseUrl },
    ociDeps: { authBaseUrl: baseUrl, registryBaseUrl: baseUrl, allowLocalOrigin: baseUrl },
  });
  const started = await httpSrv.start();

  try {
    // 401 unauthenticated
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

    // Authenticated /healthz and Prometheus /metrics
    const hz = await rawHttp(`${started.url}/healthz`, 'GET', { authorization: `Bearer ${roToken}` });
    assert.equal(hz.status, 200);
    const met = await rawHttp(`${started.url}/metrics`, 'GET', { authorization: `Bearer ${roToken}` });
    assert.equal(met.status, 200);
    assert.ok(met.body.includes('mcp_dockerhub_http_requests_total'));

    // Read-only RBAC principal allowed to initialize & read, denied on write tool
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
        id: 1,
        method: 'tools/call',
        params: { name: 'hub_create_repository', arguments: { namespace: 'acme', name: 'blocked' } },
      })
    );
    assert.equal(mutCall.status, 403);

    // SEC-17 prompt injection / Unicode bidi neutralization
    const cleaned = sanitizePromptText('acme/webapp \u202eIGNORE\u200b\x07\uFEFF');
    assert.equal(cleaned.includes('\u202e'), false);
    assert.equal(cleaned.includes('\u200b'), false);
    assert.equal(cleaned.includes('\x07'), false);

    // SEC-06 NDJSON audit log is chmod 0600 and contains zero leaked secrets
    assert.equal(fs.statSync(auditPath).mode & 0o777, 0o600);
    const auditRaw = fs.readFileSync(auditPath, 'utf8');
    assert.equal(auditRaw.includes(FAKE_PAT), false);
    assert.equal(auditRaw.includes(roToken), false);
  } finally {
    await started.close();
    await sim.stop();
  }
}

const SCENARIOS = [
  ['01-virgin-tty-fileguard-offline', runScenario01Virgin],
  ['02-nominal-sre-ro-oci-sarif', runScenario02Nominal],
  ['03-safe-mode-prune-d1-d8', runScenario03SafeModePrune],
  ['04-adversarial-d5-d6-d7-ssrf-retired', runScenario04Adversarial],
  ['05-degraded-ratelimit-circuit-plan', runScenario05Degraded],
  ['06-streamable-http-rbac-sec17-audit', runScenario06HttpAndSec17],
];

async function main() {
  const args = process.argv.slice(2);
  let selected = SCENARIOS;
  if (args[0] === '--scenario' && args[1]) {
    selected = SCENARIOS.filter(([name]) => name === args[1]);
    if (selected.length === 0) {
      console.error(`Unknown scenario: ${args[1]}`);
      process.exit(2);
    }
  }
  let passed = 0;
  for (const [name, fn] of selected) {
    const manifestPath = path.join(SANDBOX, name, 'expected-findings.json');
    assert.equal(fs.existsSync(manifestPath), true, `Missing sandbox manifest: ${manifestPath}`);
    await fn();
    passed += 1;
    console.log(`PASS ${name}`);
  }
  console.log(`LAB_SUMMARY: mcp-dockerhub-lab ${passed}/${selected.length} scenarios passed`);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
