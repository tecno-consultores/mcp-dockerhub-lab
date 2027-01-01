// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Node.js unit tests for mcp-dockerhub-lab harness modules (verify-lab.mjs & fake-hub-oci/server.mjs).

import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import {
  LabHubOciSimulator,
  N_MINUS_1_DIGEST,
  TARGET_INDEX_DIGEST,
} from '../harness/fake-hub-oci/server.mjs';
import {
  loadAndValidateManifest,
  parseCliSelection,
  SCENARIOS,
} from '../harness/verify-lab.mjs';

describe('verify-lab manifest & CLI selection helpers', () => {
  it('exposes exactly 7 scenarios matching scenarios/ directories', () => {
    assert.equal(SCENARIOS.length, 7);
    const scenariosDir = path.resolve(import.meta.dirname, '..', 'scenarios');
    for (const [name] of SCENARIOS) {
      const manifestPath = path.join(scenariosDir, name, 'expected-findings.json');
      const parsed = loadAndValidateManifest(manifestPath, name);
      assert.equal(parsed.scenario, name);
      assert.ok(parsed.assertions.length > 0);
    }
  });

  it('rejects malformed, missing, or mismatched manifests fail-closed', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-manifest-test-'));
    try {
      assert.throws(() => loadAndValidateManifest(path.join(tmpDir, 'missing.json'), 's1'));

      const badSchema = path.join(tmpDir, 'bad-schema.json');
      fs.writeFileSync(
        badSchema,
        JSON.stringify({
          schema_version: '2.0.0',
          scenario: 's1',
          target: 'mcp-dockerhub-rest',
          expected_status: 'PASS',
          assertions: ['a1'],
        })
      );
      assert.throws(() => loadAndValidateManifest(badSchema, 's1'), /schema_version/);

      const emptyAssertions = path.join(tmpDir, 'empty-assertions.json');
      fs.writeFileSync(
        emptyAssertions,
        JSON.stringify({
          schema_version: '1.0.0',
          scenario: 's1',
          target: 'mcp-dockerhub-rest',
          expected_status: 'PASS',
          assertions: [],
        })
      );
      assert.throws(() => loadAndValidateManifest(emptyAssertions, 's1'), /assertions/);

      const badTarget = path.join(tmpDir, 'bad-target.json');
      fs.writeFileSync(
        badTarget,
        JSON.stringify({
          schema_version: '1.0.0',
          scenario: 's1',
          target: 'wrong-repo',
          expected_status: 'PASS',
          assertions: ['a1'],
        })
      );
      assert.throws(() => loadAndValidateManifest(badTarget, 's1'), /target/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses --all, --scenario <name>, and rejects unknown/invalid CLI arguments with exitCode 2', () => {
    assert.equal(parseCliSelection([], SCENARIOS).length, 7);
    assert.equal(parseCliSelection(['--all'], SCENARIOS).length, 7);
    const single = parseCliSelection(['--scenario', '01-virgin-tty-fileguard-offline'], SCENARIOS);
    assert.equal(single.length, 1);
    assert.equal(single[0][0], '01-virgin-tty-fileguard-offline');

    assert.throws(
      () => parseCliSelection(['--scenario', '99-does-not-exist'], SCENARIOS),
      (err) => err instanceof Error && err.exitCode === 2
    );
    assert.throws(
      () => parseCliSelection(['--unknown-flag'], SCENARIOS),
      (err) => err instanceof Error && err.exitCode === 2
    );
  });
});

describe('LabHubOciSimulator HTTP routes & negative guards', () => {
  it('returns 404 MANIFEST_UNKNOWN for unknown OCI tags/digests, 400 on bad URI encoding, and 410 on retired routes', async () => {
    const sim = new LabHubOciSimulator();
    const baseUrl = await sim.start();
    try {
      const unknownTag = await fetch(`${baseUrl}/v2/acme/webapp/manifests/nonexistent-tag`);
      assert.equal(unknownTag.status, 404);
      const unknownTagJson = await unknownTag.json();
      assert.equal(unknownTagJson.errors[0].code, 'MANIFEST_UNKNOWN');

      const unknownDigest = await fetch(
        `${baseUrl}/v2/acme/webapp/manifests/${encodeURIComponent(`sha256:${'9'.repeat(64)}`)}`
      );
      assert.equal(unknownDigest.status, 404);

      const knownLatest = await fetch(`${baseUrl}/v2/acme/webapp/manifests/latest`);
      assert.equal(knownLatest.status, 200);
      assert.equal(knownLatest.headers.get('docker-content-digest'), TARGET_INDEX_DIGEST);

      const knownPrev = await fetch(`${baseUrl}/v2/acme/webapp/manifests/1.1.0`);
      assert.equal(knownPrev.status, 200);
      assert.equal(knownPrev.headers.get('docker-content-digest'), N_MINUS_1_DIGEST);

      const badManifestEnc = await fetch(`${baseUrl}/v2/acme/webapp/manifests/%E0%A4%A`);
      assert.equal(badManifestEnc.status, 400);

      const badBlobEnc = await fetch(`${baseUrl}/v2/acme/webapp/blobs/%E0%A4%A`);
      assert.equal(badBlobEnc.status, 400);

      const badTagEnc = await fetch(
        `${baseUrl}/v2/namespaces/acme/repositories/webapp/tags/%E0%A4%A`
      );
      assert.equal(badTagEnc.status, 400);

      const retired = await fetch(`${baseUrl}/v2/namespaces/acme/delete-images`);
      assert.equal(retired.status, 410);
      assert.equal(sim.retiredHits, 1);
    } finally {
      await sim.stop();
    }
  });
});
