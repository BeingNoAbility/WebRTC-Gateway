/**
 * Unified Real Chrome CDP End-to-End Test Matrix (P2PMux V8)
 * Thin sequential orchestrator sharing a single `workDir`, compiled `signal` (-tags embedweb)
 * & `agent` binaries, and test TLS CA across all 5 domain suite modules (Suites 1–16):
 *
 *  - `suites/core_transport.mjs`       : Suites 1, 2 & 3, 6, 7
 *  - `suites/security_sandbox.mjs`     : Suites 4, 5, 11
 *  - `suites/web_compat.mjs`           : Suites 8, 9, 12
 *  - `suites/blackbox_regressions.mjs` : Suites 10, 13, 14, 15
 *  - `suites/mobile_a11y.mjs`          : Suite 16 (390x844 mobile viewport & CDP keyboard a11y)
 */

import test from 'node:test';
import fs from 'node:fs';
import {
  buildV7Binaries,
  createTempWorkdir,
  generateTestCert,
} from './cdp_harness.mjs';
import { registerBlackboxRegressionSuites } from './suites/blackbox_regressions.mjs';
import { registerCoreTransportSuites } from './suites/core_transport.mjs';
import { registerMobileA11ySuites } from './suites/mobile_a11y.mjs';
import { registerSecuritySandboxSuites } from './suites/security_sandbox.mjs';
import { registerWebCompatSuites } from './suites/web_compat.mjs';

const workDir = createTempWorkdir();
const { signalBin, agentBin } = buildV7Binaries(workDir);
const tlsCert = generateTestCert(workDir, [
  'portal.example.com',
  'app.example.net',
  'sandbox.example.net',
  '*.sandbox.example.net',
  'evil.example.org',
]);

test.after(() => {
  fs.rmSync(workDir, { recursive: true, force: true });
});

const ctx = {
  workDir,
  signalBin,
  agentBin,
  tlsCert,
};

registerCoreTransportSuites(ctx);
registerSecuritySandboxSuites(ctx);
registerWebCompatSuites(ctx);
registerBlackboxRegressionSuites(ctx);
registerMobileA11ySuites(ctx);
