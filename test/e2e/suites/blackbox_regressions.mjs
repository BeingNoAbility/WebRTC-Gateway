/**
 * Black-Box Regression Suites Orchestrator (Suites 10, 13, 14, 15)
 * Delegates to domain-split suite modules while preserving exact suite names and registration order.
 */

import { registerBlackboxSuites10To14 } from './blackbox_suites_10_14.mjs';
import { registerBlackboxSuite15 } from './blackbox_suite15.mjs';

export function registerBlackboxRegressionSuites(ctx) {
  registerBlackboxSuites10To14(ctx);
  registerBlackboxSuite15(ctx);
}
