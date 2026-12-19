import assert from 'node:assert/strict';
import test from 'node:test';
import { loadTsModule } from './_loader.mjs';
import { flushMicrotasks } from './_helpers.mjs';

const { StatsCollector } = await loadTsModule('web/src/portal/core/stats_collector.ts');

function installFakeIntervalAndClock(startNow = 10_000) {
  const prevSetInterval = globalThis.setInterval;
  const prevClearInterval = globalThis.clearInterval;
  const prevNow = Date.now;
  let now = startNow;
  let nextId = 1;
  const intervals = new Map();

  globalThis.setInterval = (fn, ms) => {
    const id = nextId++;
    intervals.set(id, { fn, ms });
    return id;
  };
  globalThis.clearInterval = (id) => {
    intervals.delete(id);
  };
  Date.now = () => now;

  return {
    advance(ms) {
      now += ms;
    },
    async triggerAll() {
      const jobs = Array.from(intervals.values()).map((entry) => entry.fn());
      await Promise.all(jobs);
    },
    activeCount: () => intervals.size,
    restore() {
      globalThis.setInterval = prevSetInterval;
      globalThis.clearInterval = prevClearInterval;
      Date.now = prevNow;
    },
  };
}

function makeStatsReport(entries) {
  return {
    forEach(cb) {
      for (const e of entries) cb(e);
    },
  };
}

test('StatsCollector: Chromium selectedCandidatePairId, Firefox fallbacks & monotonic clamping on counter reset', async () => {
  const clock = installFakeIntervalAndClock(50_000);
  try {
    const collector = new StatsCollector();
    const updates = [];
    let currentEntries = [];
    const pc = {
      async getStats() {
        return makeStatsReport(currentEntries);
      },
    };
    const mux = { activeStreamCount: 3, poolSize: 12 };

    collector.start(
      () => pc,
      () => mux,
      (snap) => updates.push(snap),
      1_500
    );

    // 1. Chromium path: transport.selectedCandidatePairId + local-candidate
    currentEntries = [
      { id: 'lc1', type: 'local-candidate', candidateType: 'host' },
      { id: 'lc2', type: 'local-candidate', candidateType: 'relay' },
      {
        id: 'pair-a',
        type: 'candidate-pair',
        state: 'succeeded',
        nominated: true,
        currentRoundTripTime: 0.025,
        localCandidateId: 'lc1',
      },
      {
        id: 'pair-b',
        type: 'candidate-pair',
        state: 'succeeded',
        nominated: false,
        currentRoundTripTime: 0.088,
        localCandidateId: 'lc2',
      },
      {
        id: 't1',
        type: 'transport',
        selectedCandidatePairId: 'pair-b',
        bytesSent: 2000,
        bytesReceived: 4000,
      },
    ];
    clock.advance(2_000);
    await clock.triggerAll();
    assert.equal(updates.length, 1);
    assert.equal(updates[0].rttMs, 88);
    assert.equal(updates[0].candidateType, 'relay');
    assert.equal(updates[0].txBps, 1000);
    assert.equal(updates[0].rxBps, 2000);
    assert.equal(updates[0].activeStreams, 3);
    assert.equal(updates[0].poolSize, 12);

    // 2. Monotonic clamping on counter reset (bytesSent/bytesReceived drop below lastBytes*)
    currentEntries = [
      { id: 'lc1', type: 'local-candidate', candidateType: 'srflx' },
      {
        id: 'pair-ff',
        type: 'candidate-pair',
        selected: true,
        state: 'succeeded',
        currentRoundTripTime: 0.012,
        bytesSent: 500,
        bytesReceived: 100,
        localCandidateId: 'lc1',
      },
    ];
    clock.advance(1_000);
    await clock.triggerAll();
    assert.equal(updates.length, 2);
    assert.equal(updates[1].rttMs, 12);
    assert.equal(updates[1].candidateType, 'srflx');
    assert.equal(updates[1].txBps, 0, 'counter reset must clamp txBps to 0');
    assert.equal(updates[1].rxBps, 0, 'counter reset must clamp rxBps to 0');

    // 3. Firefox fallback: state === 'succeeded' && nominated (no transport, no selected: true)
    currentEntries = [
      { id: 'lc3', type: 'local-candidate', candidateType: 'prflx' },
      {
        id: 'pair-unsel',
        type: 'candidate-pair',
        state: 'succeeded',
        nominated: false,
        currentRoundTripTime: 0.200,
        bytesSent: 600,
        bytesReceived: 200,
        localCandidateId: 'lc3',
      },
      {
        id: 'pair-nom',
        type: 'candidate-pair',
        state: 'succeeded',
        nominated: true,
        currentRoundTripTime: 0.042,
        bytesSent: 1500,
        bytesReceived: 1100,
        localCandidateId: 'lc3',
      },
    ];
    clock.advance(1_000);
    await clock.triggerAll();
    assert.equal(updates.length, 3);
    assert.equal(updates[2].rttMs, 42);
    assert.equal(updates[2].candidateType, 'prflx');
    assert.equal(updates[2].txBps, 1000);
    assert.equal(updates[2].rxBps, 1000);

    collector.stop();
    assert.equal(clock.activeCount(), 0);
  } finally {
    clock.restore();
  }
});

test('StatsCollector: re-entrancy polling guard, generation guard after stop() & transient getStats rejection resilience', async () => {
  const clock = installFakeIntervalAndClock(100_000);
  try {
    const collector = new StatsCollector();
    const updates = [];
    let getStatsCalls = 0;
    let pendingResolve = null;
    let shouldThrow = false;

    const pc = {
      getStats() {
        getStatsCalls++;
        if (shouldThrow) {
          return Promise.reject(new Error('transient rtc stats failure'));
        }
        return new Promise((resolve) => {
          pendingResolve = resolve;
        });
      },
    };
    const mux = { activeStreamCount: 5, poolSize: 12 };

    collector.start(
      () => pc,
      () => mux,
      (snap) => updates.push(snap),
      1_500
    );

    // Trigger tick #1 (leaves getStats pending) and tick #2 immediately -> re-entrancy guard blocks 2nd call
    clock.advance(1_500);
    const tick1 = clock.triggerAll();
    clock.advance(1_500);
    const tick2 = clock.triggerAll();
    await tick2;
    assert.equal(getStatsCalls, 1, 'polling guard MUST prevent overlapping getStats() calls');

    // Stop collector BEFORE tick #1 resolves -> generation guard MUST suppress onUpdate
    collector.stop();
    pendingResolve(
      makeStatsReport([
        { id: 'p', type: 'candidate-pair', selected: true, currentRoundTripTime: 0.05 },
      ])
    );
    await tick1;
    await flushMicrotasks();
    assert.equal(updates.length, 0, 'generation guard must drop stale update after stop()');

    // Restart and inject transient getStats rejection -> still emits safe fallback snapshot and recovers
    shouldThrow = true;
    collector.start(
      () => pc,
      () => mux,
      (snap) => updates.push(snap),
      1_500
    );
    clock.advance(1_500);
    await clock.triggerAll();
    assert.equal(updates.length, 1);
    assert.equal(updates[0].rttMs, null);
    assert.equal(updates[0].candidateType, 'unknown');
    assert.equal(updates[0].activeStreams, 5);
    assert.equal(updates[0].poolSize, 12);

    // Subsequent healthy tick succeeds cleanly
    shouldThrow = false;
    clock.advance(1_500);
    const tickOk = clock.triggerAll();
    pendingResolve(
      makeStatsReport([
        { id: 'lc', type: 'local-candidate', candidateType: 'host' },
        { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: 0.015, localCandidateId: 'lc' },
      ])
    );
    await tickOk;
    assert.equal(updates.length, 2);
    assert.equal(updates[1].rttMs, 15);
    assert.equal(updates[1].candidateType, 'host');

    collector.stop();
  } finally {
    clock.restore();
  }
});
