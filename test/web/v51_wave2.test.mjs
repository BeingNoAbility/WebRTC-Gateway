import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';

function createMockDOM() {
  const listeners = new Map();
  let innerHtmlWrites = 0;

  class MockClassList {
    constructor(el) {
      this._el = el;
    }
    _tokens() {
      return (this._el.className || '').split(/\s+/).filter(Boolean);
    }
    add(...cls) {
      const set = new Set(this._tokens());
      for (const c of cls) set.add(c);
      this._el.className = [...set].join(' ');
    }
    remove(...cls) {
      const set = new Set(this._tokens());
      for (const c of cls) set.delete(c);
      this._el.className = [...set].join(' ');
    }
    toggle(c, force) {
      const set = new Set(this._tokens());
      const has = set.has(c);
      const next = force === undefined ? !has : Boolean(force);
      if (next) set.add(c);
      else set.delete(c);
      this._el.className = [...set].join(' ');
      return next;
    }
    contains(c) {
      return this._tokens().includes(c);
    }
  }

  class MockElement {
    constructor(tagName, namespaceURI = 'http://www.w3.org/1999/xhtml') {
      this.tagName = tagName.toUpperCase();
      this.namespaceURI = namespaceURI;
      this.id = '';
      this.className = '';
      this.textContent = '';
      this.value = '';
      this.type = '';
      this.checked = false;
      this.disabled = false;
      this.hidden = false;
      this.readOnly = false;
      this.required = false;
      this.title = '';
      this.placeholder = '';
      this.autocomplete = '';
      this.tabIndex = 0;
      this.scrollTop = 0;
      this.scrollHeight = 0;
      this.style = {};
      this.dataset = {};
      this.attributes = new Map();
      this.children = [];
      this.parentElement = null;
      this._listeners = new Map();
      this.classList = new MockClassList(this);
      this.isConnected = true;
    }
    get innerHTML() {
      return '';
    }
    set innerHTML(_v) {
      innerHtmlWrites++;
      throw new Error('CSP/XSS violation: innerHTML MUST NOT be used');
    }
    get firstChild() {
      return this.children[0] ?? null;
    }
    setAttribute(name, value) {
      const v = String(value);
      this.attributes.set(name, v);
      if (name === 'id') this.id = v;
      if (name === 'class') this.className = v;
    }
    getAttribute(name) {
      if (name === 'id' && this.id) return this.id;
      if (name === 'class' && this.className) return this.className;
      return this.attributes.has(name) ? this.attributes.get(name) : null;
    }
    hasAttribute(name) {
      return this.attributes.has(name) || (name === 'disabled' && this.disabled) || (name === 'hidden' && this.hidden);
    }
    appendChild(child) {
      if (child.parentElement) {
        const idx = child.parentElement.children.indexOf(child);
        if (idx >= 0) child.parentElement.children.splice(idx, 1);
      }
      child.parentElement = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentElement = null;
      }
      return child;
    }
    replaceChildren(...nodes) {
      for (const c of this.children) c.parentElement = null;
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    }
    remove() {
      if (this.parentElement) this.parentElement.removeChild(this);
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }
    removeEventListener(type, fn) {
      this._listeners.get(type)?.delete(fn);
    }
    click() {
      const ev = {
        type: 'click',
        target: this,
        preventDefault() {},
        stopPropagation() {},
      };
      if (typeof this.onclick === 'function') this.onclick(ev);
      for (const fn of this._listeners.get('click') ?? []) fn(ev);
    }
    submit() {
      const ev = {
        type: 'submit',
        target: this,
        preventDefault() {},
        stopPropagation() {},
      };
      if (typeof this.onsubmit === 'function') return this.onsubmit(ev);
      return undefined;
    }
    focus() {
      doc.activeElement = this;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }
    getBoundingClientRect() {
      return { left: 20, top: 20, width: 140, height: 32 };
    }
    _matchesSimple(sel) {
      const s = sel.trim();
      if (!s) return false;
      if (s.startsWith('.')) return this.classList.contains(s.slice(1));
      if (s.startsWith('#')) return this.id === s.slice(1);
      const tagMatch = /^([a-z0-9]+)/i.exec(s);
      if (tagMatch && this.tagName !== tagMatch[1].toUpperCase()) return false;
      const attrMatches = [...s.matchAll(/\[([^=\]]+)(?:="([^"]*)")?\]/g)];
      for (const [, attr, val] of attrMatches) {
        if (val === undefined) {
          if (!this.hasAttribute(attr)) return false;
        } else if (attr === 'type') {
          if (this.type !== val) return false;
        } else if (this.getAttribute(attr) !== val) {
          return false;
        }
      }
      return true;
    }
    querySelectorAll(selector) {
      const parts = selector.split(',').map((p) => p.trim());
      const out = [];
      const walk = (el) => {
        for (const ch of el.children) {
          if (parts.some((p) => ch._matchesSimple(p))) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    }
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] ?? null;
    }
  }

  const doc = {
    documentElement: new MockElement('html'),
    body: new MockElement('body'),
    activeElement: null,
    createElement(tag) {
      return new MockElement(tag);
    },
    createElementNS(ns, tag) {
      return new MockElement(tag, ns);
    },
  };

  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
  };

  const storage = new Map();
  const mockStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };

  return {
    doc,
    win,
    MockElement,
    mockStorage,
    getInnerHtmlWrites: () => innerHtmlWrites,
    install() {
      const prev = {
        document: globalThis.document,
        window: globalThis.window,
        HTMLElement: globalThis.HTMLElement,
        Element: globalThis.Element,
        localStorage: globalThis.localStorage,
        sessionStorage: globalThis.sessionStorage,
      };
      globalThis.document = doc;
      globalThis.window = win;
      globalThis.HTMLElement = MockElement;
      globalThis.Element = MockElement;
      globalThis.localStorage = mockStorage;
      globalThis.sessionStorage = mockStorage;
      return () => {
        for (const [k, v] of Object.entries(prev)) {
          if (v === undefined) delete globalThis[k];
          else globalThis[k] = v;
        }
      };
    },
  };
}

// Independent ISO/IEC 18004 reference decoder + GF(256) Reed-Solomon syndrome verifier.
function decodeAndVerifyQrMatrix(matrix, qrMod) {
  const { version, size, modules } = matrix;
  assert.equal(size, 17 + 4 * version, `V${version} size mismatch`);
  assert.equal(modules.length, size * size);

  const at = (r, c) => modules[r * size + c];

  // 1. Verify all 3 finder patterns (7x7) and fixed dark module.
  const checkFinder = (r0, c0) => {
    for (let dy = 0; dy < 7; dy++) {
      for (let dx = 0; dx < 7; dx++) {
        const dist = Math.max(Math.abs(dy - 3), Math.abs(dx - 3));
        const want = dist === 2 ? 0 : 1;
        assert.equal(at(r0 + dy, c0 + dx), want, `finder mismatch at (${r0 + dy},${c0 + dx})`);
      }
    }
  };
  checkFinder(0, 0);
  checkFinder(0, size - 7);
  checkFinder(size - 7, 0);
  assert.equal(at(size - 8, 8), 1, 'dark module must be 1');

  // 2. Verify timing patterns.
  for (let i = 8; i < size - 8; i++) {
    assert.equal(at(6, i), (i & 1) === 0 ? 1 : 0, `horizontal timing mismatch at col ${i}`);
    assert.equal(at(i, 6), (i & 1) === 0 ? 1 : 0, `vertical timing mismatch at row ${i}`);
  }

  // 3. Extract & verify both copies of 15-bit BCH(15,5) format info.
  const rowCols = [0, 1, 2, 3, 4, 5, 7, 8];
  const colRows = [7, 5, 4, 3, 2, 1, 0];
  let fmt1 = 0;
  for (let i = 0; i < 8; i++) fmt1 = (fmt1 << 1) | at(8, rowCols[i]);
  for (let i = 0; i < 7; i++) fmt1 = (fmt1 << 1) | at(colRows[i], 8);
  let fmt2 = 0;
  for (let i = 0; i < 7; i++) fmt2 = (fmt2 << 1) | at(size - 1 - i, 8);
  for (let i = 0; i < 8; i++) fmt2 = (fmt2 << 1) | at(8, size - 8 + i);
  assert.equal(fmt1, fmt2, `V${version} format info copy 1 != copy 2`);

  const unmaskedFmt = fmt1 ^ 0x5412;
  // BCH(15,5) remainder mod 0x537 MUST be 0!
  let bchRem = unmaskedFmt;
  for (let i = 4; i >= 0; i--) {
    if ((bchRem >>> (i + 10)) & 1) bchRem ^= 0x537 << i;
  }
  assert.equal(bchRem, 0, `V${version} BCH(15,5) format info syndrome != 0`);
  const ecIndicator = (unmaskedFmt >>> 13) & 0b11;
  const decodedMask = (unmaskedFmt >>> 10) & 0b111;
  assert.equal(ecIndicator, 0b01, `V${version} expected EC Level L (01)`);
  assert.equal(decodedMask, matrix.mask, `V${version} decoded mask mismatch`);

  // 4. For V7..V14, extract & verify both copies of 18-bit Golay(18,6) version info.
  if (version >= 7) {
    let v1 = 0;
    let v2 = 0;
    for (let i = 0; i < 18; i++) {
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      v1 |= at(a, b) << i;
      v2 |= at(b, a) << i;
    }
    assert.equal(v1, v2, `V${version} version info copy 1 != copy 2`);
    let golayRem = v1;
    for (let i = 5; i >= 0; i--) {
      if ((golayRem >>> (i + 12)) & 1) golayRem ^= 0x1f25 << i;
    }
    assert.equal(golayRem, 0, `V${version} Golay(18,6) version info syndrome != 0`);
    assert.equal(v1 >>> 12, version, `V${version} decoded version field mismatch`);
  }

  // 5. Recompute function-module mask, read & unmask zig-zag codewords from final matrix.
  const spec = qrMod.QR_L_SPECS[version - 1];
  const isFunc = new Uint8Array(size * size);
  const markRect = (r0, c0, r1, c1) => {
    for (let r = Math.max(0, r0); r <= Math.min(size - 1, r1); r++) {
      for (let c = Math.max(0, c0); c <= Math.min(size - 1, c1); c++) {
        isFunc[r * size + c] = 1;
      }
    }
  };
  markRect(0, 0, 8, 8);
  markRect(0, size - 8, 8, size - 1);
  markRect(size - 8, 0, size - 1, 8);
  for (let i = 0; i < size; i++) {
    isFunc[6 * size + i] = 1;
    isFunc[i * size + 6] = 1;
  }
  const coords = spec.alignCoords;
  for (let i = 0; i < coords.length; i++) {
    for (let j = 0; j < coords.length; j++) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === coords.length - 1) ||
        (i === coords.length - 1 && j === 0)
      ) {
        continue;
      }
      markRect(coords[i] - 2, coords[j] - 2, coords[i] + 2, coords[j] + 2);
    }
  }
  if (version >= 7) {
    markRect(0, size - 11, 5, size - 9);
    markRect(size - 11, 0, size - 9, 5);
  }

  const maskBit = (r, c) => {
    switch (decodedMask) {
      case 0: return ((r + c) & 1) === 0;
      case 1: return (r & 1) === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (((r >>> 1) + Math.floor(c / 3)) & 1) === 0;
      case 5: return ((r * c) & 1) + ((r * c) % 3) === 0;
      case 6: return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
      case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
      default: throw new Error(`bad mask ${decodedMask}`);
    }
  };

  const rawBits = [];
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const idx = r * size + c;
        if (isFunc[idx]) continue;
        rawBits.push(at(r, c) ^ (maskBit(r, c) ? 1 : 0));
      }
    }
    upward = !upward;
  }

  const totalCodewords = spec.dataCodewords + spec.numBlocks * spec.ecPerBlock;
  assert.ok(rawBits.length >= totalCodewords * 8, `V${version} insufficient raw module bits`);
  const codewords = new Uint8Array(totalCodewords);
  for (let i = 0; i < totalCodewords; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | rawBits[i * 8 + b];
    codewords[i] = v;
  }

  // 6. De-interleave blocks & verify GF(256) Reed-Solomon syndromes == 0 for EVERY block!
  const numLong = spec.dataCodewords % spec.numBlocks;
  const numShort = spec.numBlocks - numLong;
  const shortLen = Math.floor(spec.dataCodewords / spec.numBlocks);
  const dataBlocks = Array.from({ length: spec.numBlocks }, (_, b) =>
    new Uint8Array(b < numShort ? shortLen : shortLen + 1)
  );
  const ecBlocks = Array.from({ length: spec.numBlocks }, () => new Uint8Array(spec.ecPerBlock));

  let pos = 0;
  const maxDataLen = numLong > 0 ? shortLen + 1 : shortLen;
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < spec.numBlocks; b++) {
      if (i < dataBlocks[b].length) dataBlocks[b][i] = codewords[pos++];
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.numBlocks; b++) {
      ecBlocks[b][i] = codewords[pos++];
    }
  }

  // GF(256) exp table for syndrome evaluation at roots alpha^0 .. alpha^(ecPerBlock-1)
  const gfExp = new Uint8Array(512);
  let gx = 1;
  for (let i = 0; i < 255; i++) {
    gfExp[i] = gx;
    gx <<= 1;
    if (gx & 0x100) gx ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) gfExp[i] = gfExp[i - 255];

  for (let b = 0; b < spec.numBlocks; b++) {
    const fullBlock = new Uint8Array(dataBlocks[b].length + ecBlocks[b].length);
    fullBlock.set(dataBlocks[b], 0);
    fullBlock.set(ecBlocks[b], dataBlocks[b].length);
    for (let k = 0; k < spec.ecPerBlock; k++) {
      const root = gfExp[k];
      let acc = 0;
      for (let i = 0; i < fullBlock.length; i++) {
        acc = qrMod.gfMul(acc, root) ^ fullBlock[i];
      }
      assert.equal(acc, 0, `V${version} block ${b} RS syndrome S_${k} != 0 (got ${acc})`);
    }
  }

  // 7. Reassemble data stream and decode Byte mode back to original UTF-8 text!
  const flatData = new Uint8Array(spec.dataCodewords);
  let fpos = 0;
  for (const blk of dataBlocks) {
    flatData.set(blk, fpos);
    fpos += blk.length;
  }
  let bitCur = 0;
  const readBits = (n) => {
    let val = 0;
    for (let i = 0; i < n; i++) {
      const bit = (flatData[bitCur >>> 3] >>> (7 - (bitCur & 7))) & 1;
      val = (val << 1) | bit;
      bitCur++;
    }
    return val;
  };
  const mode = readBits(4);
  assert.equal(mode, 0b0100, `V${version} expected Byte mode (0100)`);
  const byteLen = readBits(version <= 9 ? 8 : 16);
  const outBytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    outBytes[i] = readBits(8);
  }
  return new TextDecoder().decode(outBytes);
}

test('TD-UX-01: QR encoder passes full ISO/IEC 18004 decode & Reed-Solomon syndrome=0 across Versions 1–14 + overflow', async () => {
  const qr = await loadTsModule('web/src/portal/ui/qr_svg.ts');

  // Known ISO/IEC 18004 reference constants: Format Info EC-L mask 0 = 0x77C4, Version 7 info = 0x07C94.
  assert.equal(qr.computeFormatBitsL(0), 0x77c4);
  assert.equal(qr.computeVersionBits(7), 0x07c94);
  assert.equal(qr.maxByteCapacityForVersion(1), 17);
  assert.equal(qr.maxByteCapacityForVersion(14), 458);

  // Verify EVERY version 1..14 at its exact max capacity boundary with full RS syndrome=0 + round-trip decode.
  for (let v = 1; v <= 14; v++) {
    const cap = qr.maxByteCapacityForVersion(v);
    const payload = 'A'.repeat(Math.max(1, cap - 4)) + String(v).padStart(4, '0');
    const finalText = payload.slice(0, cap);
    const matrix = qr.encodeQrMatrix(finalText);
    assert.ok(matrix, `expected V${v} matrix for ${cap} bytes`);
    assert.equal(matrix.version, v, `expected exact version V${v} for ${cap} bytes`);
    const decoded = decodeAndVerifyQrMatrix(matrix, qr);
    assert.equal(decoded, finalText, `V${v} round-trip decode mismatch`);
  }

  // Typical ~265-byte signed Ed25519 capability share URL (plus multi-byte UTF-8 test).
  const shareUrl =
    'https://portal.example.com/#homeserver?pk=AbCdEfGhIjKlMnOpQrStUv&cap=' +
    'eyJ2IjoyLCJqdGkiOiJjYXAtMTIzNDU2Nzg5MGFiY2RlZiIsIm5vZGUiOiJob21lc2VydmVyIiwiZXhwIjoxODAwMDAwMDAwLCJwYXRoX3ByZWZpeCI6Ii9wdWJsaWMvZG9jcyIsInJlYWRvbmx5Ijp0cnVlLCJtYXhfY29ubnMiOjR9.' +
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_ABCDEFGH&path=%2Fpublic%2Fdocs';
  assert.ok(shareUrl.length >= 250 && shareUrl.length <= 458);
  const urlMatrix = qr.encodeQrMatrix(shareUrl);
  assert.ok(urlMatrix, 'share URL must encode cleanly');
  assert.equal(decodeAndVerifyQrMatrix(urlMatrix, qr), shareUrl);

  const utf8Text = 'https://portal.example.com/#nas?path=/文档/测试';
  const utf8Matrix = qr.encodeQrMatrix(utf8Text);
  assert.ok(utf8Matrix);
  assert.equal(decodeAndVerifyQrMatrix(utf8Matrix, qr), utf8Text);

  // Verify ISO/IEC 18004 Annex A generator polynomial (deg-7 & deg-10) and multi-byte UTF-8 exact 458-byte boundary.
  const gfExp = new Uint8Array(256);
  let gx = 1;
  for (let i = 0; i < 255; i++) {
    gfExp[i] = gx;
    gx = (gx << 1) ^ (gx & 0x80 ? 0x11d : 0);
  }
  assert.deepEqual(
    Array.from(qr.rsGeneratorPoly(7)),
    [0, 87, 229, 146, 149, 238, 102, 21].map((e) => gfExp[e])
  );
  assert.deepEqual(
    Array.from(qr.rsGeneratorPoly(10)),
    [0, 251, 67, 46, 61, 118, 70, 64, 94, 32, 45].map((e) => gfExp[e])
  );
  const cjk458 = '中'.repeat(152) + 'ab'; // 456 + 2 = 458 UTF-8 bytes (exact V14 max)
  const cjk458Matrix = qr.encodeQrMatrix(cjk458);
  assert.ok(cjk458Matrix && cjk458Matrix.version === 14);
  assert.equal(decodeAndVerifyQrMatrix(cjk458Matrix, qr), cjk458);
  assert.equal(qr.encodeQrMatrix('中'.repeat(153)), null, '459-byte UTF-8 must overflow to null');

  // Empty string & >458-byte overflow MUST return null cleanly.
  assert.equal(qr.encodeQrMatrix(''), null);
  assert.equal(qr.encodeQrMatrix('x'.repeat(459)), null);
});

test('TD-UX-01: SmartPill collapses diagnostics by default for capability guest, stays expanded for owner/public, and toggles aria-expanded', async () => {
  const dom = createMockDOM();
  const restore = dom.install();
  try {
    // Load EN SmartPill (independent of host navigator.language)
    dom.mockStorage.setItem('p2p_gw_lang', 'en');
    const { SmartPill } = await loadTsModule('web/src/portal/ui/smart_pill.ts', { fresh: true });

    const host = dom.doc.createElement('div');
    dom.doc.body.appendChild(host);
    const pill = new SmartPill(host, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });

    const toggleBtn = host.querySelector('.p2p-pill-diag-toggle');
    const diagPanel = host.querySelector('.p2p-pill-diag');
    assert.ok(toggleBtn, 'diagnostics toggle button must exist');
    assert.ok(diagPanel, 'diagnostics container must exist');
    assert.equal(toggleBtn.getAttribute('aria-controls'), 'p2pPillDiag');
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(pill.isDiagnosticsExpanded(), true);

    // Owner session keeps diagnostics expanded by default.
    pill.setSessionInfo({
      nodeId: 'nas',
      role: 'owner',
      pkHash: 'AbCdEfGhIjKlMnOpQrStUv',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    assert.equal(pill.isDiagnosticsExpanded(), true);
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(diagPanel.hidden, false);

    // Capability guest collapses diagnostics by default!
    pill.setSessionInfo({
      nodeId: 'nas',
      role: 'capability',
      pkHash: 'AbCdEfGhIjKlMnOpQrStUv',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    assert.equal(pill.isDiagnosticsExpanded(), false);
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(diagPanel.hidden, true);
    assert.equal(diagPanel.style.display, 'none');

    // Guest explicitly clicking toggle expands diagnostics and persists across silent reconnects on same node+role.
    toggleBtn.click();
    assert.equal(pill.isDiagnosticsExpanded(), true);
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(diagPanel.hidden, false);

    pill.setSessionInfo({
      nodeId: 'nas',
      role: 'capability',
      pkHash: 'AbCdEfGhIjKlMnOpQrStUv',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    assert.equal(pill.isDiagnosticsExpanded(), true, 'user-expanded diagnostics must survive silent reconnect');

    // Public session defaults to expanded.
    pill.setSessionInfo({
      nodeId: 'pubnode',
      role: 'public',
      pkHash: 'AbCdEfGhIjKlMnOpQrStUv',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    assert.equal(pill.isDiagnosticsExpanded(), true);

    // Verify EN toggle label, then load fresh ZH instance to confirm bilingual parity.
    assert.ok(toggleBtn.textContent.includes('Diagnostics'), `expected EN Diagnostics label, got ${toggleBtn.textContent}`);
    pill.destroy();

    dom.mockStorage.setItem('p2p_gw_lang', 'zh');
    const { SmartPill: SmartPillZh } = await loadTsModule('web/src/portal/ui/smart_pill.ts', { fresh: true });
    const pillZh = new SmartPillZh(host, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    const toggleBtnZh = host.querySelector('.p2p-pill-diag-toggle');
    assert.ok(toggleBtnZh.textContent.includes('诊断详情'), `expected ZH label, got ${toggleBtnZh.textContent}`);
    pillZh.destroy();
    assert.equal(dom.getInnerHtmlWrites(), 0, 'SmartPill must never write innerHTML');
  } finally {
    restore();
  }
});

test('TD-UX-01: Share Modal renders CSP-safe SVG QR (zero innerHTML + overflow fallback) & Auth Modal renders normal/emphasized cap= reload hint', async () => {
  const dom = createMockDOM();
  const restore = dom.install();
  try {
    dom.mockStorage.setItem('p2p_gw_lang', 'en');
    const { PortalModals } = await loadTsModule('web/src/portal/ui/modals.ts', { fresh: true });

    const modalHost = dom.doc.createElement('div');
    dom.doc.body.appendChild(modalHost);
    const modals = new PortalModals(modalHost);

    // 1. Share modal: normal capability link renders inline SVG QR via createElementNS (zero innerHTML).
    let mintToken = 'eyJ2IjoyfQ.' + 'A'.repeat(86);
    let mintPath = '/public';
    modals.showShareModal('homeserver', 'https://portal.example.com', {
      mint: async () => ({ ok: true, token: mintToken, pkHash: 'AbCdEfGhIjKlMnOpQrStUv' }),
      list: async () => ({ ok: true, records: [] }),
      revoke: async () => ({ ok: true }),
    });

    const form = modalHost.querySelector('.p2p-modal-form');
    const pathInp = modalHost.querySelector('input[type="text"]');
    pathInp.value = mintPath;
    await form.submit();

    const svg = modalHost.querySelector('svg');
    assert.ok(svg, 'Share Modal must render inline <svg> QR code');
    assert.equal(svg.namespaceURI, 'http://www.w3.org/2000/svg');
    assert.equal(svg.getAttribute('role'), 'img');
    assert.ok(svg.getAttribute('aria-label').includes('QR code'));
    assert.equal(svg.getAttribute('style'), null, 'SVG must have zero inline style attribute (CSP style-src self)');
    const rect = svg.querySelector('rect');
    const pathEl = svg.querySelector('path');
    assert.ok(rect && pathEl, 'SVG QR must include background <rect> and module <path>');
    assert.ok(pathEl.getAttribute('d').startsWith('M'), 'QR <path d> must contain path commands');

    // 2. Share modal: >458-byte link gracefully shows fallback notice instead of crashing or emitting broken SVG.
    mintToken = 'T'.repeat(460);
    await form.submit();
    assert.equal(modalHost.querySelector('svg'), null, 'overflow link must omit SVG');
    const fallback = modalHost.querySelector('.p2p-share-qr-fallback');
    assert.ok(fallback && fallback.textContent.includes('QR'), 'overflow link must render fallback copy');
    modals.close();

    // 3. Auth modal: normal cap= reload hint vs emphasized cap= reload hint vs hidden default.
    modals.showAuthModal('homeserver', null, async () => {}, () => {}, {
      showCapReloadHint: true,
      emphasizedCapHint: false,
    });
    const hintNormal = modalHost.querySelector('.p2p-modal-hint');
    assert.ok(hintNormal && hintNormal.style.display === 'block');
    assert.equal(hintNormal.classList.contains('p2p-modal-hint-emphasized'), false);
    assert.ok(hintNormal.textContent.includes('share link'));

    // In-place update to emphasized hint.
    modals.showAuthModal('homeserver', 'Incorrect password', async () => {}, () => {}, {
      showCapReloadHint: true,
      emphasizedCapHint: true,
    });
    assert.equal(hintNormal.classList.contains('p2p-modal-hint-emphasized'), true);
    assert.ok(hintNormal.textContent.includes('do not need the owner password'));
    modals.close();

    // Default (no options) keeps hint hidden for strict backwards compatibility.
    modals.showAuthModal('homeserver', null, async () => {}, () => {});
    const hintHidden = modalHost.querySelector('.p2p-modal-hint');
    assert.equal(hintHidden.style.display, 'none');
    modals.close();

    assert.equal(dom.getInnerHtmlWrites(), 0, 'PortalModals must never write innerHTML');
  } finally {
    restore();
  }
});
