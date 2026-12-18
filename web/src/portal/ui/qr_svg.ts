/**
 * Pure-TypeScript, Zero-Dependency ISO/IEC 18004 QR Code Encoder (Byte Mode, EC Level L, Versions 1–14)
 *
 * - Supports UTF-8 payloads up to 458 bytes (Version 14-L, 73×73 modules), comfortably fitting
 *   signed Ed25519 capability share URLs (~240–320 bytes).
 * - Full GF(256) Reed-Solomon ECC, all 8 ISO mask pattern evaluations (N1–N4 penalties),
 *   BCH(15,5) format info, and Golay(18,6) version info for Versions 7–14.
 * - Renders inline `<svg>` strictly via `document.createElementNS` (zero `innerHTML`,
 *   zero inline `style`, 100% compatible with strict `style-src 'self'` CSP).
 */

const SVG_NS = 'http://www.w3.org/2000/svg';
const QUIET_ZONE_MODULES = 4;

export interface QrMatrix {
  version: number;
  size: number;
  mask: number;
  modules: Uint8Array; // row-major 0 (light) or 1 (dark), length = size * size
}

interface VersionSpec {
  version: number;
  dataCodewords: number;
  ecPerBlock: number;
  numBlocks: number;
  alignCoords: readonly number[];
}

// ISO/IEC 18004 Table 9 (EC Level L) & Annex E Table E.1 (Alignment pattern centers) for Versions 1–14.
export const QR_L_SPECS: readonly VersionSpec[] = [
  { version: 1, dataCodewords: 19, ecPerBlock: 7, numBlocks: 1, alignCoords: [] },
  { version: 2, dataCodewords: 34, ecPerBlock: 10, numBlocks: 1, alignCoords: [6, 18] },
  { version: 3, dataCodewords: 55, ecPerBlock: 15, numBlocks: 1, alignCoords: [6, 22] },
  { version: 4, dataCodewords: 80, ecPerBlock: 20, numBlocks: 1, alignCoords: [6, 26] },
  { version: 5, dataCodewords: 108, ecPerBlock: 26, numBlocks: 1, alignCoords: [6, 30] },
  { version: 6, dataCodewords: 136, ecPerBlock: 18, numBlocks: 2, alignCoords: [6, 34] },
  { version: 7, dataCodewords: 156, ecPerBlock: 20, numBlocks: 2, alignCoords: [6, 22, 38] },
  { version: 8, dataCodewords: 194, ecPerBlock: 24, numBlocks: 2, alignCoords: [6, 24, 42] },
  { version: 9, dataCodewords: 232, ecPerBlock: 30, numBlocks: 2, alignCoords: [6, 26, 46] },
  { version: 10, dataCodewords: 274, ecPerBlock: 18, numBlocks: 4, alignCoords: [6, 28, 50] },
  { version: 11, dataCodewords: 324, ecPerBlock: 20, numBlocks: 4, alignCoords: [6, 30, 54] },
  { version: 12, dataCodewords: 370, ecPerBlock: 24, numBlocks: 4, alignCoords: [6, 32, 58] },
  { version: 13, dataCodewords: 428, ecPerBlock: 26, numBlocks: 4, alignCoords: [6, 34, 62] },
  { version: 14, dataCodewords: 461, ecPerBlock: 30, numBlocks: 4, alignCoords: [6, 26, 46, 66] },
];

// GF(256) tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

export function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

export function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

export function rsComputeRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) {
      rem[j] = rem[j + 1];
    }
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

export function maxByteCapacityForVersion(version: number): number {
  const spec = QR_L_SPECS[version - 1];
  if (!spec) return 0;
  const headerBits = version <= 9 ? 12 : 20; // 4-bit mode (0100) + 8- or 16-bit byte count
  return Math.floor((spec.dataCodewords * 8 - headerBits) / 8);
}

export function selectVersionSpec(byteLen: number): VersionSpec | null {
  if (byteLen <= 0) return null;
  for (const spec of QR_L_SPECS) {
    if (byteLen <= maxByteCapacityForVersion(spec.version)) {
      return spec;
    }
  }
  return null;
}

function buildDataCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const capBits = spec.dataCodewords * 8;
  const out = new Uint8Array(spec.dataCodewords);
  let bitPos = 0;

  const pushBits = (val: number, count: number) => {
    for (let i = count - 1; i >= 0; i--) {
      if ((val >>> i) & 1) {
        out[bitPos >>> 3] |= 1 << (7 - (bitPos & 7));
      }
      bitPos++;
    }
  };

  // Mode indicator 0100 (Byte mode)
  pushBits(0b0100, 4);
  // Character count indicator (8 bits for V1-9, 16 bits for V10-14)
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  // Payload bytes
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }
  // Terminator (up to 4 zero bits)
  const termBits = Math.min(4, capBits - bitPos);
  bitPos += termBits;
  // Pad to byte boundary
  if ((bitPos & 7) !== 0) {
    bitPos += 8 - (bitPos & 7);
  }
  // Alternating pad codewords 0xEC, 0x11
  let byteIdx = bitPos >>> 3;
  let padToggle = 0;
  while (byteIdx < spec.dataCodewords) {
    out[byteIdx++] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }
  return out;
}

function interleaveBlocks(data: Uint8Array, spec: VersionSpec): Uint8Array {
  const numLong = spec.dataCodewords % spec.numBlocks;
  const numShort = spec.numBlocks - numLong;
  const shortLen = Math.floor(spec.dataCodewords / spec.numBlocks);

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < spec.numBlocks; b++) {
    const len = b < numShort ? shortLen : shortLen + 1;
    const block = data.subarray(offset, offset + len);
    offset += len;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeRemainder(block, spec.ecPerBlock));
  }

  const totalLen = spec.dataCodewords + spec.numBlocks * spec.ecPerBlock;
  const result = new Uint8Array(totalLen);
  let pos = 0;
  const maxDataLen = numLong > 0 ? shortLen + 1 : shortLen;
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < spec.numBlocks; b++) {
      if (i < dataBlocks[b].length) {
        result[pos++] = dataBlocks[b][i];
      }
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.numBlocks; b++) {
      result[pos++] = ecBlocks[b][i];
    }
  }
  return result;
}

export function computeFormatBitsL(mask: number): number {
  const data = (0b01 << 3) | (mask & 7); // EC level L = 01
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem >>> (i + 10)) & 1) {
      rem ^= 0x537 << i;
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

export function computeVersionBits(version: number): number {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if ((rem >>> (i + 12)) & 1) {
      rem ^= 0x1f25 << i;
    }
  }
  return (version << 12) | rem;
}

function drawFunctionPatterns(spec: VersionSpec, size: number): { modules: Uint8Array; isFunc: Uint8Array } {
  const modules = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    const idx = r * size + c;
    modules[idx] = dark ? 1 : 0;
    isFunc[idx] = 1;
  };

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const dark = (i & 1) === 0;
    setFunc(6, i, dark);
    setFunc(i, 6, dark);
  }

  // Finder patterns + 1-module white separators
  const drawFinder = (cy: number, cx: number) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dy), Math.abs(dx));
        setFunc(cy + dy, cx + dx, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(3, size - 4);
  drawFinder(size - 4, 3);

  // Alignment patterns
  const coords = spec.alignCoords;
  for (let i = 0; i < coords.length; i++) {
    for (let j = 0; j < coords.length; j++) {
      const cy = coords[i];
      const cx = coords[j];
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === coords.length - 1) ||
        (i === coords.length - 1 && j === 0)
      ) {
        continue;
      }
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          const dist = Math.max(Math.abs(dy), Math.abs(dx));
          setFunc(cy + dy, cx + dx, dist !== 1);
        }
      }
    }
  }

  // Reserve format info cells & fixed dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFunc(8, i, false);
  }
  for (let i = size - 7; i < size; i++) {
    setFunc(i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version info (Versions 7–14)
  if (spec.version >= 7) {
    const vbits = computeVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vbits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  return { modules, isFunc };
}

function drawFormatBits(modules: Uint8Array, size: number, mask: number): void {
  const fmt = computeFormatBitsL(mask);
  const bit = (k: number) => (fmt >>> k) & 1;

  // Copy 1 around top-left finder
  const rowCols = [0, 1, 2, 3, 4, 5, 7, 8];
  for (let i = 0; i < 8; i++) {
    modules[8 * size + rowCols[i]] = bit(14 - i);
  }
  const colRows = [7, 5, 4, 3, 2, 1, 0];
  for (let i = 0; i < 7; i++) {
    modules[colRows[i] * size + 8] = bit(6 - i);
  }

  // Copy 2 around bottom-left and top-right finders
  for (let i = 0; i < 7; i++) {
    modules[(size - 1 - i) * size + 8] = bit(14 - i);
  }
  for (let i = 0; i < 8; i++) {
    modules[8 * size + (size - 8 + i)] = bit(7 - i);
  }
}

function placeCodewords(modules: Uint8Array, isFunc: Uint8Array, size: number, codewords: Uint8Array): void {
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const idx = r * size + c;
        if (isFunc[idx]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[idx] = dark;
      }
    }
    upward = !upward;
  }
}

function maskCondition(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return ((r + c) & 1) === 0;
    case 1:
      return (r & 1) === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (((r >>> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5:
      return ((r * c) & 1) + ((r * c) % 3) === 0;
    case 6:
      return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
    case 7:
      return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
    default:
      return false;
  }
}

function evaluatePenalty(modules: Uint8Array, size: number): number {
  let penalty = 0;

  // N1: 5+ consecutive same-color modules in rows & columns
  for (let r = 0; r < size; r++) {
    let runColor = modules[r * size];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      const v = modules[r * size + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      const v = modules[r * size + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // N2: 2×2 blocks of same color
  for (let r = 0; r < size - 1; r++) {
    const rowOff = r * size;
    const nextOff = rowOff + size;
    for (let c = 0; c < size - 1; c++) {
      const v = modules[rowOff + c];
      if (v === modules[rowOff + c + 1] && v === modules[nextOff + c] && v === modules[nextOff + c + 1]) {
        penalty += 3;
      }
    }
  }

  // N3: 1:1:3:1:1 finder-like ratio preceded or followed by 4 light modules
  const isFinderLike = (bits: number) => bits === 0b10111010000 || bits === 0b00001011101;
  for (let r = 0; r < size; r++) {
    let win = 0;
    for (let c = 0; c < size; c++) {
      win = ((win << 1) | modules[r * size + c]) & 0x7ff;
      if (c >= 10 && isFinderLike(win)) penalty += 40;
    }
  }
  for (let c = 0; c < size; c++) {
    let win = 0;
    for (let r = 0; r < size; r++) {
      win = ((win << 1) | modules[r * size + c]) & 0x7ff;
      if (r >= 10 && isFinderLike(win)) penalty += 40;
    }
  }

  // N4: dark/light balance deviation from 50%
  let dark = 0;
  for (let i = 0; i < modules.length; i++) {
    dark += modules[i];
  }
  const total = modules.length;
  const k = Math.floor(Math.abs(dark * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

/**
 * Encodes a UTF-8 string into an ISO/IEC 18004 Byte-mode EC-L QR matrix (Versions 1–14).
 * Returns `null` if input is empty or exceeds Version 14 capacity (458 UTF-8 bytes).
 */
export function encodeQrMatrix(text: string): QrMatrix | null {
  if (!text) return null;
  const bytes = new TextEncoder().encode(text);
  const spec = selectVersionSpec(bytes.length);
  if (!spec) return null;

  const size = 17 + 4 * spec.version;
  const dataCodewords = buildDataCodewords(bytes, spec);
  const interleaved = interleaveBlocks(dataCodewords, spec);
  const { modules: baseModules, isFunc } = drawFunctionPatterns(spec, size);
  placeCodewords(baseModules, isFunc, size, interleaved);

  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestModules: Uint8Array | null = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = new Uint8Array(baseModules);
    for (let r = 0; r < size; r++) {
      const rowOff = r * size;
      for (let c = 0; c < size; c++) {
        const idx = rowOff + c;
        if (!isFunc[idx] && maskCondition(mask, r, c)) {
          candidate[idx] ^= 1;
        }
      }
    }
    drawFormatBits(candidate, size, mask);
    const p = evaluatePenalty(candidate, size);
    if (p < bestPenalty) {
      bestPenalty = p;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return {
    version: spec.version,
    size,
    mask: bestMask,
    modules: bestModules!,
  };
}

/**
 * Builds a compact SVG path merging contiguous horizontal dark module runs.
 */
export function buildQrSvgPathData(matrix: QrMatrix, quietZone = QUIET_ZONE_MODULES): string {
  const { size, modules } = matrix;
  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    const rowOff = r * size;
    let c = 0;
    while (c < size) {
      if (!modules[rowOff + c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[rowOff + c]) {
        c++;
      }
      const run = c - start;
      parts.push(`M${start + quietZone},${r + quietZone}h${run}v1h-${run}z`);
    }
  }
  return parts.join('');
}

/**
 * Renders an accessible, CSP-safe inline `<svg>` QR code via `document.createElementNS`
 * (zero `innerHTML`, zero inline styles). Returns `null` if `text` overflows Version 14.
 */
export function renderQrSvgElement(doc: Document, text: string, label: string): SVGSVGElement | null {
  const matrix = encodeQrMatrix(text);
  if (!matrix) return null;

  const totalSize = matrix.size + QUIET_ZONE_MODULES * 2;
  const svg = doc.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${totalSize} ${totalSize}`);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);
  svg.setAttribute('class', 'p2p-share-qr-svg');
  svg.setAttribute('shape-rendering', 'crispEdges');

  const bg = doc.createElementNS(SVG_NS, 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(totalSize));
  bg.setAttribute('height', String(totalSize));
  bg.setAttribute('fill', '#ffffff');

  const path = doc.createElementNS(SVG_NS, 'path');
  path.setAttribute('fill', '#000000');
  path.setAttribute('d', buildQrSvgPathData(matrix, QUIET_ZONE_MODULES));

  svg.appendChild(bg);
  svg.appendChild(path);
  return svg;
}
