/**
 * QShield pure-JS ISO/IEC 18004 QR Code generator (Byte mode, EC Level L, Versions 1-8).
 * Generates real, camera-scannable QR codes offline with zero external dependencies.
 */
(function (globalScope) {
  "use strict";

  // EC Level L capacities: [totalCodewords, ecCodewordsPerBlock, numBlocks]
  const VERSION_INFO = [
    null,
    [26, 7, 1],    // v1: 21x21, max 17 bytes
    [44, 10, 1],   // v2: 25x25, max 32 bytes
    [70, 15, 1],   // v3: 29x29, max 53 bytes
    [100, 20, 1],  // v4: 33x33, max 78 bytes
    [134, 26, 1],  // v5: 37x37, max 106 bytes
    [172, 18, 2],  // v6: 41x41, max 134 bytes
    [196, 20, 2],  // v7: 45x45, max 154 bytes
    [242, 24, 2]   // v8: 49x49, max 192 bytes
  ];

  const ALIGN_POS = [
    null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42]
  ];

  // GF(256) exp/log tables with polynomial 0x11d
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

  function gfMul(a, b) {
    return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], EXP[i]);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const res = new Uint8Array(data.length + ecLen);
    res.set(data, 0);
    for (let i = 0; i < data.length; i++) {
      const coef = res[i];
      if (coef !== 0) {
        for (let j = 0; j < gen.length; j++) {
          res[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return res.slice(data.length);
  }

  function chooseVersion(byteLen) {
    for (let v = 1; v <= 8; v++) {
      const [total, ecPerBlock, blocks] = VERSION_INFO[v];
      const dataBytes = total - ecPerBlock * blocks;
      const cap = dataBytes - 2; // 4-bit mode + 8-bit len + 4-bit terminator = 2 bytes
      if (byteLen <= cap) return v;
    }
    return 8;
  }

  function encodeData(bytes, version) {
    const [total, ecPerBlock, blocks] = VERSION_INFO[version];
    const dataCap = total - ecPerBlock * blocks;
    const maxBytes = dataCap - 2;
    const trimmed = bytes.slice(0, maxBytes);

    const bits = [];
    const pushBits = (val, count) => {
      for (let i = count - 1; i >= 0; i--) bits.push((val >> i) & 1);
    };

    pushBits(0b0100, 4); // Byte mode
    pushBits(trimmed.length, 8);
    for (const b of trimmed) pushBits(b, 8);
    const rem = dataCap * 8 - bits.length;
    pushBits(0, Math.min(4, Math.max(0, rem)));
    while (bits.length % 8 !== 0) bits.push(0);

    const dataCodewords = new Uint8Array(dataCap);
    for (let i = 0; i < bits.length / 8; i++) {
      let val = 0;
      for (let j = 0; j < 8; j++) val = (val << 1) | bits[i * 8 + j];
      dataCodewords[i] = val;
    }
    const padBytes = [0xec, 0x11];
    let p = 0;
    for (let i = bits.length / 8; i < dataCap; i++) {
      dataCodewords[i] = padBytes[p++ % 2];
    }

    // Split into blocks and compute RS EC
    const blockSize = Math.floor(dataCap / blocks);
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let b = 0; b < blocks; b++) {
      const sz = blockSize + (b >= blocks - (dataCap % blocks) ? 1 : 0);
      const blk = dataCodewords.slice(offset, offset + sz);
      offset += sz;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, ecPerBlock));
    }

    // Interleave data then EC
    const out = [];
    const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
    for (let i = 0; i < maxDataLen; i++) {
      for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const blk of ecBlocks) if (i < blk.length) out.push(blk[i]);
    }
    return new Uint8Array(out);
  }

  function makeMatrix(size) {
    const m = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
    return { m, isFunc, size };
  }

  function setFunc(qr, r, c, val) {
    if (r < 0 || c < 0 || r >= qr.size || c >= qr.size) return;
    qr.m[r][c] = val ? 1 : 0;
    qr.isFunc[r][c] = 1;
  }

  function drawFinder(qr, r, c) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dark =
          dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(qr, r + dr, c + dc, dark);
      }
    }
  }

  function drawAlignment(qr, r, c) {
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
        setFunc(qr, r + dr, c + dc, dark);
      }
    }
  }

  function formatBits(mask) {
    // EC level L = 01
    const data = (0b01 << 3) | mask;
    let rem = data << 10;
    const poly = 0b10100110111;
    for (let i = 14; i >= 10; i--) {
      if ((rem >> i) & 1) rem ^= poly << (i - 10);
    }
    return ((data << 10) | rem) ^ 0b101010000010010;
  }

  function versionBits(v) {
    let rem = v << 12;
    const poly = 0b1111100100101;
    for (let i = 17; i >= 12; i--) {
      if ((rem >> i) & 1) rem ^= poly << (i - 12);
    }
    return (v << 12) | rem;
  }

  function buildQr(text) {
    const encoder = new TextEncoder();
    const bytes = encoder.encode(text);
    const version = chooseVersion(bytes.length);
    const size = version * 4 + 17;
    const codewords = encodeData(bytes, version);
    const qr = makeMatrix(size);

    drawFinder(qr, 0, 0);
    drawFinder(qr, 0, size - 7);
    drawFinder(qr, size - 7, 0);

    // Alignment patterns
    const pos = ALIGN_POS[version];
    for (const r of pos) {
      for (const c of pos) {
        if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
        drawAlignment(qr, r, c);
      }
    }

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      const dark = i % 2 === 0;
      setFunc(qr, 6, i, dark);
      setFunc(qr, i, 6, dark);
    }

    // Dark module + reserve format areas
    setFunc(qr, size - 8, 8, true);
    for (let i = 0; i <= 8; i++) {
      if (!qr.isFunc[8][i]) setFunc(qr, 8, i, false);
      if (!qr.isFunc[i][8]) setFunc(qr, i, 8, false);
      if (i < 8 && !qr.isFunc[8][size - 1 - i]) setFunc(qr, 8, size - 1 - i, false);
      if (i < 7 && !qr.isFunc[size - 1 - i][8]) setFunc(qr, size - 1 - i, 8, false);
    }

    if (version >= 7) {
      const vb = versionBits(version);
      for (let i = 0; i < 18; i++) {
        const bit = (vb >> i) & 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(qr, a, b, bit);
        setFunc(qr, b, a, bit);
      }
    }

    // Place data bits in zig-zag
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    const getBit = () => {
      if (bitIdx >= totalBits) return 0;
      const b = (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
      bitIdx++;
      return b;
    };

    let up = true;
    for (let col = size - 1; col >= 1; col -= 2) {
      if (col === 6) col--;
      for (let i = 0; i < size; i++) {
        const r = up ? size - 1 - i : i;
        for (let dc = 0; dc < 2; dc++) {
          const c = col - dc;
          if (!qr.isFunc[r][c]) {
            qr.m[r][c] = getBit();
          }
        }
      }
      up = !up;
    }

    // Mask 0 (simple, reliable with quiet zone)
    const mask = 0;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!qr.isFunc[r][c] && (r + c) % 2 === 0) qr.m[r][c] ^= 1;
      }
    }

    // Apply format bits
    const fb = formatBits(mask);
    for (let i = 0; i <= 5; i++) setFunc(qr, 8, i, (fb >> i) & 1);
    setFunc(qr, 8, 7, (fb >> 6) & 1);
    setFunc(qr, 8, 8, (fb >> 7) & 1);
    setFunc(qr, 7, 8, (fb >> 8) & 1);
    for (let i = 9; i < 15; i++) setFunc(qr, 14 - i, 8, (fb >> i) & 1);

    for (let i = 0; i < 8; i++) setFunc(qr, size - 1 - i, 8, (fb >> i) & 1);
    for (let i = 8; i < 15; i++) setFunc(qr, 8, size - 15 + i, (fb >> i) & 1);

    return { size, modules: qr.m, version };
  }

  function renderQrSvg(text, px = 148, margin = 3, fg = "#0F172A", bg = "#FFFFFF") {
    const { size, modules } = buildQr(text);
    const total = size + margin * 2;
    let paths = "";
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (modules[r][c] === 1) {
          paths += `M${c + margin},${r + margin}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${px}" height="${px}" shape-rendering="crispEdges" role="img" aria-label="QR Code"><rect width="${total}" height="${total}" fill="${bg}"/><path d="${paths}" fill="${fg}"/></svg>`;
  }

  globalScope.QShieldQR = { buildQr, renderQrSvg };
})(typeof self !== "undefined" ? self : this);
