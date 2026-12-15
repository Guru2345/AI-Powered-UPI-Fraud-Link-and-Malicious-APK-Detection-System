import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';

export interface ParsedManifest {
  packageName: string | null;
  versionName: string | null;
  versionCode: string | null;
  minSdkVersion: number | null;
  targetSdkVersion: number | null;
  isDebuggable: boolean;
  allowsCleartextTraffic: boolean;
  permissions: string[];
  activities: string[];
  services: string[];
  receivers: string[];
  hasAccessibilityService: boolean;
}

const RES_XML_TYPE = 0x0003;
const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_START_ELEMENT_TYPE = 0x0102;

function readStringPool(buf: Buffer, offset: number): string[] {
  const headerSize = buf.readUInt16LE(offset + 2);
  const stringCount = buf.readUInt32LE(offset + 8);
  const flags = buf.readUInt32LE(offset + 16);
  const stringsStart = buf.readUInt32LE(offset + 20);
  const isUtf8 = (flags & (1 << 8)) !== 0;

  const strings: string[] = [];
  const offsetsBase = offset + headerSize;
  const dataBase = offset + stringsStart;

  for (let i = 0; i < stringCount; i++) {
    const strOffset = buf.readUInt32LE(offsetsBase + i * 4);
    let pos = dataBase + strOffset;
    if (pos >= buf.length) {
      strings.push('');
      continue;
    }

    if (isUtf8) {
      // Skip char count (1 or 2 bytes)
      let charLen = buf.readUInt8(pos++);
      if (charLen & 0x80) {
        charLen = ((charLen & 0x7f) << 8) | buf.readUInt8(pos++);
      }
      // Read byte count (1 or 2 bytes)
      let byteLen = buf.readUInt8(pos++);
      if (byteLen & 0x80) {
        byteLen = ((byteLen & 0x7f) << 8) | buf.readUInt8(pos++);
      }
      const end = Math.min(pos + byteLen, buf.length);
      strings.push(buf.subarray(pos, end).toString('utf8'));
    } else {
      let charLen = buf.readUInt16LE(pos);
      pos += 2;
      if (charLen & 0x8000) {
        const low = buf.readUInt16LE(pos);
        pos += 2;
        charLen = ((charLen & 0x7fff) << 16) | low;
      }
      const end = Math.min(pos + charLen * 2, buf.length);
      strings.push(buf.subarray(pos, end).toString('utf16le'));
    }
  }

  return strings;
}

function parsePlainTextXmlManifest(xmlText: string): ParsedManifest {
  const getAttr = (tagPattern: RegExp, attr: string): string | null => {
    const tagMatch = xmlText.match(tagPattern);
    if (!tagMatch) return null;
    const attrRegex = new RegExp(`(?:android:)?${attr}="([^"]+)"`);
    return tagMatch[0].match(attrRegex)?.[1] ?? null;
  };

  const permissions = Array.from(xmlText.matchAll(/<uses-permission[^>]*android:name="([^"]+)"/g)).map((m) => m[1]);
  const activities = Array.from(xmlText.matchAll(/<activity[^>]*android:name="([^"]+)"/g)).map((m) => m[1]);
  const services = Array.from(xmlText.matchAll(/<service[^>]*android:name="([^"]+)"/g)).map((m) => m[1]);
  const receivers = Array.from(xmlText.matchAll(/<receiver[^>]*android:name="([^"]+)"/g)).map((m) => m[1]);

  const minSdkStr = getAttr(/<uses-sdk[^>]*>/, 'minSdkVersion');
  const targetSdkStr = getAttr(/<uses-sdk[^>]*>/, 'targetSdkVersion');

  return {
    packageName: getAttr(/<manifest[^>]*>/, 'package'),
    versionName: getAttr(/<manifest[^>]*>/, 'versionName'),
    versionCode: getAttr(/<manifest[^>]*>/, 'versionCode'),
    minSdkVersion: minSdkStr ? Number.parseInt(minSdkStr, 10) : null,
    targetSdkVersion: targetSdkStr ? Number.parseInt(targetSdkStr, 10) : null,
    isDebuggable: /android:debuggable="true"/.test(xmlText),
    allowsCleartextTraffic: /android:usesCleartextTraffic="true"/.test(xmlText),
    permissions: Array.from(new Set(permissions)),
    activities,
    services,
    receivers,
    hasAccessibilityService: xmlText.includes('BIND_ACCESSIBILITY_SERVICE') || xmlText.includes('AccessibilityService'),
  };
}

export function parseAndroidManifest(buf: Buffer): ParsedManifest {
  if (buf.length < 8) {
    throw new Error('AndroidManifest.xml is truncated or empty.');
  }

  const trimmedStart = buf.subarray(0, 64).toString('utf8').trimStart();
  if (trimmedStart.startsWith('<')) {
    return parsePlainTextXmlManifest(buf.toString('utf8'));
  }

  const fileType = buf.readUInt16LE(0);
  if (fileType !== RES_XML_TYPE) {
    throw new Error(`Invalid binary AndroidManifest.xml header (0x${fileType.toString(16)}).`);
  }

  const headerSize = buf.readUInt16LE(2);
  let pos = headerSize;
  let strings: string[] = [];

  const result: ParsedManifest = {
    packageName: null,
    versionName: null,
    versionCode: null,
    minSdkVersion: null,
    targetSdkVersion: null,
    isDebuggable: false,
    allowsCleartextTraffic: false,
    permissions: [],
    activities: [],
    services: [],
    receivers: [],
    hasAccessibilityService: false,
  };

  while (pos + 8 <= buf.length) {
    const chunkType = buf.readUInt16LE(pos);
    const chunkHeaderSize = buf.readUInt16LE(pos + 2);
    const chunkSize = buf.readUInt32LE(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > buf.length) break;

    if (chunkType === RES_STRING_POOL_TYPE) {
      strings = readStringPool(buf, pos);
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE && pos + chunkHeaderSize + 20 <= buf.length) {
      const extOffset = pos + chunkHeaderSize;
      const nameIdx = buf.readInt32LE(extOffset + 4);
      const attrStart = buf.readUInt16LE(extOffset + 8);
      const attrSize = buf.readUInt16LE(extOffset + 10);
      const attrCount = buf.readUInt16LE(extOffset + 12);
      const tagName = strings[nameIdx] ?? '';

      const attrs: Record<string, string | number | boolean> = {};
      const attrsBase = extOffset + attrStart;

      for (let i = 0; i < attrCount; i++) {
        const attrOff = attrsBase + i * attrSize;
        if (attrOff + 20 > pos + chunkSize) break;
        const attrNameIdx = buf.readInt32LE(attrOff + 4);
        const rawValIdx = buf.readInt32LE(attrOff + 8);
        const dataType = buf.readUInt8(attrOff + 15);
        const data = buf.readInt32LE(attrOff + 16);
        const attrName = strings[attrNameIdx] ?? '';

        if (rawValIdx >= 0 && rawValIdx < strings.length) {
          attrs[attrName] = strings[rawValIdx];
        } else if (dataType === 0x03 && data >= 0 && data < strings.length) {
          attrs[attrName] = strings[data];
        } else if (dataType === 0x12) {
          attrs[attrName] = data !== 0;
        } else {
          attrs[attrName] = data;
        }
      }

      if (tagName === 'manifest') {
        if (typeof attrs.package === 'string') result.packageName = attrs.package;
        if (typeof attrs.versionName === 'string') result.versionName = attrs.versionName;
        if (attrs.versionCode !== undefined) result.versionCode = String(attrs.versionCode);
      } else if (tagName === 'uses-sdk') {
        if (typeof attrs.minSdkVersion === 'number') result.minSdkVersion = attrs.minSdkVersion;
        if (typeof attrs.targetSdkVersion === 'number') result.targetSdkVersion = attrs.targetSdkVersion;
      } else if (tagName === 'uses-permission' || tagName === 'uses-permission-sdk-23') {
        const perm = attrs.name;
        if (typeof perm === 'string' && !result.permissions.includes(perm)) {
          result.permissions.push(perm);
        }
      } else if (tagName === 'application') {
        if (attrs.debuggable === true) result.isDebuggable = true;
        if (attrs.usesCleartextTraffic === true) result.allowsCleartextTraffic = true;
      } else if (tagName === 'activity' || tagName === 'activity-alias') {
        if (typeof attrs.name === 'string') result.activities.push(attrs.name);
      } else if (tagName === 'service') {
        if (typeof attrs.name === 'string') result.services.push(attrs.name);
        if (attrs.permission === 'android.permission.BIND_ACCESSIBILITY_SERVICE') {
          result.hasAccessibilityService = true;
        }
      } else if (tagName === 'receiver') {
        if (typeof attrs.name === 'string') result.receivers.push(attrs.name);
      } else if (tagName === 'action') {
        if (attrs.name === 'android.accessibilityservice.AccessibilityService') {
          result.hasAccessibilityService = true;
        }
      }
    }

    pos += chunkSize;
  }

  return result;
}

function encodeBinaryStringPool(strings: string[]): Buffer {
  const stringBuffers = strings.map((s) => {
    const utf16 = Buffer.from(s, 'utf16le');
    const lenPrefix = Buffer.alloc(2);
    lenPrefix.writeUInt16LE(s.length, 0);
    const nullTerm = Buffer.alloc(2);
    return Buffer.concat([lenPrefix, utf16, nullTerm]);
  });

  const offsets = Buffer.alloc(strings.length * 4);
  let running = 0;
  for (let i = 0; i < stringBuffers.length; i++) {
    offsets.writeUInt32LE(running, i * 4);
    running += stringBuffers[i].length;
  }

  const rawPool = Buffer.concat(stringBuffers);
  const padLen = (4 - (rawPool.length % 4)) % 4;
  const paddedPool = padLen > 0 ? Buffer.concat([rawPool, Buffer.alloc(padLen)]) : rawPool;

  const headerSize = 28;
  const stringsStart = headerSize + offsets.length;
  const totalSize = stringsStart + paddedPool.length;

  const header = Buffer.alloc(headerSize);
  header.writeUInt16LE(RES_STRING_POOL_TYPE, 0);
  header.writeUInt16LE(headerSize, 2);
  header.writeUInt32LE(totalSize, 4);
  header.writeUInt32LE(strings.length, 8);
  header.writeUInt32LE(0, 12);
  header.writeUInt32LE(0, 16); // UTF-16
  header.writeUInt32LE(stringsStart, 20);
  header.writeUInt32LE(0, 24);

  return Buffer.concat([header, offsets, paddedPool]);
}

function encodeStartTag(
  nameIdx: number,
  attrs: Array<{ nameIdx: number; valueIdx?: number; type: number; data: number }>,
): Buffer {
  const headerSize = 16;
  const extBase = 20;
  const attrSize = 20;
  const chunkSize = headerSize + extBase + attrs.length * attrSize;
  const buf = Buffer.alloc(chunkSize);

  buf.writeUInt16LE(RES_XML_START_ELEMENT_TYPE, 0);
  buf.writeUInt16LE(headerSize, 2);
  buf.writeUInt32LE(chunkSize, 4);
  buf.writeUInt32LE(1, 8); // line
  buf.writeInt32LE(-1, 12); // comment

  buf.writeInt32LE(-1, 16); // ns
  buf.writeInt32LE(nameIdx, 20);
  buf.writeUInt16LE(extBase, 24);
  buf.writeUInt16LE(attrSize, 26);
  buf.writeUInt16LE(attrs.length, 28);

  for (let i = 0; i < attrs.length; i++) {
    const off = headerSize + extBase + i * attrSize;
    const a = attrs[i];
    buf.writeInt32LE(-1, off);
    buf.writeInt32LE(a.nameIdx, off + 4);
    buf.writeInt32LE(a.valueIdx ?? -1, off + 8);
    buf.writeUInt16LE(8, off + 12);
    buf.writeUInt8(0, off + 14);
    buf.writeUInt8(a.type, off + 15);
    buf.writeInt32LE(a.data, off + 16);
  }
  return buf;
}

interface ApkFixtureProfile {
  id: string;
  fileName: string;
  packageName: string;
  versionName: string;
  versionCode: number;
  minSdkVersion: number;
  targetSdkVersion: number;
  permissions: string[];
  debuggable: boolean;
  usesCleartextTraffic: boolean;
  activities: string[];
  services: Array<{ name: string; permission?: string }>;
  receivers: string[];
  dexStrings: string[];
  includeCertificate: boolean;
}

function loadApkFixtures(): ApkFixtureProfile[] {
  const filePath = path.resolve(process.cwd(), 'src/presets/apk-examples.json');
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw) as ApkFixtureProfile[];
}

export function buildSyntheticSampleApk(variant = 'suspicious'): { fileName: string; buffer: Buffer } {
  const fixtures = loadApkFixtures();
  const profile =
    fixtures.find((item) => item.id === variant) ??
    fixtures.find((item) => item.id === 'suspicious') ??
    fixtures[0];

  const stringSet = new Set<string>([
    'manifest',
    'package',
    'versionName',
    'versionCode',
    profile.packageName,
    profile.versionName,
    'uses-sdk',
    'minSdkVersion',
    'targetSdkVersion',
    'uses-permission',
    'name',
    ...profile.permissions,
    'application',
    'debuggable',
    'usesCleartextTraffic',
  ]);

  if (profile.activities.length > 0) {
    stringSet.add('activity');
    for (const act of profile.activities) stringSet.add(act);
  }
  if (profile.services.length > 0) {
    stringSet.add('service');
    for (const svc of profile.services) {
      stringSet.add(svc.name);
      if (svc.permission) {
        stringSet.add('permission');
        stringSet.add(svc.permission);
      }
    }
  }
  if (profile.receivers.length > 0) {
    stringSet.add('receiver');
    for (const rcv of profile.receivers) stringSet.add(rcv);
  }

  const strings = Array.from(stringSet);
  const idx = (s: string): number => strings.indexOf(s);
  const strPool = encodeBinaryStringPool(strings);

  const chunks: Buffer[] = [
    strPool,
    encodeStartTag(idx('manifest'), [
      { nameIdx: idx('package'), valueIdx: idx(profile.packageName), type: 0x03, data: idx(profile.packageName) },
      { nameIdx: idx('versionName'), valueIdx: idx(profile.versionName), type: 0x03, data: idx(profile.versionName) },
      { nameIdx: idx('versionCode'), type: 0x10, data: profile.versionCode },
    ]),
    encodeStartTag(idx('uses-sdk'), [
      { nameIdx: idx('minSdkVersion'), type: 0x10, data: profile.minSdkVersion },
      { nameIdx: idx('targetSdkVersion'), type: 0x10, data: profile.targetSdkVersion },
    ]),
  ];

  for (const perm of profile.permissions) {
    chunks.push(
      encodeStartTag(idx('uses-permission'), [{ nameIdx: idx('name'), valueIdx: idx(perm), type: 0x03, data: idx(perm) }]),
    );
  }

  chunks.push(
    encodeStartTag(idx('application'), [
      { nameIdx: idx('debuggable'), type: 0x12, data: profile.debuggable ? 1 : 0 },
      { nameIdx: idx('usesCleartextTraffic'), type: 0x12, data: profile.usesCleartextTraffic ? 1 : 0 },
    ]),
  );

  for (const act of profile.activities) {
    chunks.push(
      encodeStartTag(idx('activity'), [{ nameIdx: idx('name'), valueIdx: idx(act), type: 0x03, data: idx(act) }]),
    );
  }

  for (const svc of profile.services) {
    const attrs: Array<{ nameIdx: number; valueIdx?: number; type: number; data: number }> = [
      { nameIdx: idx('name'), valueIdx: idx(svc.name), type: 0x03, data: idx(svc.name) },
    ];
    if (svc.permission) {
      attrs.push({ nameIdx: idx('permission'), valueIdx: idx(svc.permission), type: 0x03, data: idx(svc.permission) });
    }
    chunks.push(encodeStartTag(idx('service'), attrs));
  }

  for (const rcv of profile.receivers) {
    chunks.push(
      encodeStartTag(idx('receiver'), [{ nameIdx: idx('name'), valueIdx: idx(rcv), type: 0x03, data: idx(rcv) }]),
    );
  }

  const body = Buffer.concat(chunks);
  const xmlHeader = Buffer.alloc(8);
  xmlHeader.writeUInt16LE(RES_XML_TYPE, 0);
  xmlHeader.writeUInt16LE(8, 2);
  xmlHeader.writeUInt32LE(8 + body.length, 4);

  const manifestBuf = Buffer.concat([xmlHeader, body]);
  const dexStub = Buffer.from(`dex\n035\0${profile.dexStrings.join(' ')}`, 'utf8');

  const zip = new AdmZip();
  zip.addFile('AndroidManifest.xml', manifestBuf);
  zip.addFile('classes.dex', dexStub);
  if (profile.includeCertificate) {
    zip.addFile('META-INF/CERT.RSA', Buffer.from('SAMPLE-CERT-BLOCK-FIXTURE', 'utf8'));
  }

  return {
    fileName: profile.fileName,
    buffer: zip.toBuffer(),
  };
}
