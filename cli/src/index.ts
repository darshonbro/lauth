import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ASSET_MAGIC = Buffer.from([0x4c, 0x41, 0x55, 0x54, 0x48, 0x31, 0x00, 0x00]); // "LAUTH1\0\0"
const DISK_SEAL_MARKER = Buffer.from([
  0x9a, 0x3e, 0x71, 0xc4, 0x4c, 0x41, 0x53, 0x45, 0x41, 0x4c, 0x56, 0x31, 0xf0, 0x19, 0x55, 0xa2,
]);
const SEAL_ACTIVE_MAGIC = 0x5345414c; // "SEAL"

function stampPeBinary(pePath: string): {
  diskTextSha256Hex: string;
  memTextSha256Hex: string;
  sealOffset: number;
  textRawSize: number;
  textMemSize: number;
} {
  const pe = fs.readFileSync(pePath);
  if (pe.length < 0x40 || pe.readUInt16LE(0) !== 0x5a4d) {
    throw new Error('Not a valid Windows PE executable (missing MZ signature)');
  }
  const ntOffset = pe.readUInt32LE(0x3c);
  if (ntOffset + 24 > pe.length || pe.readUInt32LE(ntOffset) !== 0x00004550) {
    throw new Error('Invalid PE NT header signature');
  }
  const numSections = pe.readUInt16LE(ntOffset + 6);
  const optHeaderSize = pe.readUInt16LE(ntOffset + 20);
  const secTableOffset = ntOffset + 24 + optHeaderSize;

  let textRawPtr = 0;
  let textRawSize = 0;
  let textVirtSize = 0;
  for (let i = 0; i < numSections; i++) {
    const off = secTableOffset + i * 40;
    const name = pe.subarray(off, off + 8).toString('ascii').replace(/\0+$/, '');
    if (name === '.text') {
      textVirtSize = pe.readUInt32LE(off + 8);
      textRawSize = pe.readUInt32LE(off + 16);
      textRawPtr = pe.readUInt32LE(off + 20);
      break;
    }
  }
  if (!textRawPtr || !textRawSize || !textVirtSize || textRawPtr + textRawSize > pe.length) {
    throw new Error('Could not locate valid .text section in PE binary');
  }

  const sealOffset = pe.indexOf(DISK_SEAL_MARKER);
  if (sealOffset < 0 || sealOffset + 84 > pe.length) {
    throw new Error('Could not locate L_AUTH DiskIntegritySeal slot in binary (was lauth_static.lib linked?)');
  }
  if (sealOffset >= textRawPtr && sealOffset < textRawPtr + textRawSize) {
    throw new Error('Seal slot unexpectedly inside .text section');
  }

  const textMemSize = Math.min(textVirtSize, textRawSize);
  const diskTextHash = crypto
    .createHash('sha256')
    .update(pe.subarray(textRawPtr, textRawPtr + textRawSize))
    .digest();
  const memTextHash = crypto
    .createHash('sha256')
    .update(pe.subarray(textRawPtr, textRawPtr + textMemSize))
    .digest();

  // Write stamped_magic (uint32 LE) + disk SHA-256 (32B) + mem SHA-256 (32B) after 16B marker
  pe.writeUInt32LE(SEAL_ACTIVE_MAGIC, sealOffset + 16);
  diskTextHash.copy(pe, sealOffset + 20);
  memTextHash.copy(pe, sealOffset + 52);
  fs.writeFileSync(pePath, pe);

  return {
    diskTextSha256Hex: diskTextHash.toString('hex'),
    memTextSha256Hex: memTextHash.toString('hex'),
    sealOffset,
    textRawSize,
    textMemSize,
  };
}

function toBase64Url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

function fromBase64Url(str: string): Buffer {
  return Buffer.from(str, 'base64url');
}

function parseFlags(args: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        out[key] = next;
        i++;
      } else {
        out[key] = 'true';
      }
    }
  }
  return out;
}

function formatHexArray(buf: Uint8Array, indent = '    '): string {
  const lines: string[] = [];
  for (let i = 0; i < buf.length; i += 12) {
    const slice = Array.from(buf.slice(i, i + 12))
      .map((b) => `0x${b.toString(16).padStart(2, '0')}`)
      .join(', ');
    lines.push(`${indent}${slice}${i + 12 < buf.length ? ',' : ''}`);
  }
  return lines.join('\n');
}

function encryptAsset(plaintext: Buffer, assetKey: Buffer, projectId: string, kid: string): Buffer {
  if (assetKey.length !== 32) {
    throw new Error('Asset key must be exactly 32 bytes (base64url encoded)');
  }
  if (!kid) {
    throw new Error('Required --kid <key_id> to bind asset AAD to active key version');
  }
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(`LAUTH-ASSET-V1:${projectId}:${kid}`, 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', assetKey, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ASSET_MAGIC, iv, tag, ct]);
}

function decryptAsset(blob: Buffer, assetKey: Buffer, projectId: string, kid: string): Buffer {
  if (blob.length < 36 || !blob.subarray(0, 8).equals(ASSET_MAGIC)) {
    throw new Error('Invalid LAUTH1 encrypted asset file');
  }
  if (!kid) {
    throw new Error('Required --kid <key_id> to verify asset AAD');
  }
  const iv = blob.subarray(8, 20);
  const tag = blob.subarray(20, 36);
  const ct = blob.subarray(36);
  const aad = Buffer.from(`LAUTH-ASSET-V1:${projectId}:${kid}`, 'utf8');
  const decipher = crypto.createDecipheriv('aes-256-gcm', assetKey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function generateObfuscatedKeyHeader(projectId: string, pubKeyRaw: Buffer): string {
  if (pubKeyRaw.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes');
  }
  const mask = crypto.randomBytes(32);
  const masked = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    masked[i] = pubKeyRaw[i] ^ mask[i];
  }
  const guard = `LAUTH_PROJECT_${projectId.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_KEY_H`;
  return `// Auto-generated by lauth-cli for project "${projectId}"
// Public key is split into XOR-masked arrays so it never appears verbatim in the binary.
#pragma once
#ifndef ${guard}
#define ${guard}

#include <stdint.h>

static const char LAUTH_PROJECT_ID[] = "${projectId}";

static const uint8_t LAUTH_PUBKEY_MASK[32] = {
${formatHexArray(mask)}
};

static const uint8_t LAUTH_PUBKEY_OBF[32] = {
${formatHexArray(masked)}
};

static inline void lauth_unmask_project_pubkey(uint8_t out_pub[32]) {
    for (int i = 0; i < 32; ++i) {
        out_pub[i] = (uint8_t)(LAUTH_PUBKEY_OBF[i] ^ LAUTH_PUBKEY_MASK[i]);
    }
}

#endif // ${guard}
`;
}

function generateAssetHeader(varName: string, projectId: string, blob: Buffer): string {
  const guard = `LAUTH_ASSET_${varName.toUpperCase()}_H`;
  return `// Auto-generated encrypted gated asset by lauth-cli (project: "${projectId}")
// Decrypts ONLY in RAM using the server-delivered asset_key after license verification.
#pragma once
#ifndef ${guard}
#define ${guard}

#include <stdint.h>
#include <stddef.h>

static const uint8_t ${varName}[] = {
${formatHexArray(blob)}
};

static const size_t ${varName}_len = sizeof(${varName});

#endif // ${guard}
`;
}

function printHelp() {
  console.log(`
L_AUTH CLI — Multi-Project Keygen, Provisioning & Build-Time Asset Packager

Commands:
  keygen
      Generate a local Ed25519 keypair + 32-byte AES asset key.

  emit-key-header --project <id> --pubkey <b64url> --out <file.h>
      Generate an XOR-obfuscated C/C++ header embedding the project's Ed25519 public key.

  encrypt-asset --project <id> --kid <kid> --key <asset_key_b64url> --in <input> --out <output.lauth> [--header <out.h>] [--var <name>]
      Encrypt a core config/asset/module file with AES-256-GCM (LAUTH1 format, AAD bound to project+kid).

  decrypt-asset --project <id> --kid <kid> --key <asset_key_b64url> --in <input.lauth> --out <output>
      Decrypt and verify a LAUTH1 encrypted asset file.

  create-project --server <url> --admin-key <key> --id <project_id> --name <name> [--out-header <file.h>]
      Register a new project on the L_AUTH Worker and optionally emit its C++ key header.

  stamp-binary --in <app.exe>
      Hash the PE .text section on disk and stamp the build-time DiskIntegritySeal into .rdata.

  generate-license --server <url> --admin-key <key> --project <id> [--max-machines 1] [--days 365] [--customer "Name"] [--entitlements pro,export]
      Create a new license key via the Admin API.
`);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  switch (cmd) {
    case 'keygen': {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const spki = publicKey.export({ type: 'spki', format: 'der' });
      const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
      const pubRaw = spki.subarray(spki.length - 32);
      const privRaw = pkcs8.subarray(pkcs8.length - 32);
      const assetKey = crypto.randomBytes(32);
      console.log(
        JSON.stringify(
          {
            ed25519_public_key: toBase64Url(pubRaw),
            ed25519_private_seed: toBase64Url(privRaw),
            asset_key: toBase64Url(assetKey),
          },
          null,
          2
        )
      );
      return;
    }

    case 'emit-key-header': {
      const project = flags.project;
      const pubkey = flags.pubkey;
      const out = flags.out;
      if (!project || !pubkey || !out) {
        throw new Error('Required flags: --project, --pubkey, --out');
      }
      const header = generateObfuscatedKeyHeader(project, fromBase64Url(pubkey));
      fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
      fs.writeFileSync(out, header, 'utf8');
      console.log(`Wrote obfuscated public key header to ${out}`);
      return;
    }

    case 'encrypt-asset': {
      const { project, kid, key, in: inPath, out: outPath, header: headerPath } = flags;
      const varName = flags.var || 'LAUTH_GATED_ASSET';
      if (!project || !kid || !key || !inPath || (!outPath && !headerPath)) {
        throw new Error('Required flags: --project, --kid, --key, --in, and (--out and/or --header)');
      }
      const plaintext = fs.readFileSync(inPath);
      const blob = encryptAsset(plaintext, fromBase64Url(key), project, kid);
      if (outPath) {
        fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
        fs.writeFileSync(outPath, blob);
        console.log(`Encrypted ${plaintext.length} bytes -> ${blob.length} bytes at ${outPath}`);
      }
      if (headerPath) {
        fs.mkdirSync(path.dirname(path.resolve(headerPath)), { recursive: true });
        fs.writeFileSync(headerPath, generateAssetHeader(varName, project, blob), 'utf8');
        console.log(`Wrote encrypted C/C++ asset header to ${headerPath}`);
      }
      return;
    }

    case 'decrypt-asset': {
      const { project, kid, key, in: inPath, out: outPath } = flags;
      if (!project || !kid || !key || !inPath || !outPath) {
        throw new Error('Required flags: --project, --kid, --key, --in, --out');
      }
      const blob = fs.readFileSync(inPath);
      const pt = decryptAsset(blob, fromBase64Url(key), project, kid);
      fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
      fs.writeFileSync(outPath, pt);
      console.log(`Decrypted ${blob.length} bytes -> ${pt.length} bytes at ${outPath}`);
      return;
    }

    case 'create-project': {
      const { server, 'admin-key': adminKey, id, name } = flags;
      if (!server || !adminKey || !id || !name) {
        throw new Error('Required flags: --server, --admin-key, --id, --name');
      }
      const res = await fetch(`${server.replace(/\/$/, '')}/api/admin/projects`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-LAUTH-Admin': '1',
          Authorization: `Bearer ${adminKey}`,
        },
        body: JSON.stringify({
          id,
          name,
          description: flags.description || '',
          feature_config: flags.config ? JSON.parse(flags.config) : {},
        }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(`Server error (${res.status}): ${JSON.stringify(data)}`);
      }
      console.log(JSON.stringify(data, null, 2));
      if (flags['out-header'] && typeof data.ed25519_public_key === 'string') {
        const hdr = generateObfuscatedKeyHeader(id, fromBase64Url(data.ed25519_public_key));
        fs.mkdirSync(path.dirname(path.resolve(flags['out-header'])), { recursive: true });
        fs.writeFileSync(flags['out-header'], hdr, 'utf8');
        console.log(`Wrote obfuscated public key header to ${flags['out-header']}`);
      }
      return;
    }

    case 'stamp-binary': {
      const inPath = flags.in;
      if (!inPath) {
        throw new Error('Required flag: --in <path-to-exe>');
      }
      const res = stampPeBinary(inPath);
      console.log(JSON.stringify({ stamped: true, file: inPath, ...res }, null, 2));
      return;
    }

    case 'generate-license': {
      const { server, 'admin-key': adminKey, project } = flags;
      if (!server || !adminKey || !project) {
        throw new Error('Required flags: --server, --admin-key, --project');
      }
      const body: Record<string, unknown> = {
        project_id: project,
        customer_label: flags.customer || '',
        max_machines: Number(flags['max-machines'] || '1'),
        count: Number(flags.count || '1'),
        entitlements: (flags.entitlements || 'standard')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      };
      if (flags.days) {
        body.expires_in_days = Number(flags.days);
      }
      const res = await fetch(`${server.replace(/\/$/, '')}/api/admin/licenses`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-LAUTH-Admin': '1',
          Authorization: `Bearer ${adminKey}`,
        },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(`Server error (${res.status}): ${JSON.stringify(data)}`);
      }
      console.log(JSON.stringify(data, null, 2));
      return;
    }

    default:
      throw new Error(`Unknown command: ${cmd}`);
  }
}

main().catch((err) => {
  console.error('Error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
