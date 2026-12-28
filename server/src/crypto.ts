// Cryptographic primitives for L_AUTH using standard Web Crypto API (Workers + Node 24 compatible)
// Uses Ed25519 (RFC 8032), X25519 (RFC 7748), HKDF-SHA256 (RFC 5869), and AES-256-GCM.

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const X25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
]);

const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

const TOKEN_DOMAIN_PREFIX = 'LAUTH-TOKEN-V1:';
const KEX_DOMAIN_PREFIX = 'LAUTH-KEX-V1:';
const ASSET_MAGIC = new Uint8Array([0x4c, 0x41, 0x55, 0x54, 0x48, 0x31, 0x00, 0x00]); // "LAUTH1\0\0"
const LICENSE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8ToBytes(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function generateLicenseKey(prefix = 'LAUTH'): string {
  const groups: string[] = [];
  for (let g = 0; g < 4; g++) {
    const rand = randomBytes(4);
    let chunk = '';
    for (let i = 0; i < 4; i++) {
      chunk += LICENSE_ALPHABET[rand[i] % LICENSE_ALPHABET.length];
    }
    groups.push(chunk);
  }
  return `${prefix}-${groups.join('-')}`;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

const KNOWN_INSECURE_DEV_SECRETS = new Set([
  'lauth-local-dev-master-key-9f3c7e2a8b1d4f60c5a9e2b7d4183f6a',
  'lauth-local-dev-admin-key-4c8a1e9f3b7d2056a4c9e1f8b3d7250a',
  '7a4d91c8e503f2b6a18d7e42c9f053b16e8a4c2d9f7103b5e8a2c4f6d901b7e3',
  '3e9b5c1f8a2d6047e1c9a5b3f8d27406a9c1e5b7d3f28064c1a9e7b5d3f10824',
]);

export function isKnownInsecureDevSecret(secret: string | undefined): boolean {
  if (!secret) return true;
  if (KNOWN_INSECURE_DEV_SECRETS.has(secret)) return true;
  if (secret.startsWith('replace-with-')) return true;
  return false;
}

async function deriveMasterAesKey(masterSecret: string, purpose: string): Promise<CryptoKey> {
  if (!masterSecret || masterSecret.length < 32 || isKnownInsecureDevSecret(masterSecret)) {
    throw new Error('MASTER_ENCRYPTION_KEY must be a non-default secret (>= 32 chars)');
  }
  const keyBytes = await hkdfSha256(
    utf8ToBytes(masterSecret),
    utf8ToBytes('LAUTH-MASTER-SALT-V1'),
    utf8ToBytes(`LAUTH-MASTER-KEY:${purpose}`),
    32
  );
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

/**
 * Versioned at-rest envelope encryption ("v1.<iv>.<ct>") supporting seamless master-key rotation.
 */
export async function encryptAtRest(
  plaintext: Uint8Array,
  masterSecret: string,
  aadContext: string
): Promise<string> {
  const key = await deriveMasterAesKey(masterSecret, 'at-rest-v1');
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8ToBytes(aadContext) },
      key,
      plaintext
    )
  );
  return `v1.${toBase64Url(iv)}.${toBase64Url(ct)}`;
}

export async function decryptAtRest(
  encoded: string,
  masterSecret: string,
  aadContext: string,
  previousMasterSecret?: string
): Promise<Uint8Array> {
  const parts = encoded.split('.');
  let ivB64: string;
  let ctB64: string;

  if (parts.length === 3 && parts[0] === 'v1') {
    ivB64 = parts[1];
    ctB64 = parts[2];
  } else if (parts.length === 2) {
    // Legacy unversioned format compatibility
    ivB64 = parts[0];
    ctB64 = parts[1];
  } else {
    throw new Error('Malformed encrypted secret');
  }

  const iv = fromBase64Url(ivB64);
  const ct = fromBase64Url(ctB64);
  const aad = utf8ToBytes(aadContext);

  const primaryKey = await deriveMasterAesKey(masterSecret, 'at-rest-v1');
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, primaryKey, ct);
    return new Uint8Array(pt);
  } catch (err) {
    if (previousMasterSecret && previousMasterSecret.length >= 32) {
      const prevKey = await deriveMasterAesKey(previousMasterSecret, 'at-rest-v1');
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, prevKey, ct);
      return new Uint8Array(pt);
    }
    throw err;
  }
}

export interface Ed25519KeyPairRaw {
  publicKey: Uint8Array;  // 32 bytes
  privateKey: Uint8Array; // 32 bytes raw seed
}

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPairRaw> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);

  const publicKey = spki.slice(spki.length - 32);
  const privateKey = pkcs8.slice(pkcs8.length - 32);
  return { publicKey, privateKey };
}

export async function ed25519Sign(privateKeyRaw: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  if (privateKeyRaw.length !== 32) {
    throw new Error('Ed25519 private seed must be 32 bytes');
  }
  const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, privateKeyRaw);
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, message);
  return new Uint8Array(sig);
}

export async function ed25519Verify(
  publicKeyRaw: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  if (publicKeyRaw.length !== 32 || signature.length !== 64) {
    return false;
  }
  const spki = concatBytes(ED25519_SPKI_PREFIX, publicKeyRaw);
  const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, signature, message);
}

export async function signLicenseToken(
  claims: Record<string, unknown>,
  ed25519PrivateSeed: Uint8Array
): Promise<{ payload: string; signature: string }> {
  const payload = toBase64Url(utf8ToBytes(JSON.stringify(claims)));
  const signingInput = utf8ToBytes(`${TOKEN_DOMAIN_PREFIX}${payload}`);
  const sigBytes = await ed25519Sign(ed25519PrivateSeed, signingInput);
  return { payload, signature: toBase64Url(sigBytes) };
}

export async function verifyLicenseToken<T = Record<string, unknown>>(
  token: { payload: string; signature: string },
  ed25519PublicKeyRaw: Uint8Array
): Promise<T | null> {
  try {
    const signingInput = utf8ToBytes(`${TOKEN_DOMAIN_PREFIX}${token.payload}`);
    const sigBytes = fromBase64Url(token.signature);
    const valid = await ed25519Verify(ed25519PublicKeyRaw, signingInput, sigBytes);
    if (!valid) return null;
    const jsonStr = bytesToUtf8(fromBase64Url(token.payload));
    return JSON.parse(jsonStr) as T;
  } catch {
    return null;
  }
}

export interface SealedEnvelope {
  kid: string;
  server_eph_pub: string;
  kex_sig: string;
  iv: string;
  ciphertext: string;
}

/**
 * Authenticated X25519 ephemeral envelope:
 *   1. Performs X25519 ECDH between ephemeral server key and client_eph_pub.
 *   2. Signs the full KEX transcript ("LAUTH-KEX-V1:<project>:<nonce>:<client_pub>:<server_pub>")
 *      using the project's Ed25519 signing key — preventing active MITM key-substitution attacks.
 *   3. Derives AES-256-GCM key via HKDF-SHA256 and seals the confidential bundle with AAD binding.
 */
export async function sealResponseEnvelope(
  plaintextJson: Record<string, unknown>,
  clientEphPubB64: string,
  projectId: string,
  nonce: string,
  kid: string,
  ed25519PrivateSeed: Uint8Array
): Promise<SealedEnvelope> {
  const clientPubRaw = fromBase64Url(clientEphPubB64);
  if (clientPubRaw.length !== 32) {
    throw new Error('client_eph_pub must be 32 bytes');
  }

  const serverPair = (await crypto.subtle.generateKey(
    { name: 'X25519' },
    true,
    ['deriveBits']
  )) as CryptoKeyPair;

  const clientPubKey = await crypto.subtle.importKey(
    'spki',
    concatBytes(X25519_SPKI_PREFIX, clientPubRaw),
    { name: 'X25519' },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'X25519', public: clientPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm,
    serverPair.privateKey,
    256
  );
  const sharedSecret = new Uint8Array(sharedBits);

  const serverSpki = new Uint8Array(
    (await crypto.subtle.exportKey('spki', serverPair.publicKey)) as ArrayBuffer
  );
  const serverPubRaw = serverSpki.slice(serverSpki.length - 32);
  const serverEphPubB64 = toBase64Url(serverPubRaw);

  // Sign KEX transcript so MITM proxies cannot substitute client_eph_pub or server_eph_pub
  const kexTranscript = utf8ToBytes(
    `${KEX_DOMAIN_PREFIX}${projectId}:${nonce}:${clientEphPubB64}:${serverEphPubB64}`
  );
  const kexSigBytes = await ed25519Sign(ed25519PrivateSeed, kexTranscript);

  const encKeyBytes = await hkdfSha256(
    sharedSecret,
    utf8ToBytes(nonce),
    utf8ToBytes(`LAUTH-ENVELOPE-V1:${projectId}`),
    32
  );
  const aesKey = await crypto.subtle.importKey('raw', encKeyBytes, { name: 'AES-GCM' }, false, [
    'encrypt',
  ]);

  const iv = randomBytes(12);
  const aad = utf8ToBytes(`LAUTH-V1:${projectId}:${nonce}:${clientEphPubB64}:${serverEphPubB64}`);
  const plaintext = utf8ToBytes(JSON.stringify(plaintextJson));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plaintext)
  );

  return {
    kid,
    server_eph_pub: serverEphPubB64,
    kex_sig: toBase64Url(kexSigBytes),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(ciphertext),
  };
}

export async function openResponseEnvelope<T = Record<string, unknown>>(
  envelope: SealedEnvelope,
  clientEphPrivRaw: Uint8Array,
  clientEphPubB64: string,
  ed25519PublicKeyRaw: Uint8Array,
  projectId: string,
  nonce: string
): Promise<T> {
  // 1. Verify server Ed25519 signature over KEX transcript BEFORE deriving or decrypting
  const kexTranscript = utf8ToBytes(
    `${KEX_DOMAIN_PREFIX}${projectId}:${nonce}:${clientEphPubB64}:${envelope.server_eph_pub}`
  );
  const kexSigBytes = fromBase64Url(envelope.kex_sig);
  const sigOk = await ed25519Verify(ed25519PublicKeyRaw, kexTranscript, kexSigBytes);
  if (!sigOk) {
    throw new Error('KEX transcript signature verification failed (possible MITM)');
  }

  // 2. Perform X25519 ECDH + HKDF-SHA256 + AES-256-GCM decryption
  const serverPubRaw = fromBase64Url(envelope.server_eph_pub);
  const serverPubKey = await crypto.subtle.importKey(
    'spki',
    concatBytes(X25519_SPKI_PREFIX, serverPubRaw),
    { name: 'X25519' },
    false,
    []
  );
  const clientPrivKey = await crypto.subtle.importKey(
    'pkcs8',
    concatBytes(X25519_PKCS8_PREFIX, clientEphPrivRaw),
    { name: 'X25519' },
    false,
    ['deriveBits']
  );
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'X25519', public: serverPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm,
      clientPrivKey,
      256
    )
  );
  const encKeyBytes = await hkdfSha256(
    sharedSecret,
    utf8ToBytes(nonce),
    utf8ToBytes(`LAUTH-ENVELOPE-V1:${projectId}`),
    32
  );
  const aesKey = await crypto.subtle.importKey('raw', encKeyBytes, { name: 'AES-GCM' }, false, [
    'decrypt',
  ]);
  const iv = fromBase64Url(envelope.iv);
  const ct = fromBase64Url(envelope.ciphertext);
  const aad = utf8ToBytes(
    `LAUTH-V1:${projectId}:${nonce}:${clientEphPubB64}:${envelope.server_eph_pub}`
  );
  const pt = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct)
  );
  return JSON.parse(bytesToUtf8(pt)) as T;
}

export async function encryptProjectAsset(
  plaintext: Uint8Array,
  assetKeyRaw: Uint8Array,
  projectId: string,
  kid: string
): Promise<Uint8Array> {
  if (assetKeyRaw.length !== 32) {
    throw new Error('Asset key must be 32 bytes');
  }
  if (!kid) {
    throw new Error('Asset kid is required for AAD binding');
  }
  const aesKey = await crypto.subtle.importKey('raw', assetKeyRaw, { name: 'AES-GCM' }, false, [
    'encrypt',
  ]);
  const iv = randomBytes(12);
  const aad = utf8ToBytes(`LAUTH-ASSET-V1:${projectId}:${kid}`);
  const ctWithTag = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plaintext)
  );
  const tag = ctWithTag.slice(ctWithTag.length - 16);
  const ct = ctWithTag.slice(0, ctWithTag.length - 16);
  return concatBytes(ASSET_MAGIC, iv, tag, ct);
}

export async function decryptProjectAsset(
  blob: Uint8Array,
  assetKeyRaw: Uint8Array,
  projectId: string,
  kid: string
): Promise<Uint8Array> {
  if (blob.length < 36) {
    throw new Error('Asset blob too short');
  }
  if (!kid) {
    throw new Error('Asset kid is required for AAD binding');
  }
  const magic = blob.slice(0, 8);
  if (!constantTimeEqual(magic, ASSET_MAGIC)) {
    throw new Error('Invalid asset magic header');
  }
  const iv = blob.slice(8, 20);
  const tag = blob.slice(20, 36);
  const ct = blob.slice(36);
  const ctWithTag = concatBytes(ct, tag);
  const aesKey = await crypto.subtle.importKey('raw', assetKeyRaw, { name: 'AES-GCM' }, false, [
    'decrypt',
  ]);
  const aad = utf8ToBytes(`LAUTH-ASSET-V1:${projectId}:${kid}`);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    ctWithTag
  );
  return new Uint8Array(pt);
}
