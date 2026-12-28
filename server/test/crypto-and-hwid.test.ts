import { describe, expect, it } from 'vitest';
import {
  decryptAtRest,
  decryptProjectAsset,
  encryptAtRest,
  encryptProjectAsset,
  generateEd25519KeyPair,
  generateLicenseKey,
  isKnownInsecureDevSecret,
  openResponseEnvelope,
  randomBytes,
  sealResponseEnvelope,
  signLicenseToken,
  toBase64Url,
  toHex,
  utf8ToBytes,
  verifyLicenseToken,
} from '../src/crypto';
import { matchHwid } from '../src/hwid';
import { verifyCloudflareAccessJwt } from '../src/middleware/admin-auth';

describe('L_AUTH cryptographic primitives & MITM defenses', () => {
  it('signs and verifies Ed25519 license tokens and rejects tampered payloads', async () => {
    const kp = await generateEd25519KeyPair();
    const claims = {
      v: 1,
      jti: 'test-jti-1',
      kid: 'proj_a_k1',
      project_id: 'proj_a',
      license_id: 42,
      machine_id: 'a'.repeat(64),
      entitlements: ['pro'],
      nonce: 'nonce-123',
      iat: 1735400000,
      nbf: 1735400000,
      refresh_after: 1735486400,
      exp: 1736004800,
    };

    const token = await signLicenseToken(claims, kp.privateKey);
    const verified = await verifyLicenseToken<typeof claims>(token, kp.publicKey);
    expect(verified).toEqual(claims);

    const badSig = { ...token, signature: toBase64Url(randomBytes(64)) };
    expect(await verifyLicenseToken(badSig, kp.publicKey)).toBeNull();

    const otherKp = await generateEd25519KeyPair();
    expect(await verifyLicenseToken(token, otherKp.publicKey)).toBeNull();
  });

  it('seals/opens authenticated X25519 envelopes and defeats MITM key substitution', async () => {
    const projectKp = await generateEd25519KeyPair();
    const clientPair = (await crypto.subtle.generateKey(
      { name: 'X25519' },
      true,
      ['deriveBits']
    )) as CryptoKeyPair;

    const clientSpki = new Uint8Array(
      (await crypto.subtle.exportKey('spki', clientPair.publicKey)) as ArrayBuffer
    );
    const clientPkcs8 = new Uint8Array(
      (await crypto.subtle.exportKey('pkcs8', clientPair.privateKey)) as ArrayBuffer
    );
    const clientPubRaw = clientSpki.slice(clientSpki.length - 32);
    const clientPrivRaw = clientPkcs8.slice(clientPkcs8.length - 32);
    const clientPubB64 = toBase64Url(clientPubRaw);

    const payload = {
      asset_key: toBase64Url(randomBytes(32)),
      feature_config: { max_threads: 16, mode: 'pro' },
      server_time: 1735400000,
    };

    const envelope = await sealResponseEnvelope(
      payload,
      clientPubB64,
      'demo_app',
      'challenge-nonce-xyz',
      'demo_app_k1',
      projectKp.privateKey
    );

    const opened = await openResponseEnvelope<typeof payload>(
      envelope,
      clientPrivRaw,
      clientPubB64,
      projectKp.publicKey,
      'demo_app',
      'challenge-nonce-xyz'
    );
    expect(opened).toEqual(payload);

    // MITM attack simulation: proxy substituted client_eph_pub with its own key, so server
    // signed proxy_pub, while real client expects its own real_client_pub in kex_sig!
    const mitmPubB64 = toBase64Url(randomBytes(32));
    const mitmEnvelope = await sealResponseEnvelope(
      payload,
      mitmPubB64,
      'demo_app',
      'challenge-nonce-xyz',
      'demo_app_k1',
      projectKp.privateKey
    );
    await expect(
      openResponseEnvelope(
        mitmEnvelope,
        clientPrivRaw,
        clientPubB64, // real client checks against its own public key
        projectKp.publicKey,
        'demo_app',
        'challenge-nonce-xyz'
      )
    ).rejects.toThrow(/KEX transcript signature/);

    // Wrong nonce AAD/salt must fail
    await expect(
      openResponseEnvelope(
        envelope,
        clientPrivRaw,
        clientPubB64,
        projectKp.publicKey,
        'demo_app',
        'wrong-nonce'
      )
    ).rejects.toThrow();
  });

  it('encrypts/decrypts versioned secrets at rest and supports seamless master-key rotation', async () => {
    const oldMaster = 'old-master-key-version-1-abcdef123456';
    const newMaster = 'new-master-key-version-2-999999abcdef';
    const rawKey = randomBytes(32);

    const enc = await encryptAtRest(rawKey, oldMaster, 'project-asset:demo:k1');
    expect(enc.startsWith('v1.')).toBe(true);

    // Fails with newMaster alone, succeeds when oldMaster is passed as MASTER_ENCRYPTION_KEY_PREV
    await expect(decryptAtRest(enc, newMaster, 'project-asset:demo:k1')).rejects.toThrow();
    const rotatedDec = await decryptAtRest(enc, newMaster, 'project-asset:demo:k1', oldMaster);
    expect(rotatedDec).toEqual(rawKey);

    await expect(decryptAtRest(enc, oldMaster, 'project-asset:other:k1')).rejects.toThrow();
  });

  it('encrypts and decrypts project gated assets in LAUTH1 format bound to project_id + kid ([8])', async () => {
    const assetKey = randomBytes(32);
    const secretConfig = utf8ToBytes(JSON.stringify({ formula_multiplier: 3.14159, unlocked: true }));
    const blob = await encryptProjectAsset(secretConfig, assetKey, 'demo_app', 'demo_app_k1');
    expect(blob.length).toBe(8 + 12 + 16 + secretConfig.length);

    const recovered = await decryptProjectAsset(blob, assetKey, 'demo_app', 'demo_app_k1');
    expect(recovered).toEqual(secretConfig);

    // Wrong project OR rotated kid must fail decryption
    await expect(decryptProjectAsset(blob, assetKey, 'wrong_project', 'demo_app_k1')).rejects.toThrow();
    await expect(decryptProjectAsset(blob, assetKey, 'demo_app', 'demo_app_k2')).rejects.toThrow();
  });

  it('generates well-formed license keys', () => {
    const key = generateLicenseKey('DEMO');
    expect(key).toMatch(/^DEMO-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  });

  it('flags known/retired .dev.vars secrets via isKnownInsecureDevSecret (F6)', () => {
    expect(
      isKnownInsecureDevSecret('7a4d91c8e503f2b6a18d7e42c9f053b16e8a4c2d9f7103b5e8a2c4f6d901b7e3')
    ).toBe(true);
    expect(
      isKnownInsecureDevSecret('3e9b5c1f8a2d6047e1c9a5b3f8d27406a9c1e5b7d3f28064c1a9e7b5d3f10824')
    ).toBe(true);
    expect(
      isKnownInsecureDevSecret('lauth-local-dev-master-key-9f3c7e2a8b1d4f60c5a9e2b7d4183f6a')
    ).toBe(true);
    expect(isKnownInsecureDevSecret(toHex(randomBytes(32)))).toBe(false);
  });
});

describe('Cloudflare Access RS256 JWT cryptographic verification', () => {
  async function createTestRsaJwt(
    privKey: CryptoKey,
    kid: string,
    payloadObj: Record<string, unknown>
  ): Promise<string> {
    const header = toBase64Url(utf8ToBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })));
    const payload = toBase64Url(utf8ToBytes(JSON.stringify(payloadObj)));
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        privKey,
        utf8ToBytes(`${header}.${payload}`)
      )
    );
    return `${header}.${payload}.${toBase64Url(sig)}`;
  }

  it('verifies valid RS256 Cloudflare Access JWT and rejects forged/expired/wrong-aud tokens', async () => {
    const rsa = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;

    const pubJwk = (await crypto.subtle.exportKey('jwk', rsa.publicKey)) as JsonWebKey;
    const jwks = [{ ...pubJwk, kid: 'cf-key-1', alg: 'RS256' }];
    const now = Math.floor(Date.now() / 1000);

    const validJwt = await createTestRsaJwt(rsa.privateKey, 'cf-key-1', {
      iss: 'https://myteam.cloudflareaccess.com',
      aud: ['expected-aud-tag'],
      email: 'admin@example.com',
      sub: 'user-1',
      iat: now - 10,
      exp: now + 600,
    });

    const verified = await verifyCloudflareAccessJwt(
      validJwt,
      'myteam.cloudflareaccess.com',
      'expected-aud-tag',
      jwks
    );
    expect(verified).toEqual({ email: 'admin@example.com', sub: 'user-1' });

    // Forged signature (unsigned / garbage sig)
    const parts = validJwt.split('.');
    const forgedJwt = `${parts[0]}.${parts[1]}.${toBase64Url(randomBytes(256))}`;
    expect(
      await verifyCloudflareAccessJwt(forgedJwt, 'myteam.cloudflareaccess.com', 'expected-aud-tag', jwks)
    ).toBeNull();

    // Wrong audience
    expect(
      await verifyCloudflareAccessJwt(validJwt, 'myteam.cloudflareaccess.com', 'other-aud', jwks)
    ).toBeNull();

    // Expired JWT
    const expiredJwt = await createTestRsaJwt(rsa.privateKey, 'cf-key-1', {
      iss: 'https://myteam.cloudflareaccess.com',
      aud: ['expected-aud-tag'],
      email: 'admin@example.com',
      exp: now - 5,
    });
    expect(
      await verifyCloudflareAccessJwt(expiredJwt, 'myteam.cloudflareaccess.com', 'expected-aud-tag', jwks)
    ).toBeNull();
  });
});

describe('Fuzzy HWID matching', () => {
  const base = {
    machine_id: '1'.repeat(64),
    smbios: 'a'.repeat(64),
    machine_guid: 'b'.repeat(64),
    disk: 'c'.repeat(64),
    cpu: 'd'.repeat(64),
  };

  it('accepts exact match', () => {
    const res = matchHwid(base.machine_id, base, base);
    expect(res.matched).toBe(true);
    expect(res.exact).toBe(true);
  });

  it('accepts 3 out of 4 hardware match (e.g. upgraded disk)', () => {
    const drifted = { ...base, machine_id: '2'.repeat(64), disk: 'e'.repeat(64) };
    const res = matchHwid(base.machine_id, base, drifted);
    expect(res.matched).toBe(true);
    expect(res.exact).toBe(false);
    expect(res.score).toBe(3);
  });

  it('rejects 2 out of 4 hardware match (different PC)', () => {
    const differentPc = {
      ...base,
      machine_id: '3'.repeat(64),
      smbios: 'f'.repeat(64),
      disk: 'e'.repeat(64),
    };
    const res = matchHwid(base.machine_id, base, differentPc);
    expect(res.matched).toBe(false);
    expect(res.score).toBe(2);
  });

  it('rejects 2-component incoming HWID against 4-component baseline ([4])', () => {
    const sparse = {
      machine_id: '4'.repeat(64),
      smbios: base.smbios,
      machine_guid: base.machine_guid,
      disk: '',
      cpu: '',
    };
    const res = matchHwid(base.machine_id, base, sparse);
    expect(res.matched).toBe(false);
  });

  it('allows 2/2 match ONLY when stored baseline itself has 2 populated non-CPU components ([4]/F5a)', () => {
    const storedTwo = {
      machine_id: '5'.repeat(64),
      smbios: 'a'.repeat(64),
      machine_guid: 'b'.repeat(64),
      disk: '',
      cpu: '',
    };
    const incomingTwo = { ...storedTwo, machine_id: '6'.repeat(64) };
    expect(matchHwid(storedTwo.machine_id, storedTwo, incomingTwo).matched).toBe(true);
  });

  it('rejects cpu + 1 unique component match and accepts cpu + 2 unique component match (F5a)', () => {
    // cpu + 1 unique (smbios) against 4-component baseline -> rejected
    const cpuPlusOne4 = {
      machine_id: '7'.repeat(64),
      smbios: base.smbios,
      machine_guid: '9'.repeat(64),
      disk: '8'.repeat(64),
      cpu: base.cpu,
    };
    expect(matchHwid(base.machine_id, base, cpuPlusOne4).matched).toBe(false);

    // cpu + 1 unique against a 2-component (smbios + cpu) baseline -> ALSO rejected (non-CPU < 2)
    const storedCpuTwo = {
      machine_id: '8'.repeat(64),
      smbios: base.smbios,
      machine_guid: '',
      disk: '',
      cpu: base.cpu,
    };
    expect(matchHwid(storedCpuTwo.machine_id, storedCpuTwo, storedCpuTwo).matched).toBe(false);

    // cpu + 2 unique (smbios + machine_guid, disk changed) -> accepted (score=3, nonCpuScore=2)
    const cpuPlusTwo = {
      machine_id: '9'.repeat(64),
      smbios: base.smbios,
      machine_guid: base.machine_guid,
      disk: 'e'.repeat(64),
      cpu: base.cpu,
    };
    const okRes = matchHwid(base.machine_id, base, cpuPlusTwo);
    expect(okRes.matched).toBe(true);
    expect(okRes.score).toBe(3);
  });
});
