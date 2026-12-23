import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { verifyMlDsa65DetachedJws } from '@toolveto/core';
import { readStoredCloudConfig } from '../telemetry.js';

export interface VerifyCommandOptions {
  secret?: string;
  file?: string;
  jws?: string;
  publicKey?: string;
  apiUrl?: string;
  allowNoExp?: boolean;
}

function resolveAsymmetricPublicKey(
  rawOrPath?: string,
  expectedKid?: string,
  expectedKty: 'EC' | 'OKP' = 'EC'
): crypto.KeyObject | null {
  let raw = rawOrPath || process.env.TOOLVETO_PUBLIC_KEY || (expectedKty === 'EC' ? process.env.TOOLVETO_ES256_PUBLIC_KEY : undefined);
  if (!raw && expectedKty === 'EC') {
    const defaultKeypairPath = path.join(os.homedir(), '.toolveto', 'keys', 'es256_keypair.json');
    if (fs.existsSync(defaultKeypairPath)) {
      raw = fs.readFileSync(defaultKeypairPath, 'utf8');
    }
  }
  if (!raw) return null;

  if (fs.existsSync(raw) && fs.statSync(raw).isFile()) {
    raw = fs.readFileSync(raw, 'utf8');
  }

  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    if (expectedKid && typeof parsed.kid === 'string' && parsed.kid !== expectedKid) {
      return null;
    }
    if (typeof parsed.publicKeyJwk === 'object' && parsed.publicKeyJwk !== null) {
      if (expectedKid && typeof parsed.publicKeyJwk.kid === 'string' && parsed.publicKeyJwk.kid !== expectedKid) {
        return null;
      }
      return crypto.createPublicKey({ key: parsed.publicKeyJwk, format: 'jwk' });
    }
    if (typeof parsed.publicKeyPem === 'string') {
      return crypto.createPublicKey(parsed.publicKeyPem);
    }
    if (parsed.publicKey && typeof parsed.publicKey === 'string') {
      return crypto.createPublicKey(parsed.publicKey);
    }
    if (parsed.publicKey && typeof parsed.publicKey === 'object') {
      if (expectedKid && typeof parsed.publicKey.kid === 'string' && parsed.publicKey.kid !== expectedKid) {
        return null;
      }
      return crypto.createPublicKey({ key: parsed.publicKey, format: 'jwk' });
    }
    if (parsed.jwk && typeof parsed.jwk === 'object') {
      if (expectedKid && typeof parsed.jwk.kid === 'string' && parsed.jwk.kid !== expectedKid) {
        return null;
      }
      return crypto.createPublicKey({ key: parsed.jwk, format: 'jwk' });
    }
    if (Array.isArray(parsed.keys)) {
      const ktyMatches = (k: any) =>
        expectedKty === 'OKP'
          ? k.kty === 'OKP' && (!k.crv || k.crv === 'Ed25519')
          : !k.kty || (k.kty === 'EC' && (!k.crv || k.crv === 'P-256'));
      const matched = expectedKid
        ? parsed.keys.find((k: any) => k && k.kid === expectedKid && ktyMatches(k))
        : parsed.keys.find((k: any) => k && ktyMatches(k));
      if (!matched) return null;
      return crypto.createPublicKey({ key: matched, format: 'jwk' });
    }
    return crypto.createPublicKey({ key: parsed, format: 'jwk' });
  }

  return crypto.createPublicKey(trimmed);
}

function expandIpv6Hextets(ip: string): number[] | null {
  let working = ip.toLowerCase().trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    const v4 = working.slice(lastColon + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    working = `${working.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const parts = working.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (head.length + tail.length);
  if (missing < 0) return null;
  const hextets = [...head, ...Array(missing).fill('0'), ...tail].map((seg) => parseInt(seg || '0', 16));
  if (hextets.length !== 8 || hextets.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return hextets;
}

function isAllowedJwksIp(rawIp: string): boolean {
  const host = rawIp.toLowerCase().trim().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const [a, b] = host.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 192 && b === 168) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a >= 224) return false;
    return true;
  }
  if (ipVer === 6) {
    const h = expandIpv6Hextets(host);
    if (!h) return false;
    if ((h[0] & 0xe000) !== 0x2000) return false;
    if (h[0] === 0x2002) return false;
    if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0002 || h[1] === 0x0db8)) return false;
    if (h[0] === 0x3ffe || (h[0] === 0x3fff && (h[1] & 0xf000) === 0x0000)) return false;
    return true;
  }
  return false;
}

function isAllowedJwksBaseUrl(baseUrl: string): boolean {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
    if (parsed.protocol === 'http:') {
      return isLoopback;
    }
    if (parsed.protocol !== 'https:') {
      return false;
    }
    if (isLoopback) return true;
    if (
      !host ||
      host === '0.0.0.0' ||
      host === '169.254.169.254' ||
      host === 'metadata.google.internal' ||
      host.endsWith('.localhost') ||
      host.endsWith('.internal') ||
      host.endsWith('.local')
    ) {
      return false;
    }
    if (net.isIP(host) !== 0) {
      return isAllowedJwksIp(host);
    }
    return true;
  } catch {
    return false;
  }
}

async function pinnedJsonRequest(
  parsedUrl: URL,
  method: 'GET' | 'POST',
  pinned: { address: string; family: number } | null,
  headers: Record<string, string>,
  payload: unknown | undefined,
  timeoutMs: number
): Promise<{ ok: boolean; status: number; text: () => Promise<string>; json: () => Promise<any> }> {
  const mod = parsedUrl.protocol === 'http:' ? http : https;
  const bodyStr = payload !== undefined ? JSON.stringify(payload) : undefined;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      parsedUrl,
      {
        method,
        headers: bodyStr !== undefined ? { ...headers, 'Content-Length': String(Buffer.byteLength(bodyStr, 'utf8')) } : headers,
        timeout: timeoutMs,
        ...(pinned
          ? {
              lookup: (_host: string, optsOrCb: any, maybeCb?: any) => {
                const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
                const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? optsOrCb : {};
                if (typeof cb !== 'function') return;
                if (opts.all) {
                  process.nextTick(() => cb(null, [{ address: pinned.address, family: pinned.family }]));
                } else {
                  process.nextTick(() => cb(null, pinned.address, pinned.family));
                }
              },
              ...(parsedUrl.protocol === 'https:'
                ? { servername: parsedUrl.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '') }
                : {}),
            }
          : {}),
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400) {
          res.resume();
          reject(new Error(`[ToolVeto Security] HTTP redirect (${status}) blocked.`));
          return;
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        const MAX_JWKS_BYTES = 524_288;
        res.on('data', (c) => {
          const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
          totalBytes += buf.length;
          if (totalBytes > MAX_JWKS_BYTES) {
            req.destroy(new Error('[ToolVeto Security] JWKS/API response exceeded 512 KiB safety cap.'));
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          const textVal = Buffer.concat(chunks).toString('utf8');
          resolve({
            ok: status >= 200 && status < 300,
            status,
            text: async () => textVal,
            json: async () => JSON.parse(textVal),
          });
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request timeout')));
    if (bodyStr !== undefined) req.end(bodyStr);
    else req.end();
  });
}

export async function fetchEs256PublicKeyFromJwks(
  kid?: string,
  explicitApiUrl?: string
): Promise<crypto.KeyObject | null> {
  const storedConfig = readStoredCloudConfig();
  const baseUrl = (
    explicitApiUrl ||
    process.env.TOOLVETO_API_URL ||
    storedConfig.apiUrl ||
    'https://toolveto.ai'
  ).replace(/\/+$/, '');

  if (!isAllowedJwksBaseUrl(baseUrl)) {
    return null;
  }

  const parsedBase = new URL(baseUrl);
  const cleanHost = parsedBase.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
  const isLoopback = cleanHost === 'localhost' || cleanHost === '127.0.0.1' || cleanHost === '::1';
  let pinned: { address: string; family: number } | null = null;
  if (!isLoopback && net.isIP(cleanHost) === 0) {
    const records = await dns.promises.lookup(cleanHost, { all: true }).catch(() => []);
    if (!records.length || records.some((r) => !isAllowedJwksIp(r.address))) {
      return null;
    }
    pinned = { address: records[0].address, family: records[0].family };
  }

  const candidateUrls = [`${baseUrl}/.well-known/jwks.json`, `${baseUrl}/api/v1/jwks`];

  for (const jwksUrl of candidateUrls) {
    try {
      const res = await pinnedJsonRequest(new URL(jwksUrl), 'GET', pinned, {}, undefined, 4000);
      if (!res.ok) continue;
      const jwks = (await res.json()) as { keys?: Array<Record<string, any>> };
      if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) continue;

      const matched = kid
        ? jwks.keys.find((k) => k.kid === kid && k.kty === 'EC' && k.crv === 'P-256')
        : jwks.keys.find((k) => k.kty === 'EC' && k.crv === 'P-256');
      if (!matched) continue;
      return crypto.createPublicKey({ key: matched as any, format: 'jwk' });
    } catch {
      // Try next JWKS endpoint
    }
  }

  return null;
}

function extractSignedControlsMap(payload: Record<string, any>): Record<string, any> | null {
  const raw = payload?.controls;
  if (!raw || typeof raw !== 'object') return null;
  if (Array.isArray(raw)) {
    const out: Record<string, any> = {};
    for (const row of raw) {
      if (row && typeof row === 'object' && typeof (row as any).id === 'string' && (row as any).id.trim()) {
        out[(row as any).id.trim()] = row;
      }
    }
    return Object.keys(out).length > 0 ? out : null;
  }
  return Object.keys(raw).length > 0 ? (raw as Record<string, any>) : null;
}

function verifyCertificateWrapperClaims(rawFileContent: string, payload: Record<string, any>): string | null {
  const trimmed = rawFileContent.trim();
  if (!trimmed) return null;
  const signedControls = extractSignedControlsMap(payload);

  const isPlainTextStatusLineStart =
    /^\[\s*(?:✅|❌|⚠️|➖|ℹ️)?\s*(?:COMPLIANT|NON[-_\s]COMPLIANT|AT[-_\s]RISK|PARTIAL|NOT[-_\s]APPLICABLE|NOT[-_\s]EVALUATED)\s*\]/i.test(
      trimmed
    );
  if (trimmed.startsWith('{') || (trimmed.startsWith('[') && !isPlainTextStatusLineStart)) {
    let wrapper: Record<string, any>;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return 'Malformed JSON wrapper file — expected JSON object';
      }
      wrapper = parsed as Record<string, any>;
    } catch {
      return 'Malformed JSON wrapper file — refusing to skip wrapper integrity verification';
    }
    if (wrapper.score !== undefined && Number(wrapper.score) !== Number(payload.score)) {
      return `JSON wrapper score (${wrapper.score}) does not match signed JWS payload score (${payload.score})`;
    }
    if (
      typeof wrapper.tier === 'string' &&
      typeof payload.tier === 'string' &&
      wrapper.tier.trim().toUpperCase() !== payload.tier.trim().toUpperCase()
    ) {
      return `JSON wrapper tier (${wrapper.tier}) does not match signed JWS payload tier (${payload.tier})`;
    }
    if (
      typeof wrapper.fatalVetoTriggered === 'boolean' &&
      typeof payload.fatalVetoTriggered === 'boolean' &&
      wrapper.fatalVetoTriggered !== payload.fatalVetoTriggered
    ) {
      return `JSON wrapper fatalVetoTriggered (${wrapper.fatalVetoTriggered}) does not match signed JWS payload (${payload.fatalVetoTriggered})`;
    }
    if (
      typeof wrapper.manifestHash === 'string' &&
      typeof payload.manifestHash === 'string' &&
      wrapper.manifestHash !== payload.manifestHash
    ) {
      return `JSON wrapper manifestHash does not match signed JWS payload manifestHash`;
    }
    if (
      typeof wrapper.resultsDigest === 'string' &&
      typeof payload.resultsDigest === 'string' &&
      wrapper.resultsDigest !== payload.resultsDigest
    ) {
      return `JSON wrapper resultsDigest does not match signed JWS payload resultsDigest`;
    }
    if (
      typeof wrapper.commit === 'string' &&
      typeof payload.commit === 'string' &&
      wrapper.commit !== payload.commit
    ) {
      return `JSON wrapper commit does not match signed JWS payload commit`;
    }
    const oscal = wrapper['assessment-results'];
    if (oscal !== undefined && (!oscal || typeof oscal !== 'object' || Array.isArray(oscal))) {
      return `JSON wrapper['assessment-results'] has invalid non-object type (possible wrapper tampering)`;
    }
    // Cross-check JSON wrapper control statuses (both controls and soc2Controls) against signed JWS controls
    if (signedControls) {
      const isNonOscalEvidenceWrapper =
        !oscal &&
        (typeof wrapper.attestationJws === 'string' ||
          typeof wrapper.jws === 'string' ||
          wrapper.score !== undefined ||
          wrapper.tier !== undefined);
      if (isNonOscalEvidenceWrapper && wrapper.controls === undefined) {
        return `JSON evidence wrapper is missing required 'controls' map matching signed JWS controls`;
      }
      for (const fieldName of ['controls', 'soc2Controls'] as const) {
        if (wrapper[fieldName] === undefined) continue;
        const wMap = wrapper[fieldName];
        if (!wMap || typeof wMap !== 'object' || Array.isArray(wMap)) {
          return `JSON wrapper.${fieldName} has invalid non-object type (possible wrapper tampering)`;
        }
        const seenKeys = new Set<string>();
        for (const [cid, wCtrl] of Object.entries<any>(wMap)) {
          const pCtrl = signedControls[cid];
          if (!pCtrl) {
            return `JSON wrapper.${fieldName} contains unsigned control '${cid}' absent from JWS payload`;
          }
          const wStatus = typeof wCtrl?.status === 'string' ? wCtrl.status.trim() : '';
          if (!wStatus) {
            return `JSON wrapper.${fieldName}['${cid}'] is missing required status field`;
          }
          if (pCtrl?.status && wStatus !== String(pCtrl.status)) {
            return `JSON wrapper.${fieldName}['${cid}'] status (${wStatus}) does not match signed JWS (${pCtrl.status})`;
          }
          seenKeys.add(cid);
        }
        const requiredKeys =
          fieldName === 'soc2Controls'
            ? Object.keys(signedControls).filter((k) => k.startsWith('SOC2-'))
            : Object.keys(signedControls);
        for (const reqCid of requiredKeys) {
          if (!seenKeys.has(reqCid)) {
            return `JSON wrapper.${fieldName} is missing signed JWS control '${reqCid}'`;
          }
        }
      }
    }
    // Cross-check OSCAL 1.1.2 assessment-results metadata props & findings against signed JWS payload
    if (oscal && typeof oscal === 'object') {
      const props = Array.isArray(oscal?.metadata?.props) ? oscal.metadata.props : [];
      const propMap = new Map<string, string>();
      for (const p of props) {
        if (p && typeof p.name === 'string' && p.value !== undefined) {
          propMap.set(p.name, String(p.value));
        }
      }
      if (propMap.has('toolveto-score') && Number(propMap.get('toolveto-score')) !== Number(payload.score)) {
        return `OSCAL metadata toolveto-score (${propMap.get('toolveto-score')}) does not match signed JWS (${payload.score})`;
      }
      if (
        propMap.has('toolveto-tier') &&
        typeof payload.tier === 'string' &&
        propMap.get('toolveto-tier')!.trim().toUpperCase() !== payload.tier.trim().toUpperCase()
      ) {
        return `OSCAL metadata toolveto-tier (${propMap.get('toolveto-tier')}) does not match signed JWS (${payload.tier})`;
      }
      if (
        propMap.has('manifest-sha256') &&
        typeof payload.manifestHash === 'string' &&
        propMap.get('manifest-sha256') !== payload.manifestHash
      ) {
        return `OSCAL metadata manifest-sha256 does not match signed JWS manifestHash`;
      }
      if (
        propMap.has('results-digest') &&
        typeof payload.resultsDigest === 'string' &&
        propMap.get('results-digest') !== payload.resultsDigest
      ) {
        return `OSCAL metadata results-digest does not match signed JWS resultsDigest`;
      }
      if (signedControls) {
        const signedEntries = Object.entries<any>(signedControls);
        const expectedStates = new Map<string, string>();
        const expectedRawStatus = new Map<string, string>();
        const canonicalControlKey = new Map<string, string>();
        for (const [cid, pCtrl] of signedEntries) {
          const expectedState = pCtrl?.status === 'COMPLIANT' ? 'satisfied' : 'not-satisfied';
          const lc = cid.toLowerCase();
          expectedStates.set(lc, expectedState);
          expectedRawStatus.set(lc, String(pCtrl?.status || ''));
          canonicalControlKey.set(lc, cid);
          const stripped = cid.replace(/^SOC2-/i, '').toLowerCase();
          expectedStates.set(stripped, expectedState);
          expectedRawStatus.set(stripped, String(pCtrl?.status || ''));
          canonicalControlKey.set(stripped, cid);
        }
        const matchedControlKeys = new Set<string>();
        const resultsArr = Array.isArray(oscal.results) ? oscal.results : [];
        for (const resItem of resultsArr) {
          for (const finding of Array.isArray(resItem?.findings) ? resItem.findings : []) {
            const tid = String(finding?.target?.['target-id'] || '').trim().toLowerCase();
            const titleRaw = String(finding?.title || '').trim();
            const titleTokenMatch = titleRaw.match(/^([A-Za-z0-9_.-]+)(?:\s*[:—|(-]|\s|$)/);
            const titlePrefix = titleTokenMatch ? titleTokenMatch[1].toLowerCase() : '';
            const actualState = String(finding?.target?.status?.state || '').toLowerCase();
            const titleCanonical = titlePrefix ? canonicalControlKey.get(titlePrefix) : undefined;
            const tidCanonical = tid ? canonicalControlKey.get(tid) : undefined;
            if (tid && !tidCanonical) {
              return `OSCAL finding '${finding?.title || tid}' has unrecognized target-id '${tid}' absent from signed JWS controls`;
            }
            if (titleCanonical && tidCanonical && titleCanonical !== tidCanonical) {
              return `OSCAL finding '${finding?.title || tid}' title control (${titleCanonical}) does not match target-id control (${tidCanonical})`;
            }
            const matchedKey = expectedStates.has(titlePrefix) ? titlePrefix : expectedStates.has(tid) ? tid : '';
            if (!matchedKey) {
              return `OSCAL finding '${finding?.title || tid}' does not correspond to any signed JWS control`;
            }
            const expected = expectedStates.get(matchedKey)!;
            if (actualState !== expected) {
              return `OSCAL finding '${finding?.title || tid}' state (${actualState}) does not match signed JWS (${expected})`;
            }
            const actualReason = String(finding?.target?.status?.reason || '').toLowerCase();
            const expectedRaw = expectedRawStatus.get(matchedKey) || '';
            if (expectedRaw === 'NOT_APPLICABLE' && actualReason !== 'not-applicable') {
              return `OSCAL finding '${finding?.title || tid}' missing reason 'not-applicable' for signed NOT_APPLICABLE control`;
            }
            if (expectedRaw !== 'NOT_APPLICABLE' && actualReason === 'not-applicable') {
              return `OSCAL finding '${finding?.title || tid}' falsely claims reason 'not-applicable' (signed status: ${expectedRaw})`;
            }
            matchedControlKeys.add(matchedKey);
          }
          for (const obs of Array.isArray(resItem?.observations) ? resItem.observations : []) {
            const obsProps = Array.isArray(obs?.props) ? obs.props : [];
            const obsCid = String(
              obsProps.find((p: any) => p?.name === 'control-id')?.value || ''
            ).toLowerCase();
            const obsStatus = String(obsProps.find((p: any) => p?.name === 'status')?.value || '');
            if (obsCid && expectedRawStatus.has(obsCid) && obsStatus && obsStatus !== expectedRawStatus.get(obsCid)) {
              return `OSCAL observation '${obsCid}' status (${obsStatus}) does not match signed JWS (${expectedRawStatus.get(obsCid)})`;
            }
          }
        }
        // Ensure no signed JWS control (especially a failing one!) was silently deleted from OSCAL findings
        for (const [cid] of signedEntries) {
          const lc = cid.toLowerCase();
          const stripped = cid.replace(/^SOC2-/i, '').toLowerCase();
          if (!matchedControlKeys.has(lc) && !matchedControlKeys.has(stripped)) {
            return `OSCAL assessment-results is missing signed JWS control '${cid}' from findings`;
          }
        }
      }
    }
    return null;
  }

  const tierScoreLine = rawFileContent.match(/Certification Tier:\s*([A-Za-z0-9_-]+)\s*\((\d+(?:\.\d+)?)\/100\)/i);
  if (tierScoreLine) {
    const wrapperTier = tierScoreLine[1].trim().toUpperCase();
    const wrapperScore = Number(tierScoreLine[2]);
    if (typeof payload.tier === 'string' && wrapperTier !== payload.tier.trim().toUpperCase()) {
      return `Certificate header tier '${wrapperTier}' does not match signed JWS payload tier '${payload.tier}'`;
    }
    if (typeof payload.score === 'number' && wrapperScore !== payload.score) {
      return `Certificate header score (${wrapperScore}) does not match signed JWS payload score (${payload.score})`;
    }
  } else {
    const tierOnly = rawFileContent.match(/Certification Tier:\s*([A-Za-z0-9_-]+)/i);
    if (tierOnly && typeof payload.tier === 'string') {
      if (tierOnly[1].trim().toUpperCase() !== payload.tier.trim().toUpperCase()) {
        return `Certificate header tier '${tierOnly[1]}' does not match signed JWS payload tier '${payload.tier}'`;
      }
    }
  }

  const evalScoreLine = rawFileContent.match(/(?:Evaluated\s+)?Score:\s*(\d+(?:\.\d+)?)\s*(?:\/100|\b)/i);
  if (evalScoreLine && typeof payload.score === 'number') {
    if (Number(evalScoreLine[1]) !== payload.score) {
      return `Certificate header score (${evalScoreLine[1]}) does not match signed JWS payload score (${payload.score})`;
    }
  }

  // Cross-check plain-text certificate control status lines against signed JWS payload
  if (signedControls) {
    // Matches evidence.ts format: `[ ✅ COMPLIANT ] SOC2-CC6.1`, `[ ❌ NON-COMPLIANT ] SOC2-C1.1`, `[ ⚠️ AT RISK ]`, `[ ➖ NOT APPLICABLE ]`
    const textControlLineRe =
      /\[\s*(?:✅|❌|⚠️|➖|ℹ️)?\s*(COMPLIANT|NON[-_\s]COMPLIANT|AT[-_\s]RISK|PARTIAL|NOT[-_\s]APPLICABLE|NOT[-_\s]EVALUATED)\s*\]\s+([A-Za-z0-9_.-]+)(?:\s*:|\s|$)/gm;
    const matchedTextIds = new Set<string>();
    let m: RegExpExecArray | null;
    while ((m = textControlLineRe.exec(rawFileContent)) !== null) {
      const normalizedStatus = m[1].trim().toUpperCase().replace(/[-\s]+/g, '_');
      const cid = m[2];
      const pCtrl = signedControls[cid];
      if (!pCtrl) {
        return `Certificate text lists unsigned control '${cid}' absent from signed JWS payload`;
      }
      if (pCtrl.status && String(pCtrl.status) !== normalizedStatus) {
        return `Certificate text control '${cid}' status (${normalizedStatus}) does not match signed JWS (${pCtrl.status})`;
      }
      matchedTextIds.add(cid);
    }
    const hasControlSection =
      matchedTextIds.size > 0 ||
      /TOOLVETO\s+CISO\s+COMPLIANCE\s+EVIDENCE\s+PACKET|(?:CONTROL|CRITERION)\s+ATTESTATIONS|COMPLIANCE\s+CONTROL\s+MATRIX|CONTROL\s+EVALUATIONS/i.test(
        rawFileContent
      );
    if (hasControlSection) {
      for (const cid of Object.keys(signedControls)) {
        if (!matchedTextIds.has(cid)) {
          return `Certificate text is missing signed JWS control '${cid}'`;
        }
      }
    }
  }

  return null;
}

export async function verifyCommand(tokenArg?: string, options: VerifyCommandOptions = {}): Promise<void> {
  let token = tokenArg || options.jws;
  let rawCertificateFileContent: string | undefined;

  if (options.file && fs.existsSync(options.file)) {
    rawCertificateFileContent = fs.readFileSync(options.file, 'utf8');
    if (!token) {
      const match = rawCertificateFileContent.match(
        /(?:tv_(?:live|ent)_)?eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/
      );
      if (match) token = match[0];
    }
  }

  if (!token) {
    console.error('\n❌ Error: Please provide an RFC 7515 JWS attestation token.');
    console.error('Usage: toolveto verify <jws_token>\n');
    process.exitCode = 1;
    return;
  }

  const rawToken = token.trim().replace(/^tv_(?:live|ent)_/, '');
  const parts = rawToken.split('.');
  if (parts.length !== 3) {
    console.error('\n❌ Malformed JWS token: expected 3 base64url segments separated by dots.\n');
    process.exitCode = 1;
    return;
  }

  const [headerB64, payloadB64, signature] = parts;

  try {
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    let isValidSignature = false;

    if (header.alg === 'ES256') {
      const signingInput = Buffer.from(`${headerB64}.${payloadB64}`);
      const sigBytes = Buffer.from(signature, 'base64url');
      const verifyWithKey = (key: crypto.KeyObject): boolean => {
        // Enforce NIST P-256 EC key only — prevents RS256-as-ES256 algorithm confusion & P-384/P-521 acceptance
        if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
          return false;
        }
        try {
          if (crypto.verify('sha256', signingInput, { key, dsaEncoding: 'ieee-p1363' }, sigBytes)) {
            return true;
          }
        } catch {
          // Try DER fallback
        }
        try {
          return crypto.verify('sha256', signingInput, key, sigBytes);
        } catch {
          return false;
        }
      };

      const candidateKeys: crypto.KeyObject[] = [];
      const localKey = resolveAsymmetricPublicKey(options.publicKey, header.kid, 'EC');
      if (localKey) candidateKeys.push(localKey);

      // If no explicit --public-key was forced, also allow Cloud JWKS discovery when local key is absent or for a different kid
      if (!options.publicKey) {
        const jwksKey = await fetchEs256PublicKeyFromJwks(header.kid, options.apiUrl);
        if (jwksKey) candidateKeys.push(jwksKey);
      }

      if (candidateKeys.length === 0) {
        console.error(
          '\n❌ Error: ES256 token requires a matching --public-key, HTTPS/loopback --api-url <cloud-url>, TOOLVETO_PUBLIC_KEY, or ~/.toolveto/keys/es256_keypair.json.'
        );
        process.exitCode = 1;
        return;
      }
      isValidSignature = candidateKeys.some((k) => verifyWithKey(k));
    } else if (header.alg === 'EdDSA') {
      const signingInput = Buffer.from(`${headerB64}.${payloadB64}`);
      const sigBytes = Buffer.from(signature, 'base64url');
      const keyObj = resolveAsymmetricPublicKey(options.publicKey, header.kid, 'OKP');
      if (!keyObj || keyObj.asymmetricKeyType !== 'ed25519') {
        console.error(
          '\n❌ Error: EdDSA (Ed25519) token requires a matching Ed25519 --public-key (PEM or JWK/JWKS) or TOOLVETO_PUBLIC_KEY.'
        );
        process.exitCode = 1;
        return;
      }
      try {
        isValidSignature = crypto.verify(null, signingInput, keyObj, sigBytes);
      } catch {
        isValidSignature = false;
      }
    } else if (header.alg === 'ML-DSA-65') {
      const candidatePubKeys: Uint8Array[] = [];
      const pushIfValidMlDsaPub = (b64: string) => {
        const bytes = new Uint8Array(Buffer.from(b64, 'base64url'));
        if (bytes.length === 1952) candidatePubKeys.push(bytes);
      };
      const rawKeySource = options.publicKey || process.env.TOOLVETO_MLDSA65_PUBLIC_KEY || process.env.TOOLVETO_PUBLIC_KEY;
      if (rawKeySource) {
        try {
          const content =
            fs.existsSync(rawKeySource) && fs.statSync(rawKeySource).isFile()
              ? fs.readFileSync(rawKeySource, 'utf8').trim()
              : rawKeySource.trim();
          if (content.startsWith('{')) {
            const parsed = JSON.parse(content);
            const extractPub = (obj: any): string | null =>
              typeof obj?.pub === 'string'
                ? obj.pub
                : typeof obj?.publicKeyB64Url === 'string'
                  ? obj.publicKeyB64Url
                  : null;
            if (Array.isArray(parsed.keys)) {
              for (const k of parsed.keys) {
                if (k && k.alg === 'ML-DSA-65' && (!header.kid || !k.kid || k.kid === header.kid)) {
                  const p = extractPub(k);
                  if (p) pushIfValidMlDsaPub(p);
                }
              }
            } else {
              const keyObj = parsed.jwk || parsed;
              if (!header.kid || !keyObj?.kid || keyObj.kid === header.kid) {
                const p = extractPub(keyObj);
                if (p) pushIfValidMlDsaPub(p);
              }
            }
          } else {
            pushIfValidMlDsaPub(content);
          }
        } catch {
          // ignore malformed local key
        }
      }
      if (candidatePubKeys.length === 0 && !options.publicKey) {
        const localMlDsaKeyPath = path.join(os.homedir(), '.toolveto', 'keys', 'mldsa65_keypair.json');
        if (fs.existsSync(localMlDsaKeyPath)) {
          try {
            const parsedLocal = JSON.parse(fs.readFileSync(localMlDsaKeyPath, 'utf8'));
            const localKid = parsedLocal?.jwk?.kid || parsedLocal?.kid;
            if (!header.kid || !localKid || localKid === header.kid) {
              const localPub = parsedLocal?.jwk?.pub || parsedLocal?.publicKeyB64Url;
              if (typeof localPub === 'string') {
                pushIfValidMlDsaPub(localPub);
              }
            }
          } catch {
            // ignore malformed local key file
          }
        }
      }
      if (candidatePubKeys.length === 0 && !options.publicKey) {
        // SSRF-hardened JWKS discovery for ML-DSA-65 AKP key (reuses isAllowedJwksBaseUrl + pinnedJsonRequest)
        try {
          const stored = readStoredCloudConfig();
          const apiBase = (options.apiUrl || process.env.TOOLVETO_API_URL || stored?.apiUrl || 'https://toolveto.ai').replace(/\/+$/, '');
          if (isAllowedJwksBaseUrl(apiBase)) {
            const parsedBase = new URL(apiBase);
            const cleanHost = parsedBase.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
            const isLoopback = cleanHost === 'localhost' || cleanHost === '127.0.0.1' || cleanHost === '::1';
            let pinned: { address: string; family: number } | null = null;
            let allowed = true;
            if (!isLoopback && net.isIP(cleanHost) === 0) {
              const records = await dns.promises.lookup(cleanHost, { all: true }).catch(() => []);
              if (!records.length || records.some((r) => !isAllowedJwksIp(r.address))) {
                allowed = false;
              } else {
                pinned = { address: records[0].address, family: records[0].family };
              }
            }
            if (allowed) {
              for (const jwksUrl of [`${apiBase}/.well-known/jwks.json`, `${apiBase}/api/v1/jwks`]) {
                const res = await pinnedJsonRequest(new URL(jwksUrl), 'GET', pinned, {}, undefined, 4000).catch(() => null);
                if (!res || !res.ok) continue;
                const jwks = (await res.json()) as { keys?: Array<Record<string, any>> };
                for (const k of jwks.keys || []) {
                  if (k && k.alg === 'ML-DSA-65' && typeof k.pub === 'string' && (!header.kid || !k.kid || k.kid === header.kid)) {
                    pushIfValidMlDsaPub(k.pub);
                  }
                }
                if (candidatePubKeys.length > 0) break;
              }
            }
          }
        } catch {
          // offline or unreachable
        }
      }
      if (candidatePubKeys.length === 0) {
        console.error(
          '\n❌ Error: ML-DSA-65 token requires a matching --public-key (AKP JWK or base64url raw key), TOOLVETO_MLDSA65_PUBLIC_KEY, or --api-url <cloud-url>.'
        );
        process.exitCode = 1;
        return;
      }
      // Verify cryptographic signature here; exp/nbf/--allow-no-exp are enforced uniformly below
      // so expired or missing-exp tokens report accurate status instead of SIGNATURE MISMATCH.
      isValidSignature = candidatePubKeys.some(
        (pk) => verifyMlDsa65DetachedJws(rawToken, pk, { allowNoExp: true, ignoreExpiry: true }).valid
      );
    } else if (header.alg === 'HS256') {
      if (options.publicKey) {
        console.error(
          '\n❌ Error: Cross-algorithm downgrade blocked — token declares symmetric HS256 while asymmetric --public-key was explicitly provided.'
        );
        process.exitCode = 1;
        return;
      }
      const resolvedSecret = options.secret || process.env.TOOLVETO_SIGNING_SECRET;
      if (!resolvedSecret || resolvedSecret.length < 32) {
        console.error('\n❌ Error: TOOLVETO_SIGNING_SECRET environment variable or --secret option (>=32 chars) is required.');
        process.exitCode = 1;
        return;
      }

      const expectedHmac = crypto.createHmac('sha256', resolvedSecret);
      expectedHmac.update(`${headerB64}.${payloadB64}`);
      const expectedSig = expectedHmac.digest('base64url');

      const sigBuf = Buffer.from(signature);
      const expBuf = Buffer.from(expectedSig);
      isValidSignature = sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);
    } else {
      console.error(`\n❌ Error: Unsupported JWS algorithm '${header.alg}'. Only 'ES256', 'EdDSA', 'ML-DSA-65', and 'HS256' are supported.`);
      process.exitCode = 1;
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const expSec =
      typeof payload.exp === 'number' && Number.isFinite(payload.exp)
        ? payload.exp > 1e11
          ? Math.floor(payload.exp / 1000)
          : payload.exp
        : undefined;
    const iatSec =
      typeof payload.iat === 'number' && Number.isFinite(payload.iat)
        ? payload.iat > 1e11
          ? Math.floor(payload.iat / 1000)
          : payload.iat
        : nowSec;
    const nbfSec =
      typeof payload.nbf === 'number' && Number.isFinite(payload.nbf)
        ? payload.nbf > 1e11
          ? Math.floor(payload.nbf / 1000)
          : payload.nbf
        : undefined;
    const isNotYetValid = nbfSec !== undefined && nbfSec > nowSec + 60;
    const missingExp = expSec === undefined && !options.allowNoExp;
    const isExpired = expSec !== undefined && nowSec > expSec;
    const wrapperMismatchReason =
      rawCertificateFileContent !== undefined
        ? verifyCertificateWrapperClaims(rawCertificateFileContent, payload)
        : null;

    console.log(`\n================================================================================`);
    console.log(`         TOOLVETO RFC 7515 ATTESTATION VERIFICATION`);
    console.log(`================================================================================`);

    if (isValidSignature && !isExpired && !isNotYetValid && !missingExp && !wrapperMismatchReason) {
      console.log(`\n✅ STATUS: CRYPTOGRAPHICALLY VALID & COMPLIANT`);
    } else if (!isValidSignature) {
      console.log(`\n❌ STATUS: SIGNATURE MISMATCH (UNAUTHORIZED / TAMPERED)`);
    } else if (wrapperMismatchReason) {
      console.log(`\n❌ STATUS: CERTIFICATE WRAPPER TAMPERED (${wrapperMismatchReason})`);
    } else if (isNotYetValid) {
      console.log(`\n⚠️ STATUS: TOKEN NOT YET VALID (nbf in future)`);
    } else if (missingExp) {
      console.log(`\n❌ STATUS: MISSING EXPIRATION CLAIM (pass --allow-no-exp to override)`);
    } else {
      console.log(`\n⚠️ STATUS: TOKEN EXPIRED`);
    }

    console.log(`\nTarget / Subject:       ${payload.sub || payload.repo || 'unknown'}`);
    console.log(`Issuer:                 ${payload.iss || 'toolveto-evidence-engine'}`);
    console.log(`Algorithm:              ${header.alg || 'HS256'} (Key ID: ${header.kid || 'default'})`);
    console.log(`Evaluated Score:        ${payload.score ?? 'N/A'}/100 [ Tier: ${payload.tier || 'N/A'} ]`);
    console.log(`Fatal Veto Multiplier:  Φ = ${payload.phi != null ? payload.phi : 1.0}`);
    console.log(`Issued At:              ${new Date(iatSec * 1000).toISOString()}`);
    console.log(`Expires At:             ${expSec ? new Date(expSec * 1000).toISOString() : 'Missing'}`);

    if (payload.controls && typeof payload.controls === 'object') {
      console.log(`\n--- SOC 2, AIUC-1 & OWASP CONTROL EVIDENCE ---`);
      const normalizedRows: Array<{ id: string; status: string; label: string }> = Array.isArray(payload.controls)
        ? payload.controls.map((c: any, idx: number) => ({
            id: String(c?.id || `CTRL-${idx}`),
            status: String(c?.status || 'UNKNOWN'),
            label: String(c?.title || c?.detail || ''),
          }))
        : Object.entries(payload.controls as Record<string, any>).map(([controlId, ctrl]) => ({
            id: controlId,
            status: String(ctrl?.status || 'UNKNOWN'),
            label: String(ctrl?.title || ctrl?.detail || ''),
          }));
      for (const row of normalizedRows) {
        const symbol =
          row.status === 'COMPLIANT'
            ? '✅'
            : row.status === 'NOT_APPLICABLE'
              ? '➖'
              : row.status === 'AT_RISK' || row.status === 'PARTIAL'
                ? '⚠️'
                : '❌';
        console.log(`  ${symbol} [${row.id}] ${row.label}`);
      }
    }

    if (payload.roi && typeof payload.roi === 'object') {
      console.log(`\n--- RISK & FINANCIAL QUANTIFICATION ---`);
      console.log(`  • Prevented Double-Charges: ${payload.roi.preventedDoubleCharges || 0}`);
      console.log(`  • Estimated Loss Prevented: $${(payload.roi.estimatedSavingsUsd || 0).toLocaleString()} USD`);
      console.log(`  • Context Tokens Shielded:  ${(payload.roi.tokensSaved || 0).toLocaleString()} tokens`);
    }

    console.log(`================================================================================\n`);

    if (!isValidSignature || isExpired || isNotYetValid || missingExp || wrapperMismatchReason) {
      process.exitCode = 1;
    }
  } catch (err: any) {
    console.error(`\n❌ Verification Failed: ${err.message}\n`);
    process.exitCode = 1;
  }
}
