import { db } from '../../db/index.js';
import { decryptVaultSecret, safeOutboundFetch } from '../vault/index.js';
import crypto from 'crypto';

export type NormalizedWarrantyStatus = 'Active' | 'Expiring Soon' | 'Expired' | 'Unknown';

export function getDeviceWarrantyRecord(deviceId: string): any | null {
  const row = db
    .prepare(
      `SELECT ow.*,
              COALESCE(d.warranty_source, 'none') AS source,
              d.warranty_notes AS notes
       FROM oem_warranties ow
       LEFT JOIN devices d ON d.id = ow.device_id
       WHERE ow.device_id = ?`
    )
    .get(deviceId) as any;
  return row || null;
}

export function computeWarrantyStatus(expiryIso?: string | null): NormalizedWarrantyStatus {
  const clean = String(expiryIso || '').trim();
  if (!clean) return 'Unknown';
  const expMs = new Date(clean).getTime();
  if (!Number.isFinite(expMs) || expMs <= 0) return 'Unknown';
  const nowMs = Date.now();
  if (expMs < nowMs) return 'Expired';
  if (expMs - nowMs <= 30 * 86400_000) return 'Expiring Soon';
  return 'Active';
}

function isPlaceholderSerial(raw?: string | null): boolean {
  const s = String(raw || '').trim();
  if (!s || s.length < 3) return true;
  return /^(to be filled.*|default string|none|unknown|unreported|system serial.*|n\/a|0+|123456789|not specified)$/i.test(
    s
  );
}

function detectOemVendor(
  manufacturer: string,
  biosVersion: string,
  model = ''
): 'dell' | 'lenovo' | 'hp' | 'apple' | 'other' {
  const combined = `${manufacturer} ${biosVersion} ${model}`.toLowerCase();
  if (
    combined.includes('dell') ||
    /\b(latitude|optiplex|precision|poweredge|inspiron|vostro|xps)\b/.test(combined)
  ) {
    return 'dell';
  }
  if (
    combined.includes('lenovo') ||
    /\b(thinkpad|thinkcentre|thinkstation|thinksystem|ideapad|legion)\b/.test(combined)
  ) {
    return 'lenovo';
  }
  if (
    combined.includes('hewlett') ||
    combined.includes('hp inc') ||
    /\bhp\b/.test(combined) ||
    /\b(elitebook|probook|prodesk|elitedesk|zbook|proliant|pavilion|envy)\b/.test(combined)
  ) {
    return 'hp';
  }
  if (
    combined.includes('apple') ||
    /\b(macbook|macbookpro|macbookair|imac|mac mini|mac studio|mac pro|xserve)\b/.test(combined) ||
    /\bmac(1[3-9]|[2-9]\d),\d+\b/.test(combined)
  ) {
    return 'apple';
  }
  return 'other';
}

const MAX_OAUTH_TOKEN_CACHE = 32;
const oemOAuthTokenCache = new Map<string, { token: string; expiresAtMs: number }>();

function getOAuthCacheKey(vendor: 'dell' | 'hp', clientId: string, clientSecret: string): string {
  return crypto.createHash('sha256').update(`${vendor}:${clientId}:${clientSecret}`).digest('hex');
}

function getCachedOAuthToken(cacheKey: string): string | null {
  const cached = oemOAuthTokenCache.get(cacheKey);
  if (cached && cached.expiresAtMs > Date.now() + 10_000) {
    return cached.token;
  }
  if (cached) oemOAuthTokenCache.delete(cacheKey);
  return null;
}

function setCachedOAuthToken(cacheKey: string, token: string, expiresInSec?: number | string): void {
  const now = Date.now();
  for (const [k, entry] of oemOAuthTokenCache.entries()) {
    if (entry.expiresAtMs <= now) oemOAuthTokenCache.delete(k);
  }
  if (oemOAuthTokenCache.has(cacheKey)) {
    oemOAuthTokenCache.delete(cacheKey);
  }
  while (oemOAuthTokenCache.size >= MAX_OAUTH_TOKEN_CACHE) {
    const oldestKey = oemOAuthTokenCache.keys().next().value;
    if (!oldestKey) break;
    oemOAuthTokenCache.delete(oldestKey);
  }
  const ttlSec = Math.max(30, Number(expiresInSec || 3600) - 60);
  oemOAuthTokenCache.set(cacheKey, {
    token,
    expiresAtMs: now + ttlSec * 1000
  });
}

async function withOAuthTokenRetry<T extends { status: number }>(
  cacheKey: string,
  fetchToken: () => Promise<{ accessToken: string; expiresIn?: number | string }>,
  requestWithToken: (accessToken: string) => Promise<T>
): Promise<{ response: T; accessToken: string }> {
  let token = getCachedOAuthToken(cacheKey);
  const usedCached = Boolean(token);
  if (!token) {
    const fresh = await fetchToken();
    token = fresh.accessToken;
    setCachedOAuthToken(cacheKey, token, fresh.expiresIn);
  }
  let response = await requestWithToken(token);
  if (response.status === 401) {
    oemOAuthTokenCache.delete(cacheKey);
    if (usedCached) {
      const fresh = await fetchToken();
      token = fresh.accessToken;
      setCachedOAuthToken(cacheKey, token, fresh.expiresIn);
      response = await requestWithToken(token);
    }
  }
  return { response, accessToken: token };
}

function normalizeIsoDate(raw?: string | null): string | null {
  const s = String(raw || '').trim();
  if (!s) return null;
  const parsed = new Date(s);
  if (!Number.isFinite(parsed.getTime())) return null;
  return parsed.toISOString().slice(0, 10);
}

export function getWarrantyApiConfigurationSummary(): {
  dellConfigured: boolean;
  dellClientId: string;
  lenovoConfigured: boolean;
  hpConfigured: boolean;
} {
  const s = (db
    .prepare(
      `SELECT warranty_dell_client_id, warranty_dell_client_secret_encrypted,
              warranty_lenovo_api_key_encrypted, warranty_hp_api_key_encrypted,
              warranty_hp_api_secret_encrypted
       FROM settings WHERE id = 1`
    )
    .get() || {}) as Record<string, any>;

  const dellId = String(s.warranty_dell_client_id || '').trim();
  const dellSecret = decryptVaultSecret(s.warranty_dell_client_secret_encrypted || '');
  const lenovoKey = decryptVaultSecret(s.warranty_lenovo_api_key_encrypted || '');
  const hpKey = decryptVaultSecret(s.warranty_hp_api_key_encrypted || '');
  const hpSecret = decryptVaultSecret(s.warranty_hp_api_secret_encrypted || '');

  return {
    dellConfigured: Boolean(dellId && dellSecret),
    dellClientId: dellId,
    lenovoConfigured: Boolean(lenovoKey),
    hpConfigured: Boolean(hpKey && hpSecret)
  };
}

interface OemLookupResult {
  found: boolean;
  manufacturer: string;
  purchaseDate: string | null;
  warrantyExpiry: string | null;
  serviceLevel: string;
  source: 'dell_api' | 'lenovo_api' | 'hp_api';
}

async function queryDellWarrantyApi(
  serial: string,
  clientId: string,
  clientSecret: string
): Promise<OemLookupResult> {
  const cacheKey = getOAuthCacheKey('dell', clientId, clientSecret);
  const fetchDellToken = async () => {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret
    }).toString();

    const tokenRes = await safeOutboundFetch('https://apigtwb2c.us.dell.com/auth/oauth/v2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body,
      timeoutMs: 10_000,
      allowLoopback: false,
      allowPrivateLan: false
    });
    if (!tokenRes.ok) {
      throw new Error(`Dell authentication failed (HTTP ${tokenRes.status}).`);
    }
    const tokenData = tokenRes.json<{ access_token?: string; expires_in?: number | string }>();
    if (!tokenData?.access_token) {
      throw new Error('Dell API did not return an access token.');
    }
    return { accessToken: tokenData.access_token, expiresIn: tokenData.expires_in };
  };

  const { response: assetRes } = await withOAuthTokenRetry(
    cacheKey,
    fetchDellToken,
    (token) =>
      safeOutboundFetch(
        `https://apigtwb2c.us.dell.com/PROD/sbil/eapi/v5/asset-entitlements?servicetags=${encodeURIComponent(serial)}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
          timeoutMs: 12_000,
          allowLoopback: false,
          allowPrivateLan: false
        }
      )
  );
  if (!assetRes.ok) {
    throw new Error(`Dell warranty query returned HTTP ${assetRes.status}.`);
  }
  const assets = assetRes.json<any>();
  const record = Array.isArray(assets) ? assets[0] : assets;
  const entitlements = Array.isArray(record?.entitlements) ? record.entitlements : [];
  if (entitlements.length === 0) {
    return {
      found: false,
      manufacturer: 'Dell Inc.',
      purchaseDate: normalizeIsoDate(record?.shipDate),
      warrantyExpiry: null,
      serviceLevel: 'No Dell entitlement returned',
      source: 'dell_api'
    };
  }

  let latestEndMs = 0;
  let latestEndIso: string | null = null;
  let earliestStartMs = Infinity;
  let earliestStartIso: string | null = normalizeIsoDate(record?.shipDate);
  let levelDesc = '';

  for (const ent of entitlements) {
    const startIso = normalizeIsoDate(ent.startDate);
    const endIso = normalizeIsoDate(ent.endDate);
    if (startIso) {
      const ms = new Date(startIso).getTime();
      if (ms < earliestStartMs) {
        earliestStartMs = ms;
        earliestStartIso = startIso;
      }
    }
    if (endIso) {
      const ms = new Date(endIso).getTime();
      if (ms >= latestEndMs) {
        latestEndMs = ms;
        latestEndIso = endIso;
        levelDesc = String(ent.serviceLevelDescription || ent.serviceLevelCode || 'Dell Support');
      }
    }
  }

  return {
    found: Boolean(latestEndIso),
    manufacturer: 'Dell Inc.',
    purchaseDate: earliestStartIso,
    warrantyExpiry: latestEndIso,
    serviceLevel: levelDesc || 'Dell Hardware Support',
    source: 'dell_api'
  };
}

async function queryLenovoWarrantyApi(serial: string, apiKey: string): Promise<OemLookupResult> {
  const res = await safeOutboundFetch(
    `https://supportapi.lenovo.com/v2.5/warranty?Serial=${encodeURIComponent(serial)}`,
    {
      method: 'GET',
      headers: { ClientID: apiKey, Accept: 'application/json' },
      timeoutMs: 12_000,
      allowLoopback: false,
      allowPrivateLan: false
    }
  );
  if (!res.ok) {
    throw new Error(`Lenovo warranty query returned HTTP ${res.status}.`);
  }
  const data = res.json<any>();
  const record = Array.isArray(data) ? data[0] : data;
  const warranties = Array.isArray(record?.Warranty) ? record.Warranty : [];
  if (warranties.length === 0) {
    return {
      found: false,
      manufacturer: 'Lenovo',
      purchaseDate: normalizeIsoDate(record?.ShipDate),
      warrantyExpiry: null,
      serviceLevel: 'No Lenovo entitlement returned',
      source: 'lenovo_api'
    };
  }

  let latestEndMs = 0;
  let latestEndIso: string | null = null;
  let earliestStartIso = normalizeIsoDate(record?.ShipDate);
  let levelDesc = '';

  for (const w of warranties) {
    const startIso = normalizeIsoDate(w.Start);
    const endIso = normalizeIsoDate(w.End);
    if (startIso && (!earliestStartIso || startIso < earliestStartIso)) {
      earliestStartIso = startIso;
    }
    if (endIso) {
      const ms = new Date(endIso).getTime();
      if (ms >= latestEndMs) {
        latestEndMs = ms;
        latestEndIso = endIso;
        levelDesc = String(w.Name || w.Type || 'Lenovo Support');
      }
    }
  }

  return {
    found: Boolean(latestEndIso),
    manufacturer: 'Lenovo',
    purchaseDate: earliestStartIso,
    warrantyExpiry: latestEndIso,
    serviceLevel: levelDesc || 'Lenovo Hardware Warranty',
    source: 'lenovo_api'
  };
}

async function queryHpWarrantyApi(
  serial: string,
  apiKey: string,
  apiSecret: string
): Promise<OemLookupResult> {
  const cacheKey = getOAuthCacheKey('hp', apiKey, apiSecret);
  const fetchHpToken = async () => {
    const basicAuth = Buffer.from(`${apiKey}:${apiSecret}`, 'utf8').toString('base64');
    const tokenRes = await safeOutboundFetch('https://warranty.api.hp.com/oauth/v1/token', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${basicAuth}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      },
      body: 'grant_type=client_credentials',
      timeoutMs: 10_000,
      allowLoopback: false,
      allowPrivateLan: false
    });
    if (!tokenRes.ok) {
      throw new Error(`HP authentication failed (HTTP ${tokenRes.status}).`);
    }
    const tokenData = tokenRes.json<{ access_token?: string; expires_in?: number | string }>();
    if (!tokenData?.access_token) {
      throw new Error('HP API did not return an access token.');
    }
    return { accessToken: tokenData.access_token, expiresIn: tokenData.expires_in };
  };

  const { response: jobRes, accessToken } = await withOAuthTokenRetry(
    cacheKey,
    fetchHpToken,
    (token) =>
      safeOutboundFetch('https://warranty.api.hp.com/productwarranty/v2/jobs', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        body: JSON.stringify([{ sn: serial }]),
        timeoutMs: 12_000,
        allowLoopback: false,
        allowPrivateLan: false
      })
  );
  if (!jobRes.ok) {
    throw new Error(`HP warranty query returned HTTP ${jobRes.status}.`);
  }
  const jobData = jobRes.json<any>();
  let offers: any[] = Array.isArray(jobData?.offers) ? jobData.offers : [];

  if (offers.length === 0 && jobData?.jobId) {
    const jobIdStr = encodeURIComponent(String(jobData.jobId));
    // Poll async HP job status/results with bounded retries before yielding empty result
    for (let attempt = 0; attempt < 4; attempt++) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, 650));
      }
      const statusRes = await safeOutboundFetch(
        `https://warranty.api.hp.com/productwarranty/v2/jobs/${jobIdStr}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
          timeoutMs: 10_000,
          allowLoopback: false,
          allowPrivateLan: false
        }
      ).catch(() => null);
      const statusJson = statusRes?.ok ? statusRes.json<any>() : null;
      const jobState = String(statusJson?.status || statusJson?.jobStatus || '').toLowerCase();
      if (jobState === 'failed' || jobState === 'error') {
        break;
      }
      if (!jobState || jobState === 'completed' || jobState === 'done' || attempt === 3) {
        const resultRes = await safeOutboundFetch(
          `https://warranty.api.hp.com/productwarranty/v2/jobs/${jobIdStr}/results`,
          {
            method: 'GET',
            headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
            timeoutMs: 12_000,
            allowLoopback: false,
            allowPrivateLan: false
          }
        );
        if (resultRes.status === 202) {
          continue;
        }
        if (resultRes.ok) {
          const resJson = resultRes.json<any>();
          const firstItem = Array.isArray(resJson) ? resJson[0] : resJson;
          offers = Array.isArray(firstItem?.offers) ? firstItem.offers : [];
          if (offers.length > 0 || jobState === 'completed' || jobState === 'done') {
            break;
          }
        }
      }
    }
  }

  let latestEndMs = 0;
  let latestEndIso: string | null = null;
  let earliestStartIso: string | null = null;
  let levelDesc = '';

  for (const o of offers) {
    const startIso = normalizeIsoDate(o.serviceObligationLineItemStartDate || o.startDate);
    const endIso = normalizeIsoDate(o.serviceObligationLineItemEndDate || o.endDate);
    if (startIso && (!earliestStartIso || startIso < earliestStartIso)) {
      earliestStartIso = startIso;
    }
    if (endIso) {
      const ms = new Date(endIso).getTime();
      if (ms >= latestEndMs) {
        latestEndMs = ms;
        latestEndIso = endIso;
        levelDesc = String(o.offerDescription || o.serviceObligationTypeDescription || 'HP Support');
      }
    }
  }

  return {
    found: Boolean(latestEndIso),
    manufacturer: 'HP Inc.',
    purchaseDate: earliestStartIso,
    warrantyExpiry: latestEndIso,
    serviceLevel: levelDesc || (latestEndIso ? 'HP Hardware Warranty' : 'No HP entitlement returned'),
    source: 'hp_api'
  };
}

function persistWarrantyRecord(params: {
  deviceId: string;
  serial: string;
  manufacturer: string;
  purchaseDate: string | null;
  warrantyExpiry: string | null;
  serviceLevel: string;
  status: NormalizedWarrantyStatus;
  source: string;
  notes?: string | null;
}): void {
  const checkedIso = new Date().toISOString();
  const tx = db.transaction(() => {
    db.prepare(
      `UPDATE devices
       SET warranty_expiration = ?,
           warranty_purchase_date = ?,
           warranty_status = ?,
           warranty_source = ?,
           warranty_notes = COALESCE(?, warranty_notes),
           warranty_checked_at = ?
       WHERE id = ?`
    ).run(
      params.warrantyExpiry,
      params.purchaseDate,
      params.status,
      params.source,
      params.notes ?? null,
      checkedIso,
      params.deviceId
    );

    db.prepare(
      `INSERT INTO oem_warranties (device_id, serial_number, manufacturer, purchase_date, warranty_expiration, service_level, status, last_checked)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET
         serial_number = excluded.serial_number,
         manufacturer = excluded.manufacturer,
         purchase_date = excluded.purchase_date,
         warranty_expiration = excluded.warranty_expiration,
         service_level = excluded.service_level,
         status = excluded.status,
         last_checked = excluded.last_checked`
    ).run(
      params.deviceId,
      params.serial || 'Unreported',
      params.manufacturer || 'Unknown',
      params.purchaseDate,
      params.warrantyExpiry,
      params.serviceLevel,
      params.status,
      checkedIso
    );
  });
  tx();
}

export async function lookupDeviceWarranty(
  deviceId: string,
  actor = 'system'
): Promise<{
  success: boolean;
  configured: boolean;
  status: NormalizedWarrantyStatus;
  source: string;
  message: string;
  warranty: any;
}> {
  const dev = db
    .prepare(
      `SELECT id, hostname, manufacturer, model, bios_version, serial_number, os_type,
              warranty_expiration, warranty_purchase_date, warranty_status, warranty_source, warranty_notes
       FROM devices WHERE id = ?`
    )
    .get(deviceId) as any;

  if (!dev) {
    throw new Error('Device not found.');
  }

  const rawMfg = String(dev.manufacturer || '').trim();
  const biosHint = String(dev.bios_version || '').trim();
  const modelHint = String(dev.model || '').trim();
  const vendor = detectOemVendor(rawMfg, biosHint, modelHint);
  const displayMfg =
    rawMfg ||
    (vendor === 'dell'
      ? 'Dell Inc.'
      : vendor === 'lenovo'
        ? 'Lenovo'
        : vendor === 'hp'
          ? 'HP Inc.'
          : vendor === 'apple' || dev.os_type === 'macos'
            ? 'Apple Inc.'
            : 'Unknown Manufacturer');

  const serial = String(dev.serial_number || '').trim();
  const hasValidSerial = !isPlaceholderSerial(serial);

  const settings = (db
    .prepare(
      `SELECT warranty_dell_client_id, warranty_dell_client_secret_encrypted,
              warranty_lenovo_api_key_encrypted, warranty_hp_api_key_encrypted,
              warranty_hp_api_secret_encrypted
       FROM settings WHERE id = 1`
    )
    .get() || {}) as Record<string, any>;

  const dellId = String(settings.warranty_dell_client_id || '').trim();
  const dellSecret = decryptVaultSecret(settings.warranty_dell_client_secret_encrypted || '');
  const lenovoKey = decryptVaultSecret(settings.warranty_lenovo_api_key_encrypted || '');
  const hpKey = decryptVaultSecret(settings.warranty_hp_api_key_encrypted || '');
  const hpSecret = decryptVaultSecret(settings.warranty_hp_api_secret_encrypted || '');

  const isVendorConfigured =
    (vendor === 'dell' && Boolean(dellId && dellSecret)) ||
    (vendor === 'lenovo' && Boolean(lenovoKey)) ||
    (vendor === 'hp' && Boolean(hpKey && hpSecret));

  if (hasValidSerial && isVendorConfigured) {
    try {
      let apiRes: OemLookupResult;
      if (vendor === 'dell') {
        apiRes = await queryDellWarrantyApi(serial, dellId, dellSecret);
      } else if (vendor === 'lenovo') {
        apiRes = await queryLenovoWarrantyApi(serial, lenovoKey);
      } else {
        apiRes = await queryHpWarrantyApi(serial, hpKey, hpSecret);
      }

      if (apiRes.found && apiRes.warrantyExpiry) {
        const status = computeWarrantyStatus(apiRes.warrantyExpiry);
        persistWarrantyRecord({
          deviceId,
          serial,
          manufacturer: apiRes.manufacturer,
          purchaseDate: apiRes.purchaseDate,
          warrantyExpiry: apiRes.warrantyExpiry,
          serviceLevel: apiRes.serviceLevel,
          status,
          source: apiRes.source
        });

        db.prepare(
          `INSERT INTO audit_logs (id, username, device_id, action, details)
           VALUES (?, ?, ?, 'OEM Warranty Verified', ?)`
        ).run(
          `aud-war-${crypto.randomUUID().slice(0, 8)}`,
          actor,
          deviceId,
          `Verified ${apiRes.manufacturer} warranty (${status}, expires ${apiRes.warrantyExpiry}) via ${apiRes.source}.`
        );

        return {
          success: true,
          configured: true,
          status,
          source: apiRes.source,
          message: `Warranty details verified from ${apiRes.manufacturer}.`,
          warranty: getDeviceWarrantyRecord(deviceId)
        };
      }
    } catch (err: any) {
      const errMsg = String(err?.message || 'Vendor warranty API request failed.');
      return {
        success: false,
        configured: true,
        status: computeWarrantyStatus(dev.warranty_expiration),
        source: dev.warranty_source || 'none',
        message: errMsg,
        warranty: getDeviceWarrantyRecord(deviceId)
      };
    }
  }

  // Fallback: preserve manual OR previously verified OEM warranty dates when lookup temporarily misses or API is unconfigured
  const existingSource = String(dev.warranty_source || '').trim().toLowerCase();
  const hasVerifiedPriorRecord =
    ['manual', 'dell_api', 'lenovo_api', 'hp_api'].includes(existingSource) &&
    Boolean(dev.warranty_expiration || dev.warranty_purchase_date);

  if (hasVerifiedPriorRecord) {
    const preservedStatus = computeWarrantyStatus(dev.warranty_expiration);
    const existingRow = db.prepare('SELECT service_level, manufacturer FROM oem_warranties WHERE device_id = ?').get(deviceId) as
      | { service_level?: string; manufacturer?: string }
      | undefined;
    const preservedSource = dev.warranty_source || existingSource;
    persistWarrantyRecord({
      deviceId,
      serial: hasValidSerial ? serial : 'Unreported',
      manufacturer: existingRow?.manufacturer || displayMfg,
      purchaseDate: dev.warranty_purchase_date || null,
      warrantyExpiry: dev.warranty_expiration || null,
      serviceLevel:
        existingRow?.service_level ||
        (preservedSource === 'manual' ? 'Manual Warranty Record' : 'Verified OEM Warranty Record'),
      status: preservedStatus,
      source: preservedSource
    });
    return {
      success: true,
      configured: isVendorConfigured,
      status: preservedStatus,
      source: preservedSource,
      message: isVendorConfigured
        ? 'No updated vendor warranty record matched; retained existing verified warranty record.'
        : 'Vendor API credentials not configured; retained existing verified warranty record.',
      warranty: getDeviceWarrantyRecord(deviceId)
    };
  }

  const reasonLabel = !hasValidSerial
    ? 'Serial number unavailable — enter warranty dates manually'
    : vendor === 'dell' || vendor === 'lenovo' || vendor === 'hp'
      ? 'Vendor API key not configured — enter warranty dates manually'
      : 'Automated lookup unavailable for this manufacturer — enter warranty dates manually';

  persistWarrantyRecord({
    deviceId,
    serial: hasValidSerial ? serial : 'Unreported',
    manufacturer: displayMfg,
    purchaseDate: null,
    warrantyExpiry: null,
    serviceLevel: reasonLabel,
    status: 'Unknown',
    source: 'none'
  });

  return {
    success: true,
    configured: isVendorConfigured,
    status: 'Unknown',
    source: 'none',
    message:
      'Vendor warranty API credentials are not configured or did not match this device. Enter warranty details manually or configure vendor API keys in Settings.',
    warranty: getDeviceWarrantyRecord(deviceId)
  };
}

export function updateManualDeviceWarranty(
  deviceId: string,
  actor: string,
  input: {
    purchaseDate?: string | null;
    purchase_date?: string | null;
    warrantyExpiry?: string | null;
    warranty_expiration?: string | null;
    provider?: string | null;
    manufacturer?: string | null;
    serialNumber?: string | null;
    serial_number?: string | null;
    serviceLevel?: string | null;
    service_level?: string | null;
    status?: string | null;
    notes?: string | null;
    clear?: boolean;
  }
): {
  success: boolean;
  status: NormalizedWarrantyStatus;
  source: string;
  warranty: any;
} {
  const dev = db
    .prepare('SELECT id, manufacturer, serial_number, os_type FROM devices WHERE id = ?')
    .get(deviceId) as { id: string; manufacturer?: string; serial_number?: string; os_type?: string } | undefined;
  if (!dev) {
    throw new Error('Device not found.');
  }

  const rawSerial = input.serialNumber ?? input.serial_number ?? dev.serial_number;
  const serial = String(rawSerial || '').trim() || 'Unreported';
  const defaultMfg = String(dev.manufacturer || '').trim() || (dev.os_type === 'macos' ? 'Apple Inc.' : 'Unknown');

  if (input.clear) {
    persistWarrantyRecord({
      deviceId,
      serial,
      manufacturer: defaultMfg,
      purchaseDate: null,
      warrantyExpiry: null,
      serviceLevel: 'Manual entry cleared',
      status: 'Unknown',
      source: 'none',
      notes: ''
    });
    db.prepare(
      `INSERT INTO audit_logs (id, username, device_id, action, details)
       VALUES (?, ?, ?, 'Warranty Record Cleared', 'Cleared manual warranty entry and reset status to Unknown.')`
    ).run(`aud-war-${crypto.randomUUID().slice(0, 8)}`, actor, deviceId);

    return {
      success: true,
      status: 'Unknown',
      source: 'none',
      warranty: getDeviceWarrantyRecord(deviceId)
    };
  }

  const rawPurchase = input.purchaseDate ?? input.purchase_date;
  const rawExpiry = input.warrantyExpiry ?? input.warranty_expiration;
  const purchaseIso = rawPurchase ? normalizeIsoDate(rawPurchase) : null;
  const expiryIso = rawExpiry ? normalizeIsoDate(rawExpiry) : null;
  if (rawExpiry && !expiryIso) {
    throw new Error('Invalid warranty expiration date. Use YYYY-MM-DD format.');
  }
  if (rawPurchase && !purchaseIso) {
    throw new Error('Invalid purchase date. Use YYYY-MM-DD format.');
  }

  const rawProvider = input.provider ?? input.manufacturer;
  const provider = String(rawProvider || defaultMfg).trim().slice(0, 120) || defaultMfg;
  const rawServiceLevel = input.serviceLevel ?? input.service_level;
  const serviceLevel = String(rawServiceLevel || 'Manual Warranty Record').trim().slice(0, 160);
  const notes = typeof input.notes === 'string' ? input.notes.trim().slice(0, 1000) : null;
  const normalizedExplicitStatus = (['Active', 'Expiring Soon', 'Expired', 'Unknown'] as const).find(
    (s) => s.toLowerCase() === String(input.status || '').trim().toLowerCase()
  );
  const status = expiryIso ? computeWarrantyStatus(expiryIso) : normalizedExplicitStatus || 'Unknown';

  persistWarrantyRecord({
    deviceId,
    serial,
    manufacturer: provider,
    purchaseDate: purchaseIso,
    warrantyExpiry: expiryIso,
    serviceLevel,
    status,
    source: 'manual',
    notes
  });

  db.prepare(
    `INSERT INTO audit_logs (id, username, device_id, action, details)
     VALUES (?, ?, ?, 'Warranty Updated Manually', ?)`
  ).run(
    `aud-war-${crypto.randomUUID().slice(0, 8)}`,
    actor,
    deviceId,
    `Updated manual warranty (${status}${expiryIso ? `, expires ${expiryIso}` : ''}).`
  );

  return {
    success: true,
    status,
    source: 'manual',
    warranty: getDeviceWarrantyRecord(deviceId)
  };
}
