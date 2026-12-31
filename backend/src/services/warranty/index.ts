import { db } from '../../db/index.js';
import { decryptVaultSecret, safeOutboundFetch } from '../vault/index.js';
import crypto from 'crypto';

export type NormalizedWarrantyStatus = 'Active' | 'Expiring Soon' | 'Expired' | 'Unknown';
export type OemVendor =
  | 'dell'
  | 'lenovo'
  | 'hp'
  | 'acer'
  | 'asus'
  | 'apple'
  | 'microsoft'
  | 'samsung'
  | 'msi'
  | 'razer'
  | 'framework'
  | 'other';

export interface WarrantyHttpResponse {
  ok: boolean;
  status: number;
  json: <T = any>() => T;
}

export type WarrantyFetcher = (
  url: string,
  opts: {
    method: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
  }
) => Promise<WarrantyHttpResponse>;

const defaultWarrantyFetcher: WarrantyFetcher = async (url, opts) => {
  const res = await safeOutboundFetch(url, {
    method: opts.method,
    headers: opts.headers,
    body: opts.body,
    timeoutMs: opts.timeoutMs ?? 12_000,
    allowLoopback: false,
    allowPrivateLan: false
  });
  return {
    ok: res.ok,
    status: res.status,
    json: <T = any>() => res.json<T>()
  };
};

let warrantyFetcher: WarrantyFetcher = defaultWarrantyFetcher;

export function setWarrantyFetcherForTests(fn: WarrantyFetcher | null): void {
  warrantyFetcher = fn || defaultWarrantyFetcher;
}

const VENDOR_PORTAL_META: Record<
  OemVendor,
  { displayName: string; shortName: string; portalUrl: string | null; lookupSupported: boolean; note: string }
> = {
  dell: {
    displayName: 'Dell Inc.',
    shortName: 'Dell',
    portalUrl: 'https://www.dell.com/support/home/en-us/warrantylookup',
    lookupSupported: true,
    note: 'Supports Dell TechDirect OAuth2 Warranty API v5.'
  },
  lenovo: {
    displayName: 'Lenovo',
    shortName: 'Lenovo',
    portalUrl: 'https://pcsupport.lenovo.com/us/en/warrantylookup#/',
    lookupSupported: true,
    note: 'Supports Lenovo Support API v2.5 and public pcsupport.lenovo.com JSON lookup.'
  },
  hp: {
    displayName: 'HP Inc.',
    shortName: 'HP',
    portalUrl: 'https://support.hp.com/us-en/check-warranty',
    lookupSupported: true,
    note: 'Supports HP Product Warranty API v2 (enterprise OAuth2 credentials).'
  },
  microsoft: {
    displayName: 'Microsoft Surface',
    shortName: 'Microsoft Surface',
    portalUrl: 'https://account.microsoft.com/devices',
    lookupSupported: true,
    note: 'Supports Surface Management Portal / Microsoft Graph Warranty API via Entra ID app credentials.'
  },
  apple: {
    displayName: 'Apple Inc.',
    shortName: 'Apple',
    portalUrl: 'https://checkcoverage.apple.com/',
    lookupSupported: false,
    note: 'Apple has no public unauthenticated warranty API (consumer lookup is CAPTCHA-gated; enterprise sync requires Apple Business Manager / GSX).'
  },
  acer: {
    displayName: 'Acer',
    shortName: 'Acer',
    portalUrl: 'https://www.acer.com/us-en/support/warranty',
    lookupSupported: false,
    note: 'Acer provides only a CAPTCHA-gated web warranty form (requires SN/SNID).'
  },
  asus: {
    displayName: 'ASUS',
    shortName: 'ASUS',
    portalUrl: 'https://www.asus.com/support/warranty-status-inquiry/',
    lookupSupported: false,
    note: 'ASUS provides only an account/CAPTCHA-gated support web form.'
  },
  samsung: {
    displayName: 'Samsung',
    shortName: 'Samsung',
    portalUrl: 'https://www.samsung.com/us/support/warranty/',
    lookupSupported: false,
    note: 'Samsung warranty checks are gated behind Samsung Account / My Products web portal.'
  },
  msi: {
    displayName: 'MSI',
    shortName: 'MSI',
    portalUrl: 'https://account.msi.com/services/warranty',
    lookupSupported: false,
    note: 'MSI warranty checks are gated behind MSI Member Center (CAPTCHA/login required).'
  },
  razer: {
    displayName: 'Razer',
    shortName: 'Razer',
    portalUrl: 'https://mysupport.razer.com/',
    lookupSupported: false,
    note: 'RazerCare warranty lookup is web-form only with bot protection.'
  },
  framework: {
    displayName: 'Framework',
    shortName: 'Framework',
    portalUrl: 'https://frame.work/support',
    lookupSupported: false,
    note: 'Framework ties warranty coverage to customer order history and support tickets.'
  },
  other: {
    displayName: 'Unknown Manufacturer',
    shortName: 'OEM',
    portalUrl: null,
    lookupSupported: false,
    note: 'No automated public OEM warranty API available for this hardware manufacturer.'
  }
};

export interface DetectOemVendorHints {
  serialNumber?: string | null;
  osType?: string | null;
  motherboardVendor?: string | null;
  motherboardName?: string | null;
  biosVendor?: string | null;
  hardwareDetailsJson?: string | null;
}

export interface VendorWarrantyPortalInfo {
  vendor: OemVendor;
  displayName: string;
  shortName: string;
  portalUrl: string | null;
  serialInjected: boolean;
  lookupSupported: boolean;
  note: string;
}

function cleanSystemHint(raw?: string | null): string {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (
    /^(to be filled.*|default string|system manufacturer|system product name|base board.*|none|unknown|unreported|system serial.*|n\/a|0+|123456789|not specified)$/i.test(
      s
    )
  ) {
    return '';
  }
  return s;
}

export function buildVendorWarrantyPortalInfo(
  vendor: OemVendor,
  serial?: string | null
): VendorWarrantyPortalInfo {
  const meta = VENDOR_PORTAL_META[vendor] || VENDOR_PORTAL_META.other;
  const cleanSerial = !isPlaceholderSerial(serial) ? String(serial).trim() : '';
  let portalUrl = meta.portalUrl;
  let serialInjected = false;

  if (cleanSerial) {
    if (vendor === 'dell') {
      portalUrl = `https://www.dell.com/support/home/en-us/product-support/servicetag/${encodeURIComponent(
        cleanSerial
      )}/overview`;
      serialInjected = true;
    } else if (vendor === 'lenovo') {
      portalUrl = `https://pcsupport.lenovo.com/us/en/search?query=${encodeURIComponent(cleanSerial)}`;
      serialInjected = true;
    }
  }

  return {
    vendor,
    displayName: meta.displayName,
    shortName: meta.shortName,
    portalUrl,
    serialInjected,
    lookupSupported: meta.lookupSupported,
    note: meta.note
  };
}

export function detectVendorFromSerial(serial?: string | null): OemVendor {
  if (isPlaceholderSerial(serial)) return 'other';
  const s = String(serial).trim().toUpperCase();
  if (/^FRAN[A-Z0-9]{10,20}$/.test(s)) return 'framework';
  if (/^(5CD|5CG|CND|CNU|MXL|2UA|CZC|SGH|JPH|8CG|4CE|1CZ|CNF|MXQ|USE)[A-Z0-9]{7}$/.test(s)) return 'hp';
  if (/^(PF|PC|MP|MJ|R9|PW|LR|YB|S1|MG)[A-Z0-9]{6}$/.test(s)) return 'lenovo';
  if (/^(NX|NH|UN|DT|DQ|LX|MR|MM|NC|NP)[A-Z0-9]{20}$/.test(s)) return 'acer';
  if (/^[A-Z0-9][1-9A-C]N0[A-Z0-9]{11}$/.test(s)) return 'asus';
  if (
    /^(C02|C07|C1M|C17|C2Q|FVF|FVH|F17|F2L|G0N|G8W|H0W)[A-Z0-9]{9}$/.test(s) &&
    decodeApplePre2021SerialHint(s) !== null
  ) {
    return 'apple';
  }
  if (/^BY[0-9]{4}[A-Z0-9]{9}$/.test(s)) return 'razer';
  return 'other';
}

function decodeApplePre2021SerialHint(serial: string): string | null {
  const s = String(serial || '').trim().toUpperCase();
  // Apple 12-character pre-2021 serials encode year (index 3) and week (index 4)
  if (!/^[A-Z0-9]{12}$/.test(s)) return null;
  const yearCodes = 'CDFGHJKLMNPQRSTVWXYZ';
  const weekCodes = '123456789CDFGHJKLMNPQRTVWXY';
  const yIdx = yearCodes.indexOf(s[3]);
  const wIdx = weekCodes.indexOf(s[4]);
  if (yIdx < 0 || wIdx < 0) return null;
  const year = 2010 + Math.floor(yIdx / 2);
  const half = yIdx % 2 === 0 ? 'H1' : 'H2';
  const week = wIdx + 1 + (yIdx % 2 === 1 ? 26 : 0);
  if (year < 2010 || year > 2021) return null;
  return `Pre-2021 Apple serial manufacturing estimate: ${year} (${half}, approx. week ${week}).`;
}

export function getDeviceWarrantyRecord(deviceId: string): any | null {
  const row = db
    .prepare(
      `SELECT ow.*,
              COALESCE(d.warranty_source, 'none') AS source,
              d.warranty_notes AS notes,
              d.manufacturer AS dev_manufacturer,
              d.bios_version AS dev_bios_version,
              d.model AS dev_model,
              d.os_type AS dev_os_type,
              d.serial_number AS dev_serial_number,
              d.hardware_details_json AS dev_hardware_details_json
       FROM oem_warranties ow
       LEFT JOIN devices d ON d.id = ow.device_id
       WHERE ow.device_id = ?`
    )
    .get(deviceId) as any;
  if (!row) return null;
  const effectiveSerial = !isPlaceholderSerial(row.serial_number)
    ? String(row.serial_number).trim()
    : !isPlaceholderSerial(row.dev_serial_number)
      ? String(row.dev_serial_number).trim()
      : '';
  const resolvedVendor = detectOemVendor(
    String(row.manufacturer || row.dev_manufacturer || ''),
    String(row.dev_bios_version || ''),
    String(row.model || row.dev_model || ''),
    {
      serialNumber: effectiveSerial,
      osType: row.dev_os_type,
      hardwareDetailsJson: row.dev_hardware_details_json
    }
  );
  const portalInfo = buildVendorWarrantyPortalInfo(resolvedVendor, effectiveSerial);
  delete row.dev_manufacturer;
  delete row.dev_bios_version;
  delete row.dev_model;
  delete row.dev_os_type;
  delete row.dev_serial_number;
  delete row.dev_hardware_details_json;
  return {
    ...row,
    vendor: resolvedVendor,
    vendor_display_name: portalInfo.displayName,
    portal_url: portalInfo.portalUrl,
    portal_serial_injected: portalInfo.serialInjected,
    lookup_supported: portalInfo.lookupSupported
  };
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

export function isPlaceholderSerial(raw?: string | null): boolean {
  const s = String(raw || '').trim();
  if (!s || s.length < 3) return true;
  return /^(to be filled.*|default string|none|unknown|unreported|system serial.*|n\/a|0+|123456789|not specified)$/i.test(
    s
  );
}

function matchVendorFromText(mfgText: string, combinedText: string): OemVendor {
  const mfg = mfgText.toLowerCase();
  const combined = combinedText.toLowerCase();
  if (!combined.trim()) return 'other';
  if (
    combined.includes('dell') ||
    /\b(latitude|optiplex|precision|poweredge|inspiron|vostro|xps|alienware)\b/.test(combined)
  ) {
    return 'dell';
  }
  if (
    combined.includes('lenovo') ||
    /\b(thinkpad|thinkcentre|thinkstation|thinksystem|ideapad|legion|yoga)\b/.test(combined)
  ) {
    return 'lenovo';
  }
  if (
    combined.includes('hewlett') ||
    combined.includes('hp inc') ||
    /\bhp\b/.test(combined) ||
    /\b(elitebook|probook|prodesk|elitedesk|zbook|proliant|pavilion|envy|spectre|omen|victus|omnibook)\b/.test(
      combined
    )
  ) {
    return 'hp';
  }
  if (
    combined.includes('apple') ||
    /\b(macbook|macbookpro|macbookair|imac|macmini|macstudio|macpro|mac mini|mac studio|mac pro|xserve)\b/.test(combined) ||
    /\b(macbook(pro|air)?|imac|macmini|macstudio|macpro)\d+,\d+\b/.test(combined) ||
    /\bmac(1[3-9]|[2-9]\d),\d+\b/.test(combined)
  ) {
    return 'apple';
  }
  if (
    (mfg.includes('microsoft') && /\bsurface\b/.test(combined)) ||
    /\bsurface\s+(pro|laptop|book|studio|go|hub)\b/.test(combined)
  ) {
    return 'microsoft';
  }
  if (
    combined.includes('acer') ||
    /\b(travelmate|aspire|predator|nitro|veriton|extensa|swift\s+\d|spin\s+\d)\b/.test(combined)
  ) {
    return 'acer';
  }
  if (
    combined.includes('asus') ||
    combined.includes('asustek') ||
    /\b(zenbook|vivobook|expertbook|proart|tuf gaming|rog\s+(strix|zephyrus|flow|ally|crosshair|maximus))\b/.test(
      combined
    )
  ) {
    return 'asus';
  }
  if (combined.includes('samsung') || /\bgalaxy book\b/.test(combined)) {
    return 'samsung';
  }
  if (
    /\bmsi\b/.test(combined) ||
    combined.includes('micro-star') ||
    /\b(msi prestige|msi modern|msi stealth|msi raider|msi katana|msi cyborg|msi vector|msi titan|msi creator)\b/.test(
      combined
    )
  ) {
    return 'msi';
  }
  if (combined.includes('razer') || /\brazer blade\b/.test(combined)) {
    return 'razer';
  }
  if (combined.includes('framework')) {
    return 'framework';
  }
  return 'other';
}

function parseHardwareSystemHints(hardwareDetailsJson?: string | null): Record<string, any> | null {
  if (!hardwareDetailsJson || typeof hardwareDetailsJson !== 'string') return null;
  try {
    const parsed = JSON.parse(hardwareDetailsJson);
    return parsed && typeof parsed.system === 'object' && parsed.system ? parsed.system : null;
  } catch {
    return null;
  }
}

export function detectOemVendor(
  manufacturer: string,
  biosVersion: string,
  model = '',
  extra?: DetectOemVendorHints
): OemVendor {
  const hwSys = parseHardwareSystemHints(extra?.hardwareDetailsJson);

  // Pass 1: Primary system metadata
  const p1Mfg = [cleanSystemHint(manufacturer), cleanSystemHint(hwSys?.manufacturer)].filter(Boolean).join(' ');
  const p1Combined = [
    p1Mfg,
    cleanSystemHint(biosVersion),
    cleanSystemHint(hwSys?.biosVersion),
    cleanSystemHint(model),
    cleanSystemHint(hwSys?.model)
  ]
    .filter(Boolean)
    .join(' ');
  const primaryMatch = matchVendorFromText(p1Mfg, p1Combined);
  if (primaryMatch !== 'other') return primaryMatch;
  if (String(extra?.osType || '').trim().toLowerCase() === 'macos') return 'apple';

  // Pass 2: Motherboard / BIOS vendor metadata
  const p2Mfg = [
    cleanSystemHint(extra?.motherboardVendor),
    cleanSystemHint(hwSys?.motherboardVendor),
    cleanSystemHint(extra?.biosVendor),
    cleanSystemHint(hwSys?.biosVendor)
  ]
    .filter(Boolean)
    .join(' ');
  const p2Combined = [
    p2Mfg,
    cleanSystemHint(extra?.motherboardName),
    cleanSystemHint(hwSys?.motherboardName)
  ]
    .filter(Boolean)
    .join(' ');
  const hwMatch = matchVendorFromText(p2Mfg, p2Combined);
  if (hwMatch !== 'other') return hwMatch;

  // Pass 3: High-confidence serial number pattern fallback
  const serialMatch = detectVendorFromSerial(extra?.serialNumber);
  if (serialMatch !== 'other') return serialMatch;
  const hwSerialMatch = detectVendorFromSerial(hwSys?.serialNumber);
  if (hwSerialMatch !== 'other') return hwSerialMatch;

  return 'other';
}

const MAX_OAUTH_TOKEN_CACHE = 32;
const oemOAuthTokenCache = new Map<string, { token: string; expiresAtMs: number }>();

function getOAuthCacheKey(vendor: 'dell' | 'hp' | 'microsoft', clientId: string, clientSecret: string): string {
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
  lenovoPublicFallback: boolean;
  hpConfigured: boolean;
  microsoftConfigured: boolean;
  microsoftTenantId: string;
  microsoftClientId: string;
} {
  const s = (db
    .prepare(
      `SELECT warranty_dell_client_id, warranty_dell_client_secret_encrypted,
              warranty_lenovo_api_key_encrypted, warranty_hp_api_key_encrypted,
              warranty_hp_api_secret_encrypted,
              warranty_ms_tenant_id, warranty_ms_client_id, warranty_ms_client_secret_encrypted
       FROM settings WHERE id = 1`
    )
    .get() || {}) as Record<string, any>;

  const dellId = String(s.warranty_dell_client_id || '').trim();
  const dellSecret = decryptVaultSecret(s.warranty_dell_client_secret_encrypted || '');
  const lenovoKey = decryptVaultSecret(s.warranty_lenovo_api_key_encrypted || '');
  const hpKey = decryptVaultSecret(s.warranty_hp_api_key_encrypted || '');
  const hpSecret = decryptVaultSecret(s.warranty_hp_api_secret_encrypted || '');
  const msTenantId = String(s.warranty_ms_tenant_id || '').trim();
  const msClientId = String(s.warranty_ms_client_id || '').trim();
  const msSecret = decryptVaultSecret(s.warranty_ms_client_secret_encrypted || '');

  return {
    dellConfigured: Boolean(dellId && dellSecret),
    dellClientId: dellId,
    lenovoConfigured: Boolean(lenovoKey),
    lenovoPublicFallback: true,
    hpConfigured: Boolean(hpKey && hpSecret),
    microsoftConfigured: Boolean(msTenantId && msClientId && msSecret),
    microsoftTenantId: msTenantId,
    microsoftClientId: msClientId
  };
}

interface OemLookupResult {
  found: boolean;
  manufacturer: string;
  purchaseDate: string | null;
  warrantyExpiry: string | null;
  serviceLevel: string;
  source: 'dell_api' | 'lenovo_api' | 'lenovo_public_api' | 'hp_api' | 'microsoft_api';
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

    const tokenRes = await warrantyFetcher('https://apigtwb2c.us.dell.com/auth/oauth/v2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body,
      timeoutMs: 10_000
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
      warrantyFetcher(
        `https://apigtwb2c.us.dell.com/PROD/sbil/eapi/v5/asset-entitlements?servicetags=${encodeURIComponent(serial)}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
          timeoutMs: 12_000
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
  const res = await warrantyFetcher(
    `https://supportapi.lenovo.com/v2.5/warranty?Serial=${encodeURIComponent(serial)}`,
    {
      method: 'GET',
      headers: { ClientID: apiKey, Accept: 'application/json' },
      timeoutMs: 12_000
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

async function queryLenovoPublicWarrantyLookup(serial: string): Promise<OemLookupResult> {
  const res = await warrantyFetcher(
    `https://pcsupport.lenovo.com/us/en/api/v4/upsell/redport/getIbaseInfo?serialNumber=${encodeURIComponent(serial)}`,
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Mozilla/5.0 (compatible; Vitrine-RMM/1.0)'
      },
      timeoutMs: 12_000
    }
  );
  if (!res.ok) {
    throw new Error(`Lenovo public warranty lookup returned HTTP ${res.status}.`);
  }
  const payload = res.json<any>();
  const data = payload?.data || payload || {};
  const entries: any[] = [
    ...(Array.isArray(data?.baseWarranties) ? data.baseWarranties : []),
    ...(Array.isArray(data?.upmaWarranties) ? data.upmaWarranties : []),
    ...(Array.isArray(data?.warrantyInfo) ? data.warrantyInfo : []),
    ...(Array.isArray(data?.warranties) ? data.warranties : [])
  ];
  if (entries.length === 0) {
    return {
      found: false,
      manufacturer: 'Lenovo',
      purchaseDate: normalizeIsoDate(data?.shipDate || data?.machineInfo?.shipDate),
      warrantyExpiry: null,
      serviceLevel: 'No public Lenovo warranty entitlement returned',
      source: 'lenovo_public_api'
    };
  }

  let latestEndMs = 0;
  let latestEndIso: string | null = null;
  let earliestStartIso = normalizeIsoDate(data?.shipDate || data?.machineInfo?.shipDate);
  let levelDesc = '';

  for (const w of entries) {
    const startIso = normalizeIsoDate(w.startDate || w.Start || w.start);
    const endIso = normalizeIsoDate(w.endDate || w.End || w.end);
    if (startIso && (!earliestStartIso || startIso < earliestStartIso)) {
      earliestStartIso = startIso;
    }
    if (endIso) {
      const ms = new Date(endIso).getTime();
      if (ms >= latestEndMs) {
        latestEndMs = ms;
        latestEndIso = endIso;
        levelDesc = String(w.name || w.Name || w.type || w.description || 'Lenovo Public Warranty');
      }
    }
  }

  return {
    found: Boolean(latestEndIso),
    manufacturer: 'Lenovo',
    purchaseDate: earliestStartIso,
    warrantyExpiry: latestEndIso,
    serviceLevel: levelDesc || 'Lenovo Hardware Warranty',
    source: 'lenovo_public_api'
  };
}

async function queryMicrosoftSurfaceWarrantyApi(
  serial: string,
  tenantId: string,
  clientId: string,
  clientSecret: string
): Promise<OemLookupResult> {
  const cacheKey = getOAuthCacheKey('microsoft', `${tenantId}:${clientId}`, clientSecret);
  const fetchMsToken = async () => {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret,
      scope: 'https://graph.microsoft.com/.default'
    }).toString();
    const tokenRes = await warrantyFetcher(
      `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body,
        timeoutMs: 10_000
      }
    );
    if (!tokenRes.ok) {
      throw new Error(`Microsoft Entra ID authentication failed (HTTP ${tokenRes.status}).`);
    }
    const tokenData = tokenRes.json<{ access_token?: string; expires_in?: number | string }>();
    if (!tokenData?.access_token) {
      throw new Error('Microsoft Entra ID did not return an access token.');
    }
    return { accessToken: tokenData.access_token, expiresIn: tokenData.expires_in };
  };

  const cleanSerialOdata = serial.replace(/'/g, "''");
  const { response: hwRes } = await withOAuthTokenRetry(cacheKey, fetchMsToken, (token) =>
    warrantyFetcher(
      `https://graph.microsoft.com/beta/deviceManagement/hardwareWarranties?$filter=${encodeURIComponent(`serialNumber eq '${cleanSerialOdata}'`)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
        timeoutMs: 12_000
      }
    )
  );
  if (!hwRes.ok) {
    throw new Error(`Microsoft Surface warranty query returned HTTP ${hwRes.status}.`);
  }
  const payload = hwRes.json<any>();
  const items: any[] = Array.isArray(payload?.value) ? payload.value : payload ? [payload] : [];
  if (items.length === 0) {
    return {
      found: false,
      manufacturer: 'Microsoft Surface',
      purchaseDate: null,
      warrantyExpiry: null,
      serviceLevel: 'No Surface warranty entitlement returned',
      source: 'microsoft_api'
    };
  }

  let latestEndMs = 0;
  let latestEndIso: string | null = null;
  let earliestStartIso: string | null = null;
  let levelDesc = '';

  for (const item of items) {
    const startIso = normalizeIsoDate(item.warrantyStartDateTime || item.purchaseDateTime || item.startDate);
    const endIso = normalizeIsoDate(item.warrantyExpirationDateTime || item.endDateTime || item.endDate);
    if (startIso && (!earliestStartIso || startIso < earliestStartIso)) {
      earliestStartIso = startIso;
    }
    if (endIso) {
      const ms = new Date(endIso).getTime();
      if (ms >= latestEndMs) {
        latestEndMs = ms;
        latestEndIso = endIso;
        levelDesc = String(item.warrantyType || item.warrantyLevel || item.serviceLevel || 'Microsoft Surface Warranty');
      }
    }
  }

  return {
    found: Boolean(latestEndIso),
    manufacturer: 'Microsoft Surface',
    purchaseDate: earliestStartIso,
    warrantyExpiry: latestEndIso,
    serviceLevel: levelDesc || 'Microsoft Surface Hardware Warranty',
    source: 'microsoft_api'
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
    const tokenRes = await warrantyFetcher('https://warranty.api.hp.com/oauth/v1/token', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${basicAuth}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      },
      body: 'grant_type=client_credentials',
      timeoutMs: 10_000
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
      warrantyFetcher('https://warranty.api.hp.com/productwarranty/v2/jobs', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        body: JSON.stringify([{ sn: serial }]),
        timeoutMs: 12_000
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
      const statusRes = await warrantyFetcher(
        `https://warranty.api.hp.com/productwarranty/v2/jobs/${jobIdStr}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
          timeoutMs: 10_000
        }
      ).catch(() => null);
      const statusJson = statusRes?.ok ? statusRes.json<any>() : null;
      const jobState = String(statusJson?.status || statusJson?.jobStatus || '').toLowerCase();
      if (jobState === 'failed' || jobState === 'error') {
        break;
      }
      if (!jobState || jobState === 'completed' || jobState === 'done' || attempt === 3) {
        const resultRes = await warrantyFetcher(
          `https://warranty.api.hp.com/productwarranty/v2/jobs/${jobIdStr}/results`,
          {
            method: 'GET',
            headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
            timeoutMs: 12_000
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
      `SELECT id, hostname, manufacturer, model, bios_version, serial_number, os_type, hardware_details_json,
              warranty_expiration, warranty_purchase_date, warranty_status, warranty_source, warranty_notes
       FROM devices WHERE id = ?`
    )
    .get(deviceId) as any;

  if (!dev) {
    throw new Error('Device not found.');
  }

  const hwSys = parseHardwareSystemHints(dev.hardware_details_json);
  const rawSerial = String(dev.serial_number || '').trim();
  const hwSerial = String(hwSys?.serialNumber || '').trim();
  const serial = !isPlaceholderSerial(rawSerial) ? rawSerial : !isPlaceholderSerial(hwSerial) ? hwSerial : rawSerial;
  const hasValidSerial = !isPlaceholderSerial(serial);

  const rawMfg = String(dev.manufacturer || '').trim();
  const biosHint = String(dev.bios_version || '').trim();
  const modelHint = String(dev.model || '').trim();
  const vendor = detectOemVendor(rawMfg, biosHint, modelHint, {
    serialNumber: serial,
    osType: dev.os_type,
    hardwareDetailsJson: dev.hardware_details_json
  });
  const vendorMeta = VENDOR_PORTAL_META[vendor];
  const displayMfg = !isPlaceholderSerial(rawMfg) && cleanSystemHint(rawMfg) ? rawMfg : vendorMeta.displayName;

  const settings = (db
    .prepare(
      `SELECT warranty_dell_client_id, warranty_dell_client_secret_encrypted,
              warranty_lenovo_api_key_encrypted, warranty_hp_api_key_encrypted,
              warranty_hp_api_secret_encrypted,
              warranty_ms_tenant_id, warranty_ms_client_id, warranty_ms_client_secret_encrypted
       FROM settings WHERE id = 1`
    )
    .get() || {}) as Record<string, any>;

  const dellId = String(settings.warranty_dell_client_id || '').trim();
  const dellSecret = decryptVaultSecret(settings.warranty_dell_client_secret_encrypted || '');
  const lenovoKey = decryptVaultSecret(settings.warranty_lenovo_api_key_encrypted || '');
  const hpKey = decryptVaultSecret(settings.warranty_hp_api_key_encrypted || '');
  const hpSecret = decryptVaultSecret(settings.warranty_hp_api_secret_encrypted || '');
  const msTenantId = String(settings.warranty_ms_tenant_id || '').trim();
  const msClientId = String(settings.warranty_ms_client_id || '').trim();
  const msSecret = decryptVaultSecret(settings.warranty_ms_client_secret_encrypted || '');

  const isVendorConfigured =
    (vendor === 'dell' && Boolean(dellId && dellSecret)) ||
    vendor === 'lenovo' || // Lenovo supports API key + public no-key fallback
    (vendor === 'hp' && Boolean(hpKey && hpSecret)) ||
    (vendor === 'microsoft' && Boolean(msTenantId && msClientId && msSecret));

  if (hasValidSerial && isVendorConfigured) {
    try {
      let apiRes: OemLookupResult;
      if (vendor === 'dell') {
        apiRes = await queryDellWarrantyApi(serial, dellId, dellSecret);
      } else if (vendor === 'lenovo') {
        if (lenovoKey) {
          try {
            apiRes = await queryLenovoWarrantyApi(serial, lenovoKey);
            if (!apiRes.found) {
              apiRes = await queryLenovoPublicWarrantyLookup(serial);
            }
          } catch {
            apiRes = await queryLenovoPublicWarrantyLookup(serial);
          }
        } else {
          apiRes = await queryLenovoPublicWarrantyLookup(serial);
        }
      } else if (vendor === 'microsoft') {
        apiRes = await queryMicrosoftSurfaceWarrantyApi(serial, msTenantId, msClientId, msSecret);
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
        configured: isVendorConfigured,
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
    ['manual', 'dell_api', 'lenovo_api', 'lenovo_public_api', 'hp_api', 'microsoft_api'].includes(existingSource) &&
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

  const appleHint = vendor === 'apple' && hasValidSerial ? decodeApplePre2021SerialHint(serial) : null;
  const fallbackSource = vendorMeta.portalUrl ? 'manual_portal' : 'unavailable_public_api';
  const reasonLabel = !hasValidSerial
    ? 'Serial number unavailable — enter warranty dates manually'
    : vendor === 'dell' || vendor === 'hp' || vendor === 'microsoft'
      ? 'Vendor API key not configured — enter warranty dates manually'
      : vendor === 'lenovo'
        ? 'No warranty entitlement returned — verify on Lenovo portal or enter manually'
        : vendorMeta.portalUrl
          ? `Check coverage via ${vendorMeta.displayName} portal or enter purchase/expiry dates manually`
          : 'No public OEM warranty API available — enter warranty dates manually';

  const noteCombined = [vendorMeta.note, appleHint].filter(Boolean).join(' ');

  persistWarrantyRecord({
    deviceId,
    serial: hasValidSerial ? serial : 'Unreported',
    manufacturer: displayMfg,
    purchaseDate: dev.warranty_purchase_date || null,
    warrantyExpiry: null,
    serviceLevel: reasonLabel,
    status: 'Unknown',
    source: fallbackSource,
    notes: dev.warranty_notes || noteCombined || null
  });

  return {
    success: true,
    configured: isVendorConfigured,
    status: 'Unknown',
    source: fallbackSource,
    message: vendorMeta.lookupSupported
      ? 'Vendor warranty API credentials are not configured or did not match this device. Enter warranty details manually or configure vendor API keys in Settings.'
      : `${vendorMeta.note}${appleHint ? ` ${appleHint}` : ''}`,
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
