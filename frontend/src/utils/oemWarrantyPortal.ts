import type { Device, DeviceHardwareDetails, OemWarranty } from '../types/index.js';
import { copyToClipboard } from './clipboard.js';
import { sanitizeExternalUrl } from './displayFormatters.js';

export type OemVendorKey =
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

export interface ResolvedWarrantyPortal {
  vendor: Exclude<OemVendorKey, 'other'>;
  displayName: string;
  shortName: string;
  portalUrl: string;
  serial: string | null;
  serialInjected: boolean;
  lookupSupported: boolean;
  detectedVia: 'record' | 'metadata' | 'hardware' | 'serial';
}

const VENDOR_META: Record<
  Exclude<OemVendorKey, 'other'>,
  { displayName: string; shortName: string; baseUrl: string; lookupSupported: boolean }
> = {
  dell: {
    displayName: 'Dell Inc.',
    shortName: 'Dell',
    baseUrl: 'https://www.dell.com/support/home/en-us/warrantylookup',
    lookupSupported: true
  },
  lenovo: {
    displayName: 'Lenovo',
    shortName: 'Lenovo',
    baseUrl: 'https://pcsupport.lenovo.com/us/en/warrantylookup#/',
    lookupSupported: true
  },
  hp: {
    displayName: 'HP Inc.',
    shortName: 'HP',
    baseUrl: 'https://support.hp.com/us-en/check-warranty',
    lookupSupported: true
  },
  microsoft: {
    displayName: 'Microsoft Surface',
    shortName: 'Microsoft Surface',
    baseUrl: 'https://account.microsoft.com/devices',
    lookupSupported: true
  },
  apple: {
    displayName: 'Apple Inc.',
    shortName: 'Apple',
    baseUrl: 'https://checkcoverage.apple.com/',
    lookupSupported: false
  },
  acer: {
    displayName: 'Acer',
    shortName: 'Acer',
    baseUrl: 'https://www.acer.com/us-en/support/warranty',
    lookupSupported: false
  },
  asus: {
    displayName: 'ASUS',
    shortName: 'ASUS',
    baseUrl: 'https://www.asus.com/support/warranty-status-inquiry/',
    lookupSupported: false
  },
  samsung: {
    displayName: 'Samsung',
    shortName: 'Samsung',
    baseUrl: 'https://www.samsung.com/us/support/warranty/',
    lookupSupported: false
  },
  msi: {
    displayName: 'MSI',
    shortName: 'MSI',
    baseUrl: 'https://account.msi.com/services/warranty',
    lookupSupported: false
  },
  razer: {
    displayName: 'Razer',
    shortName: 'Razer',
    baseUrl: 'https://mysupport.razer.com/',
    lookupSupported: false
  },
  framework: {
    displayName: 'Framework',
    shortName: 'Framework',
    baseUrl: 'https://frame.work/support',
    lookupSupported: false
  }
};

function isKnownVendorKey(raw?: string | null): raw is Exclude<OemVendorKey, 'other'> {
  return Boolean(raw && raw in VENDOR_META);
}

function isPlaceholderSerial(raw?: string | null): boolean {
  const s = String(raw || '').trim();
  if (!s || s.length < 3) return true;
  return /^(to be filled.*|default string|none|unknown|unreported|system serial.*|n\/a|0+|123456789|not specified)$/i.test(
    s
  );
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

function decodeApplePre2021SerialHint(serial: string): boolean {
  const s = String(serial || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{12}$/.test(s)) return false;
  const yearCodes = 'CDFGHJKLMNPQRSTVWXYZ';
  const weekCodes = '123456789CDFGHJKLMNPQRTVWXY';
  const yIdx = yearCodes.indexOf(s[3]);
  const wIdx = weekCodes.indexOf(s[4]);
  if (yIdx < 0 || wIdx < 0) return false;
  const year = 2010 + Math.floor(yIdx / 2);
  return year >= 2010 && year <= 2021;
}

function detectVendorFromSerial(serial?: string | null): OemVendorKey {
  if (isPlaceholderSerial(serial)) return 'other';
  const s = String(serial).trim().toUpperCase();
  if (/^FRAN[A-Z0-9]{10,20}$/.test(s)) return 'framework';
  if (/^(5CD|5CG|CND|CNU|MXL|2UA|CZC|SGH|JPH|8CG|4CE|1CZ|CNF|MXQ|USE)[A-Z0-9]{7}$/.test(s)) return 'hp';
  if (/^(PF|PC|MP|MJ|R9|PW|LR|YB|S1|MG)[A-Z0-9]{6}$/.test(s)) return 'lenovo';
  if (/^(NX|NH|UN|DT|DQ|LX|MR|MM|NC|NP)[A-Z0-9]{20}$/.test(s)) return 'acer';
  if (/^[A-Z0-9][1-9A-C]N0[A-Z0-9]{11}$/.test(s)) return 'asus';
  if (
    /^(C02|C07|C1M|C17|C2Q|FVF|FVH|F17|F2L|G0N|G8W|H0W)[A-Z0-9]{9}$/.test(s) &&
    decodeApplePre2021SerialHint(s)
  ) {
    return 'apple';
  }
  if (/^BY[0-9]{4}[A-Z0-9]{9}$/.test(s)) return 'razer';
  return 'other';
}

function matchVendorFromText(mfgText: string, combinedText: string): OemVendorKey {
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
    /\b(macbook|macbookpro|macbookair|imac|macmini|macstudio|macpro|mac mini|mac studio|mac pro|xserve)\b/.test(
      combined
    ) ||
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

function buildVendorWarrantyPortalUrl(
  vendor: Exclude<OemVendorKey, 'other'>,
  serial: string | null
): { url: string; serialInjected: boolean } {
  const meta = VENDOR_META[vendor];
  if (serial) {
    if (vendor === 'dell') {
      return {
        url: `https://www.dell.com/support/home/en-us/product-support/servicetag/${encodeURIComponent(serial)}/overview`,
        serialInjected: true
      };
    }
    if (vendor === 'lenovo') {
      return {
        url: `https://pcsupport.lenovo.com/us/en/search?query=${encodeURIComponent(serial)}`,
        serialInjected: true
      };
    }
  }
  return { url: meta.baseUrl, serialInjected: false };
}

function parseHardwareSystem(raw?: string | null): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw) as { system?: Record<string, unknown> };
    return parsed && typeof parsed.system === 'object' && parsed.system ? parsed.system : null;
  } catch {
    return null;
  }
}

export function resolveDeviceWarrantyPortal(
  device: Device,
  warranty: OemWarranty | null,
  hardwareDetails?: DeviceHardwareDetails | null
): ResolvedWarrantyPortal | null {
  const parsedHw = parseHardwareSystem(device.hardware_details_json);
  const hwSys = (hardwareDetails?.system || parsedHw) as Record<string, unknown> | null;

  const serialCandidates = [
    warranty?.serial_number,
    device.serial_number,
    hardwareDetails?.system?.serialNumber,
    typeof hwSys?.serialNumber === 'string' ? hwSys.serialNumber : null
  ];
  const validSerial = serialCandidates.find((c) => !isPlaceholderSerial(c))?.trim() || null;

  if (warranty && isKnownVendorKey(warranty.vendor)) {
    const safeRecordUrl = sanitizeExternalUrl(warranty.portal_url);
    if (safeRecordUrl) {
      const meta = VENDOR_META[warranty.vendor];
      const inferredInjected =
        typeof warranty.portal_serial_injected === 'boolean'
          ? warranty.portal_serial_injected
          : Boolean(
              validSerial &&
                ((warranty.vendor === 'dell' && safeRecordUrl.includes('/servicetag/')) ||
                  (warranty.vendor === 'lenovo' && safeRecordUrl.includes('?query=')))
            );
      return {
        vendor: warranty.vendor,
        displayName: warranty.vendor_display_name || meta.displayName,
        shortName: meta.shortName,
        portalUrl: safeRecordUrl,
        serial: validSerial,
        serialInjected: inferredInjected,
        lookupSupported: warranty.lookup_supported ?? meta.lookupSupported,
        detectedVia: 'record'
      };
    }
  }

  // Pass 1: primary system / warranty metadata
  const p1Mfg = [
    cleanSystemHint(warranty?.manufacturer),
    cleanSystemHint(device.manufacturer),
    cleanSystemHint(typeof hwSys?.manufacturer === 'string' ? hwSys.manufacturer : '')
  ]
    .filter(Boolean)
    .join(' ');
  const p1Combined = [
    p1Mfg,
    cleanSystemHint(device.bios_version),
    cleanSystemHint(typeof hwSys?.biosVersion === 'string' ? hwSys.biosVersion : ''),
    cleanSystemHint(device.model),
    cleanSystemHint(typeof hwSys?.model === 'string' ? hwSys.model : '')
  ]
    .filter(Boolean)
    .join(' ');

  let vendor: OemVendorKey = matchVendorFromText(p1Mfg, p1Combined);
  let detectedVia: ResolvedWarrantyPortal['detectedVia'] = 'metadata';

  if (vendor === 'other' && String(device.os_type || '').trim().toLowerCase() === 'macos') {
    vendor = 'apple';
    detectedVia = 'metadata';
  }

  // Pass 2: motherboard / BIOS vendor metadata
  if (vendor === 'other') {
    const p2Mfg = [
      cleanSystemHint(typeof hwSys?.motherboardVendor === 'string' ? hwSys.motherboardVendor : ''),
      cleanSystemHint(typeof hwSys?.biosVendor === 'string' ? hwSys.biosVendor : '')
    ]
      .filter(Boolean)
      .join(' ');
    const p2Combined = [
      p2Mfg,
      cleanSystemHint(typeof hwSys?.motherboardName === 'string' ? hwSys.motherboardName : '')
    ]
      .filter(Boolean)
      .join(' ');
    const hwMatch = matchVendorFromText(p2Mfg, p2Combined);
    if (hwMatch !== 'other') {
      vendor = hwMatch;
      detectedVia = 'hardware';
    }
  }

  // Pass 3: high-confidence serial number pattern
  if (vendor === 'other' && validSerial) {
    const serialMatch = detectVendorFromSerial(validSerial);
    if (serialMatch !== 'other') {
      vendor = serialMatch;
      detectedVia = 'serial';
    }
  }

  if (vendor === 'other') return null;

  const meta = VENDOR_META[vendor];
  const { url, serialInjected } = buildVendorWarrantyPortalUrl(vendor, validSerial);
  const safeUrl = sanitizeExternalUrl(url);
  if (!safeUrl) return null;

  return {
    vendor,
    displayName: meta.displayName,
    shortName: meta.shortName,
    portalUrl: safeUrl,
    serial: validSerial,
    serialInjected,
    lookupSupported: warranty?.lookup_supported ?? meta.lookupSupported,
    detectedVia
  };
}

export async function openWarrantyPortalWithClipboard(
  portal: ResolvedWarrantyPortal
): Promise<{ opened: boolean; copied: boolean }> {
  // Start clipboard copy synchronously while user activation is active,
  // and call window.open synchronously so popup blockers never block the new tab.
  const copyPromise = portal.serial ? copyToClipboard(portal.serial) : Promise.resolve(false);
  let opened = false;
  if (typeof window !== 'undefined') {
    const win = window.open(portal.portalUrl, '_blank', 'noopener,noreferrer');
    opened = Boolean(win);
  }
  const copied = await copyPromise;
  return { opened, copied };
}
