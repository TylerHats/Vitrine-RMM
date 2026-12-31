/**
 * Normalizes SMBIOS / WMI / JEDEC JEP106 memory module manufacturer strings
 * and infers brand from common DIMM part numbers when the OEM reports
 * "Unknown", "Undefined", or a raw JEDEC hex ID.
 */

const JEDEC_RAM_VENDORS: Readonly<Record<string, string>> = {
  // Bank 1 (0x00xx / 0x80xx)
  '00CE': 'Samsung',
  '80CE': 'Samsung',
  '04CE': 'Samsung',
  '00AD': 'SK Hynix',
  '80AD': 'SK Hynix',
  '002C': 'Micron',
  '802C': 'Micron',
  '00C1': 'Infineon',
  '80C1': 'Infineon',
  '0098': 'Toshiba',
  '8098': 'Toshiba',
  '0040': 'Mosel Vitelic',
  '8040': 'Mosel Vitelic',
  '000B': 'Nanya',
  '800B': 'Nanya',
  '00B5': 'SpecTek',
  '80B5': 'SpecTek',
  // Bank 2 (0x01xx / 0x81xx)
  '0198': 'Kingston',
  '8198': 'Kingston',
  '014F': 'Transcend',
  '814F': 'Transcend',
  '017A': 'Apacer',
  '817A': 'Apacer',
  '0194': 'Smart Modular',
  '8194': 'Smart Modular',
  '0132': 'ADATA',
  '8132': 'ADATA',
  '01BA': 'Micron',
  '81BA': 'Micron',
  // Bank 3 (0x02xx / 0x82xx)
  '029E': 'Corsair',
  '829E': 'Corsair',
  '02FE': 'Elpida',
  '82FE': 'Elpida',
  '02BA': 'Qimonda',
  '82BA': 'Qimonda',
  // Bank 4 (0x03xx / 0x83xx)
  '030B': 'Nanya',
  '830B': 'Nanya',
  // Bank 5 (0x04xx / 0x84xx)
  '04CD': 'G.Skill',
  '84CD': 'G.Skill',
  '04CB': 'ADATA',
  '84CB': 'ADATA',
  '04EF': 'TeamGroup',
  '84EF': 'TeamGroup',
  '0443': 'Ramaxel',
  '8443': 'Ramaxel',
  '0420': 'G.Skill',
  '8420': 'G.Skill',
  '04B0': 'OCZ',
  '84B0': 'OCZ',
  // Bank 6+ (0x05xx+)
  '059B': 'Crucial',
  '859B': 'Crucial',
  '0502': 'Patriot',
  '8502': 'Patriot',
  '0551': 'Qimonda',
  '8551': 'Qimonda',
  '06C1': 'ASint',
  '86C1': 'ASint',
  '0634': 'Mushkin',
  '8634': 'Mushkin',
  '06F1': 'Innodisk',
  '86F1': 'Innodisk',
  '0707': 'Smart Modular',
  '8707': 'Smart Modular',
  '0763': 'Kingston',
  '8763': 'Kingston',
  '0B9B': 'Crucial',
  '8B9B': 'Crucial'
};

const UNKNOWN_RAM_STRINGS = new Set([
  '',
  'unknown',
  'undefined',
  'not specified',
  'to be filled by o.e.m.',
  'default string',
  'none',
  'n/a',
  '0',
  '0000',
  '0x0000',
  'ffff',
  '0xffff',
  'bank 0',
  'manufacturer0',
  'manufacturer1',
  'manufacturer2',
  'manufacturer3',
  'manufacturer',
  'no dimm',
  'empty'
]);

const PART_NUMBER_PREFIXES: ReadonlyArray<readonly [string, string]> = [
  // Samsung
  ['M393', 'Samsung'],
  ['M378', 'Samsung'],
  ['M471', 'Samsung'],
  ['M323', 'Samsung'],
  ['M324', 'Samsung'],
  ['M391', 'Samsung'],
  // SK Hynix
  ['HMAA', 'SK Hynix'],
  ['HMCG', 'SK Hynix'],
  ['HMA', 'SK Hynix'],
  ['HMC', 'SK Hynix'],
  ['HMT', 'SK Hynix'],
  // Micron
  ['MTA', 'Micron'],
  ['MTC', 'Micron'],
  ['MT18', 'Micron'],
  ['MT36', 'Micron'],
  ['MT16', 'Micron'],
  ['MT8', 'Micron'],
  // Crucial
  ['CP2K', 'Crucial'],
  ['BLS', 'Crucial'],
  ['BLT', 'Crucial'],
  ['CT', 'Crucial'],
  ['BL', 'Crucial'],
  // Kingston
  ['KVR', 'Kingston'],
  ['KHX', 'Kingston'],
  ['KSM', 'Kingston'],
  ['KTD', 'Kingston'],
  ['KTH', 'Kingston'],
  ['KCP', 'Kingston'],
  ['KF', 'Kingston'],
  ['CBD', 'Kingston'],
  // Corsair
  ['CMK', 'Corsair'],
  ['CMW', 'Corsair'],
  ['CMH', 'Corsair'],
  ['CMT', 'Corsair'],
  ['CMS', 'Corsair'],
  ['CMV', 'Corsair'],
  ['CMP', 'Corsair'],
  // G.Skill
  ['F3-', 'G.Skill'],
  ['F4-', 'G.Skill'],
  ['F5-', 'G.Skill'],
  // ADATA
  ['AD4', 'ADATA'],
  ['AD5', 'ADATA'],
  ['AX4', 'ADATA'],
  ['AX5', 'ADATA'],
  // TeamGroup
  ['UD5-', 'TeamGroup'],
  ['UD4-', 'TeamGroup'],
  ['SO5-', 'TeamGroup'],
  ['SO4-', 'TeamGroup'],
  ['FLBD', 'TeamGroup'],
  ['FLRD', 'TeamGroup'],
  ['CTCWD', 'TeamGroup'],
  ['TTD', 'TeamGroup'],
  ['FF3D', 'TeamGroup'],
  ['FF4D', 'TeamGroup'],
  ['TED', 'TeamGroup'],
  ['TLZ', 'TeamGroup'],
  ['TPD', 'TeamGroup'],
  ['TF', 'TeamGroup'],
  // Silicon Power
  ['SP0', 'Silicon Power'],
  ['SPG', 'Silicon Power'],
  // KLEVV
  ['KLEVV', 'KLEVV'],
  ['KD5', 'KLEVV'],
  ['KD4', 'KLEVV'],
  // ADATA extra
  ['AX5U', 'ADATA'],
  ['AD5U', 'ADATA'],
  // Samsung extra
  ['M425', 'Samsung'],
  // Patriot
  ['PSD', 'Patriot'],
  ['PVS', 'Patriot'],
  ['PVB', 'Patriot'],
  ['PV', 'Patriot'],
  // Nanya
  ['NMUD', 'Nanya'],
  ['NT', 'Nanya'],
  // Transcend
  ['TS', 'Transcend'],
  ['JM', 'Transcend'],
  // Advantech
  ['SQR', 'Advantech'],
  // Dell Certified
  ['SNP', 'Dell'],
  // Generic
  ['V-COLOR', 'v-color']
];

export function resolveRamManufacturer(rawManufacturer?: unknown, rawPartNumber?: unknown): string {
  const mfg = String(rawManufacturer ?? '').trim();
  const part = String(rawPartNumber ?? '').trim().toUpperCase();
  const mfgLower = mfg.toLowerCase();

  if (mfg && !UNKNOWN_RAM_STRINGS.has(mfgLower)) {
    const cleanHex = mfg.toUpperCase().replace(/^0X/, '').replace(/\s+/g, '');
    if (/^[0-9A-F]{4}$/.test(cleanHex)) {
      const mapped = JEDEC_RAM_VENDORS[cleanHex];
      if (mapped) return mapped;
      // Check with MSB parity bit cleared/normalized
      const lastByte = cleanHex.slice(2);
      const bank = (parseInt(cleanHex.slice(0, 2), 16) & 0x7f).toString(16).padStart(2, '0').toUpperCase();
      const normKey = `${bank}${lastByte}`;
      if (JEDEC_RAM_VENDORS[normKey]) return JEDEC_RAM_VENDORS[normKey];
    }
    // Clean known ugly raw vendor strings
    if (mfgLower === '80ce' || mfgLower === 'samsung electronics') return 'Samsung';
    if (mfgLower === 'hynix' || mfgLower === 'hyundai electronics' || mfgLower === 'sk hynix inc.') return 'SK Hynix';
    if (mfgLower === 'micron technology' || mfgLower === 'micron tech') return 'Micron';
    if (mfgLower === 'a-data technology' || mfgLower === 'adata technology') return 'ADATA';
    if (mfgLower === 'g skill intl' || mfgLower === 'g.skill intl') return 'G.Skill';
    if (mfgLower === 'kingston technology') return 'Kingston';
    if (mfgLower === 'team group inc' || mfgLower === 'teamgroup inc.') return 'TeamGroup';
    return mfg;
  }

  if (part) {
    for (const [prefix, brand] of PART_NUMBER_PREFIXES) {
      if (part.startsWith(prefix)) return brand;
    }
  }

  return mfg && !UNKNOWN_RAM_STRINGS.has(mfgLower) ? mfg : 'Unknown';
}

export function normalizeMemoryModules(modules: unknown): Array<Record<string, any>> {
  if (!Array.isArray(modules)) return [];
  const slotCounts = new Map<string, number>();
  for (const mod of modules) {
    if (!mod || typeof mod !== 'object') continue;
    const slotKey = String((mod as Record<string, any>).slot || '').trim();
    if (slotKey) slotCounts.set(slotKey, (slotCounts.get(slotKey) || 0) + 1);
  }
  const slotSeen = new Map<string, number>();
  return modules.map((mod) => {
    if (!mod || typeof mod !== 'object') return mod as any;
    const m = mod as Record<string, any>;
    const resolvedMfg = resolveRamManufacturer(m.manufacturer, m.partNumber);
    const rawSlot = String(m.slot || '').trim();
    let slot = rawSlot;
    if (rawSlot && (slotCounts.get(rawSlot) || 0) > 1) {
      const idx = (slotSeen.get(rawSlot) || 0) + 1;
      slotSeen.set(rawSlot, idx);
      slot = `${rawSlot} (#${idx})`;
    }
    return {
      ...m,
      slot: slot || m.slot,
      manufacturer: resolvedMfg
    };
  });
}
