import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeMemoryModules, resolveRamManufacturer } from '../src/utils/hardwareNormalize.js';

test('resolveRamManufacturer decodes JEDEC hex IDs and DIMM part-number prefixes', () => {
  assert.equal(resolveRamManufacturer('04CB', ''), 'ADATA');
  assert.equal(resolveRamManufacturer('80CE', ''), 'Samsung');
  assert.equal(resolveRamManufacturer('0x80AD', ''), 'SK Hynix');
  assert.equal(resolveRamManufacturer('059B', ''), 'Crucial');
  assert.equal(resolveRamManufacturer('Unknown', 'M393A2K40CB2-CTD'), 'Samsung');
  assert.equal(resolveRamManufacturer('Undefined', 'CMK32GX4M2E3200C16'), 'Corsair');
  assert.equal(resolveRamManufacturer('', 'F5-6000J3038F16G'), 'G.Skill');
  assert.equal(resolveRamManufacturer('Not Specified', 'HMA82GR7DJR8N-XN'), 'SK Hynix');
  assert.equal(resolveRamManufacturer('Kingston', 'KVR32N22D8/16'), 'Kingston');
  assert.equal(resolveRamManufacturer('Unknown', 'UD5-4800'), 'TeamGroup');
  assert.equal(resolveRamManufacturer('Unknown', ''), 'Unknown');

  const normalized = normalizeMemoryModules([
    { slot: 'DIMM A1', capacityGb: 32, manufacturer: '80CE', partNumber: 'M393A4K40CB2' },
    { slot: 'DIMM A2', capacityGb: 32, manufacturer: 'Unknown', partNumber: 'MTA36ASF4G72PZ' },
    { slot: 'DIMM 1', capacityGb: 16, manufacturer: 'Unknown', partNumber: 'UD5-4800' },
    { slot: 'DIMM 1', capacityGb: 8, manufacturer: 'Unknown', partNumber: 'UD5-4800' }
  ]);
  assert.equal(normalized[0]?.manufacturer, 'Samsung');
  assert.equal(normalized[1]?.manufacturer, 'Micron');
  assert.equal(normalized[2]?.manufacturer, 'TeamGroup');
  assert.equal(normalized[2]?.slot, 'DIMM 1 (#1)');
  assert.equal(normalized[3]?.slot, 'DIMM 1 (#2)');
});
