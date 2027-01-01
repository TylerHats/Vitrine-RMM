import test from 'node:test';
import assert from 'node:assert/strict';
import { buildWindowsTelemetryScript } from '../src/services/agent/deviceExecutor.js';

test('buildWindowsTelemetryScript preserves literal Windows paths and regexes in detailed mode', () => {
  const script = buildWindowsTelemetryScript(true);

  // Registry path and 4-digit subkey regex must keep literal backslashes
  assert.ok(
    script.includes("'HKLM:\\SYSTEM\\ControlSet001\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}'"),
    'Expected literal HKLM display-adapter registry path'
  );
  assert.ok(script.includes("'^\\d{4}$'"), 'Expected literal 4-digit regex ^\\d{4}$');

  // nvidia-smi paths must stay single-line with literal backslashes (no \n escape turning into newline)
  assert.ok(script.includes("'C:\\Windows\\System32\\nvidia-smi.exe'"), 'Expected literal System32 nvidia-smi.exe path');
  assert.ok(
    script.includes("'C:\\Program Files\\NVIDIA Corporation\\NVSMI\\nvidia-smi.exe'"),
    'Expected literal Program Files nvidia-smi.exe path'
  );
  assert.doesNotMatch(script, /'[^']*\n[^']*\.exe'/i, 'No quoted .exe path may contain a literal newline');

  // REG_BINARY byte[] handling for HardwareInformation.qwMemorySize
  assert.ok(script.includes('[byte[]]'), 'Expected byte[] guard for REG_BINARY VRAM values');
  assert.ok(script.includes('[BitConverter]::ToUInt64'), 'Expected UInt64 decoding for 8-byte REG_BINARY VRAM values');

  // Bounded WMI perf queries and single Win32_Processor / Win32_ComputerSystem queries
  assert.ok(script.includes('-OperationTimeoutSec 3'), 'Expected bounded CIM timeout for GPU perf counter queries');
  assert.equal((script.match(/Get-CimInstance Win32_Processor/g) || []).length, 1, 'Expected single Win32_Processor query');
  assert.equal(
    (script.match(/Get-CimInstance Win32_ComputerSystem/g) || []).length,
    1,
    'Expected single Win32_ComputerSystem query'
  );
});

test('buildWindowsTelemetryScript keeps lightweight non-detailed mode valid', () => {
  const script = buildWindowsTelemetryScript(false);
  assert.ok(script.includes('Write-Output ("__VJ_START__" + $out + "__VJ_END__")'));
  assert.ok(!script.includes('$out__VJ_END__'), 'PowerShell must not parse $out__VJ_END__ as a single variable');
  assert.ok(!script.includes('Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine'));
  assert.equal((script.match(/Get-CimInstance Win32_Processor/g) || []).length, 1);
  assert.equal((script.match(/Get-CimInstance Win32_ComputerSystem/g) || []).length, 1);
});
