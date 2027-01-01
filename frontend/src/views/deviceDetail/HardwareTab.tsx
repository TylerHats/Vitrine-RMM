import React from 'react';
import { formatOsVersion } from '../../utils/displayFormatters.js';
import {
  Activity,
  Cpu,
  Download,
  HardDrive,
  Laptop,
  Network,
  Package,
  RotateCw
} from 'lucide-react';
import type { Device, DeviceHardwareDetails } from '../../types/index.js';
import type { ExtendedTelemetryData, OemDriverUpdatesPayload } from './types.js';
import { formatFixed, formatUpper, formatUptime, readNum, readStr, resolveRamManufacturer } from './helpers.js';

interface HardwareTabProps {
  device: Device;
  deviceStatus: Device['status'];
  canMutate: boolean;
  currentRole: string;
  hardwareDetails: DeviceHardwareDetails | null;
  loadingHardware: boolean;
  extendedTelemetry: ExtendedTelemetryData | null;
  telemetryNotice: string | null;
  refreshingLive: boolean;
  liveRam: number;
  liveRamTotal: number;
  liveDiskFree: number;
  liveDiskTotal: number;
  oemUpdateInfo: OemDriverUpdatesPayload | null;
  scanningOem: boolean;
  applyingOem: boolean;
  oemAutoInstallTool: boolean;
  oemIncludeBios: boolean;
  oemActionNotice: string | null;
  onLiveRefresh: () => void;
  onChangeOemAutoInstallTool: (checked: boolean) => void;
  onChangeOemIncludeBios: (checked: boolean) => void;
  onScanOemUpdates: () => void;
  onApplyOemUpdates: () => void;
}

export const HardwareTab: React.FC<HardwareTabProps> = ({
  device,
  deviceStatus,
  canMutate,
  currentRole,
  hardwareDetails,
  loadingHardware,
  extendedTelemetry,
  refreshingLive,
  liveRam,
  liveRamTotal,
  oemUpdateInfo,
  scanningOem,
  applyingOem,
  oemAutoInstallTool,
  oemIncludeBios,
  onLiveRefresh,
  onChangeOemAutoInstallTool,
  onChangeOemIncludeBios,
  onScanOemUpdates,
  onApplyOemUpdates
}) => {
  const hwSys = hardwareDetails?.system;
  const hwCpu = hardwareDetails?.cpu;
  const hwMem = hardwareDetails?.memory;
  const hwGpus = hardwareDetails?.gpus || [];
  const hwMediaCaps = hardwareDetails?.mediaCapabilities;
  const hwNet = hardwareDetails?.network;
  const hwOs = hardwareDetails?.os;

  const ramUsedVal = Number(hwMem?.usedGb && hwMem.usedGb > 0 ? hwMem.usedGb : liveRam ?? 0);
  const ramTotalVal = Number(hwMem?.totalGb && hwMem.totalGb > 0 ? hwMem.totalGb : liveRamTotal ?? 0);
  const ramPctVal =
    ramTotalVal > 0 && ramUsedVal > 0 ? Math.min(100, Math.round((ramUsedVal / ramTotalVal) * 100)) : 0;

  const hasValidOemPayload = Boolean(oemUpdateInfo && oemUpdateInfo.success !== false);
  const oemUpdates = hasValidOemPayload ? (oemUpdateInfo?.updates ?? []) : [];
  const oemErrorMsg =
    oemUpdateInfo && oemUpdateInfo.success === false
      ? oemUpdateInfo.error || oemUpdateInfo.toolStatus?.message || 'Unable to query OEM driver updates.'
      : null;
  void oemErrorMsg;

  const smartDetails = extendedTelemetry?.smartDetails || [];
  const oemDrivers = extendedTelemetry?.oemDrivers || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div
        className="glass-card"
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '0.85rem'
        }}
      >
        <div>
          <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
            Detailed Endpoint Hardware Inventory
          </h3>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            {hardwareDetails?.lastHardwareScanAt
              ? `Last full inventory collection: ${new Date(hardwareDetails.lastHardwareScanAt).toLocaleString()}`
              : 'Inventory is collected automatically at onboarding and periodically. Click Refresh Live Telemetry & Inventory to poll the agent now.'}
          </span>
        </div>
        {canMutate && (
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.78rem' }}
              onClick={onLiveRefresh}
              disabled={refreshingLive || deviceStatus !== 'online'}
              id="refresh-live-telemetry-inventory-btn"
              title={
                deviceStatus !== 'online'
                  ? 'Device must be online to poll live telemetry and full inventory'
                  : 'Poll the agent for live metrics, SMBIOS/DIMM hardware, SMART, OEM drivers, OS keys, and installed packages'
              }
            >
              <RotateCw size={13} className={refreshingLive ? 'spin' : ''} />{' '}
              {refreshingLive ? 'Refreshing Telemetry & Inventory...' : 'Refresh Live Telemetry & Inventory'}
            </button>
          </div>
        )}
      </div>

      {loadingHardware && !hardwareDetails ? (
        <div
          className="glass-card"
          style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}
        >
          Loading hardware specifications...
        </div>
      ) : (
        <>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
              gap: '1.25rem'
            }}
          >
            {/* System, Motherboard, BIOS & TPM */}
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Laptop size={18} color="var(--primary)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>
                  System, Motherboard, BIOS &amp; TPM
                </h4>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.8rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>MANUFACTURER</span>
                  <div style={{ fontWeight: 600 }}>{hwSys?.manufacturer || device.manufacturer || 'Unknown'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>MODEL</span>
                  <div style={{ fontWeight: 600 }}>{hwSys?.model || device.model || 'Unknown'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>SERIAL / SERVICE TAG</span>
                  <div style={{ fontFamily: 'var(--font-mono)' }}>
                    {hwSys?.serialNumber || device.serial_number || 'Pending'}
                  </div>
                </div>
                <div style={{ gridColumn: '1 / -1' }}>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>SYSTEM UUID</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{hwSys?.uuid || '—'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>MOTHERBOARD</span>
                  <div>
                    {hwSys?.motherboardVendor || hwSys?.motherboardName
                      ? `${hwSys?.motherboardVendor || ''} ${hwSys?.motherboardName || ''}`.trim()
                      : '—'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>BOARD SERIAL</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                    {hwSys?.motherboardSerial || '—'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>BIOS / UEFI</span>
                  <div>
                    {hwSys?.biosVersion
                      ? `${hwSys?.biosVendor ? `${hwSys.biosVendor} • ` : ''}${hwSys.biosVersion}`
                      : device.bios_version || '—'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>BIOS DATE / TPM</span>
                  <div>
                    {[hwSys?.biosDate, hwSys?.tpmVersion || device.tpm_version].filter(Boolean).join(' • ') || '—'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>FORM FACTOR / CHASSIS</span>
                  <div>
                    {[
                      hwSys?.chassisLabel || (hwSys?.chassisType ? `Chassis #${hwSys.chassisType}` : ''),
                      hwSys?.hasBattery === true
                        ? 'Battery Present'
                        : hwSys?.hasBattery === false
                          ? 'AC / No Battery'
                          : ''
                    ]
                      .filter(Boolean)
                      .join(' • ') || '—'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>VIRTUALIZATION / ROLE</span>
                  <div>
                    {hwSys?.isVirtualMachine
                      ? `Virtual Machine${hwSys?.hypervisorVendor ? ` (${hwSys.hypervisorVendor})` : ''}`
                      : hwSys?.isHypervisorHost
                        ? 'Hypervisor Host'
                        : currentRole}
                  </div>
                </div>
              </div>
            </div>

            {/* Processor & OS */}
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Cpu size={18} color="var(--primary)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Processor &amp; Operating System</h4>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.8rem' }}>
                <div style={{ gridColumn: '1 / -1' }}>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>PROCESSOR MODEL</span>
                  <div style={{ fontWeight: 600 }}>{hwCpu?.model || device.cpu_model || 'Unknown'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>CORES / THREADS</span>
                  <div>
                    {hwCpu?.physicalCores != null ? `${hwCpu.physicalCores} Physical / ` : ''}
                    {hwCpu?.logicalCores || device.cpu_cores || 0} Logical
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>MAX CLOCK SPEED</span>
                  <div>
                    {hwCpu?.maxClockMhz
                      ? `${formatFixed(Number(hwCpu.maxClockMhz) / 1000, 2)} GHz (${hwCpu.maxClockMhz} MHz)`
                      : '—'}
                  </div>
                </div>
                <div style={{ gridColumn: '1 / -1' }}>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>OPERATING SYSTEM</span>
                  <div style={{ fontWeight: 500 }}>
                    {(() => {
                      const baseOs = hwOs?.osVersion || formatOsVersion(device.os_version);
                      const buildStr = String(hwOs?.osBuild || device.os_build || '').trim();
                      if (buildStr && !baseOs.toLowerCase().includes(buildStr.toLowerCase())) {
                        return `${baseOs} (Build ${buildStr})`;
                      }
                      return baseOs;
                    })()}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>SYSTEM UPTIME</span>
                  <div>{formatUptime(hwOs?.uptimeSeconds ?? device.uptime_seconds)}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.72rem' }}>LOGGED-IN USER</span>
                  <div>{hwOs?.loggedInUser || device.logged_in_user || 'None'}</div>
                </div>
              </div>
            </div>
          </div>

          {/* Memory & DIMM Modules */}
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Activity size={18} color="var(--secondary)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Physical Memory &amp; DIMM Slots</h4>
              </div>
              <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                {ramUsedVal > 0
                  ? `${formatFixed(ramUsedVal, 1)} GB used of ${formatFixed(ramTotalVal, 1)} GB (${ramPctVal}%)`
                  : ramTotalVal > 0
                    ? `${formatFixed(ramTotalVal, 1)} GB Total Installed`
                    : 'RAM size pending'}
              </span>
            </div>
            {ramTotalVal > 0 && (
              <div style={{ width: '100%', height: '8px', background: 'rgba(148, 163, 184, 0.16)', borderRadius: '999px', overflow: 'hidden' }}>
                <div style={{ width: `${ramPctVal}%`, height: '100%', background: ramPctVal > 85 ? 'var(--accent-danger)' : 'var(--secondary)' }} />
              </div>
            )}
            {(hwMem?.modules || []).length > 0 ? (
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.78rem' }}>
                  <thead>
                    <tr style={{ textAlign: 'left', color: 'var(--text-dim)', borderBottom: '1px solid var(--glass-border)' }}>
                      <th style={{ padding: '0.4rem 0.5rem' }}>Slot</th>
                      <th style={{ padding: '0.4rem 0.5rem' }}>Capacity</th>
                      <th style={{ padding: '0.4rem 0.5rem' }}>Speed</th>
                      <th style={{ padding: '0.4rem 0.5rem' }}>Manufacturer</th>
                      <th style={{ padding: '0.4rem 0.5rem' }}>Part Number</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(hwMem?.modules || []).map((m, idx) => (
                      <tr key={`${m.slot || 'dimm'}-${idx}`} style={{ borderBottom: '1px solid rgba(148, 163, 184, 0.08)' }}>
                        <td style={{ padding: '0.45rem 0.5rem', fontFamily: 'var(--font-mono)' }}>{m.slot || `DIMM ${idx + 1}`}</td>
                        <td style={{ padding: '0.45rem 0.5rem', fontWeight: 600 }}>{m.capacityGb != null ? `${m.capacityGb} GB` : '—'}</td>
                        <td style={{ padding: '0.45rem 0.5rem' }}>{m.speedMhz ? `${m.speedMhz} MT/s` : '—'}</td>
                        <td style={{ padding: '0.45rem 0.5rem' }}>{resolveRamManufacturer(m.manufacturer, m.partNumber)}</td>
                        <td style={{ padding: '0.45rem 0.5rem', fontFamily: 'var(--font-mono)' }}>{m.partNumber || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                Per-slot DIMM metadata has not been collected yet. Click <strong>Refresh Live Telemetry &amp; Inventory</strong> above while the endpoint is online.
              </div>
            )}
          </div>

          {/* Graphics (GPU) with Collapsed Video Codec Capabilities (Windows & Linux only; hidden on macOS) */}
          <div className="glass-card" id="device-gpu-info-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Cpu size={18} color="var(--primary)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Graphics Processing Units (GPU)</h4>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                {hwGpus.length > 0 && (
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                    {hwGpus.length} detected
                  </span>
                )}
                {device.os_type !== 'macos' && hwMediaCaps?.videoEncoders?.length ? (
                  <span
                    className={`status-pill ${hwMediaCaps.online ? 'status-online' : 'status-reboot'}`}
                    style={{ fontSize: '0.66rem' }}
                  >
                    {hwMediaCaps.online ? 'Live Codec Probe' : 'Cached Codec Probe'}
                  </span>
                ) : null}
              </div>
            </div>
            {hwGpus.length === 0 ? (
              <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                No GPU telemetry collected yet. Click <strong>Refresh Live Telemetry &amp; Inventory</strong> above while the endpoint is online to inspect GPU model, driver, utilization, temperature, and VRAM.
              </div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '0.75rem' }}>
                {hwGpus.map((g, idx) => {
                  const vendorKey = String(g.vendor || '').toLowerCase();
                  const vendorLabel =
                    vendorKey === 'nvidia'
                      ? 'NVIDIA'
                      : vendorKey === 'amd'
                        ? 'AMD'
                        : vendorKey === 'intel'
                          ? 'Intel'
                          : vendorKey === 'apple'
                            ? 'Apple'
                            : '';
                  const usageVal = g.usagePct != null && Number.isFinite(Number(g.usagePct)) ? Math.min(100, Math.max(0, Number(g.usagePct))) : null;
                  const vramTotMb = g.vramMb != null && Number(g.vramMb) > 0 ? Number(g.vramMb) : null;
                  const vramUsedMb = g.vramUsedMb != null && Number(g.vramUsedMb) >= 0 ? Number(g.vramUsedMb) : null;
                  const vramPct = vramTotMb && vramUsedMb != null ? Math.min(100, Math.round((vramUsedMb / vramTotMb) * 100)) : null;
                  const sharedMb = g.sharedVramUsedMb != null && Number(g.sharedVramUsedMb) > 0 ? Number(g.sharedVramUsedMb) : null;
                  return (
                    <div
                      key={`${g.name || 'gpu'}-${idx}`}
                      style={{
                        padding: '0.7rem 0.8rem',
                        borderRadius: '8px',
                        background: 'var(--surface-panel-muted)',
                        border: '1px solid var(--glass-border)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.5rem',
                        fontSize: '0.78rem'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          {vendorLabel && (
                            <span
                              className="status-pill"
                              style={{
                                fontSize: '0.64rem',
                                padding: '0.1rem 0.42rem',
                                background:
                                  vendorKey === 'nvidia'
                                    ? 'rgba(16, 185, 129, 0.14)'
                                    : vendorKey === 'amd'
                                      ? 'rgba(239, 68, 68, 0.14)'
                                      : 'rgba(56, 189, 248, 0.14)',
                                color:
                                  vendorKey === 'nvidia'
                                    ? '#34d399'
                                    : vendorKey === 'amd'
                                      ? '#f87171'
                                      : '#38bdf8',
                                border: `1px solid ${
                                  vendorKey === 'nvidia'
                                    ? 'rgba(16, 185, 129, 0.36)'
                                    : vendorKey === 'amd'
                                      ? 'rgba(239, 68, 68, 0.36)'
                                      : 'rgba(56, 189, 248, 0.36)'
                                }`
                              }}
                            >
                              {vendorLabel}
                            </span>
                          )}
                          <strong>{g.name || 'Display Adapter'}</strong>
                        </div>
                        <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center', flexWrap: 'wrap' }}>
                          {g.cores != null && Number(g.cores) > 0 && (
                            <span style={{ fontSize: '0.69rem', color: 'var(--text-dim)' }}>{g.cores} cores</span>
                          )}
                          {g.temperatureC != null && Number.isFinite(Number(g.temperatureC)) && (
                            <span
                              className={`status-pill ${Number(g.temperatureC) >= 85 ? 'status-critical' : Number(g.temperatureC) >= 72 ? 'status-reboot' : 'status-online'}`}
                              style={{ fontSize: '0.65rem', padding: '0.08rem 0.42rem' }}
                            >
                              {Math.round(Number(g.temperatureC))}°C
                            </span>
                          )}
                        </div>
                      </div>

                      {g.driverVersion && (
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                          Driver: <code>{g.driverVersion}</code>
                        </div>
                      )}

                      {usageVal != null && (
                        <div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', marginBottom: '0.18rem' }}>
                            <span style={{ color: 'var(--text-dim)' }}>GPU Utilization</span>
                            <span style={{ fontWeight: 600 }}>{formatFixed(usageVal, 1)}%</span>
                          </div>
                          <div style={{ width: '100%', height: '6px', background: 'rgba(148, 163, 184, 0.16)', borderRadius: '999px', overflow: 'hidden' }}>
                            <div
                              style={{
                                width: `${usageVal}%`,
                                height: '100%',
                                background: usageVal > 85 ? 'var(--accent-danger)' : 'var(--primary)'
                              }}
                            />
                          </div>
                        </div>
                      )}

                      {(vramTotMb != null || vramUsedMb != null) && (
                        <div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', marginBottom: '0.18rem' }}>
                            <span style={{ color: 'var(--text-dim)' }}>Dedicated VRAM</span>
                            <span style={{ fontWeight: 600 }}>
                              {vramUsedMb != null && vramTotMb != null
                                ? `${formatFixed(vramUsedMb / 1024, 1)} / ${formatFixed(vramTotMb / 1024, 1)} GB (${vramPct}%)`
                                : vramTotMb != null
                                  ? `${formatFixed(vramTotMb / 1024, 1)} GB Total`
                                  : `${formatFixed((vramUsedMb || 0) / 1024, 1)} GB Used`}
                            </span>
                          </div>
                          {vramPct != null && (
                            <div style={{ width: '100%', height: '6px', background: 'rgba(148, 163, 184, 0.16)', borderRadius: '999px', overflow: 'hidden' }}>
                              <div
                                style={{
                                  width: `${vramPct}%`,
                                  height: '100%',
                                  background: vramPct > 88 ? 'var(--accent-danger)' : 'var(--secondary)'
                                }}
                              />
                            </div>
                          )}
                        </div>
                      )}

                      {sharedMb != null && (
                        <div style={{ fontSize: '0.69rem', color: 'var(--text-dim)' }}>
                          Shared System GPU Memory Used: {formatFixed(sharedMb / 1024, 2)} GB
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {/* Collapsed Video Encoder / Decoder Pills (Windows & Linux only; hidden on macOS) */}
            {device.os_type !== 'macos' && (
              <div
                id="gpu-collapsed-codecs"
                style={{
                  borderTop: '1px solid var(--glass-border)',
                  paddingTop: '0.7rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
                  <span style={{ fontSize: '0.72rem', fontWeight: 600, color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    Video Encode / Decode Support{hwMediaCaps?.cpuCores ? ` · ${hwMediaCaps.cpuCores} Logical Cores` : ''}
                  </span>
                  {hwMediaCaps?.probedAt && (
                    <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)' }}>
                      Probed {new Date(hwMediaCaps.probedAt).toLocaleString()}
                    </span>
                  )}
                </div>

                {(!hwMediaCaps?.videoEncoders?.length ||
                  (hwMediaCaps.cpuCores === 0 && hwMediaCaps.videoEncoders.every((e) => !e.backend))) && (
                  <div style={{ fontSize: '0.72rem', color: 'var(--accent-warning)' }}>
                    Awaiting endpoint codec probe — push an agent update or refresh live telemetry to populate encoder/decoder capabilities.
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.45rem' }}>
                  {(['h264', 'vp9', 'av1', 'jpeg'] as const).map((codec) => {
                    const codecLabel = codec === 'h264' ? 'H.264' : codec === 'vp9' ? 'VP9' : codec === 'av1' ? 'AV1' : 'JPEG';
                    const encMatches = codec === 'jpeg' ? [] : (hwMediaCaps?.videoEncoders || []).filter((e) => e.codec === codec);
                    const decMatches = codec === 'jpeg' ? [] : (hwMediaCaps?.videoDecoders || []).filter((d) => d.codec === codec);
                    const formatBackend = (raw?: string) => {
                      const b = String(raw || '').toLowerCase();
                      if (b === 'nvenc' || b.includes('nvenc')) return 'NVENC';
                      if (b === 'amf' || b.includes('amf')) return 'AMD AMF';
                      if (b === 'qsv' || b.includes('qsv')) return 'Intel QSV';
                      if (b.includes('vaapi')) return 'VA-API';
                      if (b.includes('v4l2')) return 'V4L2';
                      if (b.includes('nvdec')) return 'NVDEC';
                      if (b.includes('dxva') || b.includes('d3d11')) return 'D3D11/DXVA';
                      if (b === 'ffmpeg' || b.includes('ffmpeg')) return 'FFmpeg';
                      if (b === 'mf_sw') return 'MF';
                      if (b === 'mf_hw') return 'MF HW';
                      return raw || '';
                    };
                    return (
                      <div
                        key={codec}
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '0.4rem',
                          flexWrap: 'wrap',
                          padding: '0.42rem 0.6rem',
                          borderRadius: '8px',
                          background: 'var(--surface-panel-muted)',
                          border: '1px solid var(--glass-border)',
                          fontSize: '0.75rem'
                        }}
                      >
                        <strong style={{ color: 'var(--text-main)' }}>{codecLabel}</strong>
                        <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                          {codec === 'jpeg' ? (
                            <span className="status-pill status-online" style={{ fontSize: '0.64rem', padding: '0.08rem 0.4rem' }}>
                              Built-in
                            </span>
                          ) : (
                            <>
                              {encMatches.length > 0 ? (
                                encMatches.map((m, mi) => {
                                  const bLabel = formatBackend(m.backend);
                                  return (
                                    <span
                                      key={`${codec}-enc-${m.hw ? 'hw' : 'sw'}-${m.backend || mi}`}
                                      className={`status-pill ${m.hw ? 'status-online' : 'status-info'}`}
                                      style={{ fontSize: '0.64rem', padding: '0.08rem 0.4rem' }}
                                    >
                                      enc: {m.hw ? 'HW' : 'SW'}
                                      {bLabel ? ` · ${bLabel}` : ''}
                                    </span>
                                  );
                                })
                              ) : (
                                <span className="status-pill status-offline" style={{ fontSize: '0.64rem', padding: '0.08rem 0.4rem' }}>
                                  enc: None
                                </span>
                              )}
                              {decMatches.map((d, di) => {
                                const bLabel = formatBackend(d.backend);
                                return (
                                  <span
                                    key={`${codec}-dec-${d.hw ? 'hw' : 'sw'}-${d.backend || di}`}
                                    className={`status-pill ${d.hw ? 'status-online' : 'status-info'}`}
                                    style={{ fontSize: '0.64rem', padding: '0.08rem 0.4rem' }}
                                  >
                                    dec: {d.hw ? 'HW' : 'SW'}
                                    {bLabel && bLabel !== 'MF' && bLabel !== 'MF HW' ? ` · ${bLabel}` : ''}
                                  </span>
                                );
                              })}
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Network Interfaces & SMART Drive Telemetry */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '1.25rem' }}>
            {/* Network Interfaces */}
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <Network size={18} color="var(--accent-success)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Network Interfaces</h4>
              </div>

              {(() => {
                const pubV4 = hwNet?.publicIp || device.public_ip || '';
                const pubV6 = hwNet?.publicIpv6 || device.public_ipv6 || '';
                return (
                  <div
                    style={{
                      display: 'flex',
                      gap: '0.9rem',
                      flexWrap: 'wrap',
                      fontSize: '0.75rem',
                      padding: '0.45rem 0.65rem',
                      borderRadius: '6px',
                      background: 'rgba(148, 163, 184, 0.07)',
                      border: '1px solid var(--glass-border)'
                    }}
                  >
                    <span>
                      <span style={{ color: 'var(--text-dim)' }}>Public IPv4: </span>
                      <code style={{ fontFamily: 'var(--font-mono)' }}>{pubV4 && !pubV4.includes(':') ? pubV4 : 'Not detected'}</code>
                    </span>
                    {(pubV6 || (pubV4 && pubV4.includes(':'))) && (
                      <span>
                        <span style={{ color: 'var(--text-dim)' }}>Public IPv6: </span>
                        <code style={{ fontFamily: 'var(--font-mono)' }}>{pubV6 || pubV4}</code>
                      </span>
                    )}
                  </div>
                );
              })()}

              {(hwNet?.adapters || []).length > 0 ? (
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.75rem' }}>
                    <thead>
                      <tr style={{ textAlign: 'left', color: 'var(--text-dim)', borderBottom: '1px solid var(--glass-border)' }}>
                        <th style={{ padding: '0.35rem 0.45rem' }}>Interface</th>
                        <th style={{ padding: '0.35rem 0.45rem' }}>IPv4</th>
                        <th style={{ padding: '0.35rem 0.45rem' }}>IPv6</th>
                        <th style={{ padding: '0.35rem 0.45rem' }}>MAC</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(hwNet?.adapters || []).map((nic, idx) => (
                        <tr key={`${nic.name || nic.mac || 'nic'}-${idx}`} style={{ borderBottom: '1px solid rgba(148, 163, 184, 0.08)' }}>
                          <td style={{ padding: '0.4rem 0.45rem', fontWeight: 500 }}>{nic.name || `eth${idx}`}</td>
                          <td style={{ padding: '0.4rem 0.45rem', fontFamily: 'var(--font-mono)' }}>{nic.ipv4 || '—'}</td>
                          <td style={{ padding: '0.4rem 0.45rem', fontFamily: 'var(--font-mono)', fontSize: '0.71rem', color: 'var(--text-muted)' }}>{nic.ipv6 || '—'}</td>
                          <td style={{ padding: '0.4rem 0.45rem', fontFamily: 'var(--font-mono)' }}>{nic.mac || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                  Primary IP: <code>{hwNet?.primaryIp || device.ip_address || 'Unknown'}</code> • MAC:{' '}
                  <code>{hwNet?.primaryMac || device.mac_address || 'Unknown'}</code>
                </div>
              )}
            </div>

            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <HardDrive size={18} color="var(--accent-success)" />
                <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>
                  SMART Drive Telemetry &amp; Health ({smartDetails.length})
                </h4>
              </div>
              {smartDetails.length === 0 ? (
                <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                  Click <strong>Refresh Live Telemetry &amp; Inventory</strong> above to inspect SMART temperature, media wear, and bus counters.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', maxHeight: '340px', overflowY: 'auto' }}>
                  {smartDetails.map((sd, i) => {
                    const driveTitle = readStr(sd, 'model', 'device') || `Drive ${i + 1}`;
                    const rawHealthStr = readStr(sd, 'health', 'status') || 'Healthy';
                    const rawTempC = readNum(sd, 'temperatureC', 'tempC');
                    const tempC = rawTempC != null && rawTempC > 0 && rawTempC < 120 ? rawTempC : null;
                    const rawPoh = readNum(sd, 'powerOnHours');
                    const powerOnHours = rawPoh != null && rawPoh > 0 ? rawPoh : null;
                    const readErrs = readNum(sd, 'readErrors');
                    const writeErrs = readNum(sd, 'writeErrors');
                    const reallocSectors = readNum(sd, 'reallocatedSectors');
                    const pendingSectors = readNum(sd, 'pendingSectors');
                    const uncorrSectors = readNum(sd, 'uncorrectableSectors');
                    const sizeGb = readNum(sd, 'sizeGb');
                    const busType = readStr(sd, 'busType', 'interfaceType');
                    const mediaType = readStr(sd, 'mediaType');
                    const serial = readStr(sd, 'serialNumber', 'serial');
                    const firmware = readStr(sd, 'firmwareVersion', 'firmware');
                    const isFlashDrive =
                      /ssd|scm/i.test(mediaType) ||
                      /nvme/i.test(busType) ||
                      /ssd|nvme|sn\d{3}/i.test(driveTitle);
                    const rawWearPct = readNum(sd, 'wearPct');
                    const wearPct = isFlashDrive && rawWearPct != null && rawWearPct >= 0 && rawWearPct <= 100 ? rawWearPct : null;
                    const dataWrittenTb = readNum(sd, 'dataWrittenTb');
                    const dataReadTb = readNum(sd, 'dataReadTb');
                    const availSparePct = readNum(sd, 'availableSparePct');

                    const reportedReasons = Array.isArray(sd.healthReasons)
                      ? sd.healthReasons.map((r) => String(r || '').trim()).filter(Boolean)
                      : [];
                    const reasons: string[] = [...reportedReasons];
                    let level: 'healthy' | 'warning' | 'critical' =
                      sd.healthLevel === 'critical'
                        ? 'critical'
                        : sd.healthLevel === 'warning'
                          ? 'warning'
                          : 'healthy';
                    if (reasons.length === 0) {
                      if (/predict|fail|unhealth|crit/i.test(rawHealthStr)) {
                        level = 'critical';
                        reasons.push(/predict/i.test(rawHealthStr) ? 'SMART failure predicted' : `OS reported ${rawHealthStr}`);
                      } else if (/warn|degrad|caution/i.test(rawHealthStr)) {
                        if (level === 'healthy') level = 'warning';
                        reasons.push(`OS reported ${rawHealthStr}`);
                      }
                      if (reallocSectors != null && reallocSectors > 0) {
                        level = reallocSectors >= 10 ? 'critical' : level === 'healthy' ? 'warning' : level;
                        reasons.push(`${reallocSectors} reallocated sectors`);
                      }
                      if (pendingSectors != null && pendingSectors > 0) {
                        level = pendingSectors >= 10 ? 'critical' : level === 'healthy' ? 'warning' : level;
                        reasons.push(`${pendingSectors} pending sectors`);
                      }
                      if (uncorrSectors != null && uncorrSectors > 0) {
                        level = uncorrSectors >= 10 ? 'critical' : level === 'healthy' ? 'warning' : level;
                        reasons.push(`${uncorrSectors} uncorrectable sectors`);
                      }
                      const totalIoErr = (readErrs || 0) + (writeErrs || 0);
                      if (totalIoErr > 0) {
                        level = totalIoErr >= 50 ? 'critical' : level === 'healthy' ? 'warning' : level;
                        reasons.push(`${totalIoErr} read/write errors`);
                      }
                      if (tempC != null) {
                        const critT = isFlashDrive ? 75 : 65;
                        const warnT = isFlashDrive ? 65 : 52;
                        if (tempC >= critT) {
                          level = 'critical';
                          reasons.push(`Critical temp (${tempC}°C)`);
                        } else if (tempC >= warnT) {
                          if (level === 'healthy') level = 'warning';
                          reasons.push(`Elevated temp (${tempC}°C)`);
                        }
                      }
                      if (wearPct != null) {
                        if (wearPct >= 90) {
                          level = 'critical';
                          reasons.push(`Critical wear (${wearPct}% used)`);
                        } else if (wearPct >= 75) {
                          if (level === 'healthy') level = 'warning';
                          reasons.push(`High wear (${wearPct}% used)`);
                        }
                      }
                    }
                    const badgeLabel =
                      level === 'critical'
                        ? /predict/i.test(rawHealthStr) ? 'Critical (SMART)' : 'Critical'
                        : level === 'warning'
                          ? 'Warning'
                          : rawHealthStr;
                    const badgeColor =
                      level === 'critical'
                        ? '#f87171'
                        : level === 'warning'
                          ? '#fbbf24'
                          : 'var(--accent-success)';
                    const borderColor =
                      level === 'critical'
                        ? 'rgba(239, 68, 68, 0.42)'
                        : level === 'warning'
                          ? 'rgba(245, 158, 11, 0.38)'
                          : 'var(--glass-border)';
                    return (
                      <div
                        key={i}
                        style={{
                          padding: '0.55rem 0.7rem',
                          borderRadius: '6px',
                          background: 'var(--surface-panel-muted)',
                          border: `1px solid ${borderColor}`,
                          fontSize: '0.76rem'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontWeight: 600, gap: '0.4rem' }}>
                          <span>
                            {driveTitle}
                            {sizeGb != null && sizeGb > 0 ? (
                              <span style={{ fontWeight: 400, color: 'var(--text-dim)', marginLeft: '0.35rem' }}>
                                ({formatFixed(sizeGb, 1)} GB)
                              </span>
                            ) : null}
                          </span>
                          <span
                            className={`status-pill ${level === 'critical' ? 'status-critical' : level === 'warning' ? 'status-reboot' : 'status-online'}`}
                            style={{ fontSize: '0.65rem', padding: '0.08rem 0.44rem', color: badgeColor }}
                          >
                            {badgeLabel}
                          </span>
                        </div>
                        <div style={{ fontSize: '0.71rem', color: 'var(--text-dim)', marginTop: '0.18rem' }}>
                          {[
                            busType || null,
                            mediaType && mediaType !== 'Unspecified' && mediaType !== 'Unknown' ? mediaType : null,
                            tempC != null ? `Temp: ${tempC}°C` : null,
                            powerOnHours != null ? `${powerOnHours.toLocaleString()}h` : null,
                            readErrs != null && readErrs > 0 ? `Read Err: ${readErrs}` : null,
                            writeErrs != null && writeErrs > 0 ? `Write Err: ${writeErrs}` : null
                          ]
                            .filter(Boolean)
                            .join(' • ') || 'Reported via OS SMART provider'}
                          {wearPct != null && (
                            <span
                              title="NVMe PercentageUsed — controller estimate of TLC/QLC NAND P/E cycle endurance consumed (not simply Host TBW ÷ Warranty TBW; may be slightly higher due to write amplification and integer rounding)"
                              style={{ marginLeft: '0.35rem', color: wearPct >= 90 ? '#f87171' : wearPct >= 75 ? '#fbbf24' : 'var(--text-dim)' }}
                            >
                              {' '}• Wear Used: {wearPct}%
                            </span>
                          )}
                          {dataWrittenTb != null && dataWrittenTb > 0 && (
                            <span
                              title={dataReadTb != null && dataReadTb > 0 ? `Lifetime Host Writes: ${dataWrittenTb.toFixed(2)} TB • Host Reads: ${dataReadTb.toFixed(2)} TB` : `Lifetime Host Writes (TBW): ${dataWrittenTb.toFixed(2)} TB`}
                              style={{ marginLeft: '0.35rem', color: 'var(--text-dim)' }}
                            >
                              {' '}• TBW: {dataWrittenTb.toFixed(2)} TB
                            </span>
                          )}
                          {availSparePct != null && availSparePct >= 0 && availSparePct <= 100 && (
                            <span
                              title="NVMe controller available spare capacity remaining"
                              style={{ marginLeft: '0.35rem', color: availSparePct <= 10 ? '#f87171' : 'var(--text-dim)' }}
                            >
                              {' '}• Spare: {availSparePct}%
                            </span>
                          )}
                        </div>
                        {reasons.length > 0 && level !== 'healthy' && (
                          <div style={{ fontSize: '0.69rem', color: badgeColor, marginTop: '0.2rem', fontWeight: 500 }}>
                            {reasons.join(' • ')}
                          </div>
                        )}
                        {(serial || firmware) && (
                          <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', marginTop: '0.15rem', fontFamily: 'var(--font-mono)', display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
                            {serial && <span>S/N: {serial}</span>}
                            {firmware && <span>FW: {firmware}</span>}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* OEM Drivers */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '1.25rem' }}>
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }} id="device-oem-drivers-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  <Package size={18} color="var(--secondary)" />
                  <div>
                    <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>
                      OEM Drivers, Firmware &amp; Platform Updates ({oemDrivers.length})
                    </h4>
                    {hasValidOemPayload && (
                      <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                        Provider: <strong>{oemUpdateInfo?.toolStatus?.toolName || 'OEM CLI'}</strong> (
                        {formatUpper(oemUpdateInfo?.platform, 'generic')})
                      </div>
                    )}
                  </div>
                </div>
                {canMutate && (
                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
                    <label style={{ fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: '0.25rem', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={oemAutoInstallTool}
                        onChange={(e) => onChangeOemAutoInstallTool(e.target.checked)}
                      />
                      Auto-install CLI
                    </label>
                    <label style={{ fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: '0.25rem', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={oemIncludeBios}
                        onChange={(e) => onChangeOemIncludeBios(e.target.checked)}
                      />
                      Include BIOS
                    </label>
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem' }}
                      disabled={scanningOem || deviceStatus === 'offline'}
                      onClick={onScanOemUpdates}
                    >
                      <RotateCw size={12} className={scanningOem ? 'spin' : ''} /> {scanningOem ? 'Scanning...' : 'Scan OEM Updates'}
                    </button>
                    {oemUpdates.length > 0 && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem', color: 'var(--accent-success)' }}
                        disabled={applyingOem || deviceStatus === 'offline'}
                        onClick={onApplyOemUpdates}
                      >
                        <Download size={12} /> {applyingOem ? 'Installing...' : `Apply (${oemUpdates.length})`}
                      </button>
                    )}
                  </div>
                )}
              </div>

              {oemUpdates.length > 0 && (
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.35rem',
                    padding: '0.5rem',
                    borderRadius: '8px',
                    background: 'rgba(56,189,248,0.06)',
                    border: '1px solid rgba(56,189,248,0.2)',
                    maxHeight: '160px',
                    overflowY: 'auto'
                  }}
                >
                  <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--primary)' }}>
                    Applicable OEM Vendor Updates ({oemUpdates.length})
                  </div>
                  {oemUpdates.map((upd, idx) => (
                    <div
                      key={upd.id || idx}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        fontSize: '0.72rem',
                        gap: '0.5rem'
                      }}
                    >
                      <span>
                        <strong>{upd.name}</strong>{' '}
                        <span style={{ color: 'var(--text-dim)' }}>
                          ({upd.category} • {upd.urgency})
                        </span>
                      </span>
                      <span style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                        <code>{upd.version}</code>
                        {upd.rebootRequired && (
                          <span className="status-pill status-reboot" style={{ fontSize: '0.62rem' }}>
                            Reboot
                          </span>
                        )}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {oemDrivers.length === 0 ? (
                <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                  Click <strong>Refresh Live Telemetry &amp; Inventory</strong> above to capture hardware driver versions, or click{' '}
                  <strong>Scan OEM Updates</strong> for Dell DCU / Lenovo LSU / HP HPIA / LVFS checks.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '220px', overflowY: 'auto' }}>
                  {oemDrivers.slice(0, 40).map((drv, i) => {
                    const drvName = readStr(drv, 'device', 'name', 'deviceName') || 'Driver';
                    const drvProvider = readStr(drv, 'provider');
                    const drvVersion = readStr(drv, 'version') || '—';
                    return (
                      <div
                        key={i}
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          padding: '0.38rem 0.6rem',
                          borderRadius: '6px',
                          background: 'var(--surface-panel-muted)',
                          fontSize: '0.74rem'
                        }}
                      >
                        <div>
                          <strong>{drvName}</strong>
                          {drvProvider && <span style={{ color: 'var(--text-dim)' }}> • {drvProvider}</span>}
                        </div>
                        <code>{drvVersion}</code>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
