import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Award, Check, Cpu, ExternalLink, Laptop, Network, RotateCcw, XCircle } from 'lucide-react';
import type {
  Device,
  DeviceHardwareDetails,
  HardwareHistoryItem,
  NetworkHistoryItem,
  OemWarranty
} from '../../types/index.js';
import { classifyNetworkHistory } from '../../services/api.js';
import { formatWarrantyStatus } from '../../utils/displayFormatters.js';
import {
  openWarrantyPortalWithClipboard,
  resolveDeviceWarrantyPortal
} from '../../utils/oemWarrantyPortal.js';
import { formatVendor, getErrorMessage } from './helpers.js';

interface HistoryTabProps {
  device: Device;
  hardwareDetails?: DeviceHardwareDetails | null;
  hardwareHistory: HardwareHistoryItem[];
  networkHistory: NetworkHistoryItem[];
  warranty: OemWarranty | null;
  canMutate: boolean;
  ackingHistId: string | null;
  onAckHardwareDrift: (histId: string) => void;
  onNetworkHistoryUpdated?: (item: NetworkHistoryItem) => void;
}

function formatConnectionLabel(net: NetworkHistoryItem): string {
  const connType = String(net.connection_type || '').trim().toLowerCase();
  const ssid = String(net.ssid || '').trim();
  if (connType === 'wifi' || ssid) {
    return ssid ? `Wi-Fi: ${ssid}` : 'Wi-Fi';
  }
  if (connType === 'vpn') {
    return net.interface_name ? `VPN (${net.interface_name})` : 'VPN Interface';
  }
  return 'Wired Ethernet';
}

export const HistoryTab: React.FC<HistoryTabProps> = ({
  device,
  hardwareDetails,
  hardwareHistory,
  networkHistory,
  warranty,
  canMutate,
  ackingHistId,
  onAckHardwareDrift,
  onNetworkHistoryUpdated
}) => {
  const [classifyingId, setClassifyingId] = useState<string | null>(null);
  const [networkNotice, setNetworkNotice] = useState<string | null>(null);
  const [portalFeedback, setPortalFeedback] = useState<string | null>(null);
  const portalTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (portalTimerRef.current !== null) {
        clearTimeout(portalTimerRef.current);
      }
    };
  }, []);

  const resolvedPortal = resolveDeviceWarrantyPortal(device, warranty, hardwareDetails);
  const detectedCatalogBrand =
    resolvedPortal &&
    (resolvedPortal.vendor === 'dell' || resolvedPortal.vendor === 'lenovo' || resolvedPortal.vendor === 'hp')
      ? resolvedPortal.vendor
      : null;

  const handleOpenWarrantyPortal = async () => {
    if (!resolvedPortal) return;
    const { copied } = await openWarrantyPortalWithClipboard(resolvedPortal);
    if (copied && resolvedPortal.serialInjected) {
      setPortalFeedback(`Copied S/N ${resolvedPortal.serial} & opened ${resolvedPortal.shortName} lookup (pre-filled)`);
    } else if (copied && resolvedPortal.serial) {
      setPortalFeedback(`Copied S/N ${resolvedPortal.serial} to clipboard & opened ${resolvedPortal.shortName} lookup`);
    } else if (resolvedPortal.serialInjected && resolvedPortal.serial) {
      setPortalFeedback(`Opened ${resolvedPortal.shortName} lookup with S/N ${resolvedPortal.serial}`);
    } else {
      setPortalFeedback(`Opened ${resolvedPortal.shortName} warranty lookup`);
    }
    if (portalTimerRef.current !== null) {
      clearTimeout(portalTimerRef.current);
    }
    portalTimerRef.current = setTimeout(() => {
      setPortalFeedback(null);
      portalTimerRef.current = null;
    }, 4000);
  };

  const handleClassifyNetwork = async (
    nh: NetworkHistoryItem,
    status: 'approved' | 'rejected' | 'unrated'
  ) => {
    setClassifyingId(nh.id);
    setNetworkNotice(null);
    try {
      const res = await classifyNetworkHistory(device.id, nh.id, status);
      if (res.success) {
        const updated: NetworkHistoryItem = res.item || {
          ...nh,
          approval_status: status,
          is_flagged_drift: status === 'rejected' ? 1 : 0,
          approved_at: status === 'unrated' ? null : new Date().toISOString()
        };
        onNetworkHistoryUpdated?.(updated);
      } else {
        setNetworkNotice(`⚠ ${res.error || 'Failed to update network classification.'}`);
      }
    } catch (err: unknown) {
      setNetworkNotice(`⚠ ${getErrorMessage(err, 'Failed to update network classification.')}`);
    } finally {
      setClassifyingId(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }}>
      {/* Hardware Change Audit Trail */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Cpu size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>Hardware Change History</h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Hardware component tracking &amp; delta events detected across agent inventory scans
              </span>
            </div>
          </div>
          <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
            Hardware Drift Watchdog Active
          </span>
        </div>

        {hardwareHistory.length === 0 ? (
          <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-dim)', fontSize: '0.85rem' }}>
            No hardware alterations detected since device enrollment.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {hardwareHistory.map((item) => (
              <div
                key={item.id}
                style={{
                  background: 'var(--surface-panel-muted)',
                  border: '1px solid var(--glass-border)',
                  padding: '0.85rem 1rem',
                  borderRadius: '8px',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '0.75rem'
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.2rem' }}>
                    <span className="status-pill status-reboot" style={{ fontSize: '0.68rem', textTransform: 'uppercase' }}>
                      {item.change_type}
                    </span>
                    <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{item.description}</span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', fontSize: '0.75rem', color: 'var(--text-dim)' }}>
                    <span>
                      Vendor: <strong style={{ color: 'var(--primary)' }}>{formatVendor(item.vendor_id)}</strong>
                      {item.vendor_id && ` (${item.vendor_id})`}
                    </span>
                    {item.device_id_pci && (
                      <span>
                        PCI Device: <code>{item.device_id_pci}</code>
                      </span>
                    )}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>
                    {new Date(item.timestamp).toLocaleString()}
                  </span>
                  {item.acknowledged ? (
                    <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                      ✓ Acknowledged{item.acknowledged_by ? ` (${item.acknowledged_by})` : ''}
                    </span>
                  ) : canMutate ? (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                      disabled={ackingHistId === item.id}
                      onClick={() => onAckHardwareDrift(item.id)}
                    >
                      <Check size={12} /> {ackingHistId === item.id ? 'Acknowledging...' : 'Acknowledge'}
                    </button>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Network History & Connection Classification */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Network size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
                Network History &amp; Connection Classification
              </h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Tracks interface associations, SSIDs, local/public IPs, gateway MACs, and technician approval status
              </span>
            </div>
          </div>
          <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
            Subnet Drift Active
          </span>
        </div>

        {networkNotice && (
          <div
            style={{
              padding: '0.55rem 0.85rem',
              borderRadius: '8px',
              fontSize: '0.78rem',
              background: 'rgba(239, 68, 68, 0.12)',
              border: '1px solid rgba(239, 68, 68, 0.35)',
              color: 'var(--accent-danger)'
            }}
          >
            {networkNotice}
          </div>
        )}

        {networkHistory.length === 0 ? (
          <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-dim)', fontSize: '0.85rem' }}>
            No network transition history recorded yet.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {networkHistory.map((net) => {
              const rawStatus = String(net.approval_status || '').trim().toLowerCase();
              const effectiveStatus: 'approved' | 'rejected' | 'unrated' =
                rawStatus === 'approved'
                  ? 'approved'
                  : rawStatus === 'rejected' || Boolean(net.is_flagged_drift)
                    ? 'rejected'
                    : 'unrated';
              const isRejected = effectiveStatus === 'rejected';
              const isApproved = effectiveStatus === 'approved';
              const isBusy = classifyingId === net.id;

              return (
                <div
                  key={net.id}
                  id={`network-history-${net.id}`}
                  style={{
                    background: isRejected ? 'rgba(239, 68, 68, 0.08)' : 'var(--surface-panel-muted)',
                    border: `1px solid ${isRejected ? 'rgba(239, 68, 68, 0.35)' : isApproved ? 'rgba(16, 185, 129, 0.3)' : 'var(--glass-border)'}`,
                    padding: '0.85rem 1rem',
                    borderRadius: '8px',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '0.75rem'
                  }}
                >
                  <div style={{ flex: 1, minWidth: '260px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.3rem', flexWrap: 'wrap' }}>
                      <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>
                        {formatConnectionLabel(net)}
                      </span>
                      {isApproved ? (
                        <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                          Approved / Expected
                        </span>
                      ) : isRejected ? (
                        <span
                          className="status-pill status-isolated"
                          style={{ fontSize: '0.68rem', display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}
                        >
                          <AlertTriangle size={11} /> Not Approved
                        </span>
                      ) : (
                        <span className="status-pill status-reboot" style={{ fontSize: '0.68rem' }}>
                          Unrated / New
                        </span>
                      )}
                      {net.approved_by && effectiveStatus !== 'unrated' && (
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                          by {net.approved_by}
                        </span>
                      )}
                    </div>

                    <div style={{ display: 'flex', gap: '0.95rem', fontSize: '0.75rem', color: 'var(--text-dim)', flexWrap: 'wrap' }}>
                      <span>
                        Interface: <code>{net.interface_name || '—'}</code>
                      </span>
                      <span>
                        Local IP: <code>{net.local_ip || '—'}</code>
                      </span>
                      <span>
                        Public IP: <code>{net.public_ip || '—'}</code>
                      </span>
                      <span>
                        Gateway IP: <code>{net.gateway_ip || '—'}</code>
                      </span>
                      <span>
                        Gateway MAC: <code>{net.gateway_mac || '—'}</code>
                      </span>
                      <span>
                        Subnet: <code>{net.subnet || '—'}</code>
                      </span>
                    </div>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.45rem' }}>
                    <div style={{ textAlign: 'right', fontSize: '0.74rem', color: 'var(--text-dim)' }}>
                      <div>Connected: {new Date(net.connected_at).toLocaleString()}</div>
                      {net.disconnected_at && <div>Disconnected: {new Date(net.disconnected_at).toLocaleString()}</div>}
                    </div>
                    {canMutate && (
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {effectiveStatus !== 'approved' && (
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem', color: 'var(--accent-success)' }}
                            disabled={isBusy}
                            onClick={() => void handleClassifyNetwork(net, 'approved')}
                          >
                            <Check size={11} /> Approve
                          </button>
                        )}
                        {effectiveStatus !== 'rejected' && (
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem', color: 'var(--accent-danger)' }}
                            disabled={isBusy}
                            onClick={() => void handleClassifyNetwork(net, 'rejected')}
                          >
                            <XCircle size={11} /> Not Approved
                          </button>
                        )}
                        {effectiveStatus !== 'unrated' && (
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ fontSize: '0.7rem', padding: '0.2rem 0.45rem', color: 'var(--text-muted)' }}
                            disabled={isBusy}
                            onClick={() => void handleClassifyNetwork(net, 'unrated')}
                          >
                            <RotateCcw size={11} /> Reset
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 11-Brand Warranty Status & Portal Reference */}
      {(warranty || resolvedPortal) && (
        <div className="glass-card" id="history-warranty-status-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <Award size={19} color="var(--primary)" />
              <div>
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>
                  OEM Warranty Lookup &amp; Vendor Portal
                </h3>
                <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                  {warranty?.manufacturer || device.manufacturer || resolvedPortal?.displayName || 'Hardware OEM'} · S/N:{' '}
                  <code>{warranty?.serial_number || resolvedPortal?.serial || device.serial_number || 'Unreported'}</code>
                </span>
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
              <span
                className={`status-pill ${
                  warranty?.status === 'Active'
                    ? 'status-online'
                    : !warranty || warranty.status === 'Unknown' || !warranty.status
                      ? 'status-offline'
                      : 'status-reboot'
                }`}
                style={{ fontSize: '0.7rem' }}
              >
                {formatWarrantyStatus(warranty?.status)}
              </span>
              {(warranty?.lookup_supported !== undefined || resolvedPortal) && (
                <span className="status-pill status-info" style={{ fontSize: '0.68rem' }}>
                  {(warranty?.lookup_supported ?? resolvedPortal?.lookupSupported)
                    ? 'Automated Lookup Supported'
                    : 'Portal / Manual Lookup'}
                </span>
              )}
            </div>
          </div>

          <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
            <div>
              <span>
                Service Level: <strong style={{ color: 'var(--text-main)' }}>{warranty?.service_level || 'Unknown'}</strong>
              </span>
              {warranty?.warranty_expiration && (
                <span style={{ marginLeft: '0.85rem' }}>
                  Expires: <strong style={{ color: 'var(--text-main)' }}>{warranty.warranty_expiration}</strong>
                </span>
              )}
              {!warranty && resolvedPortal && (
                <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
                  Auto-detected as {resolvedPortal.shortName}
                  {resolvedPortal.detectedVia === 'serial'
                    ? ' from serial number format'
                    : resolvedPortal.detectedVia === 'hardware'
                      ? ' from motherboard / BIOS metadata'
                      : ''}. Run <strong>Refresh OEM</strong> on the Overview tab to query or record coverage dates.
                </div>
              )}
              {warranty?.notes && (
                <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>{warranty.notes}</div>
              )}
            </div>
            {resolvedPortal && (
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.25rem' }}>
                <button
                  type="button"
                  className="btn-glass"
                  onClick={handleOpenWarrantyPortal}
                  style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  <ExternalLink size={12} /> Open {resolvedPortal.shortName} Warranty Lookup
                  {resolvedPortal.serial && (
                    <span style={{ opacity: 0.75, fontSize: '0.68rem' }}>
                      {resolvedPortal.serialInjected ? '(Pre-fills & Copies S/N)' : '(Copies S/N)'}
                    </span>
                  )}
                </button>
                {portalFeedback && (
                  <span style={{ fontSize: '0.72rem', color: 'var(--accent-success)' }}>✓ {portalFeedback}</span>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* OEM Vendor Catalog Updates — Shown ONLY when matching a supported OEM catalog brand (Dell, Lenovo, HP) */}
      {detectedCatalogBrand && (
        <div className="glass-card" id="oem-vendor-catalog-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Laptop size={20} color="var(--accent-warning)" />
              <div>
                <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
                  OEM Vendor Catalog &amp; Driver Integrations
                </h3>
                <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                  Matched hardware catalog integration for {warranty?.manufacturer || device.manufacturer || detectedCatalogBrand.toUpperCase()}
                </span>
              </div>
            </div>
            <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
              {detectedCatalogBrand === 'dell'
                ? 'Dell Detected'
                : detectedCatalogBrand === 'lenovo'
                  ? 'Lenovo Detected'
                  : 'HP Detected'}
            </span>
          </div>

          {detectedCatalogBrand === 'dell' && (
            <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
              <div style={{ fontWeight: 600, fontSize: '0.88rem', marginBottom: '0.35rem', color: 'var(--primary)' }}>
                Dell Command | Update (DCU)
              </div>
              <div style={{ fontSize: '0.79rem', color: 'var(--text-dim)', lineHeight: 1.45 }}>
                Dell OEM platform detected{device.model ? ` (${device.model})` : ''}. Dell Command | Update CLI catalog sync is supported for BIOS, firmware, and chipset updates from the Hardware Specs tab.
              </div>
            </div>
          )}

          {detectedCatalogBrand === 'lenovo' && (
            <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
              <div style={{ fontWeight: 600, fontSize: '0.88rem', marginBottom: '0.35rem', color: 'var(--primary)' }}>
                Lenovo Commercial Vantage
              </div>
              <div style={{ fontSize: '0.79rem', color: 'var(--text-dim)', lineHeight: 1.45 }}>
                Lenovo OEM platform detected{device.model ? ` (${device.model})` : ''}. LSUClient / Commercial Vantage driver &amp; UEFI catalog is aligned with this endpoint.
              </div>
            </div>
          )}

          {detectedCatalogBrand === 'hp' && (
            <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
              <div style={{ fontWeight: 600, fontSize: '0.88rem', marginBottom: '0.35rem', color: 'var(--accent-success)' }}>
                HP Image Assistant (HPIA)
              </div>
              <div style={{ fontSize: '0.79rem', color: 'var(--text-dim)', lineHeight: 1.45 }}>
                HP OEM platform detected{device.model ? ` (${device.model})` : ''}. SoftPaq HP Image Assistant reference catalog is matched to this endpoint.
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
