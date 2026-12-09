import React from 'react';
import { AlertTriangle, Check, Cpu, Laptop, Network } from 'lucide-react';
import type { HardwareHistoryItem, NetworkHistoryItem, OemWarranty } from '../../types/index.js';
import { formatVendor } from './helpers.js';

interface HistoryTabProps {
  hardwareHistory: HardwareHistoryItem[];
  networkHistory: NetworkHistoryItem[];
  warranty: OemWarranty | null;
  canMutate: boolean;
  ackingHistId: string | null;
  onAckHardwareDrift: (histId: string) => void;
}

export const HistoryTab: React.FC<HistoryTabProps> = ({
  hardwareHistory,
  networkHistory,
  warranty,
  canMutate,
  ackingHistId,
  onAckHardwareDrift
}) => {
  const mfgLower = String(warranty?.manufacturer || '').toLowerCase();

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

      {/* Network History & Rogue Drift Detection */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Network size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
                Network History &amp; Connection Drift Watchdog
              </h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Continuous tracking of SSID associations, gateway BSSID MAC addresses, and rogue corporate subnet anomalies
              </span>
            </div>
          </div>
          <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
            Subnet Drift Active
          </span>
        </div>

        {networkHistory.length === 0 ? (
          <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-dim)', fontSize: '0.85rem' }}>
            No network transition history recorded yet.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {networkHistory.map((net) => {
              const isDrift = Boolean(net.is_flagged_drift);
              return (
                <div
                  key={net.id}
                  style={{
                    background: isDrift ? 'rgba(239, 68, 68, 0.08)' : 'var(--surface-panel-muted)',
                    border: `1px solid ${isDrift ? 'rgba(239, 68, 68, 0.35)' : 'var(--glass-border)'}`,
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
                      <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>
                        {net.ssid || 'Wired Corporate Ethernet'}
                      </span>
                      {isDrift ? (
                        <span
                          className="status-pill status-isolated"
                          style={{ fontSize: '0.68rem', display: 'flex', alignItems: 'center', gap: '0.25rem' }}
                        >
                          <AlertTriangle size={11} /> Rogue Network Drift Flagged
                        </span>
                      ) : (
                        <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                          Authorized Subnet
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'flex', gap: '1rem', fontSize: '0.75rem', color: 'var(--text-dim)', flexWrap: 'wrap' }}>
                      <span>
                        Gateway IP: <code>{net.gateway_ip || 'N/A'}</code>
                      </span>
                      <span>
                        Gateway MAC: <code>{net.gateway_mac || 'N/A'}</code>
                      </span>
                      <span>
                        Subnet: <code>{net.subnet || 'N/A'}</code>
                      </span>
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', fontSize: '0.75rem', color: 'var(--text-dim)' }}>
                    <div>Connected: {new Date(net.connected_at).toLocaleString()}</div>
                    {net.disconnected_at && <div>Disconnected: {new Date(net.disconnected_at).toLocaleString()}</div>}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* OEM Vendor Catalog Updates */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Laptop size={20} color="var(--accent-warning)" />
            <div>
              <h3 style={{ fontSize: '1.15rem', fontWeight: 600, margin: 0 }}>
                OEM Vendor Catalog &amp; Driver Integrations
              </h3>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                Native orchestration for Dell Command | Update, Lenovo Commercial Vantage, and HP Image Assistant
              </span>
            </div>
          </div>
          <span className={`status-pill ${warranty?.manufacturer ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.72rem' }}>
            {warranty?.manufacturer ? `${warranty.manufacturer} Detected` : 'On-Demand Catalog'}
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1rem' }}>
          <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
            <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.3rem', color: 'var(--primary)' }}>
              Dell Command | Update (DCU)
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', lineHeight: 1.4 }}>
              {mfgLower.includes('dell')
                ? 'Dell OEM platform detected. DCU CLI catalog sync available for BIOS & chipset updates.'
                : 'Standby — auto-activates on Dell OptiPlex, Latitude, Precision, and PowerEdge hardware.'}
            </div>
          </div>

          <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
            <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.3rem', color: 'var(--primary)' }}>
              Lenovo Commercial Vantage
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', lineHeight: 1.4 }}>
              {mfgLower.includes('lenovo')
                ? 'Lenovo OEM platform detected. LSUClient / Commercial Vantage catalog aligned with policy.'
                : 'Standby — auto-activates on Lenovo ThinkPad, ThinkCentre, and ThinkSystem hardware.'}
            </div>
          </div>

          <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', padding: '1rem', borderRadius: '8px' }}>
            <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.3rem', color: 'var(--accent-success)' }}>
              HP Image Assistant (HPIA)
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', lineHeight: 1.4 }}>
              {mfgLower.includes('hp') || mfgLower.includes('hewlett')
                ? 'HP OEM platform detected. SoftPaq HPIA reference catalog matched to endpoint.'
                : 'Standby — auto-activates on HP EliteBook, ProDesk, ZBook, and ProLiant hardware.'}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
