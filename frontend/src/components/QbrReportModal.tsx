import React, { useState, useEffect } from 'react';
import { FileText, Printer, CheckCircle2, Shield, AlertTriangle, X, Download, Mail, Trash2 } from 'lucide-react';
import {
  fetchQbrReport,
  getQbrPdfDownloadUrl,
  fetchQbrSchedules,
  createQbrSchedule,
  deleteQbrSchedule,
  sendQbrEmailNow
} from '../services/api.js';
import { Tenant } from '../types/index.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';

interface QbrReportData {
  tenantName?: string;
  tenant_name?: string;
  quarter: string;
  reportDate: string;
  fleetHealthScore: number;
  totalManagedEndpoints: number;
  endpointAvailability: string;
  patchCompliance: string;
  encryptionCompliance: string;
  edrProtectionRate: string;
  quarantinedEndpoints: number;
  remediationsAutomated: number;
  ticketsSynchronized: number;
  cisCompliancePct?: number | null;
  cisScannedDevices?: number;
}

interface QbrScheduleItem {
  id: string;
  frequency: string;
  tenant_name?: string;
  recipients_csv: string;
}

interface QbrReportModalProps {
  brandLogoUrl?: string;
  tenants?: Tenant[];
  initialTenantId?: string;
  onClose: () => void;
}

export const QbrReportModal: React.FC<QbrReportModalProps> = ({
  brandLogoUrl,
  tenants = [],
  initialTenantId = 'all',
  onClose
}) => {
  const [selectedTenantId, setSelectedTenantId] = useState(initialTenantId);
  const [data, setData] = useState<QbrReportData | null>(null);
  const [settledTenantId, setSettledTenantId] = useState<string | null>(null);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [showEmailPanel, setShowEmailPanel] = useState(false);
  const [schedules, setSchedules] = useState<QbrScheduleItem[]>([]);
  const [recipientsCsv, setRecipientsCsv] = useState('');
  const [frequency, setFrequency] = useState<'weekly' | 'monthly' | 'quarterly'>('monthly');
  const [sendingEmail, setSendingEmail] = useState(false);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [qbrNotice, setQbrNotice] = useState<string | null>(null);
  const loading = settledTenantId !== selectedTenantId;

  useEffect(() => {
    let active = true;
    fetchQbrReport(selectedTenantId)
      .then((res) => {
        if (active) setData(res as unknown as QbrReportData);
      })
      .catch((err: unknown) => {
        if (active) {
          setData(null);
          setQbrNotice(`⚠ Unable to load QBR report: ${err instanceof Error ? err.message : 'Unknown error'}`);
        }
      })
      .finally(() => {
        if (active) setSettledTenantId(selectedTenantId);
      });
    return () => {
      active = false;
    };
  }, [selectedTenantId]);

  useEffect(() => {
    if (!showEmailPanel) return;
    fetchQbrSchedules()
      .then((rows) => setSchedules(rows as unknown as QbrScheduleItem[]))
      .catch(() => setSchedules([]));
  }, [showEmailPanel]);

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadPdf = async () => {
    setDownloadingPdf(true);
    setQbrNotice(null);
    try {
      const url = getQbrPdfDownloadUrl(selectedTenantId);
      const res = await fetch(url, { credentials: 'include' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = `vitrine-qbr-${selectedTenantId === 'all' ? 'fleet' : selectedTenantId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 60_000);
    } catch (err: unknown) {
      setQbrNotice(`⚠ PDF generation failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setDownloadingPdf(false);
    }
  };

  const handleSendEmailNow = async () => {
    if (!recipientsCsv.trim()) return;
    setSendingEmail(true);
    setQbrNotice(null);
    try {
      const res = await sendQbrEmailNow({
        tenant_id: selectedTenantId === 'all' ? undefined : selectedTenantId,
        recipients: recipientsCsv.trim()
      });
      if (!res.success) {
        setQbrNotice(`⚠ ${res.error || 'Failed to email the client report PDF.'}`);
      } else if (res.sentCount === 0) {
        setQbrNotice('⚠ No valid recipient email addresses accepted — verify SMTP recipients.');
      } else {
        setQbrNotice(`✓ Client report PDF emailed to ${res.sentCount ?? 1} recipient(s).`);
      }
    } catch (err: unknown) {
      setQbrNotice(`⚠ ${err instanceof Error ? err.message : 'Failed to email the client report PDF.'}`);
    } finally {
      setSendingEmail(false);
    }
  };

  const handleCreateSchedule = async () => {
    if (!recipientsCsv.trim()) return;
    setSavingSchedule(true);
    setQbrNotice(null);
    try {
      const res = await createQbrSchedule({
        tenant_id: selectedTenantId === 'all' ? undefined : selectedTenantId,
        recipients_csv: recipientsCsv.trim(),
        frequency
      });
      if (res.success) {
        setQbrNotice(`✓ Scheduled ${frequency} client report delivery.`);
        const updated = await fetchQbrSchedules().catch(() => []);
        setSchedules(updated as unknown as QbrScheduleItem[]);
      } else {
        setQbrNotice(`⚠ ${res.error || 'Failed to save schedule.'}`);
      }
    } catch (err: unknown) {
      setQbrNotice(`⚠ ${err instanceof Error ? err.message : 'Failed to save schedule.'}`);
    } finally {
      setSavingSchedule(false);
    }
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const resolvedTenantLabel = data?.tenantName || data?.tenant_name || 'All Managed Clients';

  return (
    <div className="modal-backdrop" id="qbr-modal" onClick={onClose}>
      <div
        className="glass-modal glass-modal-lg"
        role="dialog"
        aria-modal="true"
        aria-label="Executive Fleet Health and QBR Report Generator"
        style={{ maxHeight: '92vh' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header" style={{ gap: '0.75rem', alignItems: 'center' }}>
          <div className="modal-title" style={{ minWidth: 0, flex: '1 1 220px' }}>
            <FileText size={20} style={{ color: 'var(--primary)', flexShrink: 0 }} />
            <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
              Executive Fleet Health &amp; QBR Report Generator
            </span>
          </div>
          <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center', flexWrap: 'wrap', flexShrink: 0 }}>
            {tenants.length > 0 && (
              <select
                className="glass-select"
                value={selectedTenantId}
                onChange={(e) => setSelectedTenantId(e.target.value)}
                style={{ width: 'auto', minWidth: '140px', maxWidth: '190px', padding: '0.4rem 0.6rem', fontSize: '0.78rem' }}
              >
                <option value="all">All Managed Clients</option>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            )}
            <button className="btn-glass" style={{ whiteSpace: 'nowrap' }} onClick={() => setShowEmailPanel((v) => !v)} id="qbr-email-toggle-btn">
              <Mail size={15} /> Email &amp; Schedule
            </button>
            <button className="btn-glass btn-primary" style={{ whiteSpace: 'nowrap' }} onClick={handleDownloadPdf} disabled={downloadingPdf} id="download-qbr-pdf-btn">
              <Download size={15} /> {downloadingPdf ? 'Rendering PDF...' : 'Download Branded PDF'}
            </button>
            <button className="btn-glass" style={{ whiteSpace: 'nowrap' }} onClick={handlePrint} id="print-qbr-btn">
              <Printer size={15} /> Print
            </button>
          </div>
          <button className="btn-glass btn-icon" style={{ flexShrink: 0 }} onClick={onClose} id="close-qbr-btn" aria-label="Close QBR modal">
            <X size={18} />
          </button>
        </div>

        {qbrNotice && (
          <div
            className="no-print"
            style={{
              padding: '0.6rem 2rem',
              borderBottom: '1px solid var(--glass-border)',
              background: 'var(--surface-panel-muted)',
              fontSize: '0.8rem',
              color: qbrNotice.startsWith('✓') ? 'var(--accent-success)' : 'var(--accent-danger)'
            }}
          >
            {qbrNotice}
          </div>
        )}

        {showEmailPanel && (
          <div className="no-print" style={{ padding: '1rem 2rem', borderBottom: '1px solid var(--glass-border)', background: 'var(--surface-panel-muted)', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap', alignItems: 'end' }}>
              <div style={{ flex: 2, minWidth: '220px' }}>
                <label className="form-label">Recipient Email(s) (comma-separated)</label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="cto@client.com, account-mgr@msp.com"
                  value={recipientsCsv}
                  onChange={(e) => setRecipientsCsv(e.target.value)}
                />
              </div>
              <div style={{ minWidth: '130px' }}>
                <label className="form-label">Schedule Cadence</label>
                <select className="glass-select" value={frequency} onChange={(e) => setFrequency(e.target.value as 'weekly' | 'monthly' | 'quarterly')}>
                  <option value="weekly">Weekly</option>
                  <option value="monthly">Monthly</option>
                  <option value="quarterly">Quarterly</option>
                </select>
              </div>
              <button type="button" className="btn-glass" disabled={sendingEmail || !recipientsCsv.trim()} onClick={handleSendEmailNow}>
                <Mail size={14} /> {sendingEmail ? 'Sending...' : 'Email Now'}
              </button>
              <button type="button" className="btn-glass btn-primary" disabled={savingSchedule || !recipientsCsv.trim()} onClick={handleCreateSchedule}>
                {savingSchedule ? 'Saving...' : 'Save Schedule'}
              </button>
            </div>
            {schedules.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
                {schedules.map((sch) => (
                  <span key={sch.id} className="status-pill" style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.72rem', background: 'rgba(56,189,248,0.12)', border: '1px solid rgba(56,189,248,0.3)', color: 'var(--primary)' }}>
                    <strong>{String(sch.frequency).toUpperCase()}</strong> • {sch.tenant_name || 'All Clients'} → {sch.recipients_csv}
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const res = await deleteQbrSchedule(sch.id);
                          if (res?.success === false) {
                            setQbrNotice('⚠ Failed to delete the report schedule.');
                            return;
                          }
                          setSchedules((prev) => prev.filter((x) => x.id !== sch.id));
                        } catch (err: unknown) {
                          setQbrNotice(`⚠ ${err instanceof Error ? err.message : 'Failed to delete schedule.'}`);
                        }
                      }}
                      style={{ background: 'none', border: 'none', color: 'var(--accent-danger)', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                      title="Delete schedule"
                      aria-label="Delete QBR schedule"
                    >
                      <Trash2 size={12} />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="modal-body" style={{ padding: '2rem' }}>
          {loading ? (
            <div style={{ textAlign: 'center', padding: '3rem' }}>Building the client report...</div>
          ) : data ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--glass-border)', paddingBottom: '1.5rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                  <img src={sanitizeSafeUrl(brandLogoUrl) || '/branding/logo.png'} alt="Brand Logo" style={{ width: '56px', height: '56px', objectFit: 'contain' }} />
                  <div>
                    <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem' }}>
                      Quarterly Executive Business Review
                    </h2>
                    <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      Scope: <strong>{resolvedTenantLabel}</strong> ({data.totalManagedEndpoints} Managed Endpoint{data.totalManagedEndpoints === 1 ? '' : 's'})
                    </span>
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '0.9rem', fontWeight: 600 }}>{data.quarter}</div>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>Generated: {data.reportDate}</div>
                </div>
              </div>

              <div
                style={{
                  background: 'linear-gradient(135deg, rgba(0, 242, 254, 0.15) 0%, rgba(127, 0, 255, 0.15) 100%)',
                  border: '1px solid rgba(0, 242, 254, 0.3)',
                  borderRadius: '16px',
                  padding: '1.75rem',
                  display: 'flex',
                  justifyContent: 'space-around',
                  alignItems: 'center',
                  textAlign: 'center',
                  flexWrap: 'wrap',
                  gap: '1rem'
                }}
              >
                <div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '0.35rem' }}>FLEET HEALTH INDEX</div>
                  <div style={{ fontSize: '2.5rem', fontWeight: 800, color: 'var(--primary)', fontFamily: 'var(--font-heading)' }}>
                    {data.fleetHealthScore} / 100
                  </div>
                </div>
                <div style={{ width: '1px', height: '60px', background: 'var(--glass-border)' }} />
                <div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '0.35rem' }}>ENDPOINT AVAILABILITY</div>
                  <div style={{ fontSize: '2rem', fontWeight: 700, color: 'var(--accent-success)' }}>{data.endpointAvailability}</div>
                </div>
                <div style={{ width: '1px', height: '60px', background: 'var(--glass-border)' }} />
                <div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '0.35rem' }}>PATCH COMPLIANCE</div>
                  <div style={{ fontSize: '2rem', fontWeight: 700, color: 'var(--primary)' }}>{data.patchCompliance}</div>
                </div>
              </div>

              <div className="grid-3" style={{ gap: '1.25rem' }}>
                <div className="glass-card" style={{ padding: '1.25rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.65rem' }}>
                    <Shield size={18} style={{ color: 'var(--accent-success)' }} />
                    <span style={{ fontWeight: 600, fontSize: '0.9rem' }}>Disk Encryption (BitLocker)</span>
                  </div>
                  <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--accent-success)' }}>{data.encryptionCompliance}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
                    Key escrow encrypted in Vitrine vault
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '1.25rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.65rem' }}>
                    <CheckCircle2 size={18} color="var(--primary)" />
                    <span style={{ fontWeight: 600, fontSize: '0.9rem' }}>EDR Protection Rate</span>
                  </div>
                  <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--primary)' }}>{data.edrProtectionRate}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
                    {data.quarantinedEndpoints} isolated endpoint{data.quarantinedEndpoints === 1 ? '' : 's'}
                  </div>
                </div>

                <div className="glass-card" style={{ padding: '1.25rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.65rem' }}>
                    <AlertTriangle size={18} style={{ color: 'var(--accent-warning)' }} />
                    <span style={{ fontWeight: 600, fontSize: '0.9rem' }}>Automated Remediations</span>
                  </div>
                  <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--accent-warning)' }}>{data.remediationsAutomated}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
                    {data.ticketsSynchronized} support ticket{data.ticketsSynchronized === 1 ? '' : 's'} synchronized
                  </div>
                </div>

                {data.cisCompliancePct !== null && data.cisCompliancePct !== undefined && (
                  <div className="glass-card" style={{ padding: '1.25rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.65rem' }}>
                      <Shield size={18} style={{ color: 'var(--primary)' }} />
                      <span style={{ fontWeight: 600, fontSize: '0.9rem' }}>CIS Level 1 Benchmark</span>
                    </div>
                    <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--primary)' }}>
                      {data.cisCompliancePct}%
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)', marginTop: '0.25rem' }}>
                      {data.cisScannedDevices || 0} audited endpoint{(data.cisScannedDevices || 0) === 1 ? '' : 's'}
                    </div>
                  </div>
                )}
              </div>

              <div className="glass-card">
                <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.75rem' }}>Executive Summary &amp; Live Fleet Posture</h3>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: 1.6 }}>
                  {data.totalManagedEndpoints === 0 ? (
                    <>No active endpoints are currently enrolled under <strong>{resolvedTenantLabel}</strong>. Deploy endpoint agents to begin tracking live compliance metrics.</>
                  ) : (
                    <>
                      During <strong>{data.quarter}</strong>, <strong>{data.tenantName || data.tenant_name || 'the managed fleet'}</strong> ({data.totalManagedEndpoints} active endpoint{data.totalManagedEndpoints === 1 ? '' : 's'}) achieved a composite health index of <strong>{data.fleetHealthScore}/100</strong> with <strong>{data.endpointAvailability}</strong> live connectivity and <strong>{data.patchCompliance}</strong> OS/application patch compliance. Disk encryption coverage stands at <strong>{data.encryptionCompliance}</strong> with recovery keys stored securely in the encrypted recovery vault, endpoint protection is active across <strong>{data.edrProtectionRate}</strong> of endpoints, and automated monitoring executed <strong>{data.remediationsAutomated}</strong> remediation runbook{data.remediationsAutomated === 1 ? '' : 's'}.
                    </>
                  )}
                </p>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: '3rem' }}>Unable to build the client report.</div>
          )}
        </div>
      </div>
    </div>
  );
};
