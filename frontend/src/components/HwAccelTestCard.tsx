import React, { useEffect, useState } from 'react';
import { Cpu, RefreshCw, CheckCircle2, AlertTriangle, ExternalLink, ChevronDown, ChevronUp } from 'lucide-react';
import { requestJson } from '../services/api/client.js';
import type { Settings } from '../types/index.js';

interface DetectedGpu {
  path: string;
  vendor: 'intel' | 'amd' | 'nvidia' | 'unknown';
  name: string;
  accessible: boolean;
  backend: 'vaapi' | 'nvenc';
}

interface EncoderTest {
  encoder: string;
  codec: 'h264' | 'vp9' | 'av1';
  backend: 'vaapi' | 'qsv' | 'nvenc' | 'software';
  vendor: string;
  availableInFfmpeg: boolean;
  tested: boolean;
  ok: boolean;
  durationMs: number;
  devicePath?: string;
  error?: string;
}

interface DecoderTest {
  codec: 'h264' | 'vp9' | 'av1';
  backend: 'vaapi' | 'qsv' | 'nvdec' | 'software';
  vendor: string;
  ok: boolean;
  devicePath?: string;
  detail?: string;
}

interface RelayCodecSupport {
  codec: 'h264' | 'vp9' | 'av1';
  liveRelay: 'passthrough';
  hwDecode: boolean;
  hwDecodeBackend: 'vaapi' | 'qsv' | 'nvdec' | null;
  hwEncode: boolean;
  hwEncodeBackend: 'vaapi' | 'qsv' | 'nvenc' | null;
  recordingPath: string;
}

interface HwAccelReport {
  checkedAt: string;
  environment: 'docker' | 'lxc' | 'bare_metal';
  ffmpegFound: boolean;
  ffmpegVersion: string | null;
  gpus: DetectedGpu[];
  encoders: EncoderTest[];
  decoders?: DecoderTest[];
  relaySupport?: RelayCodecSupport[];
  recommendedRecording: {
    encoder: string;
    codec: 'h264' | 'vp9';
    hw: boolean;
    backend: string;
    container: 'mp4' | 'webm';
    mimeType: string;
    hwDecodeCodecs?: Array<'h264' | 'vp9' | 'av1'>;
    hwDecodeBackend?: 'vaapi' | 'qsv' | 'nvdec' | null;
  };
  codecPacks?: Array<{
    platform: string;
    installed: boolean;
    filename: string;
    sizeBytes: number;
  }>;
  setupGuides: {
    bareMetalLinux: string;
    dockerCompose: string;
    proxmoxLxc: string;
  };
}

interface HwAccelTestCardProps {
  formData: Partial<Settings>;
  updateFormField: <K extends keyof Settings>(key: K, val: Settings[K]) => void;
  compact?: boolean;
}

export const HwAccelTestCard: React.FC<HwAccelTestCardProps> = ({
  formData,
  updateFormField,
  compact = false
}) => {
  const [report, setReport] = useState<HwAccelReport | null>(null);
  const [codecPacks, setCodecPacks] = useState<Array<{ platform: string; installed: boolean; filename: string; sizeBytes: number }>>([]);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showGuide, setShowGuide] = useState(false);

  useEffect(() => {
    let active = true;
    requestJson<{
      success?: boolean;
      report?: HwAccelReport | null;
      codecPacks?: Array<{ platform: string; installed: boolean; filename: string; sizeBytes: number }>;
    }>('/media/hw-accel/status', {
      suppressAuthEvent: true
    })
      .then((res) => {
        if (!active) return;
        if (res?.report) setReport(res.report);
        if (Array.isArray(res?.codecPacks)) setCodecPacks(res.codecPacks);
        else if (Array.isArray(res?.report?.codecPacks)) setCodecPacks(res.report.codecPacks);
      })
      .catch(() => {
        // Ignore initial status failure
      });
    return () => {
      active = false;
    };
  }, []);

  const runProbe = async () => {
    setTesting(true);
    setError(null);
    try {
      const res = await requestJson<{ success?: boolean; report?: HwAccelReport; error?: string }>(
        '/media/hw-accel/test',
        {
          method: 'POST',
          body: JSON.stringify({}),
          returnErrorPayload: true
        }
      );
      if (res?.report) {
        setReport(res.report);
        if (Array.isArray(res.report.codecPacks)) setCodecPacks(res.report.codecPacks);
        if (!res.report.gpus.some((g) => g.accessible)) {
          setShowGuide(true);
        }
      } else {
        setError(res?.error || 'Hardware acceleration probe failed.');
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to probe hardware acceleration.');
    } finally {
      setTesting(false);
    }
  };

  const hwEncoders = (report?.encoders || []).filter((e) => e.backend !== 'software');
  const anyHwOk = hwEncoders.some((e) => e.ok);

  return (
    <div
      id="hw-accel-test-card"
      style={{
        padding: compact ? '0.85rem' : '1rem',
        borderRadius: '10px',
        background: 'rgba(15, 23, 42, 0.35)',
        border: '1px solid var(--glass-border)',
        display: 'flex',
        flexDirection: 'column',
        gap: '0.85rem'
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
          <Cpu size={17} style={{ color: anyHwOk ? 'var(--accent-success)' : 'var(--primary)' }} />
          <div>
            <div style={{ fontSize: '0.88rem', fontWeight: 600, color: 'var(--text-main)' }}>
              Hardware Acceleration &amp; Adaptive Video Codecs (Optional)
            </div>
            <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>
              Auto-negotiates H.264, VP9, and AV1 (with Intel, AMD &amp; NVIDIA GPU offload where available).
            </div>
          </div>
        </div>
        <button
          type="button"
          className="btn-glass"
          style={{ fontSize: '0.75rem', padding: '0.32rem 0.72rem' }}
          disabled={testing}
          onClick={() => void runProbe()}
          id="test-hw-accel-btn"
        >
          <RefreshCw size={13} className={testing ? 'animate-spin' : undefined} />
          <span>{testing ? 'Probing GPU...' : 'Test Hardware Acceleration'}</span>
        </button>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.85rem' }}>
        <div className="form-group" style={{ marginBottom: 0 }}>
          <label className="form-label" style={{ fontSize: '0.74rem' }}>Server Recording Hardware Mode</label>
          <select
            className="glass-select"
            id="hw-accel-mode-select"
            value={String(formData.media_hw_accel_mode || 'auto')}
            onChange={(e) =>
              updateFormField(
                'media_hw_accel_mode',
                e.target.value as 'auto' | 'disabled' | 'vaapi' | 'nvenc' | 'qsv'
              )
            }
          >
            <option value="auto">Auto-Detect GPU (VA-API / NVENC / QSV)</option>
            <option value="vaapi">Force VA-API (Intel &amp; AMD)</option>
            <option value="nvenc">Force NVIDIA NVENC</option>
            <option value="qsv">Force Intel Quick Sync (QSV)</option>
            <option value="disabled">Disabled (Software CPU Only)</option>
          </select>
        </div>
        <div className="form-group" style={{ marginBottom: 0 }}>
          <label className="form-label" style={{ fontSize: '0.74rem' }}>Default Remote Stream Codec</label>
          <select
            className="glass-select"
            id="preferred-codec-select"
            value={
              (formData.h264_streaming_enabled ?? 1)
                ? String(formData.media_preferred_codec || 'auto')
                : 'jpeg'
            }
            onChange={(e) => {
              const val = e.target.value as 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg';
              updateFormField('media_preferred_codec', val);
              updateFormField('h264_streaming_enabled', val === 'jpeg' ? 0 : 1);
            }}
          >
            <option value="auto">Auto (Network Adaptive: H.264 / VP9 / AV1)</option>
            <option value="h264">Prefer H.264 (Lowest Latency)</option>
            <option value="vp9">Prefer VP9 (Royalty-Free, Crisp Text)</option>
            <option value="av1">Prefer AV1 (Lowest Bandwidth)</option>
            <option value="jpeg">Force JPEG Frames</option>
          </select>
        </div>
      </div>

      {error && (
        <div style={{ fontSize: '0.76rem', color: 'var(--accent-danger)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
          <AlertTriangle size={14} /> {error}
        </div>
      )}

      {report && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem', fontSize: '0.75rem' }}>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <span className={`status-pill ${anyHwOk ? 'status-online' : 'status-offline'}`} style={{ fontSize: '0.68rem' }}>
              {anyHwOk ? 'GPU HW Encode Ready' : 'Software CPU Fallback Active'}
            </span>
            <span style={{ color: 'var(--text-muted)' }}>
              Env: <strong style={{ color: 'var(--text-main)' }}>{report.environment.replace('_', ' ')}</strong>
            </span>
            <span style={{ color: 'var(--text-muted)' }}>
              Active Recording Encoder:{' '}
              <code style={{ color: 'var(--text-main)' }}>
                {report.recommendedRecording.encoder} ({report.recommendedRecording.container})
              </code>
            </span>
          </div>

          {report.gpus.length > 0 ? (
            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
              {report.gpus.map((g) => (
                <span
                  key={g.path}
                  className={`status-pill ${g.accessible ? 'status-online' : 'status-reboot'}`}
                  style={{ fontSize: '0.68rem' }}
                  title={`${g.path} (${g.backend})`}
                >
                  {g.name} {g.accessible ? '• Accessible' : '• No Permission'}
                </span>
              ))}
            </div>
          ) : (
            <div style={{ color: 'var(--text-muted)' }}>
              No GPU render node (<code>/dev/dri/renderD*</code> or <code>/dev/nvidia0</code>) detected inside this {report.environment.replace('_', ' ')}. Live streaming still works as zero-transcode relay, and recordings fall back safely to CPU encoding.
            </div>
          )}

          {report.relaySupport && report.relaySupport.length > 0 && (
            <div
              id="server-relay-codec-matrix"
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
                gap: '0.45rem'
              }}
            >
              {report.relaySupport.map((rs) => {
                const label = rs.codec === 'h264' ? 'H.264' : rs.codec.toUpperCase();
                return (
                  <div
                    key={rs.codec}
                    style={{
                      padding: '0.5rem 0.65rem',
                      borderRadius: '8px',
                      background: 'var(--surface-panel-muted)',
                      border: '1px solid var(--glass-border)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.32rem'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.35rem' }}>
                      <strong style={{ fontSize: '0.76rem', color: 'var(--text-main)' }}>{label}</strong>
                      <span className="status-pill status-online" style={{ fontSize: '0.62rem', padding: '0.08rem 0.4rem' }}>
                        Live: Passthrough
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                      <span
                        className={`status-pill ${rs.hwDecode ? 'status-online' : 'status-offline'}`}
                        style={{ fontSize: '0.62rem', padding: '0.08rem 0.4rem' }}
                      >
                        Decode: {rs.hwDecode && rs.hwDecodeBackend ? rs.hwDecodeBackend.toUpperCase() : 'CPU'}
                      </span>
                      <span
                        className={`status-pill ${rs.hwEncode ? 'status-online' : rs.hwDecode ? 'status-info' : 'status-offline'}`}
                        style={{ fontSize: '0.62rem', padding: '0.08rem 0.4rem' }}
                      >
                        Encode:{' '}
                        {rs.hwEncode && rs.hwEncodeBackend
                          ? rs.hwEncodeBackend.toUpperCase()
                          : rs.hwDecode
                            ? 'Decode-only'
                            : 'CPU'}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.65rem', color: 'var(--text-dim)' }} title={rs.recordingPath}>
                      Rec: {rs.recordingPath}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {hwEncoders.some((e) => e.tested) && (
            <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
              {hwEncoders
                .filter((e) => e.tested)
                .map((e) => (
                  <span
                    key={e.encoder}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.25rem',
                      padding: '0.15rem 0.45rem',
                      borderRadius: '6px',
                      border: `1px solid ${e.ok ? 'rgba(16, 185, 129, 0.35)' : 'rgba(239, 68, 68, 0.25)'}`,
                      background: e.ok ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.08)',
                      color: e.ok ? 'var(--accent-success)' : 'var(--text-muted)',
                      fontSize: '0.69rem'
                    }}
                    title={e.error || `Verified in ${e.durationMs}ms`}
                  >
                    {e.ok ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />}
                    {e.encoder}
                    {e.ok ? ` (${e.durationMs}ms)` : ''}
                  </span>
                ))}
            </div>
          )}
        </div>
      )}

      {((codecPacks.length > 0 ? codecPacks : report?.codecPacks) || []).length > 0 && (
        <div
          id="optional-codec-packs-section"
          style={{
            padding: '0.6rem 0.75rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.42rem',
            fontSize: '0.73rem'
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
            <strong style={{ color: 'var(--text-main)' }}>Optional Endpoint Codec Packs (Software VP9 / AV1)</strong>
            <span style={{ color: 'var(--text-dim)', fontSize: '0.68rem' }}>
              Place binary at <code>data/codec-packs/&lt;platform&gt;/ffmpeg[.exe]</code>
            </span>
          </div>
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            {((codecPacks.length > 0 ? codecPacks : report?.codecPacks) || []).map((cp) => (
              <span
                key={cp.platform}
                className={`status-pill ${cp.installed ? 'status-online' : 'status-offline'}`}
                style={{ fontSize: '0.66rem', padding: '0.1rem 0.5rem' }}
                title={cp.installed ? `${cp.filename} (${Math.round(cp.sizeBytes / 1024 / 1024)} MB)` : `Missing ${cp.platform}/${cp.filename}`}
              >
                {cp.platform}: {cp.installed ? 'Installed' : 'Not Installed'}
              </span>
            ))}
          </div>
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
        <button
          type="button"
          className="btn-glass"
          style={{ fontSize: '0.72rem', padding: '0.24rem 0.58rem' }}
          onClick={() => setShowGuide((v) => !v)}
        >
          {showGuide ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          <span>{showGuide ? 'Hide' : 'Show'} Linux / Docker / Proxmox LXC GPU Guide</span>
        </button>
        <a
          href="https://github.com/TylerHats/Vitrine-RMM/wiki/Native-WSS-Agents-and-Remote-Control#hardware-acceleration--adaptive-codecs"
          target="_blank"
          rel="noopener noreferrer"
          style={{ fontSize: '0.72rem', color: 'var(--primary)', display: 'inline-flex', alignItems: 'center', gap: '0.25rem', textDecoration: 'underline' }}
        >
          Full Codec &amp; GPU Wiki Guide <ExternalLink size={11} />
        </a>
      </div>

      {showGuide && (
        <pre
          style={{
            margin: 0,
            padding: '0.75rem',
            borderRadius: '8px',
            background: 'var(--surface-code-bg)',
            border: '1px solid var(--glass-border)',
            fontSize: '0.71rem',
            fontFamily: 'var(--font-mono)',
            overflowX: 'auto',
            whiteSpace: 'pre-wrap'
          }}
        >
          {report?.environment === 'docker'
            ? report.setupGuides.dockerCompose
            : report?.environment === 'lxc'
              ? report.setupGuides.proxmoxLxc
              : report?.setupGuides.bareMetalLinux ||
                `# Intel iGPU / Arc: sudo apt install -y intel-media-va-driver vainfo
# AMD Radeon / Ryzen iGPU: sudo apt install -y mesa-va-drivers vainfo
# NVIDIA: install vendor driver + libnvidia-encode1
# Permissions: sudo usermod -aG render,video vitrine && sudo systemctl restart vitrine-rmm`}
        </pre>
      )}
    </div>
  );
};
