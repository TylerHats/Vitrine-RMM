import React, { useState } from 'react';
import {
  AlertTriangle,
  Edit3,
  Globe,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Trash2,
  Video
} from 'lucide-react';
import type { MeshDiscoveryResult, MeshServer, Settings } from '../../types/index.js';
import {
  applyLocalMeshCentralConfig,
  createMeshServer,
  deleteMeshServer,
  generateMeshCentralLoginToken,
  importFromMeshServer,
  runLiveTestSign,
  syncMeshCentral,
  testCodeSigningPipeline,
  testDiscoverMeshServer,
  updateMeshServer,
  updateSettings
} from '../../services/api.js';
import { ReverseProxySelfTestPanel } from '../../components/ReverseProxySelfTestPanel.js';
import { SigningApiGuideBox } from '../../components/SigningApiGuideBox.js';
import { TlsCertPinningSection } from '../../components/TlsCertPinningSection.js';
import {
  extractApiError,
  getErrorMessage,
  isErrorMessage,
  isMfaRequiredResponse,
  normalizeInstallerDownloadRole,
  parseMeshTokenPair
} from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { AgentsSigningProxyTabProps } from './types.js';

export const AgentsSigningProxyTab: React.FC<AgentsSigningProxyTabProps> = ({
  formData,
  dirtyFields,
  updateFormField,
  updateFormFields,
  applyPersistedPatch,
  localMesh,
  meshServers,
  meshTokenHasSaved,
  savedMeshTokenValue,
  refreshResources,
  requestConfirm,
  requestMfaRetry
}) => {
  const [testingSigning, setTestingSigning] = useState(false);
  const [liveTestingSign, setLiveTestingSign] = useState(false);
  const [signingTestMsg, setSigningTestMsg] = useState<string | null>(null);
  const [signingTestError, setSigningTestError] = useState(false);

  const parsedToken = parseMeshTokenPair(formData.meshcentral_api_token);
  const [draftMeshUser, setDraftMeshUser] = useState<string | null>(null);
  const [draftMeshPass, setDraftMeshPass] = useState<string | null>(null);
  const [combinedTokenOverride, setCombinedTokenOverride] = useState<boolean | null>(null);

  const isTokenDirty = dirtyFields.has('meshcentral_api_token');
  const meshTokenUser = isTokenDirty && draftMeshUser !== null ? draftMeshUser : parsedToken.user;
  const meshTokenPass = isTokenDirty && draftMeshPass !== null ? draftMeshPass : parsedToken.pass;
  const useCombinedTokenMode = combinedTokenOverride ?? parsedToken.isCombinedOnly;

  const [showAutoTokenGen, setShowAutoTokenGen] = useState(false);
  const [autoMs2User, setAutoMs2User] = useState('admin');
  const [autoMs2Pass, setAutoMs2Pass] = useState('');
  const [autoMs2Totp, setAutoMs2Totp] = useState('');
  const [autoMs2TotpRequired, setAutoMs2TotpRequired] = useState(false);
  const [generatingToken, setGeneratingToken] = useState(false);
  const [autoTokenMsg, setAutoTokenMsg] = useState<string | null>(null);
  const [autoTokenIsError, setAutoTokenIsError] = useState(false);

  const [optAllowFramingOverride, setOptAllowFramingOverride] = useState<boolean | null>(null);
  const [optDisableAgentUpdateOverride, setOptDisableAgentUpdateOverride] = useState<boolean | null>(null);
  const optAllowFraming = optAllowFramingOverride ?? !(localMesh?.detected && localMesh.allowFraming === true);
  const optDisableAgentUpdate =
    optDisableAgentUpdateOverride ?? !(localMesh?.detected && localMesh.disableAgentUpdate === true);

  const [applyingLocalCfg, setApplyingLocalCfg] = useState(false);
  const [localCfgMsg, setLocalCfgMsg] = useState<string | null>(null);
  const [localCfgIsError, setLocalCfgIsError] = useState(false);

  const [syncingMesh, setSyncingMesh] = useState(false);
  const [meshSyncResult, setMeshSyncResult] = useState<string | null>(null);
  const [newMeshName, setNewMeshName] = useState('');
  const [newMeshUrl, setNewMeshUrl] = useState('');
  const [newMeshToken, setNewMeshToken] = useState('');
  const [editingMeshId, setEditingMeshId] = useState<string | null>(null);
  const [editMeshName, setEditMeshName] = useState('');
  const [editMeshUrl, setEditMeshUrl] = useState('');
  const [editMeshToken, setEditMeshToken] = useState('');
  const [editMeshAutoPush, setEditMeshAutoPush] = useState(true);
  const [discoveringServerId, setDiscoveringServerId] = useState<string | null>(null);
  const [discoveryPreview, setDiscoveryPreview] = useState<(MeshDiscoveryResult & { serverId?: string }) | null>(null);
  const [importingServerId, setImportingServerId] = useState<string | null>(null);

  const handleTestSigningSettings = async () => {
    setTestingSigning(true);
    setSigningTestMsg(null);
    setSigningTestError(false);
    try {
      const res = await testCodeSigningPipeline(formData.code_signing_url);
      if (res.success) {
        setSigningTestError(false);
        setSigningTestMsg(`✓ Verified Signing Endpoint (${res.hsmStatus || 'Ready'}) • ${res.ms2AutoUpdateProtection || 'Connected'}`);
      } else {
        setSigningTestError(true);
        setSigningTestMsg(`Signing check failed: ${res.error || res.hsmStatus || 'Unreachable'}`);
      }
    } catch (err: unknown) {
      setSigningTestError(true);
      setSigningTestMsg(`Signing check failed: ${getErrorMessage(err, 'Unreachable')}`);
    } finally {
      setTestingSigning(false);
    }
  };

  const handleLiveTestSign = async () => {
    setLiveTestingSign(true);
    setSigningTestMsg(null);
    setSigningTestError(false);
    try {
      const codeSigningPatch: Partial<Settings> = {
        code_signing_enabled: formData.code_signing_enabled ?? 1,
        code_signing_url: formData.code_signing_url,
        code_signing_api_key: formData.code_signing_api_key,
        code_signing_auth_mode: formData.code_signing_auth_mode,
        code_signing_custom_header: formData.code_signing_custom_header,
        code_signing_timeout_ms: formData.code_signing_timeout_ms,
        code_signing_allow_self_signed: formData.code_signing_allow_self_signed
      };
      const saveRes = await updateSettings(codeSigningPatch);
      if (saveRes.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Save Code Signing Settings & Run Test Sign',
          secretType: 'system_settings',
          onVerified: () => handleLiveTestSign()
        });
        return;
      }
      if (!saveRes.success) {
        setSigningTestError(true);
        setSigningTestMsg(`Failed to save code signing config: ${saveRes.error || 'Unknown error'}`);
        return;
      }
      applyPersistedPatch(codeSigningPatch, saveRes.settings);

      const res = await runLiveTestSign();
      if (isMfaRequiredResponse(res)) {
        requestMfaRetry({
          title: 'Step-Up MFA: Run Live Code Signing Probe',
          secretType: 'code_signing_test',
          onVerified: () => handleLiveTestSign()
        });
        return;
      }
      if (res.success) {
        setSigningTestError(false);
        setSigningTestMsg(`✓ ${res.detail}`);
      } else {
        setSigningTestError(true);
        setSigningTestMsg(res.error || res.detail || 'Live test sign failed.');
      }
    } catch (err: unknown) {
      setSigningTestError(true);
      setSigningTestMsg(`Live test sign failed: ${getErrorMessage(err)}`);
    } finally {
      setLiveTestingSign(false);
    }
  };

  const syncTwoFieldMeshToken = (nextUser: string, nextPass: string) => {
    const trimmedUser = nextUser.trim();
    if (trimmedUser && nextPass) {
      updateFormField('meshcentral_api_token', `${trimmedUser}:${nextPass}`);
    } else if (!trimmedUser && !nextPass && meshTokenHasSaved) {
      updateFormField('meshcentral_api_token', savedMeshTokenValue || '');
    } else {
      updateFormField('meshcentral_api_token', '');
    }
  };

  const handleAutoGenerateMeshToken = async () => {
    const targetUrl = String(formData.meshcentral_url || localMesh?.detectedUrl || '').trim();
    if (!targetUrl || !autoMs2User.trim() || !autoMs2Pass) {
      setAutoTokenIsError(true);
      setAutoTokenMsg('Enter MeshCentral Server URL, admin username, and password.');
      return;
    }
    setGeneratingToken(true);
    setAutoTokenMsg(null);
    setAutoTokenIsError(false);
    try {
      const res = await generateMeshCentralLoginToken({
        url: targetUrl,
        username: autoMs2User.trim(),
        password: autoMs2Pass,
        totp: autoMs2Totp.trim() || undefined,
        tokenName: 'Vitrine RMM',
        allowSelfSigned: Boolean(formData.meshcentral_allow_self_signed)
      });
      if (!res.success || !res.tokenUser || !res.tokenPass) {
        setAutoTokenIsError(true);
        setAutoTokenMsg(res.error || 'Unable to generate MeshCentral Login Token.');
        if (res.totpRequired) setAutoMs2TotpRequired(true);
        return;
      }
      setCombinedTokenOverride(false);
      setDraftMeshUser(res.tokenUser);
      setDraftMeshPass(res.tokenPass);
      const combined = res.combinedToken || `${res.tokenUser}:${res.tokenPass}`;
      updateFormFields({
        meshcentral_url: formData.meshcentral_url || targetUrl,
        meshcentral_api_token: combined
      });
      setAutoMs2Pass('');
      setAutoMs2Totp('');
      setAutoMs2TotpRequired(false);
      setAutoTokenIsError(false);
      setAutoTokenMsg('✓ Generated persistent Login Token and populated fields above. Click "Save All Settings" to store it in the vault.');
    } catch (err: unknown) {
      setAutoTokenIsError(true);
      setAutoTokenMsg(getErrorMessage(err, 'Failed to generate MeshCentral Login Token.'));
    } finally {
      setGeneratingToken(false);
    }
  };

  const handleApplyLocalMeshConfig = async () => {
    setApplyingLocalCfg(true);
    setLocalCfgMsg(null);
    setLocalCfgIsError(false);
    try {
      const res = await applyLocalMeshCentralConfig({
        allowFraming: optAllowFraming,
        disableAgentUpdate: optDisableAgentUpdate
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Verify Identity: Update Local MeshCentral Configuration',
          secretType: 'system_settings',
          onVerified: () => handleApplyLocalMeshConfig()
        });
        return;
      }
      if (!res.success) {
        setLocalCfgIsError(true);
        setLocalCfgMsg(res.error || 'Failed to update local MeshCentral configuration.');
        return;
      }
      setLocalCfgIsError(false);
      setLocalCfgMsg(`✓ Updated ${res.configPath} (backup: ${res.backupPath}). ${res.restartHint || ''}`);
      await refreshResources(['localMesh']);
    } catch (err: unknown) {
      setLocalCfgIsError(true);
      setLocalCfgMsg(getErrorMessage(err, 'Failed to update local MeshCentral configuration.'));
    } finally {
      setApplyingLocalCfg(false);
    }
  };

  const handleSyncMesh = async () => {
    setSyncingMesh(true);
    setMeshSyncResult(null);
    try {
      const res = await syncMeshCentral();
      if (res.success) {
        const importedCount = res.imported ?? 0;
        const updatedCount = res.updated ?? 0;
        const conflictsCount = (res.conflicts || []).length;
        setMeshSyncResult(
          `Sync Completed: ${importedCount} group(s) imported as Clients, ${updatedCount} client(s) updated. ${
            conflictsCount > 0
              ? `${conflictsCount} conflict alert(s) posted to Notifications.`
              : 'All group memberships matched.'
          }`
        );
        await refreshResources(['meshServers', 'tenants']);
      } else {
        setMeshSyncResult('Sync encountered an issue: ' + (res.message || 'Check connection settings'));
      }
    } catch {
      setMeshSyncResult('Sync failed. Please verify MeshCentral URL and API token.');
    } finally {
      setSyncingMesh(false);
    }
  };

  const handleAddMeshServer = async () => {
    setMeshSyncResult(null);
    if (!newMeshName.trim() || !newMeshUrl.trim()) {
      setMeshSyncResult('Error: Instance label and MeshCentral URL are required.');
      return;
    }
    try {
      const res = await createMeshServer({
        name: newMeshName.trim(),
        url: newMeshUrl.trim(),
        api_token: newMeshToken.trim(),
        auto_push_companion: 1
      });
      if (!res.success) {
        setMeshSyncResult(`Failed to add MeshCentral instance: ${res.error || 'Unknown error'}`);
        return;
      }
      setNewMeshName('');
      setNewMeshUrl('');
      setNewMeshToken('');
      setMeshSyncResult('✓ MeshCentral instance added.');
      await refreshResources(['meshServers']);
    } catch (err: unknown) {
      setMeshSyncResult(`Failed to add MeshCentral instance: ${getErrorMessage(err)}`);
    }
  };

  const handleSaveMeshServerEdit = async (id: string) => {
    setMeshSyncResult(null);
    try {
      const res = await updateMeshServer(id, {
        name: editMeshName.trim(),
        url: editMeshUrl.trim(),
        api_token: editMeshToken.trim() || undefined,
        auto_push_companion: editMeshAutoPush ? 1 : 0
      });
      if (!res.success) {
        setMeshSyncResult(`Failed to update MeshCentral instance: ${extractApiError(res)}`);
        return;
      }
      setEditingMeshId(null);
      setEditMeshToken('');
      setMeshSyncResult('✓ Updated MeshCentral instance configuration.');
      await refreshResources(['meshServers']);
    } catch (err: unknown) {
      setMeshSyncResult(`Failed to update MeshCentral instance: ${getErrorMessage(err)}`);
    }
  };

  const handleDeleteMeshServer = (srv: MeshServer) => {
    requestConfirm({
      title: `Remove Federated MeshCentral "${srv.name}"`,
      description: `Remove federated MeshCentral instance "${srv.name}" (${srv.url})?`,
      confirmLabel: 'Remove Instance',
      variant: 'danger',
      onConfirm: async () => {
        setMeshSyncResult(null);
        try {
          const res = await deleteMeshServer(srv.id);
          if (!res.success) {
            setMeshSyncResult(`Failed to remove MeshCentral instance: ${extractApiError(res)}`);
            return;
          }
          setMeshSyncResult(`✓ Removed federated MeshCentral instance "${srv.name}".`);
          await refreshResources(['meshServers']);
        } catch (err: unknown) {
          setMeshSyncResult(`Failed to remove MeshCentral instance: ${getErrorMessage(err)}`);
        }
      }
    });
  };

  const handleDiscoverMesh = async (server: MeshServer) => {
    setDiscoveringServerId(server.id);
    try {
      const res = await testDiscoverMeshServer({
        server_id: server.id,
        url: server.url,
        api_token: server.api_token
      });
      setDiscoveryPreview({ ...res, serverId: server.id });
    } catch (err: unknown) {
      setMeshSyncResult(`MeshCentral discovery failed: ${getErrorMessage(err)}`);
    } finally {
      setDiscoveringServerId(null);
    }
  };

  const handleImportDiscoveredMesh = async (serverId?: string) => {
    if (!discoveryPreview) return;
    setImportingServerId(serverId || 'primary');
    try {
      const res = await importFromMeshServer({
        mesh_server_id: serverId,
        import_new_groups: true,
        auto_deploy_companion: true,
        enforce_laps_on_import: true,
        lock_signed_binary_updates: true
      });
      if (res.success) {
        setMeshSyncResult(`✓ ${res.message}`);
        setDiscoveryPreview(null);
        await refreshResources(['meshServers', 'tenants']);
      } else {
        setMeshSyncResult(`Failed to import MeshCentral fleet: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setMeshSyncResult(`Failed to import MeshCentral fleet: ${getErrorMessage(err)}`);
    } finally {
      setImportingServerId(null);
    }
  };

  return (
    <>
      <SectionHeader
        title="4. Code Signing, Session Recording & Remote Engine Integration"
        subtitle="Configure automated code signing, session recording retention, installer policies, and connected remote engine instances."
        accentColor="var(--primary)"
      />

      {/* Code Signing API Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <KeyRound size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>Code Signing API &amp; Package Integrity</h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.15rem 0 0 0' }}>
                Automates EV/OV Authenticode signing of agent binaries, installers, tray apps, and PowerShell scripts.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.78rem' }}
              onClick={handleTestSigningSettings}
              disabled={testingSigning || liveTestingSign}
            >
              <Shield size={14} /> {testingSigning ? 'Testing Endpoint...' : 'Test Signing API'}
            </button>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.78rem' }}
              onClick={handleLiveTestSign}
              disabled={liveTestingSign || testingSigning}
            >
              <KeyRound size={14} /> {liveTestingSign ? 'Signing Probe...' : 'Run Live Test Sign'}
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div className="form-group">
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.88rem', fontWeight: 600, color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={(formData.code_signing_enabled ?? 0) !== 0}
                onChange={(e) => updateFormField('code_signing_enabled', e.target.checked ? 1 : 0)}
              />
              <span>Enable Automated Code Signing Pipeline</span>
            </label>
          </div>

          {signingTestMsg && (
            <div
              style={{
                padding: '0.65rem 0.9rem',
                borderRadius: '8px',
                fontSize: '0.78rem',
                background: signingTestError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${signingTestError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: signingTestError ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {signingTestMsg}
            </div>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.85fr 1fr', gap: '1rem' }}>
            <div className="form-group">
              <label className="form-label">Code Signing Webhook / API URL</label>
              <input
                type="text"
                className="glass-input"
                placeholder="http://10.10.10.20:5000 or https://signer.internal/sign"
                value={formData.code_signing_url ?? ''}
                onChange={(e) => updateFormField('code_signing_url', e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Authentication Mode</label>
              <select
                className="glass-select"
                value={formData.code_signing_auth_mode || 'none'}
                onChange={(e) =>
                  updateFormField('code_signing_auth_mode', e.target.value as Settings['code_signing_auth_mode'])
                }
              >
                <option value="none">None (Trusted LAN)</option>
                <option value="bearer">Bearer Token</option>
                <option value="x_api_key">X-API-Key Header</option>
                <option value="custom_header">Custom Header</option>
              </select>
            </div>
            <div className="form-group">
              <label className="form-label">Code Signing API Key (Vaulted)</label>
              <input
                type="password"
                className="glass-input"
                placeholder={formData.code_signing_auth_mode === 'none' ? 'Unauthenticated LAN mode' : '••••••••••••••••'}
                disabled={formData.code_signing_auth_mode === 'none'}
                value={formData.code_signing_api_key ?? ''}
                onChange={(e) => updateFormField('code_signing_api_key', e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem', alignItems: 'end' }}>
            {formData.code_signing_auth_mode === 'custom_header' && (
              <div className="form-group">
                <label className="form-label">Custom Auth Header Name</label>
                <input
                  type="text"
                  className="glass-input"
                  value={formData.code_signing_custom_header || 'X-API-Key'}
                  onChange={(e) => updateFormField('code_signing_custom_header', e.target.value)}
                />
              </div>
            )}
            <div className="form-group">
              <label className="form-label">Request Timeout (ms)</label>
              <input
                type="number"
                className="glass-input"
                min={3000}
                max={180000}
                value={formData.code_signing_timeout_ms ?? 30000}
                onChange={(e) => updateFormField('code_signing_timeout_ms', Number(e.target.value) || 30000)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Strict Authenticode Signature Gate</label>
              <select
                className="glass-select"
                value={(formData.code_signing_strict_verify ?? 1) !== 0 ? 'strict' : 'permissive'}
                onChange={(e) => updateFormField('code_signing_strict_verify', e.target.value === 'strict' ? 1 : 0)}
              >
                <option value="strict">Enforce Valid Authenticode Before Deploy</option>
                <option value="permissive">Allow Unsigned Fallback When Unconfigured</option>
              </select>
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', paddingBottom: '0.45rem' }}>
              <input
                type="checkbox"
                checked={Boolean(formData.code_signing_allow_self_signed)}
                onChange={(e) => updateFormField('code_signing_allow_self_signed', e.target.checked ? 1 : 0)}
              />
              <span>Allow Self-Signed TLS on Signer</span>
            </label>
          </div>

          <div style={{ background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', padding: '0.85rem 1rem', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-dim)' }}>SIGNING TARGET SCOPE &amp; AUTO RE-SIGN</span>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.75rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_agents ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_agents', e.target.checked ? 1 : 0)}
                />
                <span>Native Agent Binaries &amp; EXEs</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_scripts ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_scripts', e.target.checked ? 1 : 0)}
                />
                <span>PowerShell (.ps1) Runbooks</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_auto_resign_on_update ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_auto_resign_on_update', e.target.checked ? 1 : 0)}
                />
                <span>Auto Re-Sign Agent Files on Server Update</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={(formData.code_signing_sign_ms2_binary ?? 1) !== 0}
                  onChange={(e) => updateFormField('code_signing_sign_ms2_binary', e.target.checked ? 1 : 0)}
                />
                <span>Companion Tray &amp; Legacy MeshCentral Payloads</span>
              </label>
            </div>
          </div>

          <SigningApiGuideBox />
        </div>
      </div>

      {/* Reverse Proxy Self-Test & Diagnostics Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1rem' }}>
          <Globe size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>Reverse Proxy &amp; WebSocket Self-Test Diagnostics</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.15rem 0 0 0' }}>
              Verify reverse proxy WebSocket upgrades, binary upload size limits, unbuffered streaming downloads, and long-lived stream timeouts.
            </p>
          </div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '0.85rem' }}>
          <div className="form-group">
            <label className="form-label">TLS Mode</label>
            <select
              className="glass-select"
              value={formData.tls_mode || 'reverse_proxy'}
              onChange={(e) => updateFormField('tls_mode', e.target.value as Settings['tls_mode'])}
            >
              <option value="reverse_proxy">External Reverse Proxy Handles TLS</option>
              <option value="letsencrypt">External Let&apos;s Encrypt / ACME</option>
              <option value="self_signed">Direct LAN / Self-Signed TLS</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label">Reverse Proxy Type</label>
            <select
              className="glass-select"
              value={formData.reverse_proxy_type || 'nginx'}
              onChange={(e) => updateFormField('reverse_proxy_type', e.target.value as Settings['reverse_proxy_type'])}
            >
              <option value="nginx">Nginx / Nginx Proxy Manager</option>
              <option value="caddy">Caddy v2</option>
              <option value="traefik">Traefik v3</option>
              <option value="cloudflare">Cloudflare Tunnel</option>
            </select>
          </div>
        </div>
        <div style={{ marginBottom: '0.85rem' }}>
          <TlsCertPinningSection
            enabled={Boolean(formData.tls_cert_pin_enabled)}
            primaryPin={String(formData.tls_cert_pin_sha256 || '')}
            backupPin={String(formData.tls_cert_pin_backup_sha256 || '')}
            tlsMode={formData.tls_mode}
            targetHint={formData.custom_domain || window.location.host}
            onChange={(patch) => updateFormFields(patch)}
          />
        </div>
        <ReverseProxySelfTestPanel
          tlsMode={formData.tls_mode}
          proxyType={formData.reverse_proxy_type}
          customDomain={formData.custom_domain}
          quickSupportDomain={formData.quicksupport_custom_domain}
        />
      </div>

      {/* Session Recording & Agent Installer Enforcement */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1.25rem' }}>
          <Video size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Compliance Recording, Installer Locks &amp; Maintenance Safety</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Configure remote session recording, PSA ticket enforcement for installers, and automatic maintenance window expiry.
            </p>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '1rem', marginBottom: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Automatic Session Recording</label>
            <select
              className="glass-select"
              value={formData.session_recording_enabled ? 'enabled' : 'disabled'}
              onChange={(e) => updateFormField('session_recording_enabled', e.target.value === 'enabled' ? 1 : 0)}
            >
              <option value="enabled">Enabled (Record all remote sessions)</option>
              <option value="disabled">Disabled (Manual trigger only)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Retention Policy (Days)</label>
            <select
              className="glass-select"
              value={formData.session_recording_retention_days ?? 90}
              onChange={(e) => updateFormField('session_recording_retention_days', parseInt(e.target.value, 10))}
            >
              <option value={30}>30 Days (Standard)</option>
              <option value={90}>90 Days (HIPAA / SOC2 Recommended)</option>
              <option value={180}>180 Days (Extended)</option>
              <option value={365}>365 Days (1 Year Compliance Archive)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Encoding Quality</label>
            <select
              className="glass-select"
              value={formData.session_recording_quality ?? '720p_balanced'}
              onChange={(e) => updateFormField('session_recording_quality', e.target.value)}
            >
              <option value="1080p_high">1080p 60fps (High Quality)</option>
              <option value="720p_balanced">720p 30fps Standard (Recommended)</option>
              <option value="480p_compact">480p Compact</option>
            </select>
          </div>
        </div>

        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '0.55rem',
            padding: '0.75rem 0.95rem',
            marginBottom: '1rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)'
          }}
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.15rem', alignItems: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={(formData.session_recording_visual_indicator ?? 1) !== 0}
                onChange={(e) => updateFormField('session_recording_visual_indicator', e.target.checked ? 1 : 0)}
              />
              <span>Show visual REC indicator during recorded sessions</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', fontSize: '0.82rem', color: 'var(--text-main)' }}>
              <input
                type="checkbox"
                checked={Boolean(formData.session_recording_stealth_for_techs)}
                onChange={(e) => updateFormField('session_recording_stealth_for_techs', e.target.checked ? 1 : 0)}
              />
              <span>Hide recording controls &amp; indicator from technicians (Admin Stealth Recording)</span>
            </label>
          </div>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
            Even when Automatic Session Recording is off (Manual trigger only), technicians can start, pause, or stop ad-hoc session recordings in the remote view unless Stealth Mode hides technician controls.
          </span>
          <div
            style={{
              fontSize: '0.74rem',
              color: 'var(--text-muted)',
              padding: '0.5rem 0.7rem',
              borderRadius: '6px',
              background: 'rgba(245, 158, 11, 0.08)',
              border: '1px solid rgba(245, 158, 11, 0.25)'
            }}
          >
            <strong>Relay &amp; Bandwidth Note:</strong> Server-side session recording processes relayed remote screen media through the Vitrine server. In any future direct P2P WebRTC mode, enabling server-side recording would force sessions through the server relay — increasing server bandwidth usage and adding a relay hop.
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
          <div className="form-group">
            <label className="form-label">H.264 Low-Latency Streaming (WSS + WebCodecs)</label>
            <select
              className="glass-select"
              value={(formData.h264_streaming_enabled ?? 1) ? 'enabled' : 'disabled'}
              onChange={(e) => updateFormField('h264_streaming_enabled', e.target.value === 'enabled' ? 1 : 0)}
              id="h264-streaming-select"
            >
              <option value="enabled">Enabled (Auto-negotiate H.264, fallback to JPEG)</option>
              <option value="disabled">Disabled (Force JPEG frames for all viewers)</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label">Minimum Role to Download Installers</label>
            <select
              className="glass-select"
              value={normalizeInstallerDownloadRole(formData.installer_download_role)}
              onChange={(e) =>
                updateFormField('installer_download_role', normalizeInstallerDownloadRole(e.target.value))
              }
            >
              <option value="technician">Technician+ (All Staff)</option>
              <option value="super_admin">MSP Super Admin Only</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Require PSA Ticket # for Installer</label>
            <select
              className="glass-select"
              value={formData.installer_require_ticket ? 'required' : 'optional'}
              onChange={(e) => updateFormField('installer_require_ticket', e.target.value === 'required' ? 1 : 0)}
            >
              <option value="optional">Optional (Direct Download Allowed)</option>
              <option value="required">Strictly Enforced (Valid PSA Ticket #)</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Auto-Clear Maintenance After</label>
            <select
              className="glass-select"
              value={formData.maintenance_auto_clear_hours ?? 24}
              onChange={(e) => updateFormField('maintenance_auto_clear_hours', parseInt(e.target.value, 10))}
            >
              <option value={12}>12 Hours Online</option>
              <option value={24}>24 Hours Online (Default)</option>
              <option value={48}>48 Hours Online</option>
              <option value={72}>72 Hours Online</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Console Session Idle Timeout (Min)</label>
            <input
              type="number"
              min={5}
              className="glass-input"
              placeholder="30"
              value={
                formData.session_idle_timeout_min !== undefined
                  ? formData.session_idle_timeout_min
                  : dirtyFields.has('session_idle_timeout_min')
                    ? ''
                    : 30
              }
              onChange={(e) => {
                const raw = e.target.value.trim();
                updateFormField(
                  'session_idle_timeout_min',
                  raw === '' ? undefined : Number.isFinite(Number(raw)) ? parseInt(raw, 10) : undefined
                );
              }}
            />
          </div>
        </div>
      </div>

      {/* MeshCentral Bi-Directional Sync Card */}
      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Shield size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
                MeshCentral Sync &amp; Multi-Instance Federation
              </h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.2rem 0 0 0' }}>
                {localMesh?.detected
                  ? `Local MeshCentral installation detected (${localMesh.serviceName || localMesh.installDir})`
                  : 'Two-way sync between MeshCentral device groups and Vitrine client organizations'}
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass"
              onClick={() => setShowAutoTokenGen((v) => !v)}
              style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem' }}
            >
              <KeyRound size={14} />
              <span>{showAutoTokenGen ? 'Hide Token Generator' : 'Auto-Generate Login Token'}</span>
            </button>
            <button
              type="button"
              className="btn-glass"
              onClick={handleSyncMesh}
              disabled={syncingMesh}
              style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem' }}
            >
              <RefreshCw size={14} className={syncingMesh ? 'spin' : ''} />
              <span>{syncingMesh ? 'Syncing with MeshCentral...' : 'Synchronize MeshCentral Now'}</span>
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: useCombinedTokenMode ? '1.3fr 1fr' : '1.3fr 1fr 1fr', gap: '1rem', marginBottom: '0.65rem' }}>
          <div className="form-group">
            <label className="form-label">Primary MeshCentral Server URL</label>
            <input
              type="text"
              className="glass-input"
              placeholder={localMesh?.detectedUrl || 'https://mesh.yourdomain.com'}
              value={formData.meshcentral_url ?? ''}
              onChange={(e) => updateFormField('meshcentral_url', e.target.value)}
            />
          </div>

          {!useCombinedTokenMode ? (
            <>
              <div className="form-group">
                <label className="form-label">Login Token Username</label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder={meshTokenHasSaved ? 'Saved (leave blank to keep)' : 'Token Username (or admin)'}
                  value={meshTokenUser}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val.trim().startsWith('~t:')) {
                      const parsed = parseMeshTokenPair(val);
                      if (parsed.pass) {
                        setDraftMeshUser(parsed.user);
                        setDraftMeshPass(parsed.pass);
                        syncTwoFieldMeshToken(parsed.user, parsed.pass);
                        return;
                      }
                    }
                    setDraftMeshUser(val);
                    syncTwoFieldMeshToken(val, meshTokenPass);
                  }}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Login Token Password</label>
                <input
                  type="password"
                  className="glass-input"
                  placeholder={meshTokenHasSaved ? '•••••••••••• (leave blank to keep)' : 'Token Password'}
                  value={meshTokenPass}
                  onChange={(e) => {
                    const val = e.target.value;
                    setDraftMeshPass(val);
                    syncTwoFieldMeshToken(meshTokenUser, val);
                  }}
                />
              </div>
            </>
          ) : (
            <div className="form-group">
              <label className="form-label">Single-Line Login Token</label>
              <input
                type="password"
                className="glass-input"
                placeholder="~t:TokenUser:TokenPass or base64,base64"
                value={formData.meshcentral_api_token ?? ''}
                onChange={(e) => updateFormField('meshcentral_api_token', e.target.value)}
              />
            </div>
          )}
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1rem', fontSize: '0.74rem', color: 'var(--text-muted)' }}>
          <span>
            <button
              type="button"
              onClick={() => setCombinedTokenOverride(!useCombinedTokenMode)}
              style={{
                background: 'none',
                border: 'none',
                padding: 0,
                color: 'var(--primary)',
                cursor: 'pointer',
                textDecoration: 'underline',
                fontSize: '0.74rem',
                marginRight: '0.75rem'
              }}
            >
              {useCombinedTokenMode ? 'Use two-field Token Username + Password' : 'Enter raw base64 / combined token string'}
            </button>
            2FA accounts: use <strong>My Account → Login Tokens</strong> in MeshCentral or click <strong>Auto-Generate Login Token</strong>.
          </span>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer', color: 'var(--text-main)' }}>
            <input
              type="checkbox"
              checked={Boolean(formData.meshcentral_allow_self_signed)}
              onChange={(e) => updateFormField('meshcentral_allow_self_signed', e.target.checked ? 1 : 0)}
            />
            <span>Allow self-signed TLS certificate</span>
          </label>
        </div>

        {showAutoTokenGen && (
          <div style={{ background: 'var(--surface-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.9rem 1rem', marginBottom: '1rem', display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
            <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
              Mint a permanent 2FA-safe <code>Vitrine RMM</code> Login Token directly from your MeshCentral server (credentials are used once over WebSocket and immediately discarded):
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 0.8fr auto', gap: '0.6rem', alignItems: 'end' }}>
              <div className="form-group">
                <label className="form-label" style={{ fontSize: '0.72rem' }}>MS2 Admin Username</label>
                <input type="text" className="glass-input" value={autoMs2User} onChange={(e) => setAutoMs2User(e.target.value)} />
              </div>
              <div className="form-group">
                <label className="form-label" style={{ fontSize: '0.72rem' }}>MS2 Admin Password</label>
                <input type="password" className="glass-input" placeholder="Not stored" value={autoMs2Pass} onChange={(e) => setAutoMs2Pass(e.target.value)} />
              </div>
              <div className="form-group">
                <label className="form-label" style={{ fontSize: '0.72rem', color: autoMs2TotpRequired ? 'var(--accent-warning)' : undefined }}>
                  {autoMs2TotpRequired ? '2FA TOTP Required' : '2FA Code (optional)'}
                </label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="123456"
                  value={autoMs2Totp}
                  onChange={(e) => setAutoMs2Totp(e.target.value)}
                  style={autoMs2TotpRequired ? { borderColor: 'var(--accent-warning)' } : undefined}
                />
              </div>
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={generatingToken}
                onClick={handleAutoGenerateMeshToken}
                style={{ height: '38px', fontSize: '0.76rem', whiteSpace: 'nowrap' }}
              >
                <KeyRound size={14} />
                <span>{generatingToken ? 'Generating...' : 'Generate Token'}</span>
              </button>
            </div>
            {autoTokenMsg && (
              <div style={{ fontSize: '0.76rem', color: autoTokenIsError ? 'var(--accent-danger)' : 'var(--accent-success)', fontWeight: 600 }}>
                {autoTokenMsg}
              </div>
            )}
          </div>
        )}

        {localMesh?.detected && localMesh.configPath && (
          <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.85rem 1rem', marginBottom: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>
              Local MeshCentral Config Options (<code>{localMesh.configPath}</code>)
            </div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              Current: <code>allowFraming</code> = <strong>{String(localMesh.allowFraming ?? 'unset')}</strong> •{' '}
              <code>disableAgentUpdate</code> = <strong>{String(localMesh.disableAgentUpdate ?? 'unset')}</strong>
            </div>
            {localMesh.configJsonValid && localMesh.configWritable ? (
              <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap', fontSize: '0.76rem' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={optAllowFraming}
                    onChange={(e) => setOptAllowFramingOverride(e.target.checked)}
                  />
                  <span>Set <code>&quot;allowFraming&quot;: true</code></span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={optDisableAgentUpdate}
                    onChange={(e) => setOptDisableAgentUpdateOverride(e.target.checked)}
                  />
                  <span>Set <code>&quot;disableAgentUpdate&quot;: true</code></span>
                </label>
                <button
                  type="button"
                  className="btn-glass"
                  disabled={applyingLocalCfg || (!optAllowFraming && !optDisableAgentUpdate)}
                  onClick={handleApplyLocalMeshConfig}
                  style={{ fontSize: '0.74rem', padding: '0.3rem 0.65rem' }}
                >
                  {applyingLocalCfg ? 'Applying...' : 'Backup & Apply to config.json'}
                </button>
                {localCfgMsg && (
                  <span style={{ fontSize: '0.74rem', color: localCfgIsError ? 'var(--accent-danger)' : 'var(--accent-success)', fontWeight: 600 }}>
                    {localCfgMsg}
                  </span>
                )}
              </div>
            ) : (
              <div style={{ fontSize: '0.73rem', color: 'var(--accent-warning)' }}>
                config.json is read-only or contains non-standard comments; edit manually under <code>&quot;settings&quot;</code> if desired.
              </div>
            )}
          </div>
        )}

        <div style={{ background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.85rem' }}>
            <input
              type="checkbox"
              checked={Boolean(formData.mesh_sync_enabled)}
              onChange={(e) => updateFormField('mesh_sync_enabled', e.target.checked ? 1 : 0)}
            />
            <span style={{ fontWeight: 600 }}>Enable Continuous Bi-Directional Group &amp; Client Sync</span>
          </label>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem' }}>
            <div className="form-group">
              <label className="form-label">Client Deletion Policy (Vitrine Side)</label>
              <select
                className="glass-select"
                value={formData.mesh_client_delete_action ?? 'move_to_unassigned'}
                onChange={(e) => updateFormField('mesh_client_delete_action', e.target.value)}
              >
                <option value="move_to_unassigned">Move endpoints to Unassigned holding group (Safe - Recommended)</option>
                <option value="uninstall">Mass uninstall Vitrine &amp; MeshCentral agents from endpoints</option>
              </select>
            </div>

            <div className="form-group">
              <label className="form-label">External MeshCentral Group Deletion Action</label>
              <select
                className="glass-select"
                value={formData.mesh_external_delete_prompt ?? 'prompt'}
                onChange={(e) => updateFormField('mesh_external_delete_prompt', e.target.value)}
              >
                <option value="prompt">Prompt Admins via Notification System &amp; Email Alert</option>
                <option value="auto_unassigned">Automatically migrate endpoints to Unassigned group</option>
              </select>
            </div>
          </div>
        </div>

        {meshSyncResult && (
          <div
            style={{
              background: isErrorMessage(meshSyncResult) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${isErrorMessage(meshSyncResult) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              padding: '0.75rem 1rem',
              borderRadius: '6px',
              fontSize: '0.8rem',
              color: isErrorMessage(meshSyncResult) ? 'var(--accent-danger)' : 'var(--accent-success)',
              marginTop: '1rem'
            }}
          >
            {meshSyncResult}
          </div>
        )}

        {/* Multi-Instance MeshCentral 2 Federation & Live Fleet Discovery/Import */}
        <div style={{ marginTop: '1.25rem', borderTop: '1px solid var(--glass-border)', paddingTop: '1.15rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
            <Server size={16} color="var(--primary)" />
            <strong style={{ fontSize: '0.92rem' }}>Federated MeshCentral 2 Instances ({meshServers.length}) &amp; Live Fleet Discovery</strong>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.85rem' }}>
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1, fontSize: '0.78rem' }}
              placeholder="Label (e.g. Regional MeshCentral #2)"
              value={newMeshName}
              onChange={(e) => setNewMeshName(e.target.value)}
            />
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1.4, fontSize: '0.78rem' }}
              placeholder="https://mesh2.msp-domain.com:4430"
              value={newMeshUrl}
              onChange={(e) => setNewMeshUrl(e.target.value)}
            />
            <input
              type="password"
              className="glass-input"
              style={{ flex: 1, fontSize: '0.78rem' }}
              placeholder="API Token / Login Key"
              value={newMeshToken}
              onChange={(e) => setNewMeshToken(e.target.value)}
            />
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.78rem' }} onClick={handleAddMeshServer}>
              <Plus size={14} /> Add Instance
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {meshServers.map((srv) => (
              <div
                key={srv.id}
                style={{
                  padding: '0.65rem 0.95rem',
                  borderRadius: '8px',
                  background: 'rgba(148, 163, 184, 0.06)',
                  border: '1px solid var(--glass-border)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.55rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, fontSize: '0.84rem' }}>
                      <span>{srv.name}</span>
                      {Boolean(srv.is_primary) && <span className="status-pill status-online" style={{ fontSize: '0.65rem' }}>Primary</span>}
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                      {srv.url} • Auto-Deploy Companion Agent: {srv.auto_push_companion ? 'Enabled' : 'Disabled'}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ fontSize: '0.75rem', padding: '0.3rem 0.65rem' }}
                      disabled={discoveringServerId === srv.id}
                      onClick={() => handleDiscoverMesh(srv)}
                    >
                      <RefreshCw size={12} className={discoveringServerId === srv.id ? 'spin' : ''} />
                      <span>{discoveringServerId === srv.id ? 'Scanning...' : 'Test & Discover Fleet'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-icon"
                      title="Edit MeshCentral Instance"
                      onClick={() => {
                        if (editingMeshId === srv.id) {
                          setEditingMeshId(null);
                        } else {
                          setEditingMeshId(srv.id);
                          setEditMeshName(srv.name);
                          setEditMeshUrl(srv.url);
                          setEditMeshToken('');
                          setEditMeshAutoPush(Boolean(srv.auto_push_companion));
                        }
                      }}
                    >
                      <Edit3 size={13} />
                    </button>
                    {!srv.is_primary && (
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        onClick={() => handleDeleteMeshServer(srv)}
                        title="Remove Federated Instance"
                      >
                        <Trash2 size={13} color="var(--accent-danger)" />
                      </button>
                    )}
                  </div>
                </div>
                {editingMeshId === srv.id && (
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center', paddingTop: '0.45rem', borderTop: '1px solid var(--glass-border)' }}>
                    <input
                      type="text"
                      className="glass-input"
                      style={{ flex: 1, fontSize: '0.76rem' }}
                      value={editMeshName}
                      onChange={(e) => setEditMeshName(e.target.value)}
                    />
                    <input
                      type="text"
                      className="glass-input"
                      style={{ flex: 1.4, fontSize: '0.76rem' }}
                      value={editMeshUrl}
                      onChange={(e) => setEditMeshUrl(e.target.value)}
                    />
                    <input
                      type="password"
                      className="glass-input"
                      style={{ flex: 1, fontSize: '0.76rem' }}
                      placeholder="New API Token (leave blank to keep)"
                      value={editMeshToken}
                      onChange={(e) => setEditMeshToken(e.target.value)}
                    />
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.75rem', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={editMeshAutoPush}
                        onChange={(e) => setEditMeshAutoPush(e.target.checked)}
                      />
                      <span>Auto-Deploy Companion</span>
                    </label>
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      style={{ fontSize: '0.75rem', padding: '0.28rem 0.65rem' }}
                      onClick={() => handleSaveMeshServerEdit(srv.id)}
                    >
                      Save
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>

          {discoveryPreview && (!discoveryPreview.reachable || discoveryPreview.authenticated === false) && (
            <div
              style={{
                marginTop: '0.85rem',
                padding: '0.9rem 1.1rem',
                borderRadius: '8px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: '0.75rem'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '0.82rem', color: 'var(--accent-danger)', fontWeight: 600 }}>
                <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                <span>{discoveryPreview.error || discoveryPreview.summary || 'MeshCentral server unreachable'}</span>
              </div>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.75rem', padding: '0.3rem 0.55rem' }}
                onClick={() => setDiscoveryPreview(null)}
              >
                Close
              </button>
            </div>
          )}

          {discoveryPreview && discoveryPreview.reachable && discoveryPreview.authenticated !== false && (
            <div style={{ marginTop: '0.85rem', padding: '0.9rem 1.1rem', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.35)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                <strong style={{ fontSize: '0.84rem', color: 'var(--accent-success)' }}>
                  ✓ Live Discovery from {discoveryPreview.serverUrl}: {discoveryPreview.discoveredGroups.length} Device Groups &amp; {discoveryPreview.discoveredAgents.length} Agents Found
                </strong>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    style={{ fontSize: '0.75rem', padding: '0.3rem 0.75rem' }}
                    disabled={importingServerId !== null}
                    onClick={() => handleImportDiscoveredMesh(discoveryPreview.serverId)}
                  >
                    {importingServerId ? 'Importing & Queuing Add-Ons...' : 'Import Groups & Auto-Push Signed Companion'}
                  </button>
                  <button type="button" className="btn-glass" style={{ fontSize: '0.75rem', padding: '0.3rem 0.55rem' }} onClick={() => setDiscoveryPreview(null)}>
                    Close
                  </button>
                </div>
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Groups: {discoveryPreview.discoveredGroups.map((g) => `${g.name} (${g.agentCount} agents)`).join(' • ') || 'None'}
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
};
