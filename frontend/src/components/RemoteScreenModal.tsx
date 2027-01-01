import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Monitor,
  X,
  Lock,
  Shield,
  Eye,
  EyeOff,
  CircleDot,
  Cpu,
  ExternalLink,
  KeyRound,
  RefreshCw,
  AlertTriangle,
  Terminal,
  Play,
  Sliders,
  Keyboard,
  ClipboardPaste,
  Maximize2,
  Minimize2,
  Pause,
  Square,
  ChevronDown,
  Copy,
  Check,
  MousePointer,
  Ban,
  MonitorOff,
  PenTool,
  Undo2,
  Trash2
} from 'lucide-react';
import { Device, RemoteSessionDescriptor } from '../types/index.js';
import {
  fetchSettings,
  fetchAuthStatus,
  fetchDeviceConsentStatus,
  requestRemoteConsent,
  pollRemoteConsentStatus,
  cancelRemoteConsentRequest,
  negotiateRemoteSession,
  elevateRemoteAgent,
  moveQuickSupportBar,
  startGuestPortalRemoteSession,
  requestGuestRemoteConsent,
  pollGuestRemoteConsent,
  controlRemoteRecording,
  lockDeviceScreen,
  bypassRemoteConsent,
  fetchWsTicket,
  fetchGuestWsTicket,
  stopNativeRemoteSession
} from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { useModalScrollLock } from '../utils/modalScrollLock.js';
import { MfaChallengeModal } from './MfaChallengeModal.js';
const AmtKvmCanvas = React.lazy(() => import('./AmtKvmCanvas.js').then((m) => ({ default: m.AmtKvmCanvas })));
const AmtSolTerminal = React.lazy(() => import('./AmtSolTerminal.js').then((m) => ({ default: m.AmtSolTerminal })));
import { isIntelAmtEligible, isTemporaryOrNonServiceAgent } from '../utils/deviceHelpers.js';
import {
  formatConsentSkipReason,
  formatDeviceStatus,
  formatPrivilegeLevel
} from '../utils/displayFormatters.js';

interface RemoteScreenModalProps {
  device: Device;
  isGhostSession?: boolean;
  isViewOnly?: boolean;
  isStandalonePopout?: boolean;
  guestGrantId?: string;
  guestPermissions?: {
    canRemoteScreen?: boolean;
    canGhostSession?: boolean;
  };
  onClose: () => void;
}

export const RemoteScreenModal: React.FC<RemoteScreenModalProps> = ({
  device,
  isGhostSession = false,
  isViewOnly = false,
  isStandalonePopout = false,
  guestGrantId,
  guestPermissions,
  onClose
}) => {
  const isGuestPortal = Boolean(guestGrantId);
  const amtEligible = isIntelAmtEligible(device);
  const showElevateButton = isTemporaryOrNonServiceAgent(device);
  const canUseKvm = !isGuestPortal || !guestPermissions || guestPermissions.canRemoteScreen !== false;
  const canUseGhost = !isGuestPortal || !guestPermissions || Boolean(guestPermissions.canGhostSession);
  const [sessionMode, setSessionMode] = useState<'kvm' | 'view_only' | 'ghost' | 'amt_kvm' | 'amt_sol'>(
    isGhostSession && canUseGhost ? 'ghost' : isViewOnly && canUseKvm ? 'view_only' : canUseKvm ? 'kvm' : 'ghost'
  );
  const [sessionDescriptor, setSessionDescriptor] = useState<RemoteSessionDescriptor | null>(null);
  const [settledNegotiationKey, setSettledNegotiationKey] = useState<string | null>(null);
  const [sessionRetrySeq, setSessionRetrySeq] = useState(0);
  const [amtSolAttempt, setAmtSolAttempt] = useState(0);
  const handleRequestFreshAmtToken = useCallback(() => {
    setSessionRetrySeq((s) => s + 1);
  }, []);
  const handleAmtAttemptChange = useCallback((nextAttempt: number) => {
    setAmtSolAttempt(nextAttempt);
  }, []);
  const [consentGranted, setConsentGranted] = useState(() => Boolean(guestGrantId));
  const [consentCountdown, setConsentCountdown] = useState(30);
  const [consentTimeoutAction, setConsentTimeoutAction] = useState<'allow' | 'deny'>('deny');
  const [consentTimedOut, setConsentTimedOut] = useState(false);
  const [consentDenied, setConsentDenied] = useState(false);
  const [consentStatusDetail, setConsentStatusDetail] = useState<string | null>(null);
  const [consentRequestId, setConsentRequestId] = useState<string | null>(null);
  const [adminConsentBypassed, setAdminConsentBypassed] = useState(false);
  const [consentConfigLoaded, setConsentConfigLoaded] = useState(() => Boolean(guestGrantId));
  const [consentBypassReason, setConsentBypassReason] = useState<string | null>(null);
  const [consentRetrySeq, setConsentRetrySeq] = useState(0);
  const [bypassingConsent, setBypassingConsent] = useState(false);
  const [consentError, setConsentError] = useState<string | null>(null);
  useModalScrollLock(!isStandalonePopout);
  const [autoLockOnDisconnect, setAutoLockOnDisconnect] = useState(true);
  const intentionalCloseRef = useRef(false);
  const [hadInteractiveSession, setHadInteractiveSession] = useState<boolean>(!isGhostSession);
  const [showCloseConfirmModal, setShowCloseConfirmModal] = useState<boolean>(false);
  if (sessionMode === 'kvm' && !hadInteractiveSession) {
    setHadInteractiveSession(true);
  }
  const [recordSeconds, setRecordSeconds] = useState(0);
  const [stealthForTechs, setStealthForTechs] = useState(false);
  const [policyVisualIndicator, setPolicyVisualIndicator] = useState(true);
  const [recState, setRecState] = useState<{
    enabled: boolean;
    paused: boolean;
    recordingId: string | null;
    saved: boolean;
  }>({ enabled: false, paused: false, recordingId: null, saved: false });
  const [recActionPending, setRecActionPending] = useState(false);
  const [closingAndSaving, setClosingAndSaving] = useState(false);
  const [recordingSaveError, setRecordingSaveError] = useState<string | null>(null);
  const savedRecordingRef = useRef(false);
  const consentOutcomeRef = useRef<'pending' | 'approved' | 'denied' | 'timed_out'>(
    guestGrantId ? 'approved' : 'pending'
  );
  const [guestConsentState, setGuestConsentState] = useState<{
    status: 'idle' | 'pending' | 'approved' | 'denied' | 'timed_out';
    requestId: string | null;
    countdown: number;
    timeoutAction: 'allow' | 'deny';
    detail: string | null;
  }>({ status: 'idle', requestId: null, countdown: 30, timeoutAction: 'deny', detail: null });

  // Tech-Side Remote Self-Elevation state
  const [showElevateModal, setShowElevateModal] = useState(false);
  const [elevateSource, setElevateSource] = useState<'laps' | 'custom_admin' | 'end_user_uac'>('laps');
  const [elevateTargetAction, setElevateTargetAction] = useState<'elevate_temp_session' | 'promote_permanent_service'>('elevate_temp_session');
  const [customAdminUsername, setCustomAdminUsername] = useState('.\\Administrator');
  const [customAdminPassword, setCustomAdminPassword] = useState('');
  const [elevating, setElevating] = useState(false);
  const [elevateSuccessMsg, setElevateSuccessMsg] = useState<string | null>(null);
  const [elevateIsError, setElevateIsError] = useState(false);
  const [elevateMfaOpen, setElevateMfaOpen] = useState(false);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [statusBannerIsError, setStatusBannerIsError] = useState(false);
  const [elevatedPrivilegeLevel, setElevatedPrivilegeLevel] = useState<string | null>(null);
  const agentPrivilegeLevel = elevatedPrivilegeLevel || device.agent_privilege_mode || 'system_service';
  const setAgentPrivilegeLevel = setElevatedPrivilegeLevel;
  const [autoSyncClipboard, setAutoSyncClipboard] = useState<boolean>(false);
  const autoSyncClipboardRef = useRef<boolean>(false);
  const bitmapInFlightRef = useRef<boolean>(false);
  useEffect(() => {
    autoSyncClipboardRef.current = autoSyncClipboard;
  }, [autoSyncClipboard]);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const viewerStageRef = useRef<HTMLDivElement | null>(null);
  const mediaWsRef = useRef<WebSocket | null>(null);
  const frameDimRef = useRef<{ w: number; h: number }>({ w: 1280, h: 720 });
  const nativeFramesRef = useRef<number>(0);
  const lastMoveAtRef = useRef<number>(0);
  const bannerTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const recFallbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [nativeStreamState, setNativeStreamState] = useState<{
    key: string;
    wsState: 'connecting' | 'live' | 'error' | 'closed';
    statusMsg: string;
    w: number;
    h: number;
    frames: number;
  }>({ key: '', wsState: 'connecting', statusMsg: '', w: 1280, h: 720, frames: 0 });
  const [ghostCmdInput, setGhostCmdInput] = useState<string>('');
  const [ghostWindows, setGhostWindows] = useState<
    Array<{ id: string; title: string; active?: boolean; minimized?: boolean }>
  >([]);
  const [ghostStartOpen, setGhostStartOpen] = useState<boolean>(false);
  const [techViewOnly, setTechViewOnly] = useState<boolean>(isViewOnly);
  const [scaleMode, setScaleMode] = useState<'fit' | 'actual'>('fit');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const readSavedPrefs = () => {
    try {
      const raw = localStorage.getItem('vitrine_user_preferences');
      if (raw) return JSON.parse(raw) as Record<string, unknown>;
    } catch {
      // Ignore storage errors
    }
    return {};
  };
  const savedPrefsInit = readSavedPrefs();
  const initMaxW: 3840 | 1920 | 1280 =
    savedPrefsInit.remoteQualityMaxWidth === 1280 ? 1280 : savedPrefsInit.remoteQualityMaxWidth === 1920 ? 1920 : 3840;
  const initQualLvl =
    typeof savedPrefsInit.remoteQualityLevel === 'number' && [90, 80, 75, 55].includes(savedPrefsInit.remoteQualityLevel)
      ? savedPrefsInit.remoteQualityLevel
      : 80;
  const initFps =
    typeof savedPrefsInit.remoteFps === 'number' && [60, 30, 15, 8, 4].includes(savedPrefsInit.remoteFps)
      ? savedPrefsInit.remoteFps
      : 30;
  const initLockFps = Boolean(savedPrefsInit.remoteLockFps);
  const initCodecRaw = String(savedPrefsInit.remoteCodec || 'auto').toLowerCase();
  const initCodecPref: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg' =
    initCodecRaw === 'h264' || initCodecRaw === 'vp9' || initCodecRaw === 'av1' || initCodecRaw === 'jpeg'
      ? initCodecRaw
      : 'auto';
  const initShowRemoteCursor =
    typeof savedPrefsInit.remoteShowRemoteCursor === 'boolean' ? savedPrefsInit.remoteShowRemoteCursor : true;

  const [qualityMaxWidth, setQualityMaxWidth] = useState<3840 | 1920 | 1280>(initMaxW);
  const [qualityLevel, setQualityLevel] = useState<number>(initQualLvl);
  const [qualityFps, setQualityFps] = useState<number>(initFps);
  const [lockFps, setLockFps] = useState<boolean>(initLockFps);
  const [liveLatencyMs, setLiveLatencyMs] = useState<number | null>(null);
  const [annotateActive, setAnnotateActive] = useState<boolean>(false);
  const [annotateTool, setAnnotateTool] = useState<'pen' | 'arrow' | 'rect' | 'circle'>('pen');
  const [annotateColor, setAnnotateColor] = useState<string>('#ef4444');
  const [annotateWidth, setAnnotateWidth] = useState<number>(4);
  const annotateCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const annotationsRef = useRef<
    Array<{ id: string; tool: string; color: string; width: number; points: Array<[number, number]> }>
  >([]);
  const activeStrokeRef = useRef<{
    id: string;
    tool: 'pen' | 'arrow' | 'rect' | 'circle';
    color: string;
    width: number;
    points: Array<[number, number]>;
    lastEmitAt: number;
  } | null>(null);
  const [displays, setDisplays] = useState<Array<{ index: number; name?: string; width?: number; height?: number; primary?: boolean }>>([]);
  const [activeMonitorIndex, setActiveMonitorIndex] = useState<number>(0);
  const [openPopover, setOpenPopover] = useState<'quality' | 'keys' | 'autotype' | 'ghost_apps' | null>(null);
  const [autotypeText, setAutotypeText] = useState('');
  const [autotypeError, setAutotypeError] = useState<string | null>(null);
  const [remoteClipboardText, setRemoteClipboardText] = useState<string | null>(null);
  const [copiedRemoteClip, setCopiedRemoteClip] = useState(false);
  const [lockingScreen, setLockingScreen] = useState(false);
  const [activeCodec, setActiveCodec] = useState<'h264' | 'vp9' | 'av1' | 'jpeg'>('jpeg');
  const [activeCodecHw, setActiveCodecHw] = useState<boolean>(false);
  const [liveFps, setLiveFps] = useState<number>(0);
  const [codecPreference, setCodecPreference] = useState<'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg'>(initCodecPref);
  const [decoderAccel, setDecoderAccel] = useState<'auto' | 'prefer-software' | 'prefer-hardware'>(() => {
    try {
      const saved = localStorage.getItem('vitrine_remote_decoder_accel');
      if (saved === 'prefer-software' || saved === 'prefer-hardware' || saved === 'auto') {
        return saved;
      }
    } catch {
      // Ignore storage access errors
    }
    return 'auto';
  });
  const [browserCodecs, setBrowserCodecs] = useState<Array<'h264' | 'vp9' | 'av1'>>([]);
  const [availableSessionCodecs, setAvailableSessionCodecs] = useState<Array<'h264' | 'vp9' | 'av1' | 'jpeg'>>(['jpeg']);
  const [showRemoteCursor, setShowRemoteCursor] = useState<boolean>(initShowRemoteCursor);
  const [localCursorStyle, setLocalCursorStyle] = useState<'crosshair' | 'arrow' | 'dot' | 'none'>(() => {
    try {
      const saved = localStorage.getItem('vitrine_remote_cursor_style');
      if (saved === 'arrow' || saved === 'dot' || saved === 'none' || saved === 'crosshair') {
        return saved;
      }
    } catch {
      // Ignore storage access errors
    }
    return 'crosshair';
  });
  const [privacyBlockInput, setPrivacyBlockInput] = useState<boolean>(false);
  const [privacyBlankScreen, setPrivacyBlankScreen] = useState<boolean>(false);
  const [privacyHoldThemeInfo, setPrivacyHoldThemeInfo] = useState<string>('');

  const initialQualityRef = useRef({ maxWidth: initMaxW, quality: initQualLvl, fps: initFps, lockFps: initLockFps });
  const fpsWindowCountRef = useRef<number>(0);
  const codecPrefRef = useRef<'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg'>(initCodecPref);
  const decoderAccelRef = useRef<'auto' | 'prefer-software' | 'prefer-hardware'>(decoderAccel);
  const resetDecoderRef = useRef<(() => void) | null>(null);
  const browserCodecListRef = useRef<Array<'h264' | 'vp9' | 'av1'>>([]);
  const browserCodecDetailsRef = useRef<Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean }>>([]);
  const showRemoteCursorRef = useRef<boolean>(initShowRemoteCursor);
  const clipCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingMouseMoveRef = useRef<{ x: number; y: number } | null>(null);
  const mouseMoveTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pressedModifiersRef = useRef<Set<string>>(new Set());
  const interceptedPasteKeyRef = useRef<boolean>(false);
  const popoutHandoffRef = useRef<boolean>(false);
  const qualityBtnRef = useRef<HTMLButtonElement | null>(null);
  const keysBtnRef = useRef<HTMLButtonElement | null>(null);
  const autotypeBtnRef = useRef<HTMLButtonElement | null>(null);
  const ghostAppsBtnRef = useRef<HTMLButtonElement | null>(null);
  const [popoverLeftOffset, setPopoverLeftOffset] = useState<number | null>(null);
  const [popoverMaxWidth, setPopoverMaxWidth] = useState<number | null>(null);

  const updatePopoverPosition = useCallback(
    (target: 'quality' | 'keys' | 'autotype' | 'ghost_apps' | null) => {
      if (!target || typeof window === 'undefined') {
        setPopoverLeftOffset(null);
        setPopoverMaxWidth(null);
        return;
      }
      const configMap = {
        quality: { el: qualityBtnRef.current, width: 275, align: 'right' as const },
        keys: { el: keysBtnRef.current, width: 220, align: 'right' as const },
        autotype: { el: autotypeBtnRef.current, width: 320, align: 'right' as const },
        ghost_apps: { el: ghostAppsBtnRef.current, width: 210, align: 'left' as const }
      };
      const cfg = configMap[target];
      if (!cfg.el) {
        setPopoverLeftOffset(null);
        setPopoverMaxWidth(null);
        return;
      }
      const rect = cfg.el.getBoundingClientRect();
      const vw = window.innerWidth;
      const stageRect = !isStandalonePopout ? viewerStageRef.current?.getBoundingClientRect() : null;
      const minLeft = Math.max(12, (stageRect?.left ?? 0) + 8);
      const maxRight = Math.min(vw - 12, (stageRect?.right ?? vw) - 8);
      const availableWidth = Math.max(160, maxRight - minLeft);
      const effectiveWidth = Math.min(cfg.width, availableWidth);
      const preferredLeft = cfg.align === 'left' ? rect.left : rect.right - effectiveWidth;
      const clampedScreenLeft = Math.max(minLeft, Math.min(preferredLeft, maxRight - effectiveWidth));
      setPopoverLeftOffset(Math.round(clampedScreenLeft - rect.left));
      setPopoverMaxWidth(Math.floor(availableWidth));
    },
    [isStandalonePopout]
  );

  useEffect(() => {
    if (!openPopover) return;
    const onResize = () => updatePopoverPosition(openPopover);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, [openPopover, updatePopoverPosition]);
  useEffect(() => {
    return () => {
      if (mouseMoveTimerRef.current !== null) {
        clearTimeout(mouseMoveTimerRef.current);
        mouseMoveTimerRef.current = null;
      }
    };
  }, []);
  useEffect(() => {
    initialQualityRef.current = { maxWidth: qualityMaxWidth, quality: qualityLevel, fps: qualityFps, lockFps };
  }, [qualityMaxWidth, qualityLevel, qualityFps, lockFps]);
  useEffect(() => {
    codecPrefRef.current = codecPreference;
  }, [codecPreference]);
  useEffect(() => {
    showRemoteCursorRef.current = showRemoteCursor;
  }, [showRemoteCursor]);

  const showTransientBanner = useCallback((msg: string, isError = false) => {
    setStatusBanner(msg);
    setStatusBannerIsError(isError);
    if (bannerTimerRef.current) clearTimeout(bannerTimerRef.current);
    bannerTimerRef.current = setTimeout(() => {
      setStatusBanner(null);
      setStatusBannerIsError(false);
    }, 2500);
  }, []);

  useEffect(() => {
    return () => {
      if (bannerTimerRef.current) clearTimeout(bannerTimerRef.current);
      if (recFallbackTimerRef.current) clearTimeout(recFallbackTimerRef.current);
      if (clipCopyTimerRef.current) clearTimeout(clipCopyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const activeMode: 'kvm' | 'view_only' | 'ghost' | 'amt_kvm' | 'amt_sol' =
    (sessionMode === 'amt_kvm' || sessionMode === 'amt_sol') && !amtEligible
      ? canUseKvm
        ? 'kvm'
        : 'ghost'
      : sessionMode;
  const isReadOnlyMode = activeMode === 'view_only' || techViewOnly;

  // Ghost Sessions never prompt the signed-in user; interactive/view-only/AMT sessions follow endpoint consent policy
  const bypassesUserPrompt =
    Boolean(guestGrantId) ||
    activeMode === 'ghost';

  const guestConsentBlocked =
    Boolean(guestGrantId) &&
    (guestConsentState.status === 'pending' ||
      guestConsentState.status === 'denied' ||
      guestConsentState.status === 'timed_out');

  const effectiveConsentConfigLoaded = Boolean(guestGrantId) || consentConfigLoaded;
  const effectiveConsentGranted = bypassesUserPrompt ? !guestConsentBlocked : consentGranted;
  const effectiveConsentTimedOut = guestGrantId
    ? guestConsentState.status === 'timed_out'
    : !bypassesUserPrompt && consentTimedOut;
  const effectiveConsentDenied = guestGrantId
    ? guestConsentState.status === 'denied'
    : !bypassesUserPrompt && consentDenied;
  const activeConsentCountdown = guestGrantId ? guestConsentState.countdown : consentCountdown;
  const activeConsentTimeoutAction = guestGrantId ? guestConsentState.timeoutAction : consentTimeoutAction;
  const activeConsentStatusDetail = guestGrantId ? guestConsentState.detail : consentStatusDetail;

  // Negotiate live session only once consent requirement is resolved or exempt (Ghost Session / Guest Portal)
  const modeRequiresConsentPrompt = !guestGrantId && activeMode !== 'ghost';
  const readyToNegotiateSession = guestGrantId
    ? !guestConsentBlocked
    : !modeRequiresConsentPrompt || (effectiveConsentConfigLoaded && (effectiveConsentGranted || adminConsentBypassed));
  const guestApprovedReqId = guestGrantId && guestConsentState.status === 'approved' ? guestConsentState.requestId || '' : '';
  const negotiationKey = `${device.id}:${guestGrantId || ''}:${activeMode}:${sessionRetrySeq}:${consentRequestId || ''}:${guestApprovedReqId}:${adminConsentBypassed ? '1' : '0'}:${consentBypassReason || ''}`;
  const sessionLoading = readyToNegotiateSession && settledNegotiationKey !== negotiationKey;
  const sessionNegotiated = !sessionLoading && settledNegotiationKey === negotiationKey && Boolean(sessionDescriptor?.success);

  useEffect(() => {
    if (!readyToNegotiateSession) return;
    let active = true;

    if (guestGrantId) {
      const guestReqMode = activeMode === 'ghost' ? 'ghost' : activeMode === 'view_only' ? 'view_only' : 'interactive';
      startGuestPortalRemoteSession(
        guestGrantId,
        device.id,
        guestReqMode,
        guestApprovedReqId || undefined
      )
        .then(async (res) => {
          if (!active) return;
          if (res?.success) {
            const mediaPath = res.mediaWsPath || null;
            const resTransport = res.transport;
            setSessionDescriptor({
              success: true,
              sessionId: res.sessionId || `guest-${Date.now()}`,
              deviceId: device.id,
              hostname: device.hostname,
              osType: device.os_type,
              mode: activeMode === 'view_only' ? 'kvm' : activeMode,
              monitor: 1,
              displayDriver: resTransport === 'native_wss' ? 'Direct Remote Stream' : 'Guest Remote Session',
              sessionIsolation:
                activeMode === 'ghost'
                  ? 'Scoped Vendor Ghost Session'
                  : activeMode === 'view_only'
                    ? 'Scoped Vendor View-Only Session'
                    : 'Scoped Vendor Interactive Session',
              transport: resTransport,
              nativeWssConnected: Boolean(res.nativeWssConnected),
              mediaWsPath: mediaPath,
              userInterference:
                activeMode === 'ghost' ? 'None (Ghost Session)' : activeMode === 'view_only' ? 'View Only' : 'Shared Console'
            });
            consentOutcomeRef.current = 'approved';
            setConsentGranted(true);
          } else if (res?.consentRequired && !guestApprovedReqId) {
            setGuestConsentState({
              status: 'pending',
              requestId: null,
              countdown: typeof res.timeoutSec === 'number' ? res.timeoutSec : 30,
              timeoutAction: res.timeoutAction === 'allow' ? 'allow' : 'deny',
              detail: null
            });
            try {
              const reqConsent = await requestGuestRemoteConsent(
                guestGrantId,
                device.id,
                guestReqMode,
                'Vendor remote support session'
              );
              if (!active) return;
              if (!reqConsent.success && reqConsent.error) {
                setConsentError(reqConsent.error);
                setGuestConsentState((prev) => ({ ...prev, status: 'denied', detail: reqConsent.error || null }));
                return;
              }
              if (!reqConsent.required || reqConsent.status === 'approved' || reqConsent.status === 'auto_skipped') {
                setGuestConsentState({
                  status: 'approved',
                  requestId: reqConsent.requestId,
                  countdown: 0,
                  timeoutAction: reqConsent.timeoutAction || 'deny',
                  detail: null
                });
                return;
              }
              setGuestConsentState({
                status: 'pending',
                requestId: reqConsent.requestId,
                countdown: typeof reqConsent.timeoutSec === 'number' ? reqConsent.timeoutSec : 30,
                timeoutAction: reqConsent.timeoutAction || 'deny',
                detail: null
              });
            } catch (err: unknown) {
              if (!active) return;
              setConsentError(err instanceof Error ? err.message : 'Unable to request end-user consent.');
            }
          } else {
            setSessionDescriptor({
              success: false,
              sessionId: '',
              deviceId: device.id,
              hostname: device.hostname,
              osType: device.os_type,
              mode: activeMode === 'view_only' ? 'kvm' : activeMode,
              monitor: 1,
              displayDriver: 'Guest Remote Session',
              sessionIsolation: 'Scoped Vendor Session',
              consentRequired: Boolean(res?.consentRequired),
              error:
                res?.consentRequired
                  ? res.error || 'End-user consent is required by device policy before starting this guest session.'
                  : res?.error || 'Unable to start guest remote session.',
              userInterference:
                activeMode === 'ghost' ? 'None (Ghost Session)' : activeMode === 'view_only' ? 'View Only' : 'Shared Console'
            });
          }
        })
        .catch((err: unknown) => {
          if (!active) return;
          setSessionDescriptor({
            success: false,
            sessionId: '',
            deviceId: device.id,
            hostname: device.hostname,
            osType: device.os_type,
            mode: activeMode === 'view_only' ? 'kvm' : activeMode,
            monitor: 1,
            displayDriver: 'Guest Remote Session',
            sessionIsolation: 'Scoped Vendor Session',
            error: err instanceof Error ? err.message : 'Unable to start guest remote session.',
            userInterference:
              activeMode === 'ghost' ? 'None (Ghost Session)' : activeMode === 'view_only' ? 'View Only' : 'Shared Console'
          });
        })
        .finally(() => {
          if (active) setSettledNegotiationKey(negotiationKey);
        });
      return () => {
        active = false;
      };
    }

    const reqMode: 'kvm' | 'ghost' | 'amt_kvm' | 'amt_sol' = activeMode === 'view_only' ? 'kvm' : activeMode;
    negotiateRemoteSession(device.id, reqMode, 1, {
      consentRequestId: consentRequestId || undefined,
      adminBypassConsent: adminConsentBypassed || undefined,
      bypassReason: consentBypassReason || undefined
    })
      .then((desc) => {
        if (!active) return;
        setSessionDescriptor(desc);
        setRecordSeconds(0);
        setRecState({
          enabled: Boolean(desc.recordingEnabled),
          paused: Boolean(desc.recordingPaused),
          recordingId: desc.recordingId || null,
          saved: false
        });
        if (desc.stealthForTechs) {
          setStealthForTechs(true);
        }
        if (desc.consentRequired && !desc.success) {
          consentOutcomeRef.current = 'pending';
          setConsentRequestId(null);
          setConsentGranted(false);
          setConsentRetrySeq((s) => s + 1);
        }
      })
      .catch((err: unknown) => {
        if (!active) return;
        setSessionDescriptor({
          success: false,
          sessionId: '',
          deviceId: device.id,
          hostname: device.hostname,
          osType: device.os_type,
          mode: reqMode,
          monitor: 1,
          displayDriver: 'Remote Desktop',
          sessionIsolation: 'Shared Console Session',
          error: err instanceof Error ? err.message : 'Failed to negotiate remote session.',
          userInterference: reqMode === 'ghost' ? 'None (Ghost Session)' : 'Interactive'
        });
      })
      .finally(() => {
        if (active) setSettledNegotiationKey(negotiationKey);
      });

    return () => {
      active = false;
    };
  }, [
    device.id,
    device.hostname,
    device.os_type,
    guestGrantId,
    activeMode,
    sessionRetrySeq,
    readyToNegotiateSession,
    consentRequestId,
    guestApprovedReqId,
    guestConsentState.status,
    adminConsentBypassed,
    consentBypassReason,
    negotiationKey
  ]);

  // Guest portal consent polling loop when device policy requires end-user approval
  useEffect(() => {
    if (!guestGrantId || guestConsentState.status !== 'pending' || !guestConsentState.requestId) {
      return;
    }
    let cancelled = false;
    let guestPollInFlight = false;
    const reqId = guestConsentState.requestId;
    const tickTimer = setInterval(() => {
      setGuestConsentState((prev) => ({ ...prev, countdown: Math.max(0, prev.countdown - 1) }));
    }, 1000);
    const pollTimer = setInterval(async () => {
      if (guestPollInFlight || cancelled) return;
      guestPollInFlight = true;
      try {
        const st = await pollGuestRemoteConsent(guestGrantId, reqId);
        if (cancelled) return;
        const remaining = typeof st.remainingSeconds === 'number' ? st.remainingSeconds : st.remainingSec;
        if (st.status === 'approved' || st.status === 'auto_skipped') {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          setGuestConsentState({
            status: 'approved',
            requestId: reqId,
            countdown: 0,
            timeoutAction: st.timeoutAction || 'deny',
            detail: st.decisionReason || null
          });
        } else if (st.status === 'denied') {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          setGuestConsentState({
            status: 'denied',
            requestId: reqId,
            countdown: 0,
            timeoutAction: st.timeoutAction || 'deny',
            detail: st.decisionReason || 'End user declined remote access.'
          });
        } else if (st.status === 'timed_out') {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          if (st.timeoutAction === 'allow') {
            setGuestConsentState({
              status: 'approved',
              requestId: reqId,
              countdown: 0,
              timeoutAction: 'allow',
              detail: null
            });
          } else {
            setGuestConsentState({
              status: 'timed_out',
              requestId: reqId,
              countdown: 0,
              timeoutAction: 'deny',
              detail: 'End-user consent timed out.'
            });
          }
        } else if (typeof remaining === 'number') {
          setGuestConsentState((prev) => ({ ...prev, countdown: remaining }));
        }
      } catch {
        // Ignore transient poll errors
      } finally {
        guestPollInFlight = false;
      }
    }, 1000);
    return () => {
      cancelled = true;
      clearInterval(pollTimer);
      clearInterval(tickTimer);
    };
  }, [guestGrantId, guestConsentState.status, guestConsentState.requestId]);

  // Load stealth settings & policy consent configuration
  useEffect(() => {
    if (guestGrantId) {
      return;
    }
    fetchSettings()
      .then((s) => {
        if (!s || typeof s !== 'object') return;
        if (s.session_recording_stealth_for_techs !== undefined) {
          setStealthForTechs(Boolean(s.session_recording_stealth_for_techs));
        }
        if (s.session_recording_visual_indicator !== undefined) {
          setPolicyVisualIndicator(Boolean(s.session_recording_visual_indicator));
        }
      })
      .catch(() => {
        // Use default recording visibility if settings fetch fails or projection omits recording flags
      });
    fetchDeviceConsentStatus(device.id)
      .then((cs) => {
        if (cs) {
          setAutoLockOnDisconnect(Boolean(cs.autoLockOnDisconnect));
          const csRecord = cs as typeof cs & { consent_timeout_action?: string };
          const rawAction = String(csRecord.consent_timeout_action || cs.timeoutAction || 'deny').toLowerCase();
          const normalizedAction: 'allow' | 'deny' =
            rawAction === 'allow' || rawAction === 'autoconnect' || rawAction === 'auto_connect' ? 'allow' : 'deny';
          setConsentTimeoutAction(normalizedAction);
          if (!cs.requireConsent || cs.bypassedDueToLockScreen || cs.bypassedByRole) {
            consentOutcomeRef.current = 'approved';
            setConsentGranted(true);
            if (cs.skippedReason) {
              setConsentBypassReason(formatConsentSkipReason(cs.skippedReason));
            } else if (cs.bypassedByRole) {
              setConsentBypassReason('Consent skipped for unattended device role by policy.');
            } else if (cs.atLoginScreen) {
              setConsentBypassReason('Endpoint is at the sign-in screen (consent skipped by policy).');
            } else if (cs.screenLocked) {
              setConsentBypassReason('Endpoint screen is locked (consent skipped by policy).');
            }
          } else if (cs.timeoutSec) {
            setConsentCountdown(cs.timeoutSec);
          }
        }
      })
      .catch(() => {
        // Proceed with conservative default consent settings if fetch fails
      })
      .finally(() => setConsentConfigLoaded(true));
  }, [device.id, guestGrantId]);

  // Timer for active server-side recording
  useEffect(() => {
    if (!recState.enabled || recState.paused) return;
    const interval = setInterval(() => {
      setRecordSeconds((s) => s + 1);
    }, 1000);
    return () => clearInterval(interval);
  }, [recState.enabled, recState.paused]);

  const executeCloseSession = useCallback(async (shouldLockOverride?: boolean) => {
    if (closingAndSaving) return;
    intentionalCloseRef.current = true;
    setShowCloseConfirmModal(false);
    if (consentRequestId && !effectiveConsentGranted && consentOutcomeRef.current === 'pending') {
      cancelRemoteConsentRequest(device.id, consentRequestId).catch(() => {});
    }
    setClosingAndSaving(true);
    setRecordingSaveError(null);
    let saveFailed = false;
    try {
      if (sessionDescriptor?.transport === 'native_wss' && sessionDescriptor.sessionId && !isGuestPortal) {
        const stopRes = await stopNativeRemoteSession(sessionDescriptor.sessionId).catch(() => ({
          success: false,
          saved: false
        }));
        if (stopRes?.saved) {
          savedRecordingRef.current = true;
        } else if (stopRes && stopRes.success === false && recState.enabled) {
          saveFailed = true;
          intentionalCloseRef.current = false;
          setRecordingSaveError('Failed to finalize server-side session recording. Retry or discard.');
        }
      }

      const allowLock =
        shouldLockOverride !== undefined
          ? shouldLockOverride
          : sessionMode === 'ghost'
            ? false
            : autoLockOnDisconnect;
      if (!saveFailed && allowLock && !isGuestPortal && (effectiveConsentGranted || hadInteractiveSession)) {
        await lockDeviceScreen(device.id).catch(() => {});
      }
    } finally {
      setClosingAndSaving(false);
      if (!saveFailed) {
        onClose();
      }
    }
  }, [
    closingAndSaving,
    consentRequestId,
    effectiveConsentGranted,
    device.id,
    sessionDescriptor?.transport,
    sessionDescriptor?.sessionId,
    isGuestPortal,
    recState.enabled,
    sessionMode,
    autoLockOnDisconnect,
    hadInteractiveSession,
    onClose
  ]);

  const handleClose = useCallback(async () => {
    if (closingAndSaving) return;
    if (sessionMode === 'ghost' && hadInteractiveSession && !isGuestPortal) {
      setShowCloseConfirmModal(true);
      return;
    }
    await executeCloseSession();
  }, [closingAndSaving, sessionMode, hadInteractiveSession, isGuestPortal, executeCloseSession]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (openPopover) {
        setOpenPopover(null);
        return;
      }
      if (showElevateModal) {
        setShowElevateModal(false);
        return;
      }
      const activeEl = document.activeElement;
      if (activeEl && (activeEl === canvasRef.current || activeEl.closest('.xterm'))) {
        return;
      }
      void handleClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [openPopover, showElevateModal, handleClose]);

  // Register popout window cleanup so WebSocket and session locks release cleanly on window close
  useEffect(() => {
    if (!isStandalonePopout) return;
    const handleBeforeUnload = () => {
      const ws = mediaWsRef.current;
      if (ws) {
        try {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'media_stop' }));
          }
          ws.close();
        } catch {
          // Ignore WebSocket close error during page unload
        }
        mediaWsRef.current = null;
      }
      if (consentRequestId && consentOutcomeRef.current === 'pending') {
        void cancelRemoteConsentRequest(device.id, consentRequestId).catch(() => {});
      }
      if (sessionDescriptor?.transport === 'native_wss' && sessionDescriptor.sessionId && !isGuestPortal) {
        try {
          void fetch(`/api/remote-sessions/${encodeURIComponent(sessionDescriptor.sessionId)}/stop`, {
            method: 'POST',
            credentials: 'include',
            keepalive: true,
            headers: { 'x-vitrine-csrf': '1', 'Content-Type': 'application/json' },
            body: '{}'
          }).catch(() => {});
        } catch {
          void stopNativeRemoteSession(sessionDescriptor.sessionId).catch(() => {});
        }
      }
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [
    isStandalonePopout,
    device.id,
    isGuestPortal,
    consentRequestId,
    sessionDescriptor?.transport,
    sessionDescriptor?.sessionId
  ]);

  // Two-way endpoint consent prompt dispatch + polling loop
  useEffect(() => {
    if (bypassesUserPrompt) {
      consentOutcomeRef.current = 'approved';
      return;
    }
    if (!effectiveConsentConfigLoaded || effectiveConsentGranted || adminConsentBypassed || effectiveConsentTimedOut || effectiveConsentDenied) {
      return;
    }

    let cancelled = false;
    let activeReqId: string | null = null;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let tickTimer: ReturnType<typeof setInterval> | null = null;
    consentOutcomeRef.current = 'pending';

    (async () => {
      try {
        const reqRes = await requestRemoteConsent(device.id, 'interactive', 'Interactive remote support session');
        if (cancelled) return;
        if (!reqRes.success && reqRes.error) {
          setConsentError(reqRes.error);
          return;
        }
        activeReqId = reqRes.requestId;
        setConsentRequestId(reqRes.requestId);
        if (typeof reqRes.timeoutSec === 'number') setConsentCountdown(reqRes.timeoutSec);
        if (reqRes.timeoutAction) setConsentTimeoutAction(reqRes.timeoutAction);

        if (!reqRes.required || reqRes.status === 'approved' || reqRes.status === 'auto_skipped') {
          consentOutcomeRef.current = 'approved';
          if (reqRes.skippedReason) {
            setConsentBypassReason(formatConsentSkipReason(reqRes.skippedReason));
          }
          setConsentGranted(true);
          return;
        }

        tickTimer = setInterval(() => {
          setConsentCountdown((prev) => Math.max(0, prev - 1));
        }, 1000);

        let consentPollInFlight = false;
        pollTimer = setInterval(async () => {
          if (!activeReqId || cancelled || consentPollInFlight) return;
          consentPollInFlight = true;
          try {
            const st = await pollRemoteConsentStatus(device.id, activeReqId);
            if (cancelled) return;
            if (typeof st.remainingSeconds === 'number') {
              setConsentCountdown(st.remainingSeconds);
            }
            if (st.status === 'approved' || st.status === 'auto_skipped') {
              consentOutcomeRef.current = 'approved';
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              if (st.decisionReason) setConsentBypassReason(st.decisionReason);
              setConsentGranted(true);
            } else if (st.status === 'denied') {
              consentOutcomeRef.current = 'denied';
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              setConsentStatusDetail(st.decisionReason || 'End user declined remote access.');
              setConsentDenied(true);
            } else if (st.status === 'timed_out') {
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              if (st.timeoutAction === 'allow') {
                consentOutcomeRef.current = 'approved';
                setConsentGranted(true);
              } else {
                consentOutcomeRef.current = 'timed_out';
                setConsentTimedOut(true);
              }
            }
          } catch {
            // Ignore transient poll errors; next interval retries
          } finally {
            consentPollInFlight = false;
          }
        }, 1000);
      } catch (err: unknown) {
        if (!cancelled) {
          setConsentError(err instanceof Error ? err.message : 'Unable to reach endpoint for consent verification.');
        }
      }
    })();

    return () => {
      cancelled = true;
      if (pollTimer) clearInterval(pollTimer);
      if (tickTimer) clearInterval(tickTimer);
      if (activeReqId && consentOutcomeRef.current === 'pending' && !popoutHandoffRef.current) {
        cancelRemoteConsentRequest(device.id, activeReqId).catch(() => {});
      }
    };
  }, [
    device.id,
    bypassesUserPrompt,
    effectiveConsentConfigLoaded,
    effectiveConsentGranted,
    adminConsentBypassed,
    effectiveConsentTimedOut,
    effectiveConsentDenied,
    consentRetrySeq
  ]);

  const effectiveStealthForTechs = stealthForTechs || Boolean(sessionDescriptor?.stealthForTechs);
  const showVisualRecBadge = Boolean(sessionDescriptor?.visualIndicator ?? policyVisualIndicator);

  const applyRecordingSnapshot = useCallback(
    (snap: {
      recordingEnabled?: boolean;
      recordingActive?: boolean;
      recordingPaused?: boolean;
      recordingId?: string | null;
      recordingSaved?: boolean;
      saved?: boolean;
    }) => {
      const enabled = Boolean(snap.recordingEnabled ?? snap.recordingActive);
      const paused = Boolean(snap.recordingPaused);
      const recId = snap.recordingId ? String(snap.recordingId) : null;
      const saved = Boolean(snap.recordingSaved ?? snap.saved);
      setRecState({ enabled, paused, recordingId: recId, saved });
      setRecActionPending(false);
      if (!enabled && saved && recId) {
        showTransientBanner(`Server-side session recording saved (${recId}).`);
      }
    },
    [showTransientBanner]
  );

  const handleRecordingAction = async (action: 'start' | 'pause' | 'resume' | 'stop') => {
    if (effectiveStealthForTechs || isGuestPortal || recActionPending) return;
    if (!sessionDescriptor?.sessionId) return;
    if (action === 'start') {
      setRecordSeconds(0);
    }
    setRecActionPending(true);
    if (recFallbackTimerRef.current) {
      clearTimeout(recFallbackTimerRef.current);
      recFallbackTimerRef.current = null;
    }

    const ws = mediaWsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      const wsType =
        action === 'start'
          ? 'start_recording'
          : action === 'pause'
            ? 'pause_recording'
            : action === 'resume'
              ? 'resume_recording'
              : 'stop_recording';
      ws.send(JSON.stringify({ type: wsType }));
      const targetSessionId = sessionDescriptor.sessionId;
      recFallbackTimerRef.current = setTimeout(async () => {
        recFallbackTimerRef.current = null;
        try {
          const res = await controlRemoteRecording(targetSessionId, action);
          if (res.success) {
            applyRecordingSnapshot(res);
          } else {
            setRecActionPending(false);
            if (res.error) showTransientBanner(res.error, true);
          }
        } catch (err: unknown) {
          setRecActionPending(false);
          showTransientBanner(err instanceof Error ? err.message : 'Recording command failed.', true);
        }
      }, 650);
      return;
    }

    try {
      const res = await controlRemoteRecording(sessionDescriptor.sessionId, action);
      if (res.success) {
        applyRecordingSnapshot(res);
      } else {
        setRecActionPending(false);
        showTransientBanner(res.error || 'Failed to update session recording state.', true);
      }
    } catch (err: unknown) {
      setRecActionPending(false);
      showTransientBanner(err instanceof Error ? err.message : 'Failed to update session recording state.', true);
    }
  };

  const handleLockEndpointScreen = async () => {
    if (isGuestPortal || lockingScreen) return;
    setLockingScreen(true);
    try {
      const res = await lockDeviceScreen(device.id);
      if (res.success) {
        showTransientBanner(`Lock screen command sent to ${device.hostname}.`);
      } else {
        showTransientBanner(res.error || 'Failed to lock endpoint screen.', true);
      }
    } catch (err: unknown) {
      showTransientBanner(err instanceof Error ? err.message : 'Failed to lock endpoint screen.', true);
    } finally {
      setLockingScreen(false);
    }
  };

  const handleToggleFullscreen = async () => {
    const el = viewerStageRef.current;
    if (!el) return;
    try {
      if (document.fullscreenElement) {
        await document.exitFullscreen();
      } else {
        await el.requestFullscreen();
      }
    } catch {
      showTransientBanner('Browser fullscreen mode was blocked or is unsupported.', true);
    }
  };

  const handleOpenAutotypePopover = async () => {
    if (openPopover === 'autotype') {
      setOpenPopover(null);
      updatePopoverPosition(null);
      return;
    }
    updatePopoverPosition('autotype');
    setOpenPopover('autotype');
    setAutotypeError(null);
    if (navigator.clipboard?.readText) {
      try {
        const clip = await navigator.clipboard.readText();
        if (clip) setAutotypeText(clip);
      } catch {
        setAutotypeError('Clipboard read blocked by browser — paste or type text below.');
      }
    }
  };

  const handleReadClipboardIntoAutotype = async () => {
    setAutotypeError(null);
    if (!navigator.clipboard?.readText) {
      setAutotypeError('Clipboard read API is unavailable in this browser context; paste manually below.');
      return;
    }
    try {
      const clip = await navigator.clipboard.readText();
      setAutotypeText(clip);
      if (!clip) {
        setAutotypeError('Browser clipboard is currently empty.');
      }
    } catch {
      setAutotypeError('Browser blocked clipboard permission; paste text manually into the box below.');
    }
  };

  const handleSendQualityPreset = (
    nextMaxWidth: 3840 | 1920 | 1280,
    nextQuality: number,
    nextFps: number,
    nextLockFps: boolean = lockFps
  ) => {
    setQualityMaxWidth(nextMaxWidth);
    setQualityLevel(nextQuality);
    setQualityFps(nextFps);
    setLockFps(nextLockFps);
    sendMediaControl({
      type: 'set_quality',
      maxWidth: nextMaxWidth,
      quality: nextQuality,
      fps: nextFps,
      lockFps: nextLockFps
    });
  };

  const redrawAnnotations = useCallback(() => {
    const overlay = annotateCanvasRef.current;
    const base = canvasRef.current;
    if (!overlay || !base) return;
    const rect = base.getBoundingClientRect();
    const dw = Math.max(1, Math.round(rect.width));
    const dh = Math.max(1, Math.round(rect.height));
    if (overlay.width !== dw || overlay.height !== dh) {
      overlay.width = dw;
      overlay.height = dh;
    }
    overlay.style.width = `${rect.width}px`;
    overlay.style.height = `${rect.height}px`;
    overlay.style.left = `${base.offsetLeft}px`;
    overlay.style.top = `${base.offsetTop}px`;
    const ctx = overlay.getContext('2d');
    if (!ctx) return;
    ctx.clearRect(0, 0, dw, dh);
    for (const item of annotationsRef.current) {
      if (!item.points || item.points.length === 0) continue;
      ctx.save();
      ctx.strokeStyle = item.color || '#ef4444';
      ctx.fillStyle = item.color || '#ef4444';
      ctx.lineWidth = Math.max(1, item.width || 4);
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      const first = item.points[0];
      const last = item.points[item.points.length - 1];
      if (item.tool === 'rect') {
        const x1 = first[0] * dw;
        const y1 = first[1] * dh;
        const x2 = last[0] * dw;
        const y2 = last[1] * dh;
        ctx.strokeRect(x1, y1, x2 - x1, y2 - y1);
      } else if (item.tool === 'circle') {
        const x1 = first[0] * dw;
        const y1 = first[1] * dh;
        const x2 = last[0] * dw;
        const y2 = last[1] * dh;
        ctx.beginPath();
        ctx.ellipse((x1 + x2) / 2, (y1 + y2) / 2, Math.abs(x2 - x1) / 2, Math.abs(y2 - y1) / 2, 0, 0, Math.PI * 2);
        ctx.stroke();
      } else if (item.tool === 'arrow') {
        const x1 = first[0] * dw;
        const y1 = first[1] * dh;
        const x2 = last[0] * dw;
        const y2 = last[1] * dh;
        const angle = Math.atan2(y2 - y1, x2 - x1);
        const headLen = Math.max(12, ctx.lineWidth * 3.5);
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x2 - headLen * Math.cos(angle - Math.PI / 6), y2 - headLen * Math.sin(angle - Math.PI / 6));
        ctx.lineTo(x2 - headLen * Math.cos(angle + Math.PI / 6), y2 - headLen * Math.sin(angle + Math.PI / 6));
        ctx.closePath();
        ctx.fill();
      } else {
        ctx.beginPath();
        ctx.moveTo(first[0] * dw, first[1] * dh);
        for (let i = 1; i < item.points.length; i++) {
          ctx.lineTo(item.points[i][0] * dw, item.points[i][1] * dh);
        }
        ctx.stroke();
      }
      ctx.restore();
    }
  }, []);

  useEffect(() => {
    window.addEventListener('resize', redrawAnnotations);
    return () => window.removeEventListener('resize', redrawAnnotations);
  }, [redrawAnnotations]);

  const handleBypassConsent = async () => {
    setBypassingConsent(true);
    setConsentError(null);
    try {
      const res = await bypassRemoteConsent(device.id, consentRequestId);
      if (res.success) {
        consentOutcomeRef.current = 'approved';
        setAdminConsentBypassed(true);
        setConsentDenied(false);
        setConsentTimedOut(false);
        setConsentGranted(true);
        setConsentBypassReason('Unattended administrative bypass applied.');
        showTransientBanner(`Consent bypass authorized and audited for ${device.hostname}.`);
      } else {
        setConsentError(res.error || 'Failed to bypass remote user consent.');
      }
    } catch (e: unknown) {
      setConsentError(e instanceof Error ? e.message : 'Failed to bypass remote user consent.');
    } finally {
      setBypassingConsent(false);
    }
  };

  const handleTriggerElevation = async () => {
    setElevating(true);
    setElevateSuccessMsg(null);
    try {
      const res = await elevateRemoteAgent(device.id, {
        credentialSource: elevateSource,
        adminUsername: elevateSource === 'custom_admin' ? customAdminUsername : undefined,
        adminPassword: elevateSource === 'custom_admin' ? customAdminPassword : undefined,
        elevationAction: elevateTargetAction
      });
      if (res.mfaRequired) {
        setElevateMfaOpen(true);
        return;
      }
      if (res.success) {
        setCustomAdminPassword('');
        setAgentPrivilegeLevel(res.newPrivilegeLevel || 'elevated_admin');
        setElevateIsError(false);
        setElevateSuccessMsg(res.message);
      } else {
        setCustomAdminPassword('');
        setElevateIsError(true);
        setElevateSuccessMsg(res.error || 'Remote elevation failed');
      }
    } catch (e: unknown) {
      setCustomAdminPassword('');
      setElevateIsError(true);
      setElevateSuccessMsg(e instanceof Error ? e.message : 'Remote elevation failed');
    } finally {
      setElevating(false);
    }
  };

  const isNativeWss =
    sessionDescriptor?.transport === 'native_wss' &&
    Boolean(sessionDescriptor?.mediaWsPath) &&
    activeMode !== 'amt_kvm' &&
    activeMode !== 'amt_sol';
  useEffect(() => {
    if (!isNativeWss || !effectiveConsentGranted) return;
    const id = window.setInterval(() => {
      const count = fpsWindowCountRef.current;
      fpsWindowCountRef.current = 0;
      setLiveFps((prev) => (prev === count ? prev : count));
    }, 1000);
    return () => window.clearInterval(id);
  }, [isNativeWss, effectiveConsentGranted]);
  const amtToken = (() => {
    if (activeMode !== 'amt_kvm' && activeMode !== 'amt_sol') return null;
    if (sessionDescriptor?.mode !== activeMode && sessionDescriptor?.transport !== activeMode) return null;
    const mediaPath = sessionDescriptor?.mediaWsPath;
    if (!mediaPath) return null;
    const queryIdx = mediaPath.indexOf('?');
    if (queryIdx === -1) return null;
    return new URLSearchParams(mediaPath.slice(queryIdx + 1)).get('amtToken') || null;
  })();

  const sendMediaControl = useCallback((payload: Record<string, unknown>) => {
    const ws = mediaWsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  }, []);

  const currentMediaKey = `${sessionDescriptor?.mediaWsPath || ''}:${sessionRetrySeq}:${isGuestPortal ? guestGrantId || '' : 'tech'}`;
  const nativeWsState = nativeStreamState.key === currentMediaKey ? nativeStreamState.wsState : 'connecting';
  const frameStats =
    nativeStreamState.key === currentMediaKey
      ? { w: nativeStreamState.w, h: nativeStreamState.h, frames: nativeStreamState.frames }
      : { w: 1280, h: 720, frames: 0 };

  useEffect(() => {
    if (!isNativeWss || !effectiveConsentGranted || nativeWsState !== 'live' || isReadOnlyMode || openPopover || showElevateModal) {
      return;
    }
    const activeEl = document.activeElement;
    if (
      activeEl instanceof HTMLInputElement ||
      activeEl instanceof HTMLTextAreaElement ||
      activeEl instanceof HTMLSelectElement ||
      (activeEl instanceof HTMLElement && (activeEl.isContentEditable || activeEl.closest('.xterm')))
    ) {
      return;
    }
    canvasRef.current?.focus({ preventScroll: true });
  }, [isNativeWss, effectiveConsentGranted, nativeWsState, isReadOnlyMode, openPopover, showElevateModal]);

  useEffect(() => {
    if (!isNativeWss || !effectiveConsentGranted || !sessionDescriptor?.mediaWsPath) return;
    let cancelled = false;
    let ws: WebSocket | null = null;
    let videoDecoder: VideoDecoder | null = null;
    let decoderConfigured = false;
    let configuredCodec: string | null = null;
    let waitingForKeyframe = true;
    let decoderFailed = false;
    let decoderDim = { w: 0, h: 0 };
    let pendingVideoFrame: VideoFrame | null = null;
    let heldDrawnFrame: VideoFrame | null = null;
    let pendingVideoMeta: { dw: number; dh: number; codecLabel: 'h264' | 'vp9' | 'av1'; isHw: boolean } | null = null;
    let videoRafId: number | null = null;
    let chosenH264Codec: string | null = null;
    let chosenVp9Codec: string | null = null;
    let chosenAv1Codec: string | null = null;
    let activeDecoderCodecName: 'h264' | 'vp9' | 'av1' | null = null;
    let currentFrameHw = false;
    let pingTimer: number | null = null;
    let lastRttSent: number | null = null;
    const probedDetails: Array<{ codec: 'h264' | 'vp9' | 'av1'; hw: boolean }> = [];
    const mediaPath = sessionDescriptor.mediaWsPath;
    const streamKey = `${mediaPath}:${sessionRetrySeq}:${isGuestPortal ? guestGrantId || '' : 'tech'}`;
    nativeFramesRef.current = 0;

    const extractAvcCodecFromAnnexB = (data: Uint8Array): string | null => {
      const hex2 = (b: number) => b.toString(16).padStart(2, '0').toUpperCase();
      for (let i = 0; i + 6 < data.byteLength; i++) {
        let startLen = 0;
        if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1) {
          startLen = 3;
        } else if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 0 && data[i + 3] === 1) {
          startLen = 4;
        }
        if (startLen === 0) continue;
        const nalIdx = i + startLen;
        if (nalIdx + 3 < data.byteLength && (data[nalIdx] & 0x1f) === 7) {
          return `avc1.${hex2(data[nalIdx + 1])}${hex2(data[nalIdx + 2])}${hex2(data[nalIdx + 3])}`;
        }
        i = nalIdx;
      }
      return null;
    };

    const resolveDecoderHardwareAccel = (): HardwareAcceleration => {
      const pref = decoderAccelRef.current;
      if (pref === 'prefer-software' || pref === 'prefer-hardware') return pref;
      const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
      const isDesktopLinux = /Linux/i.test(ua) && !/Android/i.test(ua);
      return isDesktopLinux ? 'prefer-software' : 'prefer-hardware';
    };

    const releaseQueuedFrames = () => {
      if (videoRafId !== null) {
        cancelAnimationFrame(videoRafId);
        videoRafId = null;
      }
      if (pendingVideoFrame) {
        try { pendingVideoFrame.close(); } catch { /* already closed */ }
        pendingVideoFrame = null;
      }
      if (heldDrawnFrame) {
        try { heldDrawnFrame.close(); } catch { /* already closed */ }
        heldDrawnFrame = null;
      }
      pendingVideoMeta = null;
    };

    const presentPendingFrame = () => {
      videoRafId = null;
      if (cancelled) {
        releaseQueuedFrames();
        return;
      }
      const frame = pendingVideoFrame;
      const meta = pendingVideoMeta;
      pendingVideoFrame = null;
      pendingVideoMeta = null;
      if (!frame || !meta) {
        if (frame) {
          try { frame.close(); } catch { /* already closed */ }
        }
        return;
      }
      try {
        const canvas = canvasRef.current;
        if (canvas) {
          if (canvas.width !== meta.dw || canvas.height !== meta.dh) {
            canvas.width = meta.dw;
            canvas.height = meta.dh;
          }
          const ctx = canvas.getContext('2d');
          if (ctx) ctx.drawImage(frame, 0, 0, meta.dw, meta.dh);
        }
        nativeFramesRef.current += 1;
        fpsWindowCountRef.current += 1;
        const frameCount = nativeFramesRef.current;
        setActiveCodec(meta.codecLabel);
        setActiveCodecHw(meta.isHw);
        setNativeStreamState((prev) => {
          if (
            prev.key === streamKey &&
            prev.wsState === 'live' &&
            prev.w === meta.dw &&
            prev.h === meta.dh &&
            prev.frames > 0
          ) {
            return prev;
          }
          const base =
            prev.key === streamKey
              ? prev
              : { key: streamKey, wsState: 'live' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
          return { ...base, wsState: 'live', w: meta.dw, h: meta.dh, frames: frameCount };
        });
      } finally {
        // Hold the drawn frame open until the NEXT rAF so Chromium's deferred
        // Skia GPU draw queue never collides with DMA-BUF surface recycling.
        if (heldDrawnFrame) {
          try { heldDrawnFrame.close(); } catch { /* already closed */ }
        }
        heldDrawnFrame = frame;
      }
    };

    const closeVideoDecoder = () => {
      releaseQueuedFrames();
      if (videoDecoder) {
        try {
          if (videoDecoder.state !== 'closed') videoDecoder.close();
        } catch {
          // Ignore decoder close error
        }
        videoDecoder = null;
      }
      decoderConfigured = false;
      configuredCodec = null;
      activeDecoderCodecName = null;
      waitingForKeyframe = true;
      decoderDim = { w: 0, h: 0 };
    };
    resetDecoderRef.current = () => {
      decoderFailed = false;
      closeVideoDecoder();
      try {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'request_keyframe' }));
        }
      } catch {
        // Ignore keyframe request error during decoder switch
      }
    };

    const fallbackToJpeg = () => {
      decoderFailed = true;
      closeVideoDecoder();
      setActiveCodec('jpeg');
      setActiveCodecHw(false);
      try {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'viewer_capabilities', codecs: ['jpeg'], supportsVvid: true }));
        }
      } catch {
        // Ignore capability downgrade send failure
      }
    };

    (async () => {
      let query = '';
      let globalH264Allowed = true;
      try {
        const [tk, st] = await Promise.all([
          isGuestPortal && guestGrantId ? fetchGuestWsTicket(guestGrantId) : fetchWsTicket(),
          fetchAuthStatus().catch(() => null)
        ]);
        if (st && st.h264StreamingEnabled === false) {
          globalH264Allowed = false;
        }
        if (st && st.mediaPreferredCodec && ['auto', 'h264', 'vp9', 'av1', 'jpeg'].includes(st.mediaPreferredCodec) && codecPrefRef.current === 'auto') {
          if (st.mediaPreferredCodec === 'jpeg') {
            globalH264Allowed = false;
          }
        }
        if (tk?.ticket) {
          const sep = mediaPath.includes('?') ? '&' : '?';
          query = `${sep}ticket=${encodeURIComponent(tk.ticket)}`;
        }
      } catch {
        // Fallback to session cookie auth if ticket fetch fails
      }

      if (globalH264Allowed && typeof VideoDecoder !== 'undefined' && typeof VideoDecoder.isConfigSupported === 'function') {
        const preferredAccel = resolveDecoderHardwareAccel();
        const accelCandidates: HardwareAcceleration[] =
          preferredAccel === 'prefer-software'
            ? ['prefer-software', 'no-preference', 'prefer-hardware']
            : ['prefer-hardware', 'no-preference', 'prefer-software'];
        const probeCodec = async (candidates: string[]): Promise<{ codec: string; hw: boolean } | null> => {
          for (const accel of accelCandidates) {
            for (const candidate of candidates) {
              try {
                const sup = await VideoDecoder.isConfigSupported({
                  codec: candidate,
                  optimizeForLatency: true,
                  hardwareAcceleration: accel
                });
                if (sup.supported) {
                  return { codec: candidate, hw: accel === 'prefer-hardware' };
                }
              } catch {
                // Try next profile/level string
              }
            }
          }
          return null;
        };
        const [h264Hit, vp9Hit, av1Hit] = await Promise.all([
          probeCodec(['avc1.4D402A', 'avc1.4D4028', 'avc1.42E028', 'avc1.42E01F', 'avc1.42001f']),
          probeCodec(['vp09.00.41.08', 'vp09.00.31.08', 'vp09.00.10.08']),
          probeCodec(['av01.0.08M.08', 'av01.0.05M.08', 'av01.0.04M.08'])
        ]);
        if (h264Hit) {
          chosenH264Codec = h264Hit.codec;
          probedDetails.push({ codec: 'h264', hw: h264Hit.hw });
        }
        if (vp9Hit) {
          chosenVp9Codec = vp9Hit.codec;
          probedDetails.push({ codec: 'vp9', hw: vp9Hit.hw });
        }
        if (av1Hit) {
          chosenAv1Codec = av1Hit.codec;
          probedDetails.push({ codec: 'av1', hw: av1Hit.hw });
        }
      }
      browserCodecDetailsRef.current = probedDetails;
      browserCodecListRef.current = probedDetails.map((d) => d.codec);

      if (cancelled) return;
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${wsProto}//${window.location.host}${mediaPath}${query}`);
      ws.binaryType = 'arraybuffer';
      mediaWsRef.current = ws;
      let lastDecodedTsUs = -1;
      let lastEncodedTsUs = -1;
      let lastEncodedRawMs = -1;

      ws.onopen = () => {
        if (!cancelled) {
          nativeFramesRef.current = 0;
          fpsWindowCountRef.current = 0;
          setLiveFps(0);
          setGhostWindows([]);
          setGhostStartOpen(false);
          setPrivacyBlockInput(false);
          setPrivacyBlankScreen(false);
          setPrivacyHoldThemeInfo('');
          setActiveCodec('jpeg');
          setActiveCodecHw(false);
          setBrowserCodecs(probedDetails.map((d) => d.codec));
          setNativeStreamState({
            key: streamKey,
            wsState: 'live',
            statusMsg: '',
            w: 1280,
            h: 720,
            frames: 0
          });
          try {
            const navConn = (navigator as Navigator & { connection?: { downlink?: number; rtt?: number } }).connection;
            const downlinkMbps = typeof navConn?.downlink === 'number' && navConn.downlink > 0 ? navConn.downlink : undefined;
            const rttMs = typeof navConn?.rtt === 'number' && navConn.rtt >= 0 ? navConn.rtt : undefined;
            const capCodecs: string[] =
              codecPrefRef.current === 'jpeg' ? ['jpeg'] : [...probedDetails.map((d) => d.codec), 'jpeg'];
            ws?.send(
              JSON.stringify({
                type: 'viewer_capabilities',
                codecs: capCodecs,
                codecDetails: probedDetails,
                supportsVvid: true,
                preferredCodec: codecPrefRef.current,
                ...(downlinkMbps !== undefined ? { downlinkMbps } : {}),
                ...(rttMs !== undefined ? { rttMs } : {})
              })
            );
            if (!showRemoteCursorRef.current) {
              ws?.send(JSON.stringify({ type: 'set_cursor_options', showRemoteCursor: false }));
            }
            ws?.send(
              JSON.stringify({
                type: 'set_quality',
                maxWidth: initialQualityRef.current.maxWidth,
                quality: initialQualityRef.current.quality,
                fps: initialQualityRef.current.fps,
                lockFps: initialQualityRef.current.lockFps
              })
            );
            ws?.send(JSON.stringify({ type: 'media_ping', t: Date.now() }));
            pingTimer = window.setInterval(() => {
              if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify({ type: 'media_ping', t: Date.now() }));
              }
            }, 2500);
          } catch {
            // Ignore initial quality control error
          }
        }
      };

      ws.onmessage = async (ev) => {
        if (cancelled) return;
        if (typeof ev.data === 'string') {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'recording_status') {
              if (recFallbackTimerRef.current) {
                clearTimeout(recFallbackTimerRef.current);
                recFallbackTimerRef.current = null;
              }
              applyRecordingSnapshot(msg);
              return;
            }
            if (msg.type === 'privacy_status') {
              setPrivacyBlockInput(Boolean(msg.blockInput));
              setPrivacyBlankScreen(Boolean(msg.blankScreen));
              setPrivacyHoldThemeInfo(
                msg.holdThemeMode
                  ? `${String(msg.holdThemeMode)}${msg.holdThemeTitle ? ` — ${String(msg.holdThemeTitle)}` : ''}`
                  : ''
              );
              return;
            }
            if (msg.type === 'cursor_options') {
              if (typeof msg.showRemoteCursor === 'boolean') {
                setShowRemoteCursor(msg.showRemoteCursor);
              }
              return;
            }
            if (msg.type === 'media_clipboard' && typeof msg.text === 'string' && msg.text.length > 0) {
              setRemoteClipboardText(msg.text);
              const isExplicit = Boolean(msg.explicitPull);
              if ((isExplicit || autoSyncClipboardRef.current) && navigator.clipboard?.writeText) {
                navigator.clipboard.writeText(msg.text).then(() => {
                  showTransientBanner(isExplicit ? 'Synced copied text from endpoint.' : 'Synced remote clipboard text.');
                }).catch(() => {
                  showTransientBanner('Received remote clipboard text (click Copy inside Typing menu).');
                });
              } else if (!isExplicit) {
                showTransientBanner('Received clipboard content from remote endpoint (Auto-sync OFF).');
              }
              return;
            }
            if (msg.type === 'media_pong' && typeof msg.t === 'number') {
              const rttMs = Math.max(0, Date.now() - msg.t);
              setLiveLatencyMs(rttMs);
              if (lastRttSent === null || Math.abs(rttMs - lastRttSent) >= 25) {
                lastRttSent = rttMs;
                const navConn = (navigator as Navigator & { connection?: { downlink?: number } }).connection;
                ws?.send(
                  JSON.stringify({
                    type: 'network_metrics',
                    rttMs,
                    ...(typeof navConn?.downlink === 'number' && navConn.downlink > 0 ? { downlinkMbps: navConn.downlink } : {})
                  })
                );
              }
              return;
            }
            if (msg.type === 'media_annotations_sync' && Array.isArray(msg.items)) {
              annotationsRef.current = msg.items;
              redrawAnnotations();
              return;
            }
            if (msg.type === 'media_annotate') {
              if (msg.action === 'clear') {
                annotationsRef.current = [];
              } else if (msg.action === 'undo') {
                annotationsRef.current.pop();
              } else if (Array.isArray(msg.points) && msg.points.length > 0 && msg.id) {
                const idx = annotationsRef.current.findIndex((a) => a.id === msg.id);
                const item = {
                  id: String(msg.id),
                  tool: String(msg.tool || 'pen'),
                  color: String(msg.color || '#ef4444'),
                  width: Number(msg.width || 4),
                  points: msg.points as Array<[number, number]>
                };
                if (idx >= 0) annotationsRef.current[idx] = item;
                else annotationsRef.current.push(item);
              }
              redrawAnnotations();
              return;
            }
            if (msg.type === 'media_status' || msg.type === 'media_info') {
              if (msg.type === 'media_info') {
                if (typeof msg.codecHw === 'boolean') {
                  setActiveCodecHw(msg.codecHw);
                }
                if (Array.isArray(msg.availableCodecs)) {
                  const filtered = msg.availableCodecs
                    .map((c: unknown) => String(c || '').toLowerCase())
                    .filter((c: string): c is 'h264' | 'vp9' | 'av1' | 'jpeg' =>
                      c === 'h264' || c === 'vp9' || c === 'av1' || c === 'jpeg'
                    );
                  if (filtered.length > 0) setAvailableSessionCodecs(filtered);
                }
              }
              const nextMsg = msg.detail ? String(msg.detail) : msg.statusMessage ? String(msg.statusMessage) : undefined;
              const infoW = Number(msg.width) > 0 ? Number(msg.width) : undefined;
              const infoH = Number(msg.height) > 0 ? Number(msg.height) : undefined;
              if (infoW && infoH) {
                frameDimRef.current = { w: infoW, h: infoH };
              }
              if (Array.isArray(msg.displays)) {
                setDisplays(msg.displays);
              }
              if (Array.isArray(msg.windows)) {
                setGhostWindows(
                  msg.windows
                    .filter(
                      (w: unknown): w is { id: string | number; title?: string; active?: boolean; minimized?: boolean } =>
                        Boolean(
                          w &&
                            typeof w === 'object' &&
                            'id' in w &&
                            (typeof (w as { id: unknown }).id === 'string' || typeof (w as { id: unknown }).id === 'number')
                        )
                    )
                    .map((w: { id: string | number; title?: string; active?: boolean; minimized?: boolean }) => ({
                      id: String(w.id),
                      title: String(w.title || 'Window'),
                      active: Boolean(w.active),
                      minimized: Boolean(w.minimized)
                    }))
                );
              }
              if (Number.isInteger(msg.activeMonitorIndex)) {
                setActiveMonitorIndex(Number(msg.activeMonitorIndex));
              }
              if (msg.type === 'media_info') {
                if (typeof msg.showRemoteCursor === 'boolean') {
                  setShowRemoteCursor(msg.showRemoteCursor);
                }
                if (typeof msg.blockUserInput === 'boolean') {
                  setPrivacyBlockInput(msg.blockUserInput);
                }
                if (typeof msg.blankUserScreen === 'boolean') {
                  setPrivacyBlankScreen(msg.blankUserScreen);
                }
                if (msg.activeHoldThemeMode) {
                  setPrivacyHoldThemeInfo(String(msg.activeHoldThemeMode));
                }
              }
              if (msg.type === 'media_info' && msg.recordingEnabled !== undefined) {
                setRecState({
                  enabled: Boolean(msg.recordingEnabled),
                  paused: Boolean(msg.recordingPaused),
                  recordingId: msg.recordingId ? String(msg.recordingId) : null,
                  saved: false
                });
              }
              if (msg.type === 'media_status' && msg.state === 'desktop_switched') {
                // Reset decoder cleanly across Winlogon/Default helper respawn so WebCodecs starts fresh on next IDR
                closeVideoDecoder();
                try {
                  if (ws && ws.readyState === WebSocket.OPEN) {
                    ws.send(JSON.stringify({ type: 'request_keyframe' }));
                  }
                } catch {
                  // Ignore keyframe request error during desktop switch
                }
              }
              setNativeStreamState((prev) => {
                const base =
                  prev.key === streamKey
                    ? prev
                    : { key: streamKey, wsState: 'connecting' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
                return {
                  ...base,
                  w: infoW || base.w,
                  h: infoH || base.h,
                  statusMsg: nextMsg !== undefined ? nextMsg : base.statusMsg,
                  wsState:
                    msg.state === 'error' || msg.state === 'unavailable'
                      ? 'error'
                      : msg.state === 'active' || msg.state === 'desktop_switched'
                        ? 'live'
                        : base.wsState
                };
              });
            } else if (msg.type === 'media_closed') {
              fpsWindowCountRef.current = 0;
              setLiveFps(0);
              setLiveLatencyMs(null);
              setPrivacyBlockInput(false);
              closeVideoDecoder();
              setPrivacyBlankScreen(false);
              setPrivacyHoldThemeInfo('');
              setNativeStreamState((prev) => {
                const base =
                  prev.key === streamKey
                    ? prev
                    : { key: streamKey, wsState: 'closed' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
                return {
                  ...base,
                  wsState: 'closed',
                  statusMsg: msg.reason ? String(msg.reason) : base.statusMsg
                };
              });
            }
          } catch {
            // Ignore malformed JSON control frames
          }
          return;
        }

        if (ev.data instanceof ArrayBuffer && ev.data.byteLength > 4) {
          const view = new Uint8Array(ev.data);
          const isVh26 =
            view.byteLength > 13 &&
            view[0] === 0x56 &&
            view[1] === 0x48 &&
            view[2] === 0x32 &&
            view[3] === 0x36;
          const isVvid =
            view.byteLength > 14 &&
            view[0] === 0x56 &&
            view[1] === 0x56 &&
            view[2] === 0x49 &&
            view[3] === 0x44;
          // Detect "VH26" (legacy H.264) or "VVID" (adaptive multi-codec: 1=H.264, 2=VP9, 3=AV1)
          if (isVh26 || isVvid) {
            if (codecPrefRef.current === 'jpeg') {
              return;
            }
            const pktCodecId = isVh26 ? 1 : view[4];
            const pktCodecName: 'h264' | 'vp9' | 'av1' =
              pktCodecId === 2 ? 'vp9' : pktCodecId === 3 ? 'av1' : 'h264';
            const pktFlags = isVh26 ? view[4] : view[5];
            const isKey = (pktFlags & 0x01) !== 0;
            const isHw = (pktFlags & 0x02) !== 0;
            currentFrameHw = isHw;
            const fallbackCodecStr =
              pktCodecName === 'vp9' ? chosenVp9Codec : pktCodecName === 'av1' ? chosenAv1Codec : chosenH264Codec;
            if (decoderFailed || !fallbackCodecStr || typeof VideoDecoder === 'undefined') {
              fallbackToJpeg();
              return;
            }
            const w = isVh26 ? (view[5] << 8) | view[6] : (view[6] << 8) | view[7];
            const h = isVh26 ? (view[7] << 8) | view[8] : (view[8] << 8) | view[9];
            const tsMs = isVh26
              ? ((view[9] << 24) | (view[10] << 16) | (view[11] << 8) | view[12]) >>> 0
              : ((view[10] << 24) | (view[11] << 16) | (view[12] << 8) | view[13]) >>> 0;
            const au = view.subarray(isVh26 ? 13 : 14);
            if (w <= 0 || h <= 0 || au.byteLength === 0) return;
            frameDimRef.current = { w, h };

            try {
              if (!videoDecoder || videoDecoder.state === 'closed' || activeDecoderCodecName !== pktCodecName) {
                closeVideoDecoder();
                lastDecodedTsUs = -1;
                lastEncodedTsUs = -1;
                lastEncodedRawMs = -1;
                const decCodecLabel = pktCodecName;
                videoDecoder = new VideoDecoder({
                  output: (frame) => {
                    if (cancelled) {
                      try { frame.close(); } catch { /* already closed */ }
                      return;
                    }
                    // Drop any late/reordered frame older than the last rendered frame
                    // (prevents 1-2s time-jump rubberbanding on drivers that emit B-frames).
                    const fTs = frame.timestamp;
                    if (lastDecodedTsUs >= 0 && fTs >= 0 && fTs < lastDecodedTsUs && lastDecodedTsUs - fTs < 30_000_000) {
                      try { frame.close(); } catch { /* already closed */ }
                      return;
                    }
                    lastDecodedTsUs = fTs;
                    const dw = frame.displayWidth || w;
                    const dh = frame.displayHeight || h;
                    frameDimRef.current = { w: dw, h: dh };
                    // Coalesce to the single newest decoded frame and draw inside requestAnimationFrame
                    if (pendingVideoFrame) {
                      try { pendingVideoFrame.close(); } catch { /* already closed */ }
                    }
                    pendingVideoFrame = frame;
                    pendingVideoMeta = { dw, dh, codecLabel: decCodecLabel, isHw: currentFrameHw };
                    if (videoRafId === null) {
                      videoRafId = requestAnimationFrame(presentPendingFrame);
                    }
                  },
                  error: () => {
                    if (!cancelled) fallbackToJpeg();
                  }
                });
                activeDecoderCodecName = pktCodecName;
                decoderConfigured = false;
                waitingForKeyframe = true;
              }

              const spsCodec = pktCodecName === 'h264' && isKey ? extractAvcCodecFromAnnexB(au) : null;
              const targetCodec = spsCodec || fallbackCodecStr;
              if (
                !decoderConfigured ||
                decoderDim.w !== w ||
                decoderDim.h !== h ||
                (spsCodec && spsCodec !== configuredCodec)
              ) {
                const desiredAccel = resolveDecoderHardwareAccel();
                try {
                  videoDecoder.configure({
                    codec: targetCodec,
                    optimizeForLatency: true,
                    hardwareAcceleration: desiredAccel
                  });
                  configuredCodec = targetCodec;
                } catch {
                  if (spsCodec && fallbackCodecStr && spsCodec !== fallbackCodecStr) {
                    videoDecoder.configure({
                      codec: fallbackCodecStr,
                      optimizeForLatency: true,
                      hardwareAcceleration: desiredAccel
                    });
                    configuredCodec = fallbackCodecStr;
                  } else {
                    videoDecoder.configure({
                      codec: fallbackCodecStr,
                      optimizeForLatency: true,
                      hardwareAcceleration: 'no-preference'
                    });
                    configuredCodec = fallbackCodecStr;
                  }
                }
                decoderConfigured = true;
                decoderDim = { w, h };
                waitingForKeyframe = true;
                lastDecodedTsUs = -1;
                lastEncodedTsUs = -1;
                lastEncodedRawMs = -1;
              }

              if (waitingForKeyframe) {
                if (!isKey) return;
                waitingForKeyframe = false;
                lastDecodedTsUs = -1;
              } else if (!isKey && videoDecoder.decodeQueueSize > 3) {
                // Never drop a single delta frame and keep decoding subsequent deltas (corrupts H.264 DPB).
                // Resync cleanly on the next IDR keyframe instead.
                waitingForKeyframe = true;
                try {
                  if (ws && ws.readyState === WebSocket.OPEN) {
                    ws.send(JSON.stringify({ type: 'request_keyframe' }));
                  }
                } catch {
                  // Ignore send error during resync
                }
                return;
              }

              let chunkTsUs = tsMs * 1000;
              if (isKey) {
                lastEncodedTsUs = chunkTsUs;
                lastEncodedRawMs = tsMs;
              } else if (lastEncodedRawMs >= 0 && tsMs === lastEncodedRawMs) {
                // Only bump same-ms duplicate timestamps; never mask genuinely backward PTS
                // so the output timestamp guard accurately drops out-of-order frames.
                chunkTsUs = lastEncodedTsUs + 1000;
                lastEncodedTsUs = chunkTsUs;
              } else if (lastEncodedRawMs < 0 || tsMs > lastEncodedRawMs) {
                lastEncodedTsUs = chunkTsUs;
                lastEncodedRawMs = tsMs;
              }

              videoDecoder.decode(
                new EncodedVideoChunk({
                  type: isKey ? 'key' : 'delta',
                  timestamp: chunkTsUs,
                  data: au
                })
              );
            } catch {
              fallbackToJpeg();
            }
            return;
          }

          const w = (view[0] << 8) | view[1];
          const h = (view[2] << 8) | view[3];
          if (w <= 0 || h <= 0) return;
          frameDimRef.current = { w, h };
          setActiveCodec('jpeg');
          if (bitmapInFlightRef.current) {
            return;
          }
          bitmapInFlightRef.current = true;
          const jpegSlice = view.subarray(4);
          const blob = new Blob([jpegSlice], { type: 'image/jpeg' });
          let bmp: ImageBitmap | null = null;
          try {
            bmp = await createImageBitmap(blob);
            if (cancelled) return;
            const canvas = canvasRef.current;
            if (canvas) {
              if (canvas.width !== w || canvas.height !== h) {
                canvas.width = w;
                canvas.height = h;
              }
              const ctx = canvas.getContext('2d');
              if (ctx) ctx.drawImage(bmp, 0, 0, w, h);
            }
            nativeFramesRef.current += 1;
            fpsWindowCountRef.current += 1;
            const frameCount = nativeFramesRef.current;
            setNativeStreamState((prev) => {
              if (
                prev.key === streamKey &&
                prev.wsState === 'live' &&
                prev.w === w &&
                prev.h === h &&
                prev.frames > 0
              ) {
                return prev;
              }
              const base =
                prev.key === streamKey
                  ? prev
                  : { key: streamKey, wsState: 'live' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
              return {
                ...base,
                wsState: 'live',
                w,
                h,
                frames: frameCount
              };
            });
          } catch {
            // Ignore corrupt or cancelled frame decode errors
          } finally {
            bitmapInFlightRef.current = false;
            bmp?.close();
          }
        }
      };

      ws.onerror = () => {
        if (!cancelled && !intentionalCloseRef.current) {
          setNativeStreamState((prev) => {
            const base =
              prev.key === streamKey
                ? prev
                : { key: streamKey, wsState: 'error' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
            return { ...base, wsState: 'error' };
          });
        }
      };
      ws.onclose = () => {
        if (!cancelled && !intentionalCloseRef.current && mediaWsRef.current === ws) {
          closeVideoDecoder();
          fpsWindowCountRef.current = 0;
          setLiveFps(0);
          setGhostWindows([]);
          setGhostStartOpen(false);
          setPrivacyBlockInput(false);
          setPrivacyBlankScreen(false);
          setPrivacyHoldThemeInfo('');
          setNativeStreamState((prev) => {
            const base =
              prev.key === streamKey
                ? prev
                : { key: streamKey, wsState: 'closed' as const, statusMsg: '', w: 1280, h: 720, frames: 0 };
            return { ...base, wsState: 'closed' };
          });
        }
      };
    })();

    return () => {
      cancelled = true;
      if (pingTimer !== null) window.clearInterval(pingTimer);
      resetDecoderRef.current = null;
      mediaWsRef.current = null;
      closeVideoDecoder();
      if (ws) {
        try {
          if (ws.readyState === WebSocket.OPEN && !popoutHandoffRef.current) {
            ws.send(JSON.stringify({ type: 'media_stop' }));
          }
          ws.close();
        } catch {
          // Ignore WebSocket cleanup errors on close
        }
      }
    };
  }, [
    isNativeWss,
    effectiveConsentGranted,
    sessionDescriptor?.mediaWsPath,
    isGuestPortal,
    guestGrantId,
    sessionRetrySeq,
    redrawAnnotations,
    applyRecordingSnapshot,
    showTransientBanner
  ]);

  const mapCanvasCoords = (e: React.MouseEvent<HTMLCanvasElement>): { x: number; y: number } => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const rx = (e.clientX - rect.left) / Math.max(1, rect.width);
    const ry = (e.clientY - rect.top) / Math.max(1, rect.height);
    return {
      x: Math.max(0, Math.round(rx * frameDimRef.current.w)),
      y: Math.max(0, Math.round(ry * frameDimRef.current.h))
    };
  };

  return (
    <div
      className={isStandalonePopout ? undefined : 'modal-backdrop'}
      style={
        isStandalonePopout
          ? { position: 'fixed', inset: 0, zIndex: 999, background: 'var(--bg-gradient, #0a0f1c)', display: 'flex', flexDirection: 'column' }
          : undefined
      }
      id="remote-screen-modal"
    >
      <div
        className="glass-modal glass-modal-lg"
        role="dialog"
        aria-modal="true"
        aria-label={`Remote session for ${device.hostname}`}
        style={
          isStandalonePopout
            ? { width: '100vw', height: '100vh', maxWidth: '100vw', maxHeight: '100vh', borderRadius: 0 }
            : { height: '92vh', maxWidth: '1380px' }
        }
      >
        {/* Modal Header */}
        <div className="modal-header" style={{ padding: '0.75rem 1.25rem', gap: '0.75rem', flexWrap: 'wrap' }}>
          <div className="modal-title" style={{ fontSize: '1rem', gap: '0.55rem', flexWrap: 'wrap' }}>
            {activeMode === 'ghost' ? (
              <>
                <EyeOff size={18} style={{ color: 'var(--secondary)' }} />
                <span>Ghost Session — {device.hostname}</span>
                <span
                  className="status-pill"
                  style={{
                    background: 'rgba(168, 85, 247, 0.14)',
                    color: 'var(--secondary)',
                    border: '1px solid rgba(168, 85, 247, 0.35)'
                  }}
                >
                  Ghost Session (User Undisturbed)
                </span>
              </>
            ) : activeMode === 'amt_kvm' ? (
              <>
                <Cpu size={18} style={{ color: 'var(--accent-info)' }} />
                <span>Intel vPro Hardware KVM — {device.hostname}</span>
                <span className="status-pill status-info">Hardware KVM (Out-of-Band)</span>
              </>
            ) : activeMode === 'amt_sol' ? (
              <>
                <Terminal size={18} style={{ color: 'var(--primary)' }} />
                <span>Intel vPro Serial Console — {device.hostname}</span>
                <span className="status-pill status-info">Serial BIOS Console</span>
              </>
            ) : isReadOnlyMode ? (
              <>
                <Eye size={18} style={{ color: 'var(--accent-warning)' }} />
                <span>View-Only Screen Share — {device.hostname}</span>
                <span className="status-pill status-reboot">View Only</span>
              </>
            ) : (
              <>
                <Monitor size={18} style={{ color: 'var(--primary)' }} />
                <span>Interactive Screen Control — {device.hostname}</span>
                <span className="status-pill status-online">Remote Desktop</span>
              </>
            )}

            {/* Mode Switcher */}
            <div
              style={{
                display: 'flex',
                background: 'var(--surface-panel-muted)',
                border: '1px solid var(--glass-border)',
                borderRadius: '6px',
                padding: '2px',
                marginLeft: '0.35rem',
                gap: '2px'
              }}
            >
              {canUseKvm && (
                <>
                  <button
                    type="button"
                    className={`btn-glass ${activeMode === 'kvm' ? 'btn-primary' : ''}`}
                    style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                    onClick={() => setSessionMode('kvm')}
                  >
                    Remote Desktop
                  </button>
                  {isGuestPortal && (
                    <button
                      type="button"
                      className={`btn-glass ${activeMode === 'view_only' ? 'btn-primary' : ''}`}
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                      onClick={() => setSessionMode('view_only')}
                    >
                      View Only
                    </button>
                  )}
                </>
              )}
              {canUseGhost && (
                <button
                  type="button"
                  className={`btn-glass ${activeMode === 'ghost' ? 'btn-primary' : ''}`}
                  style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                  onClick={() => setSessionMode('ghost')}
                  title="Open an isolated Ghost Session without interfering with the signed-in user"
                >
                  Ghost Session
                </button>
              )}
              {!isGuestPortal && amtEligible && (
                <>
                  <button
                    type="button"
                    className={`btn-glass ${activeMode === 'amt_kvm' ? 'btn-primary' : ''}`}
                    style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                    onClick={() => setSessionMode('amt_kvm')}
                    title="Connect to hardware KVM (BIOS / pre-boot access)"
                  >
                    Intel vPro KVM
                  </button>
                  <button
                    type="button"
                    className={`btn-glass ${activeMode === 'amt_sol' ? 'btn-primary' : ''}`}
                    style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                    onClick={() => setSessionMode('amt_sol')}
                    title="Out-of-Band Intel vPro Serial Console"
                  >
                    Serial Console
                  </button>
                </>
              )}
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
            {/* Server-Side Session Recording Controls (Available to techs whenever NOT in Stealth Mode, even if global auto-rec is OFF) */}
            {!effectiveStealthForTechs && !isGuestPortal && isNativeWss && effectiveConsentGranted && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                {showVisualRecBadge && recState.enabled && (
                  <span
                    className="status-pill"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.3rem',
                      padding: '0.2rem 0.55rem',
                      borderRadius: '20px',
                      background: recState.paused ? 'rgba(245, 158, 11, 0.16)' : 'rgba(239, 68, 68, 0.16)',
                      border: `1px solid ${recState.paused ? 'rgba(245, 158, 11, 0.42)' : 'rgba(239, 68, 68, 0.42)'}`,
                      color: recState.paused ? 'var(--accent-warning)' : 'var(--accent-danger)',
                      fontSize: '0.7rem',
                      fontWeight: 700
                    }}
                    title={recState.paused ? 'Server-side recording paused' : 'Server-side compliance recording active'}
                  >
                    <CircleDot size={11} className={recState.paused ? undefined : 'animate-pulse'} />
                    <span>
                      {recState.paused ? 'REC PAUSED' : 'REC'}{' '}
                      {Math.floor(recordSeconds / 60).toString().padStart(2, '0')}:
                      {(recordSeconds % 60).toString().padStart(2, '0')}
                    </span>
                  </span>
                )}

                {!recState.enabled ? (
                  <button
                    type="button"
                    className="btn-glass"
                    style={{
                      padding: '0.24rem 0.55rem',
                      fontSize: '0.72rem',
                      borderColor: 'rgba(239, 68, 68, 0.35)',
                      color: 'var(--accent-danger)'
                    }}
                    disabled={recActionPending}
                    onClick={() => handleRecordingAction('start')}
                    id="remote-start-rec-btn"
                    title="Start server-side session recording (ffmpeg)"
                  >
                    <CircleDot size={12} />
                    <span>Start REC</span>
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.24rem 0.5rem', fontSize: '0.72rem' }}
                      disabled={recActionPending}
                      onClick={() => handleRecordingAction(recState.paused ? 'resume' : 'pause')}
                      id="remote-pause-rec-btn"
                      title={recState.paused ? 'Resume server-side recording' : 'Pause server-side recording'}
                    >
                      {recState.paused ? <Play size={11} /> : <Pause size={11} />}
                      <span>{recState.paused ? 'Resume' : 'Pause'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-danger"
                      style={{ padding: '0.24rem 0.5rem', fontSize: '0.72rem' }}
                      disabled={recActionPending}
                      onClick={() => handleRecordingAction('stop')}
                      id="remote-stop-rec-btn"
                      title="Stop and save server-side recording"
                    >
                      <Square size={11} />
                      <span>Stop REC</span>
                    </button>
                  </>
                )}

                {!recState.enabled && recState.saved && recState.recordingId && (
                  <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                    Saved ({recState.recordingId})
                  </span>
                )}
              </div>
            )}

            {!isStandalonePopout && !isGuestPortal && (
              <button
                type="button"
                className="btn-glass"
                style={{ padding: '0.28rem 0.55rem', fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                onClick={() => {
                  const popType = activeMode === 'ghost' ? 'ghost' : 'remote';
                  popoutHandoffRef.current = true;
                  window.open(`/popout/${popType}/${encodeURIComponent(device.id)}`, '_blank', 'noopener,noreferrer,width=1360,height=860');
                  onClose();
                }}
                title="Open remote control window in a dedicated browser pop-out window"
                id="remote-popout-btn"
              >
                <ExternalLink size={13} />
                <span>Pop Out</span>
              </button>
            )}

            {!isGuestPortal && (device as { device_scope?: string }).device_scope === 'quicksupport' && (
              <select
                className="btn-glass"
                aria-label="Move the client's QuickSupport bar"
                title="Move the QuickSupport bar on the client's screen"
                value=""
                style={{ padding: '0.28rem 0.45rem', fontSize: '0.72rem' }}
                onChange={(e) => {
                  const pos = e.target.value as Parameters<typeof moveQuickSupportBar>[1];
                  if (pos) void moveQuickSupportBar(device.id, pos);
                }}
              >
                <option value="">Move client bar…</option>
                <option value="top">Top</option>
                <option value="bottom">Bottom</option>
                <option value="left">Left</option>
                <option value="right">Right</option>
                <option value="top-left">Top left</option>
                <option value="top-right">Top right</option>
                <option value="bottom-left">Bottom left</option>
                <option value="bottom-right">Bottom right</option>
              </select>
            )}
            {!isGuestPortal && showElevateButton && agentPrivilegeLevel !== 'system_service' && (
              <button
                type="button"
                className="btn-glass"
                style={{
                  padding: '0.28rem 0.55rem',
                  fontSize: '0.72rem',
                  background: showElevateModal ? 'rgba(245, 158, 11, 0.22)' : 'rgba(245, 158, 11, 0.1)',
                  borderColor: 'rgba(245, 158, 11, 0.45)',
                  color: 'var(--accent-warning)'
                }}
                onClick={() => setShowElevateModal(!showElevateModal)}
                title="Elevate session privileges"
              >
                <KeyRound size={13} />
                <span>Elevate ({formatPrivilegeLevel(agentPrivilegeLevel)})</span>
              </button>
            )}

            {!isGuestPortal && (() => {
              const inGhostMode = sessionMode === 'ghost';
              return (
              <button
                type="button"
                className="btn-glass"
                disabled={inGhostMode}
                style={{
                  padding: '0.28rem 0.55rem',
                  fontSize: '0.72rem',
                  opacity: inGhostMode ? 0.45 : 1,
                  borderColor: !inGhostMode && autoLockOnDisconnect ? 'rgba(16, 185, 129, 0.45)' : undefined,
                  color: !inGhostMode && autoLockOnDisconnect ? 'var(--accent-success)' : 'var(--text-muted)'
                }}
                onClick={() => {
                  if (!inGhostMode) setAutoLockOnDisconnect(!autoLockOnDisconnect);
                }}
                title={
                  inGhostMode
                    ? hadInteractiveSession
                      ? 'Auto-Lock is disabled while viewing Ghost Mode — you will be asked whether to lock Interactive Desktop when closing'
                      : 'Auto-Lock only applies to Interactive Desktop sessions (not Ghost sessions)'
                    : autoLockOnDisconnect
                      ? 'Endpoint screen will lock automatically when this session disconnects'
                      : 'Auto-Lock on Disconnect is disabled'
                }
              >
                <Lock size={13} />
                <span>Auto-Lock</span>
              </button>
              );
            })()}

            <button
              type="button"
              className="btn-glass btn-icon"
              onClick={handleClose}
              disabled={closingAndSaving}
              id="close-remote-modal-btn"
              aria-label="Close remote session"
              title="Close"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {recordingSaveError && (
          <div
            style={{
              padding: '0.6rem 1.25rem',
              background: 'rgba(239, 68, 68, 0.16)',
              borderBottom: '1px solid rgba(239, 68, 68, 0.4)',
              color: 'var(--accent-danger)',
              fontSize: '0.8rem',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
              flexWrap: 'wrap'
            }}
          >
            <span>{recordingSaveError}</span>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn-glass"
                style={{ padding: '0.2rem 0.65rem', fontSize: '0.74rem' }}
                disabled={closingAndSaving}
                onClick={handleClose}
              >
                Retry &amp; Close
              </button>
              <button
                type="button"
                className="btn-glass btn-danger"
                style={{ padding: '0.2rem 0.65rem', fontSize: '0.74rem' }}
                disabled={closingAndSaving}
                onClick={onClose}
              >
                Discard &amp; Close
              </button>
            </div>
          </div>
        )}

        {/* Consent Warning Banner */}
        {!effectiveConsentGranted && (
          <div
            style={{
              padding: '0.7rem 1.25rem',
              background: effectiveConsentTimedOut || effectiveConsentDenied ? 'rgba(239, 68, 68, 0.16)' : 'rgba(245, 158, 11, 0.15)',
              borderBottom: `1px solid ${effectiveConsentTimedOut || effectiveConsentDenied ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.3)'}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
              color: effectiveConsentTimedOut || effectiveConsentDenied ? 'var(--accent-danger)' : 'var(--accent-warning)',
              fontSize: '0.82rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Shield size={18} />
              {effectiveConsentDenied ? (
                <span>
                  <strong>End user declined remote access:</strong> {activeConsentStatusDetail || 'The remote user clicked Deny on the consent prompt.'}
                </span>
              ) : effectiveConsentTimedOut ? (
                <span>
                  <strong>End-user consent timed out (Denied by policy):</strong> The remote user did not approve screen sharing within the policy window.
                </span>
              ) : (
                <span>
                  <strong>User Consent Required:</strong> Prompting end user on {device.hostname} ({activeConsentCountdown}s remaining — timeout action:{' '}
                  <strong>{activeConsentTimeoutAction === 'allow' ? 'Auto-Allow' : 'Deny Session'}</strong>).
                </span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              {(effectiveConsentTimedOut || effectiveConsentDenied) && (
                <>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem' }}
                    onClick={() => {
                      if (guestGrantId) {
                        setGuestConsentState({
                          status: 'idle',
                          requestId: null,
                          countdown: 30,
                          timeoutAction: 'deny',
                          detail: null
                        });
                        setSessionRetrySeq((s) => s + 1);
                      } else {
                        setConsentTimedOut(false);
                        setConsentDenied(false);
                        setConsentStatusDetail(null);
                        setConsentCountdown(30);
                        setConsentRetrySeq((s) => s + 1);
                      }
                    }}
                  >
                    Retry Prompt
                  </button>
                  <button
                    type="button"
                    className="btn-glass btn-danger"
                    style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem' }}
                    onClick={handleClose}
                  >
                    Close
                  </button>
                </>
              )}
              {!isGuestPortal && !effectiveConsentTimedOut && !effectiveConsentDenied && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{
                    padding: '0.25rem 0.75rem',
                    fontSize: '0.75rem',
                    background: 'rgba(245, 158, 11, 0.22)',
                    borderColor: 'rgba(245, 158, 11, 0.5)',
                    color: 'var(--accent-warning)',
                    fontWeight: 700
                  }}
                  disabled={bypassingConsent}
                  onClick={handleBypassConsent}
                >
                  {bypassingConsent ? 'Authorizing...' : 'Bypass Consent (Unattended)'}
                </button>
              )}
            </div>
          </div>
        )}

        {consentError && !effectiveConsentGranted && (
          <div style={{ padding: '0.5rem 1.25rem', background: 'rgba(239, 68, 68, 0.14)', borderBottom: '1px solid rgba(239, 68, 68, 0.35)', color: 'var(--accent-danger)', fontSize: '0.8rem' }}>
            {consentError}
          </div>
        )}

        {/* Live Native WSS Canvas & Intel AMT KVM Tunnel */}
        <div
          ref={viewerStageRef}
          style={{
            flex: 1,
            minHeight: 0,
            minWidth: 0,
            position: 'relative',
            background: '#070b14',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden'
          }}
        >
          {activeMode === 'amt_kvm' && effectiveConsentGranted && sessionNegotiated && (!sessionDescriptor?.consentRequired || Boolean(amtToken)) ? (
            <React.Suspense fallback={<div style={{ padding: '2rem', color: 'var(--text-dim)', textAlign: 'center' }}>Loading Intel AMT KVM console...</div>}>
              <AmtKvmCanvas
                deviceId={device.id}
                hostname={device.hostname}
                amtToken={amtToken}
                onRequestFreshToken={handleRequestFreshAmtToken}
              />
            </React.Suspense>
          ) : activeMode === 'amt_sol' && effectiveConsentGranted && sessionNegotiated && (!sessionDescriptor?.consentRequired || Boolean(amtToken)) ? (
            <React.Suspense fallback={<div style={{ padding: '2rem', color: 'var(--text-dim)', textAlign: 'center' }}>Loading Intel AMT SOL terminal...</div>}>
              <AmtSolTerminal
                deviceId={device.id}
                hostname={device.hostname}
                amtToken={amtToken}
                initialReconnectAttempt={amtSolAttempt}
                onReconnectAttemptChange={handleAmtAttemptChange}
                onRequestFreshToken={handleRequestFreshAmtToken}
              />
            </React.Suspense>
          ) : isNativeWss && effectiveConsentGranted ? (
            <>
              {/* Grouped Remote Session Control Toolbar (Theme-Aware & Organized at 1280px–1440px) */}
              <div
                style={{
                  padding: '0.4rem 0.85rem',
                  background: 'var(--surface-elevated)',
                  borderBottom: '1px solid var(--glass-border)',
                  fontSize: '0.73rem',
                  color: 'var(--text-muted)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.5rem',
                  flexWrap: 'wrap',
                  position: 'relative',
                  zIndex: 30
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                    {frameStats.w}×{frameStats.h}
                  </span>
                  <span
                    id="remote-stream-fps-pill"
                    style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem', color: 'var(--text-dim)' }}
                    title="Measured decoded frames per second"
                  >
                    {liveFps} FPS
                  </span>
                  {liveLatencyMs !== null && (
                    <span
                      id="remote-stream-latency-pill"
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.68rem',
                        color: liveLatencyMs < 60 ? '#34d399' : liveLatencyMs < 150 ? '#fbbf24' : '#f87171'
                      }}
                      title="Round-trip latency (viewer <-> server)"
                    >
                      {liveLatencyMs} ms
                    </span>
                  )}
                  <span
                    className={`status-pill ${activeCodec !== 'jpeg' ? 'status-online' : 'status-offline'}`}
                    style={{ fontSize: '0.64rem', padding: '0.08rem 0.42rem' }}
                    title={
                      activeCodec !== 'jpeg'
                        ? `Adaptive WebCodecs ${activeCodec.toUpperCase()} stream (${activeCodecHw ? 'hardware accelerated' : 'software fallback'})`
                        : 'JPEG frame stream (automatic fallback)'
                    }
                    id="remote-stream-codec-pill"
                  >
                    {activeCodec === 'jpeg'
                      ? 'JPEG'
                      : `${activeCodec.toUpperCase()} · ${activeCodecHw ? 'HW' : 'SW'}`}
                  </span>

                  {/* Multi-Monitor Selector (only shown when > 1 display) */}
                  {displays.length > 1 ? (
                    <select
                      className="glass-select"
                      aria-label="Select Remote Monitor"
                      value={activeMonitorIndex}
                      onChange={(e) => {
                        const idx = Number(e.target.value);
                        setActiveMonitorIndex(idx);
                        sendMediaControl({ type: 'select_monitor', monitorIndex: idx });
                      }}
                      style={{ width: 'auto', padding: '0.16rem 0.45rem', fontSize: '0.71rem' }}
                      id="remote-monitor-select"
                    >
                      {displays.map((d) => (
                        <option key={d.index} value={d.index}>
                          {d.name || `Display ${d.index + 1}`}
                          {d.width && d.height ? ` (${d.width}×${d.height})` : ''}
                          {d.primary ? ' ★' : ''}
                        </option>
                      ))}
                      <option value={-1}>All Displays</option>
                    </select>
                  ) : null}

                  {/* View Only Toggle */}
                  {activeMode !== 'view_only' && (
                    <>
                      <button
                        type="button"
                        className={`btn-glass ${techViewOnly ? 'btn-primary' : ''}`}
                        style={{ padding: '0.2rem 0.5rem', fontSize: '0.71rem' }}
                        onClick={() => {
                          const next = !techViewOnly;
                          setTechViewOnly(next);
                          sendMediaControl({ type: 'set_view_only', viewOnly: next });
                          showTransientBanner(next ? 'View-Only mode enabled — mouse & keyboard input paused.' : 'Interactive control resumed.');
                        }}
                        id="remote-view-only-btn"
                        title="Pause local mouse/keyboard transmission to prevent accidental input"
                      >
                        {techViewOnly ? <EyeOff size={12} /> : <Eye size={12} />}
                        <span>{techViewOnly ? 'View Only (Paused)' : 'View Only'}</span>
                      </button>
                      <button
                        type="button"
                        className={`btn-glass ${annotateActive ? 'btn-primary' : ''}`}
                        style={{ padding: '0.2rem 0.5rem', fontSize: '0.71rem' }}
                        onClick={() => {
                          setAnnotateActive((prev) => !prev);
                          redrawAnnotations();
                        }}
                        id="remote-annotate-btn"
                        title="Draw on the remote user's screen (visible live on endpoint)"
                      >
                        <PenTool size={12} />
                        <span>{annotateActive ? 'Annotating' : 'Annotate'}</span>
                      </button>
                    </>
                  )}
                </div>

                <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  {/* Display / Quality Popover */}
                  <div style={{ position: 'relative' }}>
                    <button
                      ref={qualityBtnRef}
                      type="button"
                      className={`btn-glass ${openPopover === 'quality' ? 'btn-primary' : ''}`}
                      style={{ padding: '0.22rem 0.52rem', fontSize: '0.71rem' }}
                      onClick={() => {
                        setGhostStartOpen(false);
                        const next = openPopover === 'quality' ? null : 'quality';
                        updatePopoverPosition(next);
                        setOpenPopover(next);
                      }}
                      id="remote-quality-btn"
                    >
                      <Sliders size={12} />
                      <span>Display / Quality</span>
                      <ChevronDown size={11} />
                    </button>
                    {openPopover === 'quality' && (
                      <div
                        style={{
                          position: 'absolute',
                          top: 'calc(100% + 6px)',
                          ...(popoverLeftOffset !== null ? { left: `${popoverLeftOffset}px`, right: 'auto' } : { right: 0 }),
                          width: '275px',
                          maxWidth: popoverMaxWidth !== null ? `${popoverMaxWidth}px` : 'calc(100vw - 24px)',
                          background: 'var(--surface-elevated)',
                          border: '1px solid var(--glass-border-highlight)',
                          borderRadius: '10px',
                          padding: '0.85rem',
                          boxShadow: 'var(--glass-shadow)',
                          zIndex: 60,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.65rem'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong style={{ fontSize: '0.78rem', color: 'var(--text-main)' }}>Stream Display &amp; Quality</strong>
                          <button type="button" className="btn-glass btn-icon" style={{ padding: '2px' }} onClick={() => setOpenPopover(null)}>
                            <X size={13} />
                          </button>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Resolution Ceiling</label>
                          <select
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={qualityMaxWidth}
                            onChange={(e) => handleSendQualityPreset(Number(e.target.value) as 3840 | 1920 | 1280, qualityLevel, qualityFps)}
                          >
                            <option value={3840}>Native (up to 4K / 3840px)</option>
                            <option value={1920}>1080p Full HD (1920px)</option>
                            <option value={1280}>720p Compact (1280px)</option>
                          </select>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Image Quality</label>
                          <select
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={qualityLevel}
                            onChange={(e) => handleSendQualityPreset(qualityMaxWidth, Number(e.target.value), qualityFps)}
                          >
                            <option value={90}>High Sharpness (90)</option>
                            <option value={80}>Crisp Native (80)</option>
                            <option value={75}>Balanced (75)</option>
                            <option value={55}>Fast / Low Bandwidth (55)</option>
                          </select>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Frame Rate (FPS)</label>
                          <select
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={qualityFps}
                            onChange={(e) => handleSendQualityPreset(qualityMaxWidth, qualityLevel, Number(e.target.value))}
                          >
                            <option value={60}>60 FPS (Ultra Smooth)</option>
                            <option value={30}>30 FPS (Smooth)</option>
                            <option value={15}>15 FPS (Standard)</option>
                            <option value={8}>8 FPS (Conserve CPU/BW)</option>
                            <option value={4}>4 FPS (Low Bandwidth)</option>
                          </select>
                          <label
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              gap: '0.4rem',
                              marginTop: '0.4rem',
                              fontSize: '0.7rem',
                              color: 'var(--text-muted)',
                              cursor: 'pointer'
                            }}
                          >
                            <input
                              type="checkbox"
                              checked={lockFps}
                              onChange={(e) => handleSendQualityPreset(qualityMaxWidth, qualityLevel, qualityFps, e.target.checked)}
                              id="remote-lock-fps-checkbox"
                            />
                            <span>Lock to max FPS (Constant Frame Rate)</span>
                          </label>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Stream Codec</label>
                          <select
                            id="remote-codec-select"
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={codecPreference}
                            onChange={(e) => {
                              const raw = e.target.value;
                              const nextPref: 'auto' | 'h264' | 'vp9' | 'av1' | 'jpeg' =
                                raw === 'h264' || raw === 'vp9' || raw === 'av1' || raw === 'jpeg' ? raw : 'auto';
                              setCodecPreference(nextPref);
                              codecPrefRef.current = nextPref;
                              const advertised =
                                nextPref === 'jpeg' ? ['jpeg'] : [...browserCodecListRef.current, 'jpeg'];
                              sendMediaControl({
                                type: 'viewer_capabilities',
                                codecs: advertised,
                                codecDetails: browserCodecDetailsRef.current,
                                supportsVvid: true,
                                preferredCodec: nextPref
                              });
                              sendMediaControl({
                                type: 'set_codec',
                                codec: nextPref
                              });
                            }}
                          >
                            <option value="auto" disabled={browserCodecs.length === 0}>
                              {browserCodecs.length > 0
                                ? 'Auto (Best for Network: H.264 / VP9 / AV1)'
                                : 'Auto (Browser JPEG Only)'}
                            </option>
                            <option
                              value="av1"
                              disabled={!browserCodecs.includes('av1') || !availableSessionCodecs.includes('av1')}
                            >
                              AV1 (Lowest Bandwidth)
                            </option>
                            <option
                              value="vp9"
                              disabled={!browserCodecs.includes('vp9') || !availableSessionCodecs.includes('vp9')}
                            >
                              VP9 (Royalty-Free / Crisp Text)
                            </option>
                            <option
                              value="h264"
                              disabled={!browserCodecs.includes('h264') || !availableSessionCodecs.includes('h264')}
                            >
                              H.264 (Lowest Latency)
                            </option>
                            <option value="jpeg">Force JPEG</option>
                          </select>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Browser Video Decoder</label>
                          <select
                            id="remote-decoder-accel-select"
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={decoderAccel}
                            onChange={(e) => {
                              const raw = e.target.value;
                              const nextAccel: 'auto' | 'prefer-software' | 'prefer-hardware' =
                                raw === 'prefer-software' || raw === 'prefer-hardware' ? raw : 'auto';
                              setDecoderAccel(nextAccel);
                              decoderAccelRef.current = nextAccel;
                              try {
                                localStorage.setItem('vitrine_remote_decoder_accel', nextAccel);
                              } catch {
                                // Ignore storage errors
                              }
                              resetDecoderRef.current?.();
                            }}
                          >
                            <option value="auto">Auto (SW on Linux, HW on Win/Mac)</option>
                            <option value="prefer-software">Software (Tear-Free / Low Latency)</option>
                            <option value="prefer-hardware">Hardware (GPU)</option>
                          </select>
                        </div>
                        <div>
                          <label className="form-label" style={{ fontSize: '0.68rem', marginBottom: '0.2rem' }}>Local Pointer Style</label>
                          <select
                            id="remote-local-cursor-select"
                            className="glass-select"
                            style={{ padding: '0.3rem 0.5rem', fontSize: '0.75rem' }}
                            value={localCursorStyle}
                            onChange={(e) => {
                              const nextStyle = e.target.value as 'crosshair' | 'arrow' | 'dot' | 'none';
                              setLocalCursorStyle(nextStyle);
                              try {
                                localStorage.setItem('vitrine_remote_cursor_style', nextStyle);
                              } catch {
                                // Ignore storage errors
                              }
                            }}
                          >
                            <option value="crosshair">Crosshair</option>
                            <option value="arrow">Standard Arrow</option>
                            <option value="dot">Precision Dot</option>
                            <option value="none">Hidden (Remote Cursor Only)</option>
                          </select>
                        </div>
                        <label
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.45rem',
                            fontSize: '0.74rem',
                            color: 'var(--text-main)',
                            cursor: 'pointer'
                          }}
                        >
                          <input
                            id="remote-show-cursor-checkbox"
                            type="checkbox"
                            checked={showRemoteCursor}
                            onChange={(e) => {
                              const next = e.target.checked;
                              setShowRemoteCursor(next);
                              showRemoteCursorRef.current = next;
                              sendMediaControl({ type: 'set_cursor_options', showRemoteCursor: next });
                            }}
                          />
                          <MousePointer size={12} />
                          <span>Show Remote Endpoint Cursor</span>
                        </label>
                        <div style={{ display: 'flex', gap: '0.35rem' }}>
                          <button
                            type="button"
                            className={`btn-glass ${scaleMode === 'fit' ? 'btn-primary' : ''}`}
                            style={{ flex: 1, fontSize: '0.71rem', padding: '0.3rem' }}
                            onClick={() => setScaleMode('fit')}
                          >
                            Fit Screen
                          </button>
                          <button
                            type="button"
                            className={`btn-glass ${scaleMode === 'actual' ? 'btn-primary' : ''}`}
                            style={{ flex: 1, fontSize: '0.71rem', padding: '0.3rem' }}
                            onClick={() => setScaleMode('actual')}
                          >
                            1:1 Pixels
                          </button>
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Block Input & Blank Screen Privacy Controls (Interactive KVM Only) */}
                  {activeMode === 'kvm' && !isGuestPortal && !isReadOnlyMode && (
                    <>
                      <button
                        type="button"
                        id="remote-block-input-btn"
                        className={`btn-glass ${privacyBlockInput ? 'btn-primary' : ''}`}
                        style={{
                          padding: '0.22rem 0.52rem',
                          fontSize: '0.71rem',
                          ...(privacyBlockInput
                            ? { background: 'rgba(245, 158, 11, 0.25)', borderColor: 'rgba(245, 158, 11, 0.65)', color: '#fbbf24' }
                            : {})
                        }}
                        onClick={() => {
                          const next = !privacyBlockInput;
                          setPrivacyBlockInput(next);
                          sendMediaControl({
                            type: 'set_privacy_mode',
                            blockInput: next,
                            blankScreen: privacyBlankScreen
                          });
                          showTransientBanner(next ? 'End-user mouse & keyboard input blocked.' : 'End-user input restored.');
                        }}
                        title="Block local keyboard & mouse input on the endpoint during remote work"
                      >
                        <Ban size={12} />
                        <span>{privacyBlockInput ? 'Input Blocked' : 'Block Input'}</span>
                      </button>
                      <button
                        type="button"
                        id="remote-blank-screen-btn"
                        className={`btn-glass ${privacyBlankScreen ? 'btn-primary' : ''}`}
                        style={{
                          padding: '0.22rem 0.52rem',
                          fontSize: '0.71rem',
                          ...(privacyBlankScreen
                            ? { background: 'rgba(59, 130, 246, 0.28)', borderColor: 'rgba(59, 130, 246, 0.7)', color: '#93c5fd' }
                            : {})
                        }}
                        onClick={() => {
                          const next = !privacyBlankScreen;
                          setPrivacyBlankScreen(next);
                          sendMediaControl({
                            type: 'set_privacy_mode',
                            blockInput: privacyBlockInput,
                            blankScreen: next
                          });
                          showTransientBanner(next ? 'Endpoint monitor blanked with policy Hold Theme.' : 'Endpoint screen restored.');
                        }}
                        title={
                          privacyHoldThemeInfo
                            ? `Blank user monitor(s) (${privacyHoldThemeInfo})`
                            : 'Blank local user monitor(s) using policy Hold Theme while keeping technician view active'
                        }
                      >
                        <MonitorOff size={12} />
                        <span>{privacyBlankScreen ? 'Screen Blanked' : 'Blank Screen'}</span>
                      </button>
                    </>
                  )}

                  {/* Special Keys Menu (Blocked for guests & view-only) */}
                  {!isGuestPortal && !isReadOnlyMode && (
                    <div style={{ position: 'relative' }}>
                      <button
                        ref={keysBtnRef}
                        type="button"
                        className={`btn-glass ${openPopover === 'keys' ? 'btn-primary' : ''}`}
                        style={{ padding: '0.22rem 0.52rem', fontSize: '0.71rem' }}
                        onClick={() => {
                          const next = openPopover === 'keys' ? null : 'keys';
                          updatePopoverPosition(next);
                          setOpenPopover(next);
                        }}
                        id="remote-keys-btn"
                      >
                        <Keyboard size={12} />
                        <span>Keys</span>
                        <ChevronDown size={11} />
                      </button>
                      {openPopover === 'keys' && (
                        <div
                          style={{
                            position: 'absolute',
                            top: 'calc(100% + 6px)',
                            ...(popoverLeftOffset !== null ? { left: `${popoverLeftOffset}px`, right: 'auto' } : { right: 0 }),
                            width: '220px',
                            maxWidth: popoverMaxWidth !== null ? `${popoverMaxWidth}px` : 'calc(100vw - 24px)',
                            background: 'var(--surface-elevated)',
                            border: '1px solid var(--glass-border-highlight)',
                            borderRadius: '10px',
                            padding: '0.45rem',
                            boxShadow: 'var(--glass-shadow)',
                            zIndex: 60,
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.25rem'
                          }}
                        >
                          {([
                            {
                              label: 'Ctrl + Alt + Del',
                              payload:
                                device.os_type === 'windows'
                                  ? { type: 'send_sas' }
                                  : { type: 'send_combo', combo: 'ctrl_alt_del' }
                            },
                            { label: 'Win / Super', payload: { type: 'send_combo', combo: 'win' } },
                            { label: 'Alt + Tab', payload: { type: 'send_combo', combo: 'alt_tab' } },
                            { label: 'Alt + F4', payload: { type: 'send_combo', combo: 'alt_f4' } },
                            { label: 'Ctrl + Shift + Esc', payload: { type: 'send_combo', combo: 'ctrl_shift_esc' } },
                            { label: 'Ctrl + Alt + Backspace', payload: { type: 'send_combo', combo: 'ctrl_alt_backspace' } },
                            { label: 'Print Screen', payload: { type: 'send_combo', combo: 'print_screen' } }
                          ] as Array<{ label: string; payload: Record<string, unknown> }>).map((k) => (
                            <button
                              key={k.label}
                              type="button"
                              className="btn-glass"
                              style={{ justifyContent: 'flex-start', padding: '0.32rem 0.55rem', fontSize: '0.73rem' }}
                              onClick={() => {
                                sendMediaControl(k.payload);
                                setOpenPopover(null);
                                showTransientBanner(`Sent ${k.label} to ${device.hostname}.`);
                              }}
                            >
                              {k.label}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Split Auto-Type + Advanced Typing/Clipboard Dropdown */}
                  {!isReadOnlyMode && (
                    <div style={{ position: 'relative', display: 'inline-flex', alignItems: 'stretch' }}>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{
                          padding: '0.22rem 0.48rem',
                          fontSize: '0.71rem',
                          borderTopRightRadius: 0,
                          borderBottomRightRadius: 0,
                          borderRight: 'none'
                        }}
                        title="Immediately auto-type current clipboard contents as keystrokes"
                        onClick={async () => {
                          if (!navigator.clipboard?.readText) {
                            showTransientBanner('Clipboard read unavailable — use the Typing dropdown to paste manually.', true);
                            return;
                          }
                          try {
                            const clip = await navigator.clipboard.readText();
                            if (!clip) {
                              showTransientBanner('Your clipboard is empty.');
                              return;
                            }
                            const safeClip = clip.slice(0, 8192);
                            sendMediaControl({ type: 'media_input', event: 'text_input', text: safeClip });
                            showTransientBanner(`Auto-typed ${safeClip.length} character(s) from clipboard.`);
                            (document.activeElement as HTMLElement | null)?.blur?.();
                            requestAnimationFrame(() => canvasRef.current?.focus());
                          } catch {
                            showTransientBanner('Browser blocked clipboard access — open the Typing dropdown to paste.', true);
                          }
                        }}
                        id="remote-autotype-quick-btn"
                      >
                        <ClipboardPaste size={12} />
                        <span>Auto-Type</span>
                      </button>
                      <button
                        ref={autotypeBtnRef}
                        type="button"
                        className={`btn-glass ${openPopover === 'autotype' ? 'btn-primary' : ''}`}
                        style={{
                          padding: '0.22rem 0.3rem',
                          fontSize: '0.71rem',
                          borderTopLeftRadius: 0,
                          borderBottomLeftRadius: 0
                        }}
                        title="Typing & Clipboard options"
                        aria-label="Typing and clipboard options"
                        onClick={handleOpenAutotypePopover}
                        id="remote-autotype-btn"
                      >
                        <ChevronDown size={12} />
                      </button>
                      {openPopover === 'autotype' && (
                        <div
                          style={{
                            position: 'absolute',
                            top: 'calc(100% + 6px)',
                            ...(popoverLeftOffset !== null ? { left: `${popoverLeftOffset}px`, right: 'auto' } : { right: 0 }),
                            width: '320px',
                            maxWidth: popoverMaxWidth !== null ? `${popoverMaxWidth}px` : 'calc(100vw - 24px)',
                            background: 'var(--surface-elevated)',
                            border: '1px solid var(--glass-border-highlight)',
                            borderRadius: '10px',
                            padding: '0.85rem',
                            boxShadow: 'var(--glass-shadow)',
                            zIndex: 60,
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.55rem'
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <strong style={{ fontSize: '0.78rem', color: 'var(--text-main)' }}>Autotype &amp; Clipboard Sync</strong>
                            <button type="button" className="btn-glass btn-icon" style={{ padding: '2px' }} onClick={() => setOpenPopover(null)}>
                              <X size={13} />
                            </button>
                          </div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                              Types keystrokes directly (works in UAC &amp; login screens)
                            </span>
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ padding: '0.18rem 0.45rem', fontSize: '0.69rem' }}
                              onClick={handleReadClipboardIntoAutotype}
                            >
                              Read Clipboard
                            </button>
                          </div>
                          {autotypeError && (
                            <div style={{ fontSize: '0.7rem', color: 'var(--accent-warning)' }}>{autotypeError}</div>
                          )}
                          <textarea
                            className="glass-textarea"
                            rows={3}
                            placeholder="Paste password, script snippet, or text..."
                            value={autotypeText}
                            onChange={(e) => setAutotypeText(e.target.value)}
                            style={{ fontSize: '0.76rem', fontFamily: 'var(--font-mono)', padding: '0.45rem' }}
                            id="remote-autotype-textarea"
                          />
                          <div style={{ display: 'flex', gap: '0.4rem' }}>
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ flex: 1, fontSize: '0.72rem', padding: '0.35rem' }}
                              disabled={!autotypeText}
                              onClick={() => {
                                sendMediaControl({ type: 'media_input', event: 'text_input', text: autotypeText });
                                setOpenPopover(null);
                                showTransientBanner(`Autotyped ${autotypeText.length} character(s) into session.`);
                                (document.activeElement as HTMLElement | null)?.blur?.();
                                requestAnimationFrame(() => canvasRef.current?.focus());
                              }}
                              id="remote-type-into-session-btn"
                            >
                              Type Into Session
                            </button>
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ flex: 1, fontSize: '0.72rem', padding: '0.35rem' }}
                              disabled={!autotypeText}
                              onClick={() => {
                                sendMediaControl({ type: 'media_clipboard', text: autotypeText });
                                setOpenPopover(null);
                                showTransientBanner('Sent text to remote endpoint clipboard.');
                              }}
                              id="remote-send-clipboard-btn"
                            >
                              Send Clipboard
                            </button>
                          </div>
                          <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.7rem', color: 'var(--text-muted)', cursor: 'pointer' }}>
                            <input
                              type="checkbox"
                              checked={autoSyncClipboard}
                              onChange={(e) => setAutoSyncClipboard(e.target.checked)}
                            />
                            Auto-copy incoming remote clipboard
                          </label>
                          {remoteClipboardText && (
                            <div
                              style={{
                                marginTop: '0.2rem',
                                padding: '0.45rem',
                                borderRadius: '6px',
                                background: 'var(--surface-panel-muted)',
                                border: '1px solid var(--glass-border)',
                                display: 'flex',
                                flexDirection: 'column',
                                gap: '0.3rem'
                              }}
                            >
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)', fontWeight: 600 }}>Remote Clipboard</span>
                                <button
                                  type="button"
                                  className="btn-glass"
                                  style={{ padding: '0.15rem 0.4rem', fontSize: '0.68rem' }}
                                  onClick={async () => {
                                    await copyToClipboard(remoteClipboardText);
                                    setCopiedRemoteClip(true);
                                    if (clipCopyTimerRef.current) clearTimeout(clipCopyTimerRef.current);
                                    clipCopyTimerRef.current = setTimeout(() => setCopiedRemoteClip(false), 2000);
                                  }}
                                >
                                  {copiedRemoteClip ? <Check size={11} /> : <Copy size={11} />}
                                  <span>{copiedRemoteClip ? 'Copied' : 'Copy'}</span>
                                </button>
                              </div>
                              <div style={{ fontSize: '0.71rem', fontFamily: 'var(--font-mono)', maxHeight: '52px', overflowY: 'auto', wordBreak: 'break-word', color: 'var(--text-main)' }}>
                                {remoteClipboardText}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Lock Screen Button */}
                  {!isGuestPortal && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.22rem 0.52rem', fontSize: '0.71rem' }}
                      disabled={lockingScreen}
                      onClick={handleLockEndpointScreen}
                      id="remote-lock-screen-btn"
                      title="Immediately lock endpoint workstation screen"
                    >
                      <Lock size={12} />
                      <span>{lockingScreen ? 'Locking...' : 'Lock Screen'}</span>
                    </button>
                  )}

                  {/* Fullscreen Toggle */}
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.22rem 0.5rem', fontSize: '0.71rem' }}
                    onClick={handleToggleFullscreen}
                    id="remote-fullscreen-btn"
                    title={isFullscreen ? 'Exit Fullscreen' : 'Enter Fullscreen'}
                  >
                    {isFullscreen ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
                    <span>{isFullscreen ? 'Exit Full' : 'Fullscreen'}</span>
                  </button>

                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.22rem 0.5rem', fontSize: '0.71rem' }}
                    onClick={() => {
                      setConsentRequestId(null);
                      setGuestConsentState((prev) => ({ ...prev, requestId: null }));
                      setSessionRetrySeq((s) => s + 1);
                    }}
                  >
                    <RefreshCw size={11} /> Reconnect
                  </button>
                </div>
              </div>

              {activeMode === 'ghost' && !isGuestPortal && (
                <div
                  style={{
                    padding: '0.38rem 0.85rem',
                    background: 'var(--surface-panel-muted)',
                    borderBottom: '1px solid rgba(168, 85, 247, 0.28)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    flexWrap: 'wrap',
                    fontSize: '0.72rem',
                    position: 'relative',
                    zIndex: 25
                  }}
                >
                  <strong style={{ color: 'var(--secondary)', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
                    <Terminal size={13} /> Ghost Launcher:
                  </strong>
                  {(device.os_type === 'windows'
                    ? [
                        { label: 'CMD', cmd: 'cmd.exe' },
                        { label: 'PowerShell', cmd: 'powershell.exe' },
                        { label: 'Task Mgr', cmd: 'taskmgr.exe' },
                        { label: 'Explorer', cmd: 'explorer.exe' },
                        { label: 'Services', cmd: 'services.msc' }
                      ]
                    : [
                        { label: 'Terminal', cmd: 'terminal' },
                        { label: 'File Manager', cmd: 'file-manager' },
                        { label: 'Settings', cmd: 'settings' }
                      ]
                  ).map((preset) => (
                    <button
                      key={preset.cmd}
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.18rem 0.48rem', fontSize: '0.7rem' }}
                      disabled={isReadOnlyMode}
                      onClick={() => sendMediaControl({ type: 'ghost_launch', command: preset.cmd })}
                    >
                      <Play size={10} /> {preset.label}
                    </button>
                  ))}

                  {device.os_type === 'windows' && (
                    <div style={{ position: 'relative' }}>
                      <button
                        ref={ghostAppsBtnRef}
                        type="button"
                        className={`btn-glass ${openPopover === 'ghost_apps' ? 'btn-primary' : ''}`}
                        style={{ padding: '0.18rem 0.48rem', fontSize: '0.7rem' }}
                        disabled={isReadOnlyMode}
                        onClick={() => {
                          setGhostStartOpen(false);
                          const next = openPopover === 'ghost_apps' ? null : 'ghost_apps';
                          updatePopoverPosition(next);
                          setOpenPopover(next);
                        }}
                      >
                        <span>More Tools</span>
                        <ChevronDown size={10} />
                      </button>
                      {openPopover === 'ghost_apps' && (
                        <div
                          style={{
                            position: 'absolute',
                            top: 'calc(100% + 5px)',
                            ...(popoverLeftOffset !== null ? { left: `${popoverLeftOffset}px`, right: 'auto' } : { left: 0 }),
                            width: '210px',
                            maxWidth: popoverMaxWidth !== null ? `${popoverMaxWidth}px` : 'calc(100vw - 24px)',
                            background: 'var(--surface-elevated)',
                            border: '1px solid var(--glass-border-highlight)',
                            borderRadius: '8px',
                            padding: '0.4rem',
                            boxShadow: 'var(--glass-shadow)',
                            zIndex: 60,
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.25rem'
                          }}
                        >
                          {[
                            { label: 'Control Panel', cmd: 'control.exe' },
                            { label: 'Programs & Features', cmd: 'appwiz.cpl' },
                            { label: 'Regedit', cmd: 'regedit.exe' },
                            { label: 'Device Manager', cmd: 'devmgmt.msc' }
                          ].map((extra) => (
                            <button
                              key={extra.cmd}
                              type="button"
                              className="btn-glass"
                              style={{ justifyContent: 'flex-start', padding: '0.28rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={() => {
                                sendMediaControl({ type: 'ghost_launch', command: extra.cmd });
                                setOpenPopover(null);
                              }}
                            >
                              <Play size={10} /> {extra.label}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!ghostCmdInput.trim() || isReadOnlyMode) return;
                      sendMediaControl({ type: 'ghost_launch', command: ghostCmdInput.trim() });
                      setGhostCmdInput('');
                    }}
                    style={{ display: 'flex', gap: '0.35rem', marginLeft: 'auto' }}
                  >
                    <input
                      type="text"
                      className="glass-input"
                      placeholder={device.os_type === 'windows' ? 'msiexec /i ... or C:\\...exe' : '/usr/bin/... or command'}
                      value={ghostCmdInput}
                      disabled={isReadOnlyMode}
                      onChange={(e) => setGhostCmdInput(e.target.value)}
                      style={{ width: '210px', padding: '0.18rem 0.5rem', fontSize: '0.72rem' }}
                    />
                    <button type="submit" disabled={isReadOnlyMode} className="btn-glass btn-primary" style={{ padding: '0.18rem 0.55rem', fontSize: '0.7rem' }}>
                      Launch
                    </button>
                  </form>
                </div>
              )}

              <div
                style={{
                  flex: 1,
                  minHeight: 0,
                  minWidth: 0,
                  display: 'flex',
                  alignItems: scaleMode === 'fit' ? 'center' : 'flex-start',
                  justifyContent: scaleMode === 'fit' ? 'center' : 'flex-start',
                  overflow: scaleMode === 'fit' ? 'hidden' : 'auto',
                  background: '#050811',
                  padding: '0.5rem',
                  position: 'relative'
                }}
              >
                {annotateActive && (
                  <div
                    style={{
                      position: 'absolute',
                      top: '12px',
                      left: '50%',
                      transform: 'translateX(-50%)',
                      zIndex: 45,
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.35rem',
                      padding: '0.35rem 0.6rem',
                      borderRadius: '999px',
                      background: 'rgba(15, 23, 42, 0.92)',
                      border: '1px solid rgba(56, 189, 248, 0.4)',
                      boxShadow: '0 8px 24px rgba(0,0,0,0.45)',
                      flexWrap: 'wrap'
                    }}
                  >
                    {(['pen', 'arrow', 'rect', 'circle'] as const).map((t) => (
                      <button
                        key={t}
                        type="button"
                        className={`btn-glass ${annotateTool === t ? 'btn-primary' : ''}`}
                        style={{ padding: '0.18rem 0.45rem', fontSize: '0.68rem', textTransform: 'capitalize' }}
                        onClick={() => setAnnotateTool(t)}
                      >
                        {t}
                      </button>
                    ))}
                    <div style={{ width: '1px', height: '16px', background: 'var(--border-glass)' }} />
                    {['#ef4444', '#facc15', '#22c55e', '#38bdf8', '#ec4899'].map((col) => (
                      <button
                        key={col}
                        type="button"
                        aria-label={`Color ${col}`}
                        onClick={() => setAnnotateColor(col)}
                        style={{
                          width: '16px',
                          height: '16px',
                          borderRadius: '50%',
                          background: col,
                          border: annotateColor === col ? '2px solid #fff' : '1px solid rgba(255,255,255,0.25)',
                          cursor: 'pointer',
                          padding: 0
                        }}
                      />
                    ))}
                    <div style={{ width: '1px', height: '16px', background: 'var(--border-glass)' }} />
                    {[3, 6, 10].map((w) => (
                      <button
                        key={w}
                        type="button"
                        className={`btn-glass ${annotateWidth === w ? 'btn-primary' : ''}`}
                        style={{ padding: '0.15rem 0.35rem', fontSize: '0.66rem' }}
                        onClick={() => setAnnotateWidth(w)}
                      >
                        {w}px
                      </button>
                    ))}
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.18rem 0.4rem', fontSize: '0.68rem' }}
                      onClick={() => {
                        annotationsRef.current.pop();
                        redrawAnnotations();
                        sendMediaControl({ type: 'media_annotate', action: 'undo' });
                      }}
                      title="Undo last annotation"
                    >
                      <Undo2 size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-danger"
                      style={{ padding: '0.18rem 0.4rem', fontSize: '0.68rem' }}
                      onClick={() => {
                        annotationsRef.current = [];
                        redrawAnnotations();
                        sendMediaControl({ type: 'media_annotate', action: 'clear' });
                      }}
                      title="Clear all annotations"
                    >
                      <Trash2 size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.18rem 0.45rem', fontSize: '0.68rem' }}
                      onClick={() => setAnnotateActive(false)}
                    >
                      Done
                    </button>
                  </div>
                )}
                <canvas
                  ref={annotateCanvasRef}
                  id="vitrine-annotation-overlay-canvas"
                  style={{
                    position: 'absolute',
                    zIndex: 15,
                    pointerEvents: annotateActive ? 'auto' : 'none',
                    cursor: annotateActive ? 'crosshair' : 'default'
                  }}
                  onPointerDown={(e) => {
                    if (!annotateActive || e.button !== 0) return;
                    const rect = e.currentTarget.getBoundingClientRect();
                    const x = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
                    const y = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
                    const id = `ann-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
                    const stroke = {
                      id,
                      tool: annotateTool,
                      color: annotateColor,
                      width: annotateWidth,
                      points: [[x, y] as [number, number]],
                      lastEmitAt: 0
                    };
                    activeStrokeRef.current = stroke;
                    annotationsRef.current.push({
                      id: stroke.id,
                      tool: stroke.tool,
                      color: stroke.color,
                      width: stroke.width,
                      points: stroke.points
                    });
                    e.currentTarget.setPointerCapture(e.pointerId);
                    redrawAnnotations();
                  }}
                  onPointerMove={(e) => {
                    const st = activeStrokeRef.current;
                    if (!st) return;
                    const rect = e.currentTarget.getBoundingClientRect();
                    const x = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
                    const y = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
                    if (st.tool === 'pen') {
                      if (st.points.length < 512) st.points.push([x, y]);
                    } else {
                      st.points = [st.points[0], [x, y]];
                    }
                    redrawAnnotations();
                    const now = Date.now();
                    if (now - st.lastEmitAt >= 40) {
                      st.lastEmitAt = now;
                      sendMediaControl({
                        type: 'media_annotate',
                        action: st.tool === 'pen' ? 'stroke' : 'shape',
                        id: st.id,
                        tool: st.tool,
                        color: st.color,
                        width: st.width,
                        points: st.points,
                        final: false
                      });
                    }
                  }}
                  onPointerUp={() => {
                    const st = activeStrokeRef.current;
                    if (!st) return;
                    activeStrokeRef.current = null;
                    sendMediaControl({
                      type: 'media_annotate',
                      action: st.tool === 'pen' ? 'stroke' : 'shape',
                      id: st.id,
                      tool: st.tool,
                      color: st.color,
                      width: st.width,
                      points: st.points,
                      final: true
                    });
                  }}
                />
                <canvas
                  ref={canvasRef}
                  tabIndex={0}
                  id="vitrine-native-media-canvas"
                  style={{
                    ...(scaleMode === 'fit'
                      ? { maxWidth: '100%', maxHeight: '100%', width: 'auto', height: 'auto', objectFit: 'contain' as const }
                      : { width: `${frameStats.w}px`, height: `${frameStats.h}px`, maxWidth: 'none', maxHeight: 'none', flexShrink: 0 }),
                    borderRadius: '6px',
                    boxShadow: '0 8px 32px rgba(0, 0, 0, 0.7)',
                    outline: 'none',
                    transition: 'filter 0.25s ease',
                    filter:
                      isNativeWss &&
                      effectiveConsentGranted &&
                      frameStats.frames > 0 &&
                      !closingAndSaving &&
                      (nativeStreamState.wsState === 'closed' || nativeStreamState.wsState === 'error')
                        ? 'blur(6px) brightness(0.62)'
                        : 'none',
                    cursor: isReadOnlyMode
                      ? 'default'
                      : localCursorStyle === 'arrow'
                        ? 'default'
                        : localCursorStyle === 'none'
                          ? 'none'
                          : localCursorStyle === 'dot'
                            ? 'url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' width=\'12\' height=\'12\'%3E%3Ccircle cx=\'6\' cy=\'6\' r=\'3.5\' fill=\'%2338bdf8\' stroke=\'%230f172a\' stroke-width=\'1.5\'/%3E%3C/svg%3E") 6 6, crosshair'
                            : 'crosshair'
                  }}
                  onMouseMove={(e) => {
                    if (isReadOnlyMode) return;
                    const coords = mapCanvasCoords(e);
                    const now = Date.now();
                    const elapsed = now - lastMoveAtRef.current;
                    if (elapsed >= 16) {
                      lastMoveAtRef.current = now;
                      pendingMouseMoveRef.current = null;
                      if (mouseMoveTimerRef.current !== null) {
                        clearTimeout(mouseMoveTimerRef.current);
                        mouseMoveTimerRef.current = null;
                      }
                      sendMediaControl({ type: 'media_input', event: 'mouse_move', x: coords.x, y: coords.y });
                    } else {
                      pendingMouseMoveRef.current = coords;
                      if (mouseMoveTimerRef.current === null) {
                        mouseMoveTimerRef.current = setTimeout(() => {
                          mouseMoveTimerRef.current = null;
                          const pending = pendingMouseMoveRef.current;
                          if (pending) {
                            pendingMouseMoveRef.current = null;
                            lastMoveAtRef.current = Date.now();
                            sendMediaControl({ type: 'media_input', event: 'mouse_move', x: pending.x, y: pending.y });
                          }
                        }, Math.max(4, 16 - elapsed));
                      }
                    }
                  }}
                  onMouseDown={(e) => {
                    if (isReadOnlyMode) return;
                    setOpenPopover(null);
                    setGhostStartOpen(false);
                    canvasRef.current?.focus();
                    const { x, y } = mapCanvasCoords(e);
                    if (mouseMoveTimerRef.current !== null) {
                      clearTimeout(mouseMoveTimerRef.current);
                      mouseMoveTimerRef.current = null;
                    }
                    if (pendingMouseMoveRef.current) {
                      pendingMouseMoveRef.current = null;
                      lastMoveAtRef.current = Date.now();
                      sendMediaControl({ type: 'media_input', event: 'mouse_move', x, y });
                    }
                    const button = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
                    sendMediaControl({ type: 'media_input', event: 'mouse_down', x, y, button });
                  }}
                  onMouseUp={(e) => {
                    if (isReadOnlyMode) return;
                    const { x, y } = mapCanvasCoords(e);
                    if (mouseMoveTimerRef.current !== null) {
                      clearTimeout(mouseMoveTimerRef.current);
                      mouseMoveTimerRef.current = null;
                    }
                    if (pendingMouseMoveRef.current) {
                      pendingMouseMoveRef.current = null;
                      lastMoveAtRef.current = Date.now();
                      sendMediaControl({ type: 'media_input', event: 'mouse_move', x, y });
                    }
                    const button = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
                    sendMediaControl({ type: 'media_input', event: 'mouse_up', x, y, button });
                  }}
                  onContextMenu={(e) => e.preventDefault()}
                  onWheel={(e) => {
                    if (isReadOnlyMode) return;
                    const { x, y } = mapCanvasCoords(e);
                    if (mouseMoveTimerRef.current !== null) {
                      clearTimeout(mouseMoveTimerRef.current);
                      mouseMoveTimerRef.current = null;
                    }
                    if (pendingMouseMoveRef.current) {
                      pendingMouseMoveRef.current = null;
                      lastMoveAtRef.current = Date.now();
                      sendMediaControl({ type: 'media_input', event: 'mouse_move', x, y });
                    }
                    sendMediaControl({ type: 'media_input', event: 'mouse_wheel', x, y, deltaY: Math.round(e.deltaY) });
                  }}
                  onKeyDown={(e) => {
                    if (isReadOnlyMode) return;
                    if (e.nativeEvent?.isComposing || e.key === 'Process' || e.key === 'Dead') return;
                    e.preventDefault();
                    const isModifier =
                      e.key === 'Shift' ||
                      e.key === 'Control' ||
                      e.key === 'Alt' ||
                      e.key === 'Meta' ||
                      e.key === 'OS';
                    if (isModifier) {
                      pressedModifiersRef.current.add(e.key);
                      sendMediaControl({
                        type: 'media_input',
                        event: 'key_down',
                        key: e.key,
                        code: e.code,
                        keyCode: e.keyCode,
                        ctrl: e.ctrlKey,
                        alt: e.altKey,
                        shift: e.shiftKey,
                        meta: e.metaKey
                      });
                      return;
                    }
                    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'c') {
                      sendMediaControl({
                        type: 'media_input',
                        event: 'key_tap',
                        key: 'c',
                        code: 'KeyC',
                        keyCode: 67,
                        ctrl: true,
                        alt: false,
                        shift: false,
                        meta: false
                      });
                      window.setTimeout(() => {
                        sendMediaControl({ type: 'media_clipboard_pull' });
                      }, 120);
                      return;
                    }
                    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'v') {
                      if (navigator.clipboard?.readText) {
                        interceptedPasteKeyRef.current = true;
                        for (const modKey of ['Control', 'Meta', 'OS']) {
                          if (pressedModifiersRef.current.has(modKey)) {
                            pressedModifiersRef.current.delete(modKey);
                            sendMediaControl({
                              type: 'media_input',
                              event: 'key_up',
                              key: modKey,
                              code: modKey === 'Control' ? 'ControlLeft' : 'MetaLeft',
                              ctrl: false,
                              alt: e.altKey,
                              shift: e.shiftKey,
                              meta: false
                            });
                          }
                        }
                        navigator.clipboard
                          .readText()
                          .then((clip) => {
                            if (clip && clip.length > 0) {
                              sendMediaControl({ type: 'media_clipboard', text: clip.slice(0, 65536) });
                              window.setTimeout(() => {
                                sendMediaControl({
                                  type: 'media_input',
                                  event: 'key_tap',
                                  key: 'v',
                                  code: 'KeyV',
                                  keyCode: 86,
                                  ctrl: true,
                                  alt: false,
                                  shift: false,
                                  meta: false
                                });
                              }, 45);
                            } else {
                              sendMediaControl({
                                type: 'media_input',
                                event: 'key_tap',
                                key: 'v',
                                code: 'KeyV',
                                keyCode: 86,
                                ctrl: true,
                                alt: false,
                                shift: false,
                                meta: false
                              });
                            }
                          })
                          .catch(() => {
                            sendMediaControl({
                              type: 'media_input',
                              event: 'key_tap',
                              key: 'v',
                              code: 'KeyV',
                              keyCode: 86,
                              ctrl: true,
                              alt: false,
                              shift: false,
                              meta: false
                            });
                            showTransientBanner('Clipboard blocked by browser — forwarded Ctrl+V instead.');
                          });
                        return;
                      }
                    }
                    if (!e.ctrlKey && !e.altKey && !e.metaKey) {
                      // Atomic key_tap prevents network jitter from sticking a key down & triggering remote OS auto-repeat
                      sendMediaControl({
                        type: 'media_input',
                        event: 'key_tap',
                        key: e.key,
                        code: e.code,
                        keyCode: e.keyCode,
                        ctrl: false,
                        alt: false,
                        shift: e.shiftKey,
                        meta: false
                      });
                      return;
                    }
                    sendMediaControl({
                      type: 'media_input',
                      event: 'key_down',
                      key: e.key,
                      code: e.code,
                      keyCode: e.keyCode,
                      ctrl: e.ctrlKey,
                      alt: e.altKey,
                      shift: e.shiftKey,
                      meta: e.metaKey
                    });
                  }}
                  onKeyUp={(e) => {
                    if (isReadOnlyMode) return;
                    e.preventDefault();
                    if (interceptedPasteKeyRef.current && e.key.toLowerCase() === 'v') {
                      interceptedPasteKeyRef.current = false;
                      return;
                    }
                    const isModifier =
                      e.key === 'Shift' ||
                      e.key === 'Control' ||
                      e.key === 'Alt' ||
                      e.key === 'Meta' ||
                      e.key === 'OS';
                    if (isModifier) {
                      pressedModifiersRef.current.delete(e.key);
                    } else if (!e.ctrlKey && !e.altKey && !e.metaKey) {
                      // Already released atomically via key_tap on keyDown
                      return;
                    }
                    sendMediaControl({
                      type: 'media_input',
                      event: 'key_up',
                      key: e.key,
                      code: e.code,
                      keyCode: e.keyCode,
                      ctrl: e.ctrlKey,
                      alt: e.altKey,
                      shift: e.shiftKey,
                      meta: e.metaKey
                    });
                  }}
                  onBlur={() => {
                    if (mouseMoveTimerRef.current !== null) {
                      clearTimeout(mouseMoveTimerRef.current);
                      mouseMoveTimerRef.current = null;
                    }
                    pendingMouseMoveRef.current = null;
                    if (pressedModifiersRef.current.size === 0) return;
                    for (const modKey of pressedModifiersRef.current) {
                      sendMediaControl({
                        type: 'media_input',
                        event: 'key_up',
                        key: modKey,
                        ctrl: false,
                        alt: false,
                        shift: false,
                        meta: false
                      });
                    }
                    pressedModifiersRef.current.clear();
                  }}
                />
                {isNativeWss &&
                  effectiveConsentGranted &&
                  frameStats.frames > 0 &&
                  !closingAndSaving &&
                  (nativeStreamState.wsState === 'closed' || nativeStreamState.wsState === 'error') && (
                    <div
                      id="remote-connection-lost-overlay"
                      style={{
                        position: 'absolute',
                        inset: 0,
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        zIndex: 30,
                        background: 'rgba(2, 6, 23, 0.35)',
                        padding: '1rem'
                      }}
                    >
                      <div
                        className="glass-card"
                        style={{
                          maxWidth: '400px',
                          width: '100%',
                          padding: '1.35rem 1.5rem',
                          textAlign: 'center',
                          border: '1px solid rgba(248, 113, 113, 0.45)',
                          background: 'rgba(15, 23, 42, 0.88)',
                          backdropFilter: 'blur(12px)',
                          boxShadow: '0 18px 44px rgba(0, 0, 0, 0.65)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.85rem'
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem', color: '#f87171', fontWeight: 700, fontSize: '1.05rem' }}>
                          <AlertTriangle size={20} />
                          <span>Connection Lost</span>
                        </div>
                        <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.45 }}>
                          The endpoint disconnected or may be rebooting. Your remote consent remains valid during reconnection.
                        </p>
                        <div style={{ display: 'flex', justifyContent: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn-glass btn-primary"
                            onClick={() => {
                              setSessionRetrySeq((s) => s + 1);
                            }}
                            style={{ fontSize: '0.82rem', padding: '0.45rem 1rem' }}
                          >
                            <RefreshCw size={14} /> Retry Connection
                          </button>
                          <button
                            type="button"
                            className="btn-glass"
                            onClick={() => void handleClose()}
                            style={{ fontSize: '0.82rem', padding: '0.45rem 0.9rem' }}
                          >
                            Close Session
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
              </div>
              {activeMode === 'ghost' && (
                <div
                  id="ghost-session-taskbar"
                  style={{
                    height: '42px',
                    flexShrink: 0,
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.45rem',
                    padding: '0 0.7rem',
                    background: 'rgba(10, 15, 28, 0.96)',
                    borderTop: '1px solid rgba(56, 189, 248, 0.28)',
                    position: 'relative',
                    zIndex: 25
                  }}
                >
                  <button
                    type="button"
                    disabled={isReadOnlyMode}
                    className={`btn-glass ${ghostStartOpen ? 'btn-primary' : ''}`}
                    style={{ fontSize: '0.73rem', padding: '0.26rem 0.68rem', flexShrink: 0 }}
                    onClick={() => setGhostStartOpen((v) => !v)}
                  >
                    <Terminal size={13} /> Apps
                  </button>
                  {!isReadOnlyMode && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{
                        fontSize: '0.71rem',
                        padding: '0.26rem 0.56rem',
                        flexShrink: 0,
                        borderColor: 'rgba(248, 113, 113, 0.3)',
                        color: '#fca5a5'
                      }}
                      title="Close all running Ghost session applications and reset the Ghost desktop"
                      onClick={() => {
                        sendMediaControl({ type: 'ghost_clear' });
                        setGhostStartOpen(false);
                        showTransientBanner('Cleared Ghost session applications.');
                      }}
                    >
                      <Trash2 size={12} /> Clear
                    </button>
                  )}
                  {ghostStartOpen && !isReadOnlyMode && (
                    <div
                      style={{
                        position: 'absolute',
                        bottom: '48px',
                        left: '0.7rem',
                        width: '220px',
                        background: 'rgba(15, 23, 42, 0.98)',
                        border: '1px solid rgba(56, 189, 248, 0.35)',
                        borderRadius: '8px',
                        padding: '0.4rem',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.2rem',
                        boxShadow: '0 12px 32px rgba(0,0,0,0.6)',
                        zIndex: 40
                      }}
                    >
                      {(device.os_type === 'windows'
                        ? [
                            { label: 'Command Prompt', cmd: 'cmd.exe' },
                            { label: 'PowerShell', cmd: 'powershell.exe' },
                            { label: 'File Explorer', cmd: 'explorer.exe' },
                            { label: 'Task Manager', cmd: 'taskmgr.exe' },
                            { label: 'Registry Editor', cmd: 'regedit.exe' },
                            { label: 'Control Panel', cmd: 'control.exe' },
                            { label: 'Services', cmd: 'services.msc' },
                            { label: 'Event Viewer', cmd: 'eventvwr.msc' },
                            { label: 'Notepad', cmd: 'notepad.exe' }
                          ]
                        : [
                            { label: 'Terminal', cmd: 'terminal' },
                            { label: 'File Manager', cmd: 'file-manager' },
                            { label: 'Settings', cmd: 'settings' },
                            { label: 'System Monitor (htop)', cmd: 'htop' }
                          ]
                      ).map((app) => (
                        <button
                          key={app.cmd}
                          type="button"
                          className="btn-glass"
                          style={{
                            justifyContent: 'flex-start',
                            fontSize: '0.75rem',
                            padding: '0.32rem 0.6rem',
                            border: 'none',
                            background: 'transparent'
                          }}
                          onClick={() => {
                            sendMediaControl({ type: 'ghost_launch', command: app.cmd });
                            setGhostStartOpen(false);
                          }}
                        >
                          {app.label}
                        </button>
                      ))}
                    </div>
                  )}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flex: 1, minWidth: 0, overflowX: 'auto' }}>
                    {ghostWindows.length === 0 ? (
                      <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)', paddingLeft: '0.25rem' }}>
                        No open Ghost windows yet — click Apps to launch a tool.
                      </span>
                    ) : (
                      ghostWindows.map((win) => (
                        <div
                          key={win.id}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            borderRadius: '6px',
                            border: `1px solid ${win.active ? 'rgba(56, 189, 248, 0.55)' : 'rgba(148, 163, 184, 0.2)'}`,
                            borderBottom: win.active ? '2px solid #38bdf8' : undefined,
                            background: win.active ? 'rgba(56, 189, 248, 0.16)' : 'rgba(30, 41, 59, 0.7)',
                            maxWidth: '215px',
                            flexShrink: 0
                          }}
                        >
                          <button
                            type="button"
                            disabled={isReadOnlyMode}
                            title={`${win.title} — Click to focus / minimize`}
                            onClick={() => sendMediaControl({ type: 'ghost_focus_window', windowId: win.id })}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: win.minimized ? 'var(--text-muted)' : 'var(--text-main)',
                              fontStyle: win.minimized ? 'italic' : 'normal',
                              fontSize: '0.72rem',
                              padding: '0.24rem 0.5rem',
                              cursor: isReadOnlyMode ? 'default' : 'pointer',
                              whiteSpace: 'nowrap',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              maxWidth: '175px'
                            }}
                          >
                            {win.title}
                          </button>
                          <button
                            type="button"
                            disabled={isReadOnlyMode}
                            aria-label={`Close ${win.title}`}
                            title={`Close ${win.title}`}
                            onClick={() => sendMediaControl({ type: 'ghost_close_window', windowId: win.id })}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: 'var(--text-dim)',
                              fontSize: '0.78rem',
                              padding: '0.2rem 0.42rem 0.2rem 0.1rem',
                              cursor: isReadOnlyMode ? 'default' : 'pointer',
                              lineHeight: 1
                            }}
                          >
                            &times;
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                  <span style={{ fontSize: '0.69rem', color: 'var(--secondary)', whiteSpace: 'nowrap', flexShrink: 0 }}>
                    {isReadOnlyMode ? 'Ghost Desktop (View Only)' : 'Isolated Ghost Desktop'}
                  </span>
                </div>
              )}
            </>
          ) : !effectiveConsentGranted && !effectiveConsentDenied && !effectiveConsentTimedOut ? (
            <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem', background: 'var(--surface-base)' }}>
              <div className="glass-card" style={{ maxWidth: '520px', textAlign: 'center', padding: '2rem' }}>
                <Shield size={32} color="var(--accent-warning)" style={{ marginBottom: '0.75rem' }} />
                <h3 style={{ margin: '0 0 0.5rem' }}>Waiting for User Privacy Consent</h3>
                <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', margin: 0 }}>
                  {effectiveConsentConfigLoaded
                    ? `Consent request sent to ${device.hostname}${activeConsentCountdown > 0 ? ` (${activeConsentCountdown}s remaining)` : ''}. The live desktop will connect automatically once approved or bypassed.`
                    : `Checking privacy consent policy for ${device.hostname}...`}
                </p>
              </div>
            </div>
          ) : effectiveConsentDenied || effectiveConsentTimedOut ? (
            <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem', background: 'var(--surface-base)' }}>
              <div className="glass-card" style={{ maxWidth: '520px', textAlign: 'center', padding: '2rem' }}>
                <Shield size={32} color="var(--accent-danger)" style={{ marginBottom: '0.75rem' }} />
                <h3 style={{ margin: '0 0 0.5rem' }}>
                  {effectiveConsentTimedOut ? 'Remote Consent Timed Out' : 'Remote Consent Declined'}
                </h3>
                <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', margin: 0 }}>
                  {activeConsentStatusDetail ||
                    (effectiveConsentTimedOut
                      ? `The user on ${device.hostname} did not respond before the timer expired.`
                      : `The user on ${device.hostname} declined this remote support request.`)}
                </p>
              </div>
            </div>
          ) : (
            <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem', background: 'var(--surface-base)' }}>
              <div className="glass-card" style={{ maxWidth: '600px', width: '100%', padding: '1.75rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <AlertTriangle size={24} color="var(--accent-warning)" />
                  <div>
                    <h3 style={{ margin: 0, fontSize: '1.08rem' }}>
                      {sessionLoading
                        ? `Connecting to ${device.hostname}...`
                        : 'Remote Display Unavailable'}
                    </h3>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                      Device Status: <strong>{formatDeviceStatus(device.status)}</strong>
                    </div>
                  </div>
                </div>

                {sessionLoading ? (
                  <div style={{ background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.25)', borderRadius: '8px', padding: '0.85rem 1rem', fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                    Negotiating encrypted remote session with {device.hostname}...
                  </div>
                ) : (
                  <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.25)', borderRadius: '8px', padding: '0.85rem 1rem', fontSize: '0.8rem', color: 'var(--accent-danger)', lineHeight: 1.5 }}>
                    {sessionDescriptor?.error ||
                      (device.status !== 'online'
                        ? `${device.hostname} is currently ${formatDeviceStatus(device.status).toLowerCase()}. Bring the endpoint online (or use Wake-on-LAN / Power Control) before starting a remote session.`
                        : `Unable to establish a live remote session with ${device.hostname}. Ensure the endpoint is online and the agent service is running.`)}
                  </div>
                )}

                {activeMode === 'ghost' && (
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', lineHeight: 1.45 }}>
                    Note: Ghost Session mode runs in an isolated background session so the signed-in user is never interrupted.
                  </div>
                )}

                <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    onClick={() => setSessionRetrySeq((s) => s + 1)}
                    disabled={sessionLoading}
                  >
                    <RefreshCw size={14} className={sessionLoading ? 'spin' : ''} />
                    <span>{sessionLoading ? 'Connecting...' : 'Retry Connection'}</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Tech-Side Remote Self-Elevation Popover */}
          {showElevateModal && (
            <div
              style={{
                position: 'absolute',
                top: '16px',
                right: '16px',
                width: 'min(410px, 92vw)',
                background: 'var(--surface-elevated)',
                border: '1px solid rgba(245, 158, 11, 0.45)',
                borderRadius: '12px',
                padding: '1.15rem',
                zIndex: 50,
                boxShadow: 'var(--glass-shadow)'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', color: 'var(--accent-warning)', fontWeight: 700, fontSize: '0.9rem' }}>
                  <KeyRound size={16} />
                  <span>Elevate Remote Session</span>
                </div>
                <button type="button" className="btn-glass btn-icon" style={{ padding: '0.2rem' }} onClick={() => setShowElevateModal(false)}>
                  <X size={14} />
                </button>
              </div>
              <p style={{ fontSize: '0.76rem', color: 'var(--text-muted)', marginBottom: '0.75rem', lineHeight: 1.45 }}>
                Elevate a standard-user session to Administrator privileges or convert it into a permanent managed service.
              </p>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                <div>
                  <label className="form-label" style={{ fontSize: '0.73rem' }}>Credential Source</label>
                  <select
                    className="form-select"
                    style={{ fontSize: '0.78rem', padding: '0.4rem' }}
                    value={elevateSource}
                    onChange={(e) => setElevateSource(e.target.value as 'laps' | 'custom_admin' | 'end_user_uac')}
                  >
                    <option value="laps">Use Stored Local Admin (LAPS: {device.laps_account || 'LocalAdmin'})</option>
                    <option value="custom_admin">Enter Custom Administrator Credentials</option>
                    <option value="end_user_uac">Prompt End User for Admin Permission</option>
                  </select>
                </div>

                {elevateSource === 'custom_admin' && (
                  <div className="grid-2" style={{ gap: '0.5rem' }}>
                    <div>
                      <label className="form-label" style={{ fontSize: '0.72rem' }}>Admin Username</label>
                      <input
                        className="form-input"
                        style={{ fontSize: '0.78rem', padding: '0.35rem 0.5rem' }}
                        value={customAdminUsername}
                        onChange={(e) => setCustomAdminUsername(e.target.value)}
                        placeholder=".\Administrator or DOMAIN\Admin"
                      />
                    </div>
                    <div>
                      <label className="form-label" style={{ fontSize: '0.72rem' }}>Admin Password</label>
                      <input
                        type="password"
                        className="form-input"
                        style={{ fontSize: '0.78rem', padding: '0.35rem 0.5rem' }}
                        value={customAdminPassword}
                        onChange={(e) => setCustomAdminPassword(e.target.value)}
                        placeholder="••••••••••••"
                      />
                    </div>
                  </div>
                )}

                <div>
                  <label className="form-label" style={{ fontSize: '0.73rem' }}>Target Elevation Mode</label>
                  <select
                    className="form-select"
                    style={{ fontSize: '0.78rem', padding: '0.4rem' }}
                    value={elevateTargetAction}
                    onChange={(e) => setElevateTargetAction(e.target.value as 'elevate_temp_session' | 'promote_permanent_service')}
                  >
                    <option value="elevate_temp_session">Elevate Temporary Session Only (Auto-removes on disconnect)</option>
                    <option value="promote_permanent_service">Promote &amp; Install Permanent Signed RMM Service</option>
                  </select>
                </div>

                <button
                  type="button"
                  className="btn-glass btn-primary"
                  style={{ width: '100%', justifyContent: 'center', fontSize: '0.8rem', padding: '0.5rem' }}
                  disabled={elevating}
                  onClick={handleTriggerElevation}
                >
                  <KeyRound size={14} />
                  <span>{elevating ? 'Elevating Session...' : 'Elevate Session'}</span>
                </button>

                {elevateSuccessMsg && (
                  <div
                    style={{
                      padding: '0.55rem 0.7rem',
                      borderRadius: '8px',
                      background: elevateIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.14)',
                      border: `1px solid ${elevateIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                      fontSize: '0.74rem',
                      color: elevateIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
                    }}
                  >
                    {elevateIsError ? '⚠ ' : '✓ '}
                    {elevateSuccessMsg}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Floating Non-Shifting Overlay Toast over Viewer Stage */}
          {statusBanner && (
            <div
              role="status"
              aria-live="polite"
              id="remote-overlay-toast"
              style={{
                position: 'absolute',
                top: activeMode === 'ghost' ? '92px' : '54px',
                right: '16px',
                zIndex: 55,
                pointerEvents: 'none',
                maxWidth: 'min(400px, calc(100% - 32px))',
                padding: '0.48rem 0.85rem',
                borderRadius: '10px',
                background: statusBannerIsError ? 'rgba(127, 29, 29, 0.92)' : 'rgba(6, 78, 59, 0.92)',
                border: `1px solid ${statusBannerIsError ? 'rgba(248, 113, 113, 0.55)' : 'rgba(52, 211, 153, 0.55)'}`,
                color: statusBannerIsError ? '#fecaca' : '#d1fae5',
                backdropFilter: 'blur(10px)',
                boxShadow: '0 10px 28px rgba(0, 0, 0, 0.45)',
                fontSize: '0.78rem',
                fontWeight: 500,
                animation: 'slideUp 0.2s cubic-bezier(0.16, 1, 0.3, 1)'
              }}
            >
              {statusBannerIsError ? '⚠ ' : '✓ '}
              {statusBanner}
            </div>
          )}
        </div>
      </div>

      {showCloseConfirmModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(2, 6, 23, 0.72)',
            backdropFilter: 'blur(6px)',
            zIndex: 1200,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '1rem'
          }}
        >
          <div
            className="glass-card"
            style={{
              maxWidth: '460px',
              width: '100%',
              padding: '1.35rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.9rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
              <Lock size={18} color="var(--primary)" />
              <h3 style={{ margin: 0, fontSize: '1.02rem' }}>Close Remote Session?</h3>
            </div>
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
              You also had an active <strong>Interactive Desktop</strong> session open in this window. Ghost session apps will remain running in the background until explicitly cleared.
            </p>
            <div style={{ display: 'flex', gap: '0.55rem', justifyContent: 'flex-end', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn-glass"
                onClick={() => setShowCloseConfirmModal(false)}
              >
                Stay Connected
              </button>
              <button
                type="button"
                className="btn-glass"
                onClick={() => void executeCloseSession(false)}
              >
                Close Without Locking
              </button>
              <button
                type="button"
                className="btn-glass btn-primary"
                onClick={() => void executeCloseSession(true)}
              >
                <Lock size={13} /> Close &amp; Lock Endpoint
              </button>
            </div>
          </div>
        </div>
      )}

      <MfaChallengeModal
        isOpen={elevateMfaOpen}
        onClose={() => {
          setElevateMfaOpen(false);
          setCustomAdminPassword('');
        }}
        onSuccess={() => {
          setElevateMfaOpen(false);
          handleTriggerElevation();
        }}
        secretType="laps_credential"
        deviceId={device.id}
      />
    </div>
  );
};
