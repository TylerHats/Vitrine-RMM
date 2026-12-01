import React, { useState, useEffect, useRef } from 'react';
import {
  Monitor,
  X,
  Lock,
  Shield,
  EyeOff,
  CircleDot,
  Cpu,
  ExternalLink,
  KeyRound,
  RefreshCw,
  AlertTriangle,
  Video,
  Terminal,
  Play
} from 'lucide-react';
import { Device, RemoteSessionDescriptor } from '../types/index.js';
import {
  fetchSettings,
  fetchDeviceConsentStatus,
  requestRemoteConsent,
  pollRemoteConsentStatus,
  cancelRemoteConsentRequest,
  negotiateRemoteSession,
  elevateRemoteAgent,
  startGuestPortalRemoteSession,
  saveRecording,
  lockDeviceScreen,
  bypassRemoteConsent,
  fetchWsTicket,
  stopNativeRemoteSession
} from '../services/api.js';
import { MfaChallengeModal } from './MfaChallengeModal.js';
import { AmtKvmCanvas } from './AmtKvmCanvas.js';
import { AmtSolTerminal } from './AmtSolTerminal.js';
import { isIntelAmtEligible, isTemporaryOrNonServiceAgent } from '../utils/deviceHelpers.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';
import {
  formatConsentSkipReason,
  formatDeviceStatus,
  formatOsLabel,
  formatPrivilegeLevel,
  formatRemoteModeLabel
} from '../utils/displayFormatters.js';

interface RemoteScreenModalProps {
  device: Device;
  isGhostSession?: boolean;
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
  const [sessionMode, setSessionMode] = useState<'kvm' | 'ghost' | 'amt_kvm' | 'amt_sol'>(
    isGhostSession && canUseGhost ? 'ghost' : canUseKvm ? 'kvm' : 'ghost'
  );
  const [sessionDescriptor, setSessionDescriptor] = useState<RemoteSessionDescriptor | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [sessionRetrySeq, setSessionRetrySeq] = useState(0);
  const [consentGranted, setConsentGranted] = useState(false);
  const [consentCountdown, setConsentCountdown] = useState(30);
  const [consentTimeoutAction, setConsentTimeoutAction] = useState<'allow' | 'deny'>('deny');
  const [consentTimedOut, setConsentTimedOut] = useState(false);
  const [consentDenied, setConsentDenied] = useState(false);
  const [consentStatusDetail, setConsentStatusDetail] = useState<string | null>(null);
  const [consentRequestId, setConsentRequestId] = useState<string | null>(null);
  const [adminConsentBypassed, setAdminConsentBypassed] = useState(false);
  const [consentConfigLoaded, setConsentConfigLoaded] = useState(false);
  const [consentBypassReason, setConsentBypassReason] = useState<string | null>(null);
  const [consentRetrySeq, setConsentRetrySeq] = useState(0);
  const [bypassingConsent, setBypassingConsent] = useState(false);
  const [consentError, setConsentError] = useState<string | null>(null);
  const [autoLockOnDisconnect, setAutoLockOnDisconnect] = useState(true);
  const [isRecording, setIsRecording] = useState(true);
  const [recordSeconds, setRecordSeconds] = useState(0);
  const [stealthForTechs, setStealthForTechs] = useState(false);
  const [videoCapturing, setVideoCapturing] = useState(false);
  const [closingAndSaving, setClosingAndSaving] = useState(false);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const recordedChunksRef = useRef<Blob[]>([]);
  const savedRecordingRef = useRef(false);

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
  const [agentPrivilegeLevel, setAgentPrivilegeLevel] = useState<string>(device.agent_privilege_mode || 'system_service');
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const mediaWsRef = useRef<WebSocket | null>(null);
  const frameDimRef = useRef<{ w: number; h: number }>({ w: 1280, h: 720 });
  const lastMoveAtRef = useRef<number>(0);
  const [nativeWsState, setNativeWsState] = useState<'connecting' | 'live' | 'error' | 'closed'>('connecting');
  const [nativeStatusMsg, setNativeStatusMsg] = useState<string>('');
  const [frameStats, setFrameStats] = useState<{ w: number; h: number; frames: number }>({ w: 1280, h: 720, frames: 0 });
  const [ghostCmdInput, setGhostCmdInput] = useState<string>('');

  const showTransientBanner = (msg: string) => {
    setStatusBanner(msg);
    setTimeout(() => setStatusBanner(null), 4000);
  };

  useEffect(() => {
    if ((sessionMode === 'amt_kvm' || sessionMode === 'amt_sol') && !amtEligible) {
      setSessionMode(canUseKvm ? 'kvm' : 'ghost');
    }
  }, [amtEligible, canUseKvm, sessionMode]);

  // Negotiate live session only once consent requirement is resolved or exempt (Ghost Session / Intel vPro / Guest Portal)
  const modeRequiresConsentPrompt = !guestGrantId && sessionMode === 'kvm';
  const readyToNegotiateSession = !modeRequiresConsentPrompt || (consentConfigLoaded && (consentGranted || adminConsentBypassed));

  useEffect(() => {
    if (!readyToNegotiateSession) {
      setSessionLoading(false);
      return;
    }
    let active = true;
    setSessionLoading(true);
    if (guestGrantId) {
      startGuestPortalRemoteSession(
        guestGrantId,
        device.id,
        sessionMode === 'ghost' ? 'ghost' : 'interactive'
      )
        .then((res) => {
          if (!active) return;
          if (res?.success) {
            const relayUrl = (res as any).session?.meshRelayUrl || res.meshRelayUrl || null;
            const mediaPath = (res as any).mediaWsPath || null;
            const resTransport = (res as any).transport;
            setSessionDescriptor({
              success: true,
              sessionId: res.sessionId || `guest-${Date.now()}`,
              deviceId: device.id,
              hostname: device.hostname,
              osType: device.os_type,
              mode: sessionMode,
              monitor: 1,
              displayDriver: resTransport === 'native_wss' ? 'Direct Remote Stream' : relayUrl ? 'Remote Bridge' : 'Guest Remote Session',
              sessionIsolation:
                sessionMode === 'ghost'
                  ? 'Scoped Vendor Ghost Session'
                  : 'Scoped Vendor Interactive Session',
              audioPipeline: 'Low-Latency Audio',
              resolution: '1920x1080',
              transport: resTransport,
              nativeWssConnected: Boolean((res as any).nativeWssConnected),
              mediaWsPath: mediaPath,
              meshRelayUrl: relayUrl,
              meshBridgeConnected: Boolean(relayUrl),
              userInterference: sessionMode === 'ghost' ? 'None (Ghost Session)' : 'Shared Console'
            });
            setConsentGranted(true);
          }
        })
        .catch(() => {})
        .finally(() => {
          if (active) setSessionLoading(false);
        });
      return () => {
        active = false;
      };
    }

    negotiateRemoteSession(device.id, sessionMode, 1, {
      consentRequestId: consentRequestId || undefined,
      adminBypassConsent: adminConsentBypassed || undefined,
      bypassReason: consentBypassReason || undefined
    })
      .then((desc) => {
        if (!active) return;
        setSessionDescriptor(desc);
        if (desc.consentRequired && !desc.success) {
          setConsentGranted(false);
          setConsentRetrySeq((s) => s + 1);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (active) setSessionLoading(false);
      });

    return () => {
      active = false;
    };
  }, [
    device.id,
    device.hostname,
    device.os_type,
    guestGrantId,
    sessionMode,
    sessionRetrySeq,
    readyToNegotiateSession,
    consentRequestId,
    adminConsentBypassed,
    consentBypassReason
  ]);

  // Load stealth settings & policy consent configuration
  useEffect(() => {
    if (guestGrantId) {
      setConsentGranted(true);
      setConsentConfigLoaded(true);
      return;
    }
    fetchSettings()
      .then((s) => {
        setStealthForTechs(Boolean(s.session_recording_stealth_for_techs));
      })
      .catch(() => {});
    fetchDeviceConsentStatus(device.id)
      .then((cs) => {
        if (cs) {
          setAutoLockOnDisconnect(Boolean(cs.autoLockOnDisconnect));
          const rawAction = String((cs as any).consent_timeout_action || cs.timeoutAction || 'deny').toLowerCase();
          const normalizedAction: 'allow' | 'deny' =
            rawAction === 'allow' || rawAction === 'autoconnect' || rawAction === 'auto_connect' ? 'allow' : 'deny';
          setConsentTimeoutAction(normalizedAction);
          if (!cs.requireConsent || cs.bypassedDueToLockScreen || cs.bypassedByRole) {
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
      .catch(() => {})
      .finally(() => setConsentConfigLoaded(true));
  }, [device.id, guestGrantId]);

  // Timer for active server-side recording
  useEffect(() => {
    if (!isRecording) return;
    const interval = setInterval(() => {
      setRecordSeconds((s) => s + 1);
    }, 1000);
    return () => clearInterval(interval);
  }, [isRecording]);

  useEffect(() => {
    return () => {
      try {
        if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
          mediaRecorderRef.current.stop();
        }
      } catch {
        // Ignore recorder cleanup failure
      }
      try {
        mediaStreamRef.current?.getTracks().forEach((t) => t.stop());
      } catch {
        // Ignore stream track cleanup failure
      }
    };
  }, []);

  const handleToggleVideoCapture = async () => {
    if (videoCapturing) {
      try {
        if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
          mediaRecorderRef.current.stop();
        }
      } catch {
        // Ignore recorder stop error
      }
      try {
        mediaStreamRef.current?.getTracks().forEach((t) => t.stop());
      } catch {
        // Ignore stream track stop error
      }
      setVideoCapturing(false);
      showTransientBanner('Video capture stopped. Recording will save when session closes.');
      return;
    }
    if (!navigator.mediaDevices?.getDisplayMedia || typeof MediaRecorder === 'undefined') {
      showTransientBanner('Browser screen capture API is unavailable in this environment.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      recordedChunksRef.current = [];
      const mimeType = MediaRecorder.isTypeSupported('video/webm;codecs=vp9')
        ? 'video/webm;codecs=vp9'
        : 'video/webm';
      const recorder = new MediaRecorder(stream, { mimeType });
      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) recordedChunksRef.current.push(ev.data);
      };
      stream.getVideoTracks().forEach((track) => {
        track.onended = () => setVideoCapturing(false);
      });
      recorder.start(1000);
      mediaStreamRef.current = stream;
      mediaRecorderRef.current = recorder;
      setVideoCapturing(true);
      showTransientBanner('Capturing session video — it will save to Session Recordings on close.');
    } catch {
      showTransientBanner('Screen capture permission cancelled.');
    }
  };

  const handleClose = async () => {
    if (closingAndSaving) return;
    if (consentRequestId && !consentGranted) {
      cancelRemoteConsentRequest(device.id, consentRequestId).catch(() => {});
    }
    setClosingAndSaving(true);
    try {
      let videoBase64: string | undefined;
      let mimeType: string | undefined;

      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
        const rec = mediaRecorderRef.current;
        await new Promise<void>((resolve) => {
          const fallbackTimer = setTimeout(resolve, 800);
          rec.onstop = () => {
            clearTimeout(fallbackTimer);
            resolve();
          };
          try {
            rec.stop();
          } catch {
            clearTimeout(fallbackTimer);
            resolve();
          }
        });
      }
      try {
        mediaStreamRef.current?.getTracks().forEach((t) => t.stop());
      } catch {
        // Ignore stream track stop error
      }

      if (recordedChunksRef.current.length > 0) {
        const blob = new Blob(recordedChunksRef.current, { type: 'video/webm' });
        if (blob.size > 0 && blob.size <= 35 * 1024 * 1024) {
          mimeType = 'video/webm';
          videoBase64 = await new Promise<string>((resolve) => {
            const reader = new FileReader();
            reader.onloadend = () => resolve(String(reader.result || ''));
            reader.readAsDataURL(blob);
          });
        }
      }

      if (sessionDescriptor?.transport === 'native_wss' && sessionDescriptor.sessionId && !isGuestPortal) {
        const stopRes = await stopNativeRemoteSession(sessionDescriptor.sessionId).catch(() => ({ saved: false }));
        if (stopRes?.saved) {
          savedRecordingRef.current = true;
        }
      }

      if (
        !savedRecordingRef.current &&
        !isGuestPortal &&
        consentGranted &&
        (sessionDescriptor?.recordingEnabled || Boolean(videoBase64)) &&
        (recordSeconds >= 1 || Boolean(videoBase64))
      ) {
        savedRecordingRef.current = true;
        await saveRecording({
          device_id: device.id,
          duration_sec: Math.max(1, recordSeconds),
          is_ghost_session: sessionMode === 'ghost',
          ...(videoBase64 ? { video_base64: videoBase64, mime_type: mimeType } : {})
        }).catch(() => {});
      }

      if (autoLockOnDisconnect && !isGuestPortal && consentGranted) {
        await lockDeviceScreen(device.id).catch(() => {});
      }
    } finally {
      setClosingAndSaving(false);
      onClose();
    }
  };

  // Ghost Sessions and Out-of-Band Intel vPro KVM/Serial never prompt the signed-in user
  const bypassesUserPrompt =
    Boolean(guestGrantId) ||
    sessionMode === 'ghost' ||
    sessionMode === 'amt_kvm' ||
    sessionMode === 'amt_sol';

  // Two-way endpoint consent prompt dispatch + polling loop
  useEffect(() => {
    if (bypassesUserPrompt) {
      setConsentTimedOut(false);
      setConsentDenied(false);
      setConsentGranted(true);
      return;
    }
    if (!consentConfigLoaded || consentGranted || adminConsentBypassed || consentTimedOut || consentDenied) return;

    let cancelled = false;
    let activeReqId: string | null = null;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let tickTimer: ReturnType<typeof setInterval> | null = null;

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
          if (reqRes.skippedReason) {
            setConsentBypassReason(formatConsentSkipReason(reqRes.skippedReason));
          }
          setConsentGranted(true);
          return;
        }

        tickTimer = setInterval(() => {
          setConsentCountdown((prev) => Math.max(0, prev - 1));
        }, 1000);

        pollTimer = setInterval(async () => {
          if (!activeReqId || cancelled) return;
          try {
            const st = await pollRemoteConsentStatus(device.id, activeReqId);
            if (cancelled) return;
            if (typeof st.remainingSeconds === 'number') {
              setConsentCountdown(st.remainingSeconds);
            }
            if (st.status === 'approved' || st.status === 'auto_skipped') {
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              if (st.decisionReason) setConsentBypassReason(st.decisionReason);
              setConsentGranted(true);
            } else if (st.status === 'denied') {
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              setConsentStatusDetail(st.decisionReason || 'End user declined remote access.');
              setConsentDenied(true);
            } else if (st.status === 'timed_out') {
              if (pollTimer) clearInterval(pollTimer);
              if (tickTimer) clearInterval(tickTimer);
              if (st.timeoutAction === 'allow') {
                setConsentGranted(true);
              } else {
                setConsentTimedOut(true);
              }
            }
          } catch {}
        }, 1000);
      } catch (err: any) {
        if (!cancelled) setConsentError(err?.message || 'Unable to reach endpoint for consent verification.');
      }
    })();

    return () => {
      cancelled = true;
      if (pollTimer) clearInterval(pollTimer);
      if (tickTimer) clearInterval(tickTimer);
      if (activeReqId) {
        cancelRemoteConsentRequest(device.id, activeReqId).catch(() => {});
      }
    };
  }, [
    device.id,
    bypassesUserPrompt,
    consentConfigLoaded,
    consentGranted,
    adminConsentBypassed,
    consentTimedOut,
    consentDenied,
    consentRetrySeq
  ]);

  const handleToggleRecording = () => {
    const next = !isRecording;
    setIsRecording(next);
    const rec = mediaRecorderRef.current;
    if (rec) {
      try {
        if (!next && rec.state === 'recording') {
          rec.pause();
        } else if (next && rec.state === 'paused') {
          rec.resume();
        }
      } catch {
        // MediaRecorder pause/resume unsupported in current browser
      }
    }
  };

  const handleBypassConsent = async () => {
    setBypassingConsent(true);
    setConsentError(null);
    try {
      const res = await bypassRemoteConsent(device.id);
      if (res.success) {
        setAdminConsentBypassed(true);
        setConsentDenied(false);
        setConsentTimedOut(false);
        setConsentGranted(true);
        setConsentBypassReason('Unattended administrative bypass applied.');
        showTransientBanner(`Consent bypass authorized and audited for ${device.hostname}.`);
      } else {
        setConsentError(res.error || 'Failed to bypass remote user consent.');
      }
    } catch (e: any) {
      setConsentError(e?.message || 'Failed to bypass remote user consent.');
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
        setAgentPrivilegeLevel(res.newPrivilegeLevel || 'elevated_admin');
        setElevateIsError(false);
        setElevateSuccessMsg(res.message);
      } else {
        setElevateIsError(true);
        setElevateSuccessMsg(res.error || 'Remote elevation failed');
      }
    } catch (e: any) {
      setElevateIsError(true);
      setElevateSuccessMsg(e?.message || 'Remote elevation failed');
    } finally {
      setElevating(false);
    }
  };

  const safeMeshRelayUrl = sanitizeSafeUrl(sessionDescriptor?.meshRelayUrl, false);
  const safeServerUrl = sanitizeSafeUrl(sessionDescriptor?.serverUrl, false);
  const isNativeWss =
    sessionDescriptor?.transport === 'native_wss' &&
    Boolean(sessionDescriptor?.mediaWsPath) &&
    sessionMode !== 'amt_kvm' &&
    sessionMode !== 'amt_sol';
  const liveStreamActive = isNativeWss || sessionMode === 'amt_kvm' || sessionMode === 'amt_sol' || Boolean(safeMeshRelayUrl);

  const sendMediaControl = (payload: Record<string, any>) => {
    const ws = mediaWsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  };

  useEffect(() => {
    if (!isNativeWss || !consentGranted || !sessionDescriptor?.mediaWsPath) return;
    let cancelled = false;
    let ws: WebSocket | null = null;

    setNativeWsState('connecting');
    setNativeStatusMsg('');
    setFrameStats({ w: 1280, h: 720, frames: 0 });

    (async () => {
      let query = '';
      if (!isGuestPortal) {
        try {
          const tk = await fetchWsTicket();
          if (tk?.ticket) query = `?ticket=${encodeURIComponent(tk.ticket)}`;
        } catch {
          // Cookie auth fallback
        }
      }
      if (cancelled) return;
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${wsProto}//${window.location.host}${sessionDescriptor.mediaWsPath}${query}`);
      ws.binaryType = 'arraybuffer';
      mediaWsRef.current = ws;

      ws.onopen = () => {
        if (!cancelled) setNativeWsState('live');
      };

      ws.onmessage = async (ev) => {
        if (cancelled) return;
        if (typeof ev.data === 'string') {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'media_status' || msg.type === 'media_info') {
              if (msg.detail) setNativeStatusMsg(String(msg.detail));
              else if (msg.statusMessage) setNativeStatusMsg(String(msg.statusMessage));
              if (msg.state === 'error' || msg.state === 'unavailable') {
                setNativeWsState('error');
              } else if (msg.state === 'active') {
                setNativeWsState('live');
              }
            } else if (msg.type === 'media_closed') {
              setNativeWsState('closed');
              if (msg.reason) setNativeStatusMsg(String(msg.reason));
            }
          } catch {}
          return;
        }

        if (ev.data instanceof ArrayBuffer && ev.data.byteLength > 4) {
          const view = new Uint8Array(ev.data);
          const w = (view[0] << 8) | view[1];
          const h = (view[2] << 8) | view[3];
          frameDimRef.current = { w, h };
          const jpegSlice = view.subarray(4);
          const blob = new Blob([jpegSlice], { type: 'image/jpeg' });
          try {
            const bmp = await createImageBitmap(blob);
            const canvas = canvasRef.current;
            if (canvas) {
              if (canvas.width !== w || canvas.height !== h) {
                canvas.width = w;
                canvas.height = h;
              }
              const ctx = canvas.getContext('2d');
              if (ctx) ctx.drawImage(bmp, 0, 0, w, h);
            }
            bmp.close();
            setNativeWsState('live');
            setFrameStats((prev) => (prev.w === w && prev.h === h ? prev : { w, h, frames: prev.frames + 1 }));
          } catch {}
        }
      };

      ws.onerror = () => {
        if (!cancelled) setNativeWsState('error');
      };
      ws.onclose = () => {
        if (!cancelled && mediaWsRef.current === ws) {
          setNativeWsState('closed');
        }
      };
    })();

    return () => {
      cancelled = true;
      mediaWsRef.current = null;
      if (ws) {
        try {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'media_stop' }));
          }
          ws.close();
        } catch {}
      }
    };
  }, [isNativeWss, consentGranted, sessionDescriptor?.mediaWsPath, isGuestPortal]);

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
        style={
          isStandalonePopout
            ? { width: '100vw', height: '100vh', maxWidth: '100vw', maxHeight: '100vh', borderRadius: 0 }
            : { height: '92vh', maxWidth: '1380px' }
        }
      >
        {/* Modal Header */}
        <div className="modal-header" style={{ padding: '0.85rem 1.5rem' }}>
          <div className="modal-title" style={{ fontSize: '1.02rem', gap: '0.6rem', flexWrap: 'wrap' }}>
            {sessionMode === 'ghost' ? (
              <>
                <EyeOff size={18} style={{ color: '#a855f7' }} />
                <span>Ghost Session — {device.hostname}</span>
                <span className="status-pill status-isolated" style={{ background: 'rgba(168, 85, 247, 0.15)', color: '#c084fc', border: '1px solid rgba(168, 85, 247, 0.3)' }}>
                  Ghost Session (User Undisturbed)
                </span>
              </>
            ) : sessionMode === 'amt_kvm' ? (
              <>
                <Cpu size={18} style={{ color: '#3b82f6' }} />
                <span>Intel vPro Hardware KVM — {device.hostname}</span>
                <span className="status-pill status-online" style={{ background: 'rgba(59, 130, 246, 0.18)', color: '#60a5fa' }}>
                  Hardware KVM (Out-of-Band)
                </span>
              </>
            ) : sessionMode === 'amt_sol' ? (
              <>
                <Terminal size={18} style={{ color: '#38bdf8' }} />
                <span>Intel vPro Serial Console — {device.hostname}</span>
                <span className="status-pill status-online" style={{ background: 'rgba(56, 189, 248, 0.18)', color: '#38bdf8' }}>
                  Serial BIOS Console
                </span>
              </>
            ) : (
              <>
                <Monitor size={18} style={{ color: '#00f2fe' }} />
                <span>Interactive Screen Control — {device.hostname}</span>
                <span className="status-pill status-online">Remote Desktop</span>
              </>
            )}

            {/* Mode Switcher */}
            <div style={{ display: 'flex', background: 'rgba(0, 0, 0, 0.35)', borderRadius: '6px', padding: '2px', marginLeft: '0.5rem' }}>
              {canUseKvm && (
                <button
                  type="button"
                  className={`btn-glass ${sessionMode === 'kvm' ? 'btn-primary' : ''}`}
                  style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                  onClick={() => setSessionMode('kvm')}
                >
                  Remote Desktop
                </button>
              )}
              {canUseGhost && (
                <button
                  type="button"
                  className={`btn-glass ${sessionMode === 'ghost' ? 'btn-primary' : ''}`}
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
                    className={`btn-glass ${sessionMode === 'amt_kvm' ? 'btn-primary' : ''}`}
                    style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                    onClick={() => setSessionMode('amt_kvm')}
                    title="Connect to hardware KVM (BIOS / pre-boot access)"
                  >
                    Intel vPro KVM
                  </button>
                  <button
                    type="button"
                    className={`btn-glass ${sessionMode === 'amt_sol' ? 'btn-primary' : ''}`}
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

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            {/* Server-Side Session Recording Indicator (Shown only if NOT in Admin Stealth Mode or Guest Portal) */}
            {!stealthForTechs && !isGuestPortal && sessionDescriptor?.recordingEnabled && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                {isRecording ? (
                  <button
                    type="button"
                    onClick={handleToggleRecording}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.35rem',
                      padding: '0.25rem 0.6rem',
                      borderRadius: '20px',
                      background: 'rgba(239, 68, 68, 0.15)',
                      border: '1px solid rgba(239, 68, 68, 0.4)',
                      color: '#f87171',
                      fontSize: '0.72rem',
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    title="Compliance session recording active (Click to pause timer & capture)"
                  >
                    <CircleDot size={12} className="animate-pulse" color="#ef4444" />
                    <span>
                      REC {Math.floor(recordSeconds / 60).toString().padStart(2, '0')}:
                      {(recordSeconds % 60).toString().padStart(2, '0')}
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleToggleRecording}
                    className="btn-glass"
                    style={{ fontSize: '0.72rem', color: 'var(--text-dim)', padding: '0.2rem 0.55rem' }}
                    title="Resume recording timer & capture"
                  >
                    Resume REC
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleToggleVideoCapture}
                  className="btn-glass"
                  style={{
                    fontSize: '0.72rem',
                    padding: '0.22rem 0.55rem',
                    borderColor: videoCapturing ? 'rgba(192, 132, 252, 0.55)' : undefined,
                    color: videoCapturing ? '#d8b4fe' : undefined
                  }}
                  title="Capture browser tab as playable WebM video saved to Session Recordings"
                >
                  <Video size={12} />
                  <span>{videoCapturing ? 'Stop Video' : 'Capture Video'}</span>
                </button>
              </div>
            )}

            {!isStandalonePopout && !isGuestPortal && (
              <button
                type="button"
                className="btn-glass"
                style={{ padding: '0.3rem 0.6rem', fontSize: '0.73rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                onClick={() => {
                  const popType = sessionMode === 'ghost' ? 'ghost' : 'remote';
                  window.open(`/popout/${popType}/${encodeURIComponent(device.id)}`, '_blank', 'noopener,noreferrer,width=1360,height=860');
                }}
                title="Open remote control window in a dedicated browser pop-out window"
              >
                <ExternalLink size={13} />
                <span>Pop Out</span>
              </button>
            )}

            {liveStreamActive && safeMeshRelayUrl && (
              <button
                type="button"
                className="btn-glass btn-primary"
                style={{ padding: '0.3rem 0.65rem', fontSize: '0.74rem', display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                onClick={() => window.open(safeMeshRelayUrl, '_blank', 'noopener,noreferrer')}
                title="Open live MeshCentral session stream in a full browser tab"
              >
                <ExternalLink size={13} />
                <span>Open Live Stream in New Tab</span>
              </button>
            )}

            {!isGuestPortal && showElevateButton && agentPrivilegeLevel !== 'system_service' && (
              <button
                className="btn-glass"
                style={{
                  padding: '0.35rem 0.65rem',
                  fontSize: '0.75rem',
                  background: showElevateModal ? 'rgba(245, 158, 11, 0.22)' : 'rgba(245, 158, 11, 0.1)',
                  borderColor: 'rgba(245, 158, 11, 0.45)',
                  color: '#fbbf24'
                }}
                onClick={() => setShowElevateModal(!showElevateModal)}
                title="Elevate session privileges"
              >
                <KeyRound size={13} />
                <span>Elevate Session ({formatPrivilegeLevel(agentPrivilegeLevel)})</span>
              </button>
            )}

            {!isGuestPortal && (
              <button
                type="button"
                className="btn-glass"
                style={{
                  padding: '0.3rem 0.6rem',
                  fontSize: '0.73rem',
                  borderColor: autoLockOnDisconnect ? 'rgba(16, 185, 129, 0.45)' : undefined,
                  color: autoLockOnDisconnect ? '#10b981' : 'var(--text-muted)'
                }}
                onClick={() => setAutoLockOnDisconnect(!autoLockOnDisconnect)}
                title={
                  autoLockOnDisconnect
                    ? 'Endpoint screen will lock automatically when this session disconnects'
                    : 'Auto-Lock on Disconnect is disabled'
                }
              >
                <Lock size={13} color={autoLockOnDisconnect ? '#10b981' : '#94a3b8'} />
                <span>Auto-Lock on Disconnect</span>
              </button>
            )}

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

        {statusBanner && (
          <div style={{ padding: '0.5rem 1.5rem', background: 'rgba(16, 185, 119, 0.14)', borderBottom: '1px solid rgba(16, 185, 129, 0.35)', color: '#34d399', fontSize: '0.8rem' }}>
            ✓ {statusBanner}
          </div>
        )}
        {consentGranted && consentBypassReason && (
          <div style={{ padding: '0.4rem 1.5rem', background: 'rgba(6, 182, 212, 0.1)', borderBottom: '1px solid rgba(6, 182, 212, 0.25)', color: '#38bdf8', fontSize: '0.76rem' }}>
            🔓 {consentBypassReason}
          </div>
        )}

        {/* Consent Warning Banner */}
        {!consentGranted && (
          <div
            style={{
              padding: '0.75rem 1.5rem',
              background: consentTimedOut || consentDenied ? 'rgba(239, 68, 68, 0.16)' : 'rgba(245, 158, 11, 0.15)',
              borderBottom: `1px solid ${consentTimedOut || consentDenied ? 'rgba(239, 68, 68, 0.4)' : 'rgba(245, 158, 11, 0.3)'}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
              color: consentTimedOut || consentDenied ? '#f87171' : '#fbbf24',
              fontSize: '0.85rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Shield size={18} />
              {consentDenied ? (
                <span>
                  <strong>End user declined remote access:</strong> {consentStatusDetail || 'The remote user clicked Deny on the consent prompt.'}
                </span>
              ) : consentTimedOut ? (
                <span>
                  <strong>End-user consent timed out (Denied by policy):</strong> The remote user did not approve screen sharing within the policy window.
                </span>
              ) : (
                <span>
                  <strong>User Consent Required:</strong> Prompting end user on {device.hostname} ({consentCountdown}s remaining — timeout action:{' '}
                  <strong>{consentTimeoutAction === 'allow' ? 'Auto-Allow' : 'Deny Session'}</strong>).
                </span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              {(consentTimedOut || consentDenied) && (
                <>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem' }}
                    onClick={() => {
                      setConsentTimedOut(false);
                      setConsentDenied(false);
                      setConsentStatusDetail(null);
                      setConsentCountdown(30);
                      setConsentRetrySeq((s) => s + 1);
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
              {!isGuestPortal && !consentTimedOut && !consentDenied && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem', background: '#f59e0b', color: '#000', fontWeight: 600 }}
                  disabled={bypassingConsent}
                  onClick={handleBypassConsent}
                >
                  {bypassingConsent ? 'Authorizing...' : 'Bypass Consent (Unattended)'}
                </button>
              )}
            </div>
          </div>
        )}

        {consentError && !consentGranted && (
          <div style={{ padding: '0.5rem 1.5rem', background: 'rgba(239, 68, 68, 0.14)', borderBottom: '1px solid rgba(239, 68, 68, 0.35)', color: '#f87171', fontSize: '0.8rem' }}>
            {consentError}
          </div>
        )}

        {/* Live Native WSS Canvas, Intel AMT KVM Tunnel or MeshCentral Fallback Iframe */}
        <div style={{ flex: 1, position: 'relative', background: '#070b14', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
          {sessionMode === 'amt_kvm' ? (
            <AmtKvmCanvas deviceId={device.id} hostname={device.hostname} />
          ) : sessionMode === 'amt_sol' ? (
            <AmtSolTerminal deviceId={device.id} hostname={device.hostname} />
          ) : isNativeWss && consentGranted ? (
            <>
              <div
                style={{
                  padding: '0.4rem 1rem',
                  background: 'rgba(15, 23, 42, 0.94)',
                  borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
                  fontSize: '0.73rem',
                  color: 'var(--text-dim)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.75rem',
                  flexWrap: 'wrap'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                  <span className={`status-pill ${nativeWsState === 'live' ? 'status-online' : 'status-reboot'}`} style={{ fontSize: '0.68rem' }}>
                    {nativeWsState === 'live' ? 'Live' : nativeWsState === 'connecting' ? 'Connecting' : 'Disconnected'}
                  </span>
                  <span>
                    {nativeStatusMsg || sessionDescriptor?.displayDriver || 'Connected'} ({frameStats.w}×{frameStats.h})
                  </span>
                </div>
                <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  {device.os_type === 'windows' && sessionMode !== 'ghost' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }}
                      onClick={() => sendMediaControl({ type: 'send_sas' })}
                      title="Send Ctrl+Alt+Del to remote desktop"
                    >
                      Ctrl+Alt+Del
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.2rem 0.55rem', fontSize: '0.71rem' }}
                    onClick={() => setSessionRetrySeq((s) => s + 1)}
                  >
                    <RefreshCw size={11} /> Reconnect
                  </button>
                </div>
              </div>

              {sessionMode === 'ghost' && (
                <div
                  style={{
                    padding: '0.4rem 1rem',
                    background: 'rgba(88, 28, 135, 0.2)',
                    borderBottom: '1px solid rgba(168, 85, 247, 0.25)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    flexWrap: 'wrap',
                    fontSize: '0.73rem'
                  }}
                >
                  <strong style={{ color: '#c084fc', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
                    <Terminal size={13} /> Ghost App Launcher:
                  </strong>
                  {(device.os_type === 'windows'
                    ? [
                        { label: 'CMD', cmd: 'cmd.exe' },
                        { label: 'PowerShell', cmd: 'powershell.exe' },
                        { label: 'TaskMgr', cmd: 'taskmgr.exe' },
                        { label: 'RegEdit', cmd: 'regedit.exe' }
                      ]
                    : [
                        { label: 'Terminal', cmd: 'terminal' },
                        { label: 'htop', cmd: 'htop' }
                      ]
                  ).map((preset) => (
                    <button
                      key={preset.cmd}
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.18rem 0.5rem', fontSize: '0.7rem' }}
                      onClick={() => sendMediaControl({ type: 'ghost_launch', command: preset.cmd })}
                    >
                      <Play size={10} /> {preset.label}
                    </button>
                  ))}
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!ghostCmdInput.trim()) return;
                      sendMediaControl({ type: 'ghost_launch', command: ghostCmdInput.trim() });
                      setGhostCmdInput('');
                    }}
                    style={{ display: 'flex', gap: '0.35rem', marginLeft: 'auto' }}
                  >
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="Custom GUI/CLI executable..."
                      value={ghostCmdInput}
                      onChange={(e) => setGhostCmdInput(e.target.value)}
                      style={{ width: '190px', padding: '0.18rem 0.5rem', fontSize: '0.72rem' }}
                    />
                    <button type="submit" className="btn-glass btn-primary" style={{ padding: '0.18rem 0.55rem', fontSize: '0.7rem' }}>
                      Launch
                    </button>
                  </form>
                </div>
              )}

              <div
                style={{
                  flex: 1,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  overflow: 'auto',
                  background: '#050811',
                  padding: '0.5rem'
                }}
              >
                <canvas
                  ref={canvasRef}
                  tabIndex={0}
                  id="vitrine-native-media-canvas"
                  style={{
                    maxWidth: '100%',
                    maxHeight: '100%',
                    objectFit: 'contain',
                    borderRadius: '6px',
                    boxShadow: '0 8px 32px rgba(0, 0, 0, 0.7)',
                    outline: 'none',
                    cursor: 'crosshair'
                  }}
                  onMouseMove={(e) => {
                    const now = Date.now();
                    if (now - lastMoveAtRef.current < 30) return;
                    lastMoveAtRef.current = now;
                    const { x, y } = mapCanvasCoords(e);
                    sendMediaControl({ type: 'media_input', event: 'mouse_move', x, y });
                  }}
                  onMouseDown={(e) => {
                    canvasRef.current?.focus();
                    const { x, y } = mapCanvasCoords(e);
                    const button = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
                    sendMediaControl({ type: 'media_input', event: 'mouse_down', x, y, button });
                  }}
                  onMouseUp={(e) => {
                    const { x, y } = mapCanvasCoords(e);
                    const button = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
                    sendMediaControl({ type: 'media_input', event: 'mouse_up', x, y, button });
                  }}
                  onContextMenu={(e) => e.preventDefault()}
                  onWheel={(e) => {
                    const { x, y } = mapCanvasCoords(e);
                    sendMediaControl({ type: 'media_input', event: 'mouse_wheel', x, y, deltaY: Math.round(e.deltaY) });
                  }}
                  onKeyDown={(e) => {
                    e.preventDefault();
                    sendMediaControl({
                      type: 'media_input',
                      event: 'key_down',
                      key: e.key,
                      keyCode: e.keyCode,
                      ctrl: e.ctrlKey,
                      alt: e.altKey,
                      shift: e.shiftKey
                    });
                  }}
                  onKeyUp={(e) => {
                    e.preventDefault();
                    sendMediaControl({
                      type: 'media_input',
                      event: 'key_up',
                      key: e.key,
                      keyCode: e.keyCode,
                      ctrl: e.ctrlKey,
                      alt: e.altKey,
                      shift: e.shiftKey
                    });
                  }}
                />
              </div>
            </>
          ) : liveStreamActive && consentGranted && safeMeshRelayUrl ? (
            <>
              <div
                style={{
                  padding: '0.35rem 1rem',
                  background: 'rgba(15, 23, 42, 0.9)',
                  borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
                  fontSize: '0.73rem',
                  color: 'var(--text-dim)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.75rem',
                  flexWrap: 'wrap'
                }}
              >
                <span>
                  {sessionDescriptor?.shareLinkSource === 'meshcentral_share_link' ? 'Connected via authenticated remote link.' : 'Connected via remote relay.'}
                </span>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ padding: '0.18rem 0.55rem', fontSize: '0.71rem' }}
                  onClick={() => setSessionRetrySeq((s) => s + 1)}
                >
                  <RefreshCw size={11} /> Reconnect
                </button>
              </div>
              <iframe
                src={safeMeshRelayUrl}
                title={`Remote Desktop — ${device.hostname}`}
                sandbox="allow-scripts allow-same-origin allow-forms"
                referrerPolicy="no-referrer"
                style={{ flex: 1, width: '100%', height: '100%', border: 'none' }}
              />
            </>
          ) : liveStreamActive && !consentGranted ? (
            <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem' }}>
              <div className="glass-card" style={{ maxWidth: '520px', textAlign: 'center', padding: '2rem' }}>
                <Shield size={32} color="#fbbf24" style={{ marginBottom: '0.75rem' }} />
                <h3 style={{ margin: '0 0 0.5rem' }}>Waiting for User Privacy Consent</h3>
                <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', margin: 0 }}>
                  Live video relay for {device.hostname} is ready and will mount as soon as consent is approved or bypassed.
                </p>
              </div>
            </div>
          ) : (
            <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '2rem' }}>
              <div className="glass-card" style={{ maxWidth: '600px', width: '100%', padding: '1.75rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <AlertTriangle size={24} color="#fbbf24" />
                  <div>
                    <h3 style={{ margin: 0, fontSize: '1.08rem' }}>
                      {sessionLoading
                        ? `Connecting to ${device.hostname}...`
                        : 'Remote Display Unavailable'}
                    </h3>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                      Device Status: <strong>{formatDeviceStatus(device.status)}</strong>
                      {Boolean(safeServerUrl) && (
                        <>
                          {' '}• Remote Bridge:{' '}
                          <strong style={{ color: sessionDescriptor?.meshBridgeConnected ? '#34d399' : '#f87171' }}>
                            {sessionDescriptor?.meshBridgeConnected ? 'Connected' : 'Disconnected'}
                          </strong>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.25)', borderRadius: '8px', padding: '0.85rem 1rem', fontSize: '0.8rem', color: '#fca5a5', lineHeight: 1.5 }}>
                  {sessionDescriptor?.meshRelayError ||
                    (device.status !== 'online'
                      ? `${device.hostname} is currently ${formatDeviceStatus(device.status).toLowerCase()}. Bring the endpoint online (or use Wake-on-LAN / Power Control) before starting a remote session.`
                      : `Unable to establish a live remote session with ${device.hostname}. Ensure the endpoint is online and the agent service is running.`)}
                </div>

                {sessionMode === 'ghost' && (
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
                  {safeServerUrl && (
                    <button
                      type="button"
                      className="btn-glass"
                      onClick={() => window.open(safeServerUrl, '_blank', 'noopener,noreferrer')}
                    >
                      <ExternalLink size={14} />
                      <span>Open MeshCentral Console</span>
                    </button>
                  )}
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
                background: 'rgba(15, 23, 42, 0.97)',
                border: '1px solid rgba(245, 158, 11, 0.45)',
                borderRadius: '12px',
                padding: '1.15rem',
                zIndex: 50,
                boxShadow: '0 20px 45px rgba(0, 0, 0, 0.7)'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', color: '#fbbf24', fontWeight: 700, fontSize: '0.9rem' }}>
                  <KeyRound size={16} />
                  <span>Elevate Remote Session</span>
                </div>
                <button className="btn-glass btn-icon" style={{ padding: '0.2rem' }} onClick={() => setShowElevateModal(false)}>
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
                    onChange={(e) => setElevateSource(e.target.value as any)}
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
                    onChange={(e) => setElevateTargetAction(e.target.value as any)}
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
                      color: elevateIsError ? '#f87171' : '#a7f3d0'
                    }}
                  >
                    {elevateIsError ? '⚠ ' : '✓ '}
                    {elevateSuccessMsg}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Honest Session & Relay Status Bar */}
          <div
            style={{
              background: 'rgba(15, 23, 42, 0.94)',
              borderTop: '1px solid var(--glass-border)',
              padding: '6px 16px',
              fontSize: '0.72rem',
              color: 'var(--text-muted)',
              display: 'flex',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '12px',
              alignItems: 'center'
            }}
          >
            <div style={{ display: 'flex', gap: '14px', alignItems: 'center', flexWrap: 'wrap' }}>
              <span>OS: <strong style={{ color: '#38bdf8' }}>{formatOsLabel(device.os_type)}</strong></span>
              <span>Mode: <strong>{formatRemoteModeLabel(sessionMode)}</strong></span>
              <span>Isolation: <strong style={{ color: sessionMode === 'ghost' ? '#c084fc' : '#10b981' }}>{sessionDescriptor?.sessionIsolation || 'Active'}</strong></span>
            </div>
            <div style={{ display: 'flex', gap: '12px', alignItems: 'center' }}>
              <span>
                Connection:{' '}
                <strong style={{ color: liveStreamActive ? '#10b981' : '#fbbf24' }}>
                  {sessionMode === 'amt_kvm'
                    ? 'Intel vPro Hardware KVM'
                    : sessionMode === 'amt_sol'
                      ? 'Intel vPro Serial Console'
                      : isNativeWss
                        ? 'Direct Connection'
                        : sessionDescriptor?.shareLinkSource === 'meshcentral_share_link' || sessionDescriptor?.shareLinkSource === 'meshcentral_gotonode'
                          ? 'Remote Bridge'
                          : 'Disconnected'}
                </strong>
              </span>
              {Boolean(safeServerUrl) && (
                <span>
                  Remote Bridge:{' '}
                  <strong style={{ color: sessionDescriptor?.meshBridgeConnected ? '#10b981' : '#f87171' }}>
                    {sessionDescriptor?.meshBridgeConnected ? 'Connected' : 'Disconnected'}
                  </strong>
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      <MfaChallengeModal
        isOpen={elevateMfaOpen}
        onClose={() => setElevateMfaOpen(false)}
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
